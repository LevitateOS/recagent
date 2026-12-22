//! recagent-launcher: starts a program of the person in a mark (docs/ai-accounts.md, sections
//! 3 and 11). systemd runs it as root, once for each connection to recagent.socket, with the
//! connection as standard input and the name of its own unit as the one argument.
//!
//! Everything it decides on comes from the kernel, not from the request. The request goes to
//! the starter unread, but for the program's name and the number of arguments in the record.
//! Every error is a no.

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use recagent::mark::{account, group_id, is_admin, ptrace_is_limited, same_namespace, ADMIN_GROUP, MARK_GROUP, SLICE};
use recagent::wire::{self, checked, Header, Request, HANDOVER, HEADER};

const START: &str = "/usr/libexec/recagent/recagent-start";
/// The number of the last mark of this boot.
const COUNTER: &str = "/run/recagent/number";
/// One line of JSON before each start and one after its end.
const RECORDS: &str = "/var/lib/recagent/marks";
/// How long a client may take to send its request, and to take an answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// What keeps the scheme whole (hole 14), each beside the release's copy.
const SHIPPED: [(&str, &str); 3] = [
    ("/etc/pam.d/sudo", "/usr/share/recagent/sudo"),
    ("/etc/pam.d/sudo-session", "/usr/share/recagent/sudo-session"),
    ("/etc/sudoers.d/agent-mark", "/usr/share/recagent/agent-mark"),
];

/// Why nothing was started: a sentence for the person.
struct Refusal(String);
type Answer<T> = Result<T, Refusal>;

fn no<T>(why: impl Into<String>) -> Answer<T> {
    Err(Refusal(why.into()))
}

/// Turns an error into the refusal `what` with it.
fn because<T>(result: io::Result<T>, what: &str) -> Answer<T> {
    result.or_else(|error| no(format!("{what} ({error}). `sudo journalctl -u 'recagent@*'` has more.")))
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(own_unit), None) = (args.next(), args.next()) else {
        eprintln!("recagent-launcher is started by recagent.socket. The command is `recagent run`.");
        return ExitCode::FAILURE;
    };
    if own_unit == "--version" {
        println!("recagent-launcher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    // SAFETY: descriptor 0 is open (Rust's start-up sees to that) and nothing else here uses it.
    let client = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    let served = because(prepare(&client), "The launcher could not use the connection")
        .and_then(|()| serve(&client, &own_unit));
    let (kind, body) = match served {
        Ok(status) => (wire::ENDED, vec![status]),
        Err(Refusal(why)) => {
            eprintln!("refused: {why}");
            (wire::REFUSED, why.into_bytes())
        }
    };
    // A client that is gone needs no answer.
    let _ = wire::send(&client, &wire::frame(kind, &body), &[]);
    ExitCode::SUCCESS
}

fn prepare(client: &UnixStream) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_write_timeout(Some(PATIENCE))
}

/// Starts what the client asks for, and returns its exit status when it has ended.
fn serve(client: &UnixStream, own_unit: &str) -> Answer<u8> {
    let caller = check_caller(client)?;
    let (header, request, message, streams) = receive(client)?;
    let Some(mark_group) = group_id(MARK_GROUP) else {
        return no("The group agentmark does not exist. An administrator can make it with: sudo systemd-sysusers");
    };

    let number = because(next_number(), "The launcher could not number the mark")?;
    let unit = format!("agent-{}-{number}.service", caller.uid);
    let changed: Vec<&str> = SHIPPED.iter().filter(|(live, copy)| !same_file(live, copy)).map(|(live, _)| *live).collect();
    let program = request.args.first().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let arguments = request.args.len() - 1;
    let record = Start {
        time: now(),
        boot: because(fs::read_to_string("/proc/sys/kernel/random/boot_id"), "The launcher could not read the boot id")?
            .trim()
            .to_owned(),
        uid: caller.uid,
        n: number,
        unit: &unit,
        program: &program,
        arguments,
        folder: request.folder.to_string_lossy().into_owned(),
        changed: &changed,
        caller_pid: caller.pid,
        caller_exe: &caller.exe,
        caller_cgroup: &caller.cgroup,
    };

    let terminal = if header.terminals.contains(&true) {
        Some(because(new_terminal(&header, caller.uid), "The launcher could not make a terminal")?)
    } else {
        None
    };
    let handover = Handover::new(&unit);
    // Held open until the end, so that the starter, which reads it, never waits for a writer.
    let pipe = because(handover.fill(&message, mark_group), "The launcher could not hand the request over")?;
    // They can hold secrets, and this process lives as long as the mark.
    drop((message, request));
    let mut systemd_run = Command::new("/usr/bin/systemd-run");
    systemd_run
        .env_clear()
        .args(["--quiet", "--collect", "--wait", "--pipe", "--slice=agent.slice", "--expand-environment=no"])
        .arg(format!("--unit={unit}"))
        .args(["-p", &format!("User={}", caller.uid)])
        .args(["-p", "SupplementaryGroups=agentmark"])
        // The mark ends with its main process, and with this launcher.
        .args(["-p", "KillMode=control-group", "-p", "SendSIGHUP=yes", "-p", "TimeoutStopSec=10s"])
        .args(["-p", &format!("BindsTo={own_unit}"), "-p", &format!("After={own_unit}")])
        .args(["-p", "KeyringMode=shared"])
        // The kernel ending one hungry program of the agent's does not end the agent.
        .args(["-p", "OOMPolicy=continue"])
        // systemd-run answers 0 for a program that ended by SIGTERM and 255 for other
        // signals, so the starter's second use writes down how the program really ended.
        .args(["-p", &format!("ExecStopPost=+{START} --ended {unit}")])
        .args(["--", START, &unit]);
    let mut streams = streams.into_iter();
    for stream in 0..3 {
        let given = match &terminal {
            Some(terminal) if header.terminals[stream] => because(terminal.slave.try_clone(), "The launcher could not use the terminal")?.into(),
            _ => match streams.next() {
                Some(fd) => fd,
                None => return no(NOT_UNDERSTOOD),
            },
        };
        match stream {
            0 => systemd_run.stdin(given),
            1 => systemd_run.stdout(given),
            _ => systemd_run.stderr(given),
        };
    }

    // The last thing before the start, so that a line without an end is a start.
    let failed = "The start could not be written to /var/lib/recagent/marks, so nothing was started. An administrator can make room, or make the folder again with `sudo systemd-tmpfiles --create recagent.conf`";
    because(write_record(&record), failed)?;
    eprintln!(
        "{unit}: uid {} starts {program:?} with {arguments} arguments, asked by pid {} {:?} in {:?}",
        caller.uid, caller.pid, caller.exe, caller.cgroup
    );
    if !changed.is_empty() {
        eprintln!("{unit}: not as this release ships them: {}", changed.join(" "));
    }

    let result = run(client, systemd_run, &unit, &changed, terminal);
    let status = handover.status();
    let started = handover.was_read(&pipe);
    let end = End { time: now(), boot: &record.boot, uid: caller.uid, n: number, unit: &unit, status };
    if let Err(error) = write_record(&end) {
        eprintln!("{unit}: its end could not be written to {RECORDS}: {error}");
    }
    eprintln!("{unit}: ended, status {status:?}");
    because(result, "The program could not be started")?;
    match status {
        Some(status) if started => Ok(status),
        _ if started => no(format!("The program ran, but how it ended is not known. `sudo journalctl -u {unit}` has more.")),
        _ => no(format!("systemd could not start the program. `sudo journalctl -u {unit}` says why.")),
    }
}

/// Runs systemd-run to its end. When the client goes away, the mark is stopped.
fn run(client: &UnixStream, mut systemd_run: Command, unit: &str, changed: &[&str], terminal: Option<Terminal>) -> io::Result<()> {
    let note = if changed.is_empty() {
        String::new()
    } else {
        format!(
            "{} not as this system shipped {}, so sudo may ask the AI for a password, or not hold it to the rules. An administrator can compare with /usr/share/recagent/.",
            changed.join(" and ") + if changed.len() == 1 { " is" } else { " are" },
            if changed.len() == 1 { "it" } else { "them" }
        )
    };
    let mut watched = client.try_clone()?;
    watched.set_read_timeout(None)?;
    let (master, slave) = terminal.map(|terminal| (terminal.master, terminal.slave)).unzip();
    let fds: Vec<RawFd> = master.iter().map(AsRawFd::as_raw_fd).collect();
    // A client that is gone already is seen by the thread below.
    let _ = wire::send(client, &wire::frame(wire::STARTED, note.as_bytes()), &fds);
    drop(master);

    let mut child = systemd_run.spawn()?;
    // The command holds the client's streams: a reader at the other end of one would wait.
    drop(systemd_run);
    let stopped = unit.to_owned();
    std::thread::spawn(move || {
        // The client says nothing more, so an answer of any kind is its end.
        let _ = watched.read(&mut [0]);
        // Again until this process ends: the unit may not be there yet.
        loop {
            let _ = Command::new("/usr/bin/systemctl")
                .env_clear()
                .args(["--quiet", "stop", &stopped])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    child.wait()?;
    // Held until now, so that the master never reads as ended while the mark lives.
    drop(slave);
    Ok(())
}

// ---------------------------------------------------------------- the caller

struct Caller {
    uid: u32,
    pid: i32,
    exe: String,
    cgroup: String,
}

/// The process that connected, when it could have run sudo itself (holes 2 and 9).
fn check_caller(client: &UnixStream) -> Answer<Caller> {
    let unsure = "The launcher could not check the program that asks. Try it again";
    let peer = because(peer(client), unsure)?;
    let pidfd = because(peer_pidfd(client), unsure)?;
    if peer.uid == 0 {
        return no("Root needs no mark. Run this as yourself, without sudo.");
    }
    let pid = peer.pid;
    if because(pid_of(&pidfd), unsure)? != Some(pid) {
        return no(format!("{unsure}."));
    }

    let cgroup = because(fs::read_to_string(format!("/proc/{pid}/cgroup")), unsure)?;
    let Some(cgroup) = cgroup.lines().find_map(|line| line.strip_prefix("0::")).map(str::to_owned) else {
        return no(format!("{unsure}."));
    };
    if cgroup.starts_with(SLICE) {
        return no("This runs in a mark already. Start the program directly, without `recagent run`.");
    }
    let first = because(fs::read_to_string("/proc/1/status"), unsure)?;
    let Some(full) = field(&first, "CapBnd:").and_then(capabilities) else {
        return no(format!("{unsure}."));
    };
    for thread in because(fs::read_dir(format!("/proc/{pid}/task")), unsure)? {
        let thread = format!("{pid}/task/{}", because(thread, unsure)?.file_name().to_string_lossy());
        let status = because(fs::read_to_string(format!("/proc/{thread}/status")), unsure)?;
        // The real, effective, saved and file system uid: a set-user-ID program is not the person.
        let uids = field(&status, "Uid:").unwrap_or_default();
        if uids.split_whitespace().count() != 4 || uids.split_whitespace().any(|uid| uid.parse() != Ok(peer.uid)) {
            return no("The program that asks does not run as one account alone. Start this from an ordinary terminal.");
        }
        if field(&status, "NoNewPrivs:") != Some("0") {
            return no("This runs where sudo cannot work (no_new_privs, as in a sandbox), so it gets no mark. Start it from an ordinary terminal.");
        }
        if field(&status, "CapBnd:").and_then(capabilities).is_none_or(|own| own & full != full) {
            return no("This runs with some of the system's rights taken away for good (its capability bounding set), so it gets no mark. Start it from an ordinary terminal.");
        }
        for kind in ["user", "pid", "mnt", "cgroup"] {
            if !same_namespace(&thread, kind) {
                return no(format!("This runs in a container or a sandbox (a {kind} namespace of its own), so it gets no mark. Start it from an ordinary terminal."));
            }
        }
    }
    let exe = because(fs::read_link(format!("/proc/{pid}/exe")), unsure)?.to_string_lossy().into_owned();

    if !is_admin(peer.uid) {
        let name = account(peer.uid).map_or("YOUR-NAME".into(), |(name, _)| name.to_string_lossy().into_owned());
        return no(format!("Your account is no administrator, so its AI gets no mark. Start the program directly, or have an administrator run: sudo usermod -aG wheel {name}"));
    }
    if !ptrace_is_limited() {
        return no("Programs of your account can reach into each other (kernel.yama.ptrace_scope is 0), so a mark would hold nothing. An administrator can set it back: sudo sysctl kernel.yama.ptrace_scope=1");
    }
    // The process still exists, so all of /proc/<pid> above was about it and no later one.
    // SAFETY: signal 0 only asks whether the process is there; the null is allowed.
    let there = unsafe {
        libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0)
    };
    if there != 0 {
        return no(format!("{unsure}."));
    }
    Ok(Caller { uid: peer.uid, pid, exe, cgroup })
}

/// The value of `name` in the text of a /proc status file.
fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|line| line.strip_prefix(name)).map(str::trim)
}

fn capabilities(text: &str) -> Option<u64> {
    u64::from_str_radix(text, 16).ok()
}

/// The account and pid of the process that connected, as the kernel noted them then.
fn peer(client: &UnixStream) -> io::Result<libc::ucred> {
    let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `peer` has room for the `size` bytes the kernel may write.
    checked(unsafe {
        libc::getsockopt(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &mut size)
    })?;
    Ok(peer)
}

/// A descriptor of the process that connected. The kernel refuses when it is gone.
fn peer_pidfd(client: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut size = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` has room for the `size` bytes the kernel may write, and what it writes is a
    // new descriptor that belongs to this process alone.
    unsafe {
        checked(libc::getsockopt(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERPIDFD, (&raw mut fd).cast(), &mut size))?;
        checked(fd)?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// The pid of `pidfd`.
fn pid_of(pidfd: &OwnedFd) -> io::Result<Option<i32>> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    Ok(field(&info, "Pid:").and_then(|pid| pid.parse().ok()))
}

// ---------------------------------------------------------------- the request

const NOT_UNDERSTOOD: &str = "The launcher did not understand the request. `recagent run` of this system asks it the right way.";

/// The request, its bytes as they came, and the client's streams that are no terminal.
fn receive(client: &UnixStream) -> Answer<(Header, Request, Vec<u8>, Vec<OwnedFd>)> {
    let until = Instant::now() + PATIENCE;
    let late = format!("The whole request did not come within {} seconds.", PATIENCE.as_secs());
    let wait = || {
        let left = until.saturating_duration_since(Instant::now());
        // Zero would mean no limit.
        client.set_read_timeout(Some(left.max(Duration::from_millis(1))))
    };
    let mut bytes = [0; HEADER];
    let streams = wait().and_then(|()| wire::receive(client, &mut bytes)).or_else(|error| no(sorted(&error, &late)))?;
    let Some(header) = Header::parse(&bytes) else {
        return no(NOT_UNDERSTOOD);
    };
    if streams.len() != header.terminals.iter().filter(|&&terminal| !terminal).count() {
        return no(NOT_UNDERSTOOD);
    }
    // The agent never shares a terminal with the person's other programs (hole 6).
    if streams.iter().any(|fd| wire::is_terminal(fd.as_raw_fd())) {
        return no("A terminal was sent along, and an AI gets one of its own. `recagent run` of this system asks the right way.");
    }
    let mut message = vec![0; HEADER + header.length];
    message[..HEADER].copy_from_slice(&bytes);
    let mut filled = HEADER;
    while filled < message.len() {
        match wait().and_then(|()| (&*client).read(&mut message[filled..])) {
            Ok(0) => return no(NOT_UNDERSTOOD),
            Ok(more) => filled += more,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return no(sorted(&error, &late)),
        }
    }
    match Request::parse(&header, &message[HEADER..]) {
        Some(request) => Ok((header, request, message, streams)),
        None => no(NOT_UNDERSTOOD),
    }
}

/// `late` for a read that ran out of time.
fn sorted(error: &io::Error, late: &str) -> String {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => late.to_owned(),
        _ => NOT_UNDERSTOOD.to_owned(),
    }
}

/// The request on its way to the starter: a pipe with a name. The starter's read takes the
/// bytes out, so they are never on a disk and gone once it has them. Marked processes alone
/// can open it: another program of the person could otherwise change what was recorded.
struct Handover {
    pipe: PathBuf,
    /// Where the starter's second use, as root, writes how the program ended.
    end: PathBuf,
}

impl Handover {
    fn new(unit: &str) -> Self {
        Self { pipe: PathBuf::from(format!("{HANDOVER}/{unit}")), end: PathBuf::from(format!("{HANDOVER}/{unit}.end")) }
    }

    fn fill(&self, message: &[u8], group: libc::gid_t) -> io::Result<File> {
        let name = std::ffi::CString::new(self.pipe.as_os_str().as_encoded_bytes())?;
        // SAFETY: `name` is a C string.
        checked(unsafe { libc::mkfifo(name.as_ptr(), 0o600) })?;
        // Not blocking: a pipe that is too small is an error, not a wait.
        let mut pipe = OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(&self.pipe)?;
        let size = libc::c_int::try_from(message.len()).map_err(io::Error::other)?;
        // SAFETY: the call changes the size of the pipe and touches no memory.
        checked(unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETPIPE_SZ, size) })?;
        pipe.write_all(message)?;
        fchown(&pipe, None, Some(group))?;
        pipe.set_permissions(fs::Permissions::from_mode(0o640))?;
        Ok(pipe)
    }

    /// Whether the starter took the request.
    fn was_read(&self, pipe: &File) -> bool {
        let mut left: libc::c_int = -1;
        // SAFETY: the kernel writes one int into `left`.
        unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut left) == 0 && left == 0 }
    }

    fn status(&self) -> Option<u8> {
        fs::read_to_string(&self.end).ok()?.parse().ok()
    }
}

impl Drop for Handover {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pipe);
        let _ = fs::remove_file(&self.end);
    }
}

// ---------------------------------------------------------------- the terminal

struct Terminal {
    master: OwnedFd,
    slave: File,
}

/// A new terminal of the size of the person's, and theirs as a login terminal is.
fn new_terminal(header: &Header, uid: u32) -> io::Result<Terminal> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: posix_openpt and the ioctl TIOCGPTPEER return a new descriptor that belongs to
    // this process alone; unlockpt takes the first.
    let (master, slave) = unsafe {
        let master = OwnedFd::from_raw_fd(checked(libc::posix_openpt(flags))?);
        checked(libc::unlockpt(master.as_raw_fd()))?;
        let slave = checked(libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags))?;
        (master, File::from_raw_fd(slave))
    };
    let size = libc::winsize { ws_row: header.rows, ws_col: header.columns, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: `size` and `modes` are of the types these calls read and write; all-zero is a
    // valid termios.
    unsafe {
        checked(libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &size))?;
        let mut modes: libc::termios = std::mem::zeroed();
        checked(libc::tcgetattr(slave.as_raw_fd(), &mut modes))?;
        // Erasing a letter erases all its bytes, as in the terminals people have.
        modes.c_iflag |= libc::IUTF8;
        checked(libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &modes))?;
    }
    fchown(&slave, Some(uid), group_id(c"tty"))?;
    slave.set_permissions(fs::Permissions::from_mode(0o620))?;
    Ok(Terminal { master, slave })
}

// ---------------------------------------------------------------- the record

#[derive(serde::Serialize)]
struct Start<'a> {
    /// Seconds since 1970.
    time: u64,
    boot: String,
    uid: u32,
    n: u64,
    unit: &'a str,
    program: &'a str,
    /// Their number: the text can hold a secret.
    arguments: usize,
    folder: String,
    changed: &'a [&'a str],
    caller_pid: i32,
    caller_exe: &'a str,
    caller_cgroup: &'a str,
}

#[derive(serde::Serialize)]
struct End<'a> {
    time: u64,
    boot: &'a str,
    uid: u32,
    n: u64,
    unit: &'a str,
    /// As the client leaves with it; null when it is not known.
    status: Option<u8>,
}

/// Adds a line to the record, on the disk when this returns.
fn write_record(record: &impl serde::Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    let mut file = OpenOptions::new().append(true).create(true).mode(0o600).open(RECORDS)?;
    let admins: &CStr = ADMIN_GROUP;
    fchown(&file, Some(0), group_id(admins))?;
    file.set_permissions(fs::Permissions::from_mode(0o640))?;
    file.write_all(&line)?;
    file.sync_all()?;
    // A new file's name is on the disk once its folder is.
    match PathBuf::from(RECORDS).parent() {
        Some(folder) => File::open(folder)?.sync_all(),
        None => Ok(()),
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

/// The next number of this boot. No two launchers get the same.
fn next_number() -> io::Result<u64> {
    let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(COUNTER)?;
    file.lock()?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let last: u64 = if text.is_empty() { 0 } else { text.trim().parse().map_err(io::Error::other)? };
    let next = last.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
    // It never gets shorter, so it covers the last one.
    std::os::unix::fs::FileExt::write_all_at(&file, next.to_string().as_bytes(), 0)?;
    Ok(next)
}

fn same_file(live: &str, copy: &str) -> bool {
    matches!((fs::read(live), fs::read(copy)), (Ok(live), Ok(copy)) if live == copy)
}
