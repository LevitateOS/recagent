//! recagent-launcher: starts a program of the person in a mark (docs/ai-accounts.md, sections
//! 3 and 11). systemd runs it as root, once for each connection to recagent.socket, with the
//! connection as standard input and the name of its own unit as the one argument. For each
//! connection to recagent-stop.socket the argument is `--stop` (`recagent::stop`), and for
//! recagent-watch.service, which starts agents on events, `--watch` (`recagent::watch`).
//!
//! Before a start the person's password is asked for. The client has sudo run `--yes TOKEN`,
//! which leaves a file of root's; without that file nothing is started, whatever the client
//! says. For a start without a terminal (`recagent open` from a menu) the launcher itself asks
//! polkit about the client, and polkit's answer decides. In a container nothing asks.
//!
//! Everything it decides on comes from the kernel, not from the request. The request goes to
//! the starter unread, but for the program's name and the number of arguments in the record.
//! Every error is a no.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use recagent::launch::{self, because, no, Answer, By, May, Order, Refusal, Terminal};
use recagent::list::file_name;
use recagent::mark::{born, read_link_as_its_owner, same_namespace, SLICE};
use recagent::wire::{self, checked, peer, Header, Request, HEADER};
use recagent::{keeper, power, serve, settings, stop, system, unit, watch};

/// How long a client may take to send its request, and to take an answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long the person has to give their password.
const ASKED: Duration = Duration::from_secs(600);
/// polkit's program, and the action of `dist/org.levitateos.recagent.policy`.
const PKCHECK: &str = "/usr/bin/pkcheck";
const ACTION: &str = "org.levitateos.recagent.start";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        // Without systemd: what does its work (`recagent::serve`, `recagent::unit`).
        ["--serve"] => return serve::main(),
        ["--keep"] => return keeper::main(),
        ["--unit", ..] => return unit::main(&args[1..]),
        ["--watch-on", socket] => return watch::main(socket.parse().ok()),
        ["--yes", token] => return yes(token),
        ["--save-settings"] => return settings::save(),
        _ => {}
    }
    let [own_unit] = &args[..] else {
        eprintln!("recagent-launcher is started by recagent.socket. The command is `recagent run`.");
        return ExitCode::FAILURE;
    };
    if own_unit == "--version" {
        println!("recagent-launcher {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if own_unit == "--watch" {
        return watch::main(None);
    }
    // SAFETY: descriptor 0 is open (Rust's start-up sees to that) and nothing else here uses it.
    let client = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    if own_unit == "--stop" {
        stop::serve(&client);
        return ExitCode::SUCCESS;
    }
    let served = because(prepare(&client), "The launcher could not use the connection")
        .and_then(|()| answer(&client, own_unit));
    let (kind, body) = match served {
        Ok(Served::Ended(status)) => (wire::ENDED, vec![status]),
        Ok(Served::Off(why)) => {
            eprintln!("refused: {why}");
            (wire::OFF, why.into_bytes())
        }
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

enum Served {
    /// The exit status of the program.
    Ended(u8),
    /// The account's AI is stopped. `recagent open` starts the program without root after any
    /// other refusal, so this one has a kind of its own.
    Off(String),
}

/// Starts what the client asks for, and returns when it has ended.
fn answer(client: &UnixStream, own_unit: &str) -> Answer<Served> {
    let caller = match check_caller(client) {
        Ok(caller) => caller,
        Err(Refusal(why)) if peer(client).is_ok_and(|peer| power::is_on(peer.uid).is_ok_and(|on| !on)) => return Ok(Served::Off(why)),
        Err(refusal) => return Err(refusal),
    };
    // The starter looks again, when its unit is there: a stop meanwhile ends that one.
    if let Some(why) = power::refusal(caller.uid, false) {
        return Ok(Served::Off(why));
    }
    let (header, request, message, streams) = receive(client)?;
    // A container's account has no password; who runs an `exec` there is its administrator.
    if !system::is_container() {
        ask(client, &caller, &request)?;
    }
    let order = Order {
        uid: caller.uid,
        may: May::Fix,
        header,
        request,
        message,
        streams,
        input: None,
        own_unit,
        longest: None,
        by: By::Caller { caller_pid: caller.pid, caller_exe: &caller.exe, caller_cgroup: &caller.cgroup },
    };
    launch::start(order, |systemd_run, unit, changed, terminal| run(client, systemd_run, unit, changed, terminal)).map(Served::Ended)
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
    let own = if system::has_systemd() { None } else { Some(pidfd_of(child.id())?) };
    std::thread::spawn(move || {
        // The client says nothing more, so an answer of any kind is its end.
        let _ = watched.read(&mut [0]);
        // Again until this process ends: the unit may not be there yet.
        loop {
            if let Some(own) = &own {
                // SAFETY: the null is allowed, and the call touches no memory.
                unsafe { libc::syscall(libc::SYS_pidfd_send_signal, own.as_raw_fd(), libc::SIGTERM, std::ptr::null::<libc::siginfo_t>(), 0) };
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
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

// ---------------------------------------------------------------- the password

/// Where `--yes` says that the password was given for the start that asked with `token`.
fn yes_file(token: &str) -> String {
    format!("/run/recagent/yes-{token}")
}

/// Has the client ask the person for their password, and waits for it. The byte the client
/// sends says only that it is done, or that it cannot: the yes is root's file, or polkit's.
fn ask(client: &UnixStream, caller: &Caller, request: &Request) -> Answer<()> {
    let until = Instant::now() + ASKED;
    let mut random = [0; 16];
    let read = File::open("/dev/urandom").and_then(|mut source| source.read_exact(&mut random));
    because(read, "The launcher could not make a number to ask for the password with")?;
    let token = format!("{:032x}", u128::from_ne_bytes(random));
    let mut answer = [0];
    // `run` takes the time limit away again.
    let done = wire::send(client, &wire::frame(wire::ASK, token.as_bytes()), &[])
        .and_then(|()| client.set_read_timeout(Some(ASKED)))
        .and_then(|()| (&*client).read_exact(&mut answer));
    let file = yes_file(&token);
    let said = fs::symlink_metadata(&file);
    // Good for this one start, and gone however it ends.
    let _ = fs::remove_file(&file);
    match (done, said) {
        (Ok(()), _) if answer == [wire::WINDOW] => ask_in_window(client, caller, request, until),
        (Ok(()), Ok(said)) if said.is_file() && said.uid() == 0 => Ok(()),
        _ => no("It was not started: the password was not given."),
    }
}

/// Has polkit ask the person in a window of their desktop, and waits for its answer: 0 is the
/// only yes. polkit is told of the caller by its pid, its start and the uid the kernel noted when
/// it connected, so no other process can stand in for it.
fn ask_in_window(client: &UnixStream, caller: &Caller, request: &Request, until: Instant) -> Answer<()> {
    // It is shown in a window, and whoever asks chose it.
    let name = request.args.first().map(|name| name.to_string_lossy()).unwrap_or_default();
    let name: String = file_name(&name).chars().take(60).map(|letter| if letter.is_alphanumeric() || "._+-".contains(letter) { letter } else { '?' }).collect();
    let mut pkcheck = Command::new(PKCHECK);
    pkcheck
        .env_clear()
        .args(["--action-id", ACTION, "--process", &format!("{},{},{}", caller.pid, caller.born, caller.uid)])
        .args(["--detail", "program", &name, "--allow-user-interaction"])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let own = std::process::id();
    // SAFETY: the closure makes system calls alone.
    unsafe { pkcheck.pre_exec(move || unit::end_with(own, libc::SIGTERM)) };
    let mut child = match pkcheck.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return no("It was not started: this system has no polkit to ask for your password in a window. Start it from a terminal.")
        }
        Err(error) => return no(format!("It was not started: polkit could not be asked for your password ({error}). Start it from a terminal.")),
    };
    let waited = pidfd_of(child.id()).and_then(|asked| first_of([asked.as_raw_fd(), caller.pidfd.as_raw_fd(), client.as_raw_fd()], until));
    if !matches!(waited, Ok(Some(0))) {
        // polkit takes the window away when the one that asked it is gone.
        let _ = child.kill();
    }
    let status = child.wait();
    match waited {
        Ok(Some(0)) => {}
        Ok(Some(_)) => return no("It was not started: the program that asked is gone."),
        Ok(None) => return no(format!("It was not started: the password was not given within {} minutes.", ASKED.as_secs() / 60)),
        Err(error) => return no(format!("It was not started: the launcher could not wait for your password ({error}).")),
    }
    match status.ok().and_then(|status| status.code()) {
        Some(0) if is_there(&caller.pidfd) => Ok(()),
        Some(0) => no("It was not started: the program that asked is gone."),
        Some(1) => no("It was not started: the password was not given, or this is not the session at the screen. From elsewhere, start it from a terminal."),
        Some(2) => no("It was not started: this desktop has no program that asks for passwords (a polkit agent). Start it from a terminal."),
        Some(3) => no("It was not started: the password was not given."),
        _ => no(format!("It was not started: polkit could not ask for your password. Start it from a terminal. `{}` has more.", system::log_of_unit("'recagent*'"))),
    }
}

/// The first of `fds` with news, or nothing when `until` comes first.
fn first_of<const N: usize>(fds: [RawFd; N], until: Instant) -> io::Result<Option<usize>> {
    let mut polled = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        let limit = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX).saturating_add(1);
        // SAFETY: `polled` is an array of N entries, which the kernel fills in.
        match checked(unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, limit) }) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => return Err(error),
            Ok(1..) => return Ok(polled.iter().position(|entry| entry.revents != 0)),
            _ => {}
        }
    }
}

/// `--yes TOKEN`, which the client has sudo run, and sudo asks for the password first. Only
/// root can write what [`ask`] looks for.
fn yes(token: &str) -> ExitCode {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 || !wire::is_token(token) {
        eprintln!("recagent-launcher --yes is for `recagent run`, which runs it through sudo.");
        return ExitCode::FAILURE;
    }
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(yes_file(token)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("recagent: the password could not be noted for the launcher ({error}).");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------- the caller

struct Caller {
    uid: u32,
    pid: i32,
    pidfd: OwnedFd,
    /// When it started ([`born`]).
    born: u64,
    exe: String,
    cgroup: String,
}

/// The process that connected, when it could have run sudo itself (holes 2 and 9).
fn check_caller(client: &UnixStream) -> Answer<Caller> {
    let unsure = "The launcher could not check the program that asks. Try it again";
    let peer = because(peer(client), unsure)?;
    let pidfd = because(peer_pidfd(client), unsure)?;
    if peer.uid == 0 {
        return no("Run this as yourself, without sudo.");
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
        return no("This runs as an AI already. Start the program directly, without `recagent run`.");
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
            return no("This runs where sudo cannot work (no_new_privs, as in a sandbox), so your AI cannot be started from here. Start it from an ordinary terminal.");
        }
        if field(&status, "CapBnd:").and_then(capabilities).is_none_or(|own| own & full != full) {
            return no("This runs with some of the system's rights taken away for good (its capability bounding set), so your AI cannot be started from here. Start it from an ordinary terminal.");
        }
        for kind in ["user", "pid", "mnt", "cgroup"] {
            if !same_namespace(&thread, kind) {
                return no(format!("This runs in a container or a sandbox (a {kind} namespace of its own), so your AI cannot be started from here. Start it from an ordinary terminal."));
            }
        }
    }
    let exe = read_link_as_its_owner(&format!("/proc/{pid}/exe")).ok_or(io::ErrorKind::PermissionDenied.into());
    let exe = because(exe, unsure)?.to_string_lossy().into_owned();

    let born = because(born(pid), unsure)?;

    launch::may_have_mark(peer.uid, true)?;
    // The process still exists, so all of /proc/<pid> above was about it and no later one.
    if !is_there(&pidfd) {
        return no(format!("{unsure}."));
    }
    Ok(Caller { uid: peer.uid, pid, pidfd, born, exe, cgroup })
}

/// Whether the process of `pidfd` still exists.
fn is_there(pidfd: &OwnedFd) -> bool {
    // SAFETY: signal 0 only asks whether the process is there; the null is allowed.
    unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0) == 0 }
}

/// The value of `name` in the text of a /proc status file.
fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|line| line.strip_prefix(name)).map(str::trim)
}

fn capabilities(text: &str) -> Option<u64> {
    u64::from_str_radix(text, 16).ok()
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

/// A descriptor of the child `pid`, which is not waited for yet.
fn pidfd_of(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: the call returns a new descriptor that belongs to this process alone.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        Ok(OwnedFd::from_raw_fd(checked(fd as libc::c_int)?))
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
