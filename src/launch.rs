//! The one way an AI is started: a line in the record, a unit of systemd's for it, and a line
//! when it has ended. The launcher starts what the person asks for with it (`recagent run`), and
//! the watcher what a rule asks for (`recagent rules`). Who may have it is decided before.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::list::file_name;
use crate::mark::{account_name, group_id, is_admin, ptrace_is_limited, LOOK_SLICE, MARK_GROUP};
use crate::wire::{checked, Header, Request, HANDOVER};
use crate::{agents, ledger, look, power, record, settings, system, unit};

pub const START: &str = "/usr/libexec/recagent/recagent-start";
const HANDED: &str = "The launcher could not hand the request over";
/// The number of the last mark of this boot.
const COUNTER: &str = "/run/recagent/number";
/// What keeps the scheme whole (hole 14), each beside the release's copy.
const SHIPPED: [(&str, &str); 3] = [
    ("/etc/pam.d/sudo", "/usr/share/recagent/sudo"),
    ("/etc/pam.d/sudo-session", "/usr/share/recagent/sudo-session"),
    ("/etc/sudoers.d/agent-mark", "/usr/share/recagent/agent-mark"),
];

/// Why nothing was started: a sentence for the person.
pub struct Refusal(pub String);
pub type Answer<T> = Result<T, Refusal>;

pub fn no<T>(why: impl Into<String>) -> Answer<T> {
    Err(Refusal(why.into()))
}

/// Turns an error into the refusal `what` with it.
pub fn because<T>(result: io::Result<T>, what: &str) -> Answer<T> {
    result.or_else(|error| no(format!("{what} ({error}). `{}` has more.", system::log_of_unit("'recagent*'"))))
}

/// What the AI may do.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum May {
    /// Read what the person can read (`recagent::look`): no mark, no root.
    Look,
    /// All, with root through sudo: a mark.
    Fix,
}

/// On whose word it is started, for the record.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum By<'a> {
    Caller { caller_pid: i32, caller_exe: &'a str, caller_cgroup: &'a str },
    Rule { rule: &'a str, event: &'a serde_json::Value },
}

/// What to start.
pub struct Order<'a> {
    pub uid: u32,
    pub may: May,
    pub header: Header,
    pub request: Request,
    /// Both as the starter reads them.
    pub message: Vec<u8>,
    /// The standard streams that are no terminal, without the first when `input` is given.
    pub streams: Vec<OwnedFd>,
    /// All that the program can read on its standard input.
    pub input: Option<Vec<u8>>,
    /// The unit of this process, with which the AI ends.
    pub own_unit: &'a str,
    pub longest: Option<Duration>,
    pub by: By<'a>,
}

/// Whether the account can have a mark now. `run` when `recagent run` asks, which the person can
/// do without.
pub fn may_have_mark(uid: u32, run: bool) -> Answer<()> {
    if !is_admin(uid) {
        let name = account_name(uid);
        let ask = if run { "Start the program without `recagent run`, or ask" } else { "Ask" };
        return no(format!("Your account is no administrator, so an AI of yours cannot have root. {ask} an administrator to run: sudo usermod -aG wheel {name}"));
    }
    // A container cannot set it: it is the computer's (docs/ai-accounts.md, section 15).
    if !system::is_container() && !ptrace_is_limited() {
        return no("Programs of your account can reach into each other (kernel.yama.ptrace_scope is 0), so giving your AI root would give it to all of them. An administrator can set it back: sudo sysctl kernel.yama.ptrace_scope=1");
    }
    Ok(())
}

/// Starts it, has `run` wait for the end of the command that does, and returns the exit status
/// of the program.
///
/// `run` gets the command, the unit, the files of [`SHIPPED`] that differ, and the terminal.
pub fn start(order: Order, run: impl FnOnce(Command, &str, &[&str], Option<Terminal>) -> io::Result<()>) -> Answer<u8> {
    let Order { uid, may, header, request, message, mut streams, input, own_unit, longest, by } = order;
    let Some(mark_group) = group_id(MARK_GROUP) else {
        return no(format!("The group agentmark does not exist. An administrator can make it with: {}", system::group_again()));
    };
    if system::is_container() && !unit::can_have_groups() {
        return no(format!("{}.", system::NEEDS));
    }

    let number = because(next_number(), "The launcher could not number the mark")?;
    let unit = format!("{}-{uid}-{number}.service", if may == May::Fix { "agent" } else { "look" });
    // Without systemd sudo's PAM file needs no second one.
    let shipped = SHIPPED.iter().filter(|(live, _)| system::has_systemd() || !live.ends_with("sudo-session"));
    let changed: Vec<&str> = shipped.filter(|(live, copy)| !same_file(live, copy)).map(|(live, _)| *live).collect();
    let given = request.args.first().map(|name| name.to_string_lossy()).unwrap_or_default();
    let program = beginning(file_name(&given), 256);
    let path = given.contains('/').then(|| beginning(&given, 1024));
    drop(given);
    let arguments = request.args.len() - 1;
    let record = Start {
        time: now(),
        boot: because(record::boot(), "The launcher could not read the boot id")?,
        uid,
        n: number,
        unit: &unit,
        program: &program,
        path: path.as_deref(),
        arguments,
        folder: beginning(&request.folder.to_string_lossy(), 1024),
        changed: &changed,
        by: &by,
    };

    let terminal = if header.terminals.contains(&true) {
        Some(because(new_terminal(&header, uid), "The launcher could not make a terminal")?)
    } else {
        None
    };
    let handover = Handover::new(&unit);
    let handed = HANDED;
    // Held open until the end, so that the starter, which reads it, never waits for a writer.
    // The walls of `look` hide the folder, so there the request comes first on standard input.
    let (pipe, rest) = if may == May::Fix {
        if let Some(input) = &input {
            streams.insert(0, because(filled(&[input]), handed)?.into());
        }
        (because(handover.fill(&message, mark_group), handed)?, 0)
    } else {
        let input = input.unwrap_or_default();
        let pipe = because(filled(&[&message, &input]), handed)?;
        streams.insert(0, because(pipe.try_clone(), handed)?.into());
        (pipe, input.len())
    };
    let known = agents::find(&program).map_or("", |agent| agent.name);
    // They can hold secrets, and this process lives as long as the mark.
    drop((message, request));
    let mut systemd_run = if system::has_systemd() {
        with_systemd(uid, may, &unit, own_unit, longest, &handover, known)?
    } else {
        because(File::create_new(&handover.end), handed)?;
        let program = if may == May::Fix { [START, &unit].to_vec() } else { [START, "--look", known].to_vec() };
        because(unit::command(&unit, uid, may, &handover.end, longest, &program), handed)?
    };
    let mut streams = streams.into_iter();
    for stream in 0..3 {
        let given = match &terminal {
            Some(terminal) if header.terminals[stream] => because(terminal.slave.try_clone(), "The launcher could not use the terminal")?.into(),
            _ => match streams.next() {
                Some(fd) => fd,
                None => return no("The program would have no standard streams."),
            },
        };
        match stream {
            0 => systemd_run.stdin(given),
            1 => systemd_run.stdout(given),
            _ => systemd_run.stderr(given),
        };
    }

    if may == May::Fix {
        settings::save_before(&unit);
    }

    // The last thing before the start, so that a line without an end is a start.
    let failed = "The start could not be written to /var/lib/recagent/marks, so nothing was started. An administrator can make room, or make the folder again with";
    because(record::write(&record), &format!("{failed} `{}`", system::folders_again()))?;
    eprintln!("{unit}: uid {uid} starts {program:?} with {arguments} arguments: {}", serde_json::to_string(&by).unwrap_or_default());
    if !changed.is_empty() {
        eprintln!("{unit}: not as this release ships them: {}", changed.join(" "));
    }

    let result = run(systemd_run, &unit, &changed, terminal);
    let status = handover.status();
    let started = unread(&pipe).is_some_and(|left| left <= rest);
    let end = End { time: now(), boot: &record.boot, uid, n: number, unit: &unit, status };
    if let Err(error) = record::write(&end) {
        eprintln!("{unit}: its end could not be written to {}: {error}", record::RECORDS);
    }
    eprintln!("{unit}: ended, status {status:?}");
    if let Err(error) = ledger::ended(uid) {
        eprintln!("{unit}: what its last sudo left behind could not be written down: {error}");
    }
    because(result, "The program could not be started")?;
    // `recagent stop` ends a program so, and the person at its terminal wants to know. Some
    // kernels kill what notes the end along with it.
    if status.is_none_or(|status| status == 128 + libc::SIGKILL as u8) && power::is_on(uid).is_ok_and(|on| !on) {
        return no(power::refusal(uid, false).unwrap_or_default());
    }
    match status {
        Some(status) if started => Ok(status),
        _ if started => no(format!("The program ran, but how it ended is not known. `{}` has more.", system::log_of_unit(&unit))),
        _ => no(format!("{} could not start the program. `{}` says why.", if system::has_systemd() { "systemd" } else { "recagent" }, system::log_of_unit(&unit))),
    }
}

/// systemd-run with all but the program's streams.
fn with_systemd(uid: u32, may: May, unit: &str, own_unit: &str, longest: Option<Duration>, handover: &Handover, known: &str) -> Answer<Command> {
    let mut systemd_run = Command::new("/usr/bin/systemd-run");
    systemd_run
        .env_clear()
        .args(["--quiet", "--collect", "--wait", "--pipe", "--expand-environment=no"])
        .arg(format!("--unit={unit}"))
        .args(["-p", &format!("User={uid}")])
        // The mark ends with its main process, and with this launcher.
        .args(["-p", "KillMode=control-group", "-p", "SendSIGHUP=yes", "-p", "TimeoutStopSec=10s"])
        .args(["-p", &format!("BindsTo={own_unit}"), "-p", &format!("After={own_unit}")])
        // The kernel ending one hungry program of the agent's does not end the agent.
        .args(["-p", "OOMPolicy=continue"])
        // systemd-run answers 0 for a program that ended by SIGTERM and 255 for other
        // signals, so the starter's second use writes down how the program really ended.
        .args(["-p", &format!("ExecStopPost=+{START} --ended {}", if may == May::Fix { handover.end.display().to_string() } else { look::ENDED.to_owned() })]);
    if let Some(longest) = longest {
        systemd_run.args(["-p", &format!("RuntimeMaxSec={}", longest.as_secs())]);
    }
    if may == May::Fix {
        systemd_run.args(["--slice=agent.slice", "-p", "SupplementaryGroups=agentmark", "-p", "KeyringMode=shared"]);
        systemd_run.args(["--", START, unit]);
    } else {
        because(File::create_new(&handover.end), HANDED)?;
        systemd_run.args(["-p", &format!("BindPaths={}:{}", handover.end.display(), look::ENDED)]);
        for wall in look::walls(uid)? {
            systemd_run.args(["-p", &wall]);
        }
        systemd_run.args([&format!("--slice={LOOK_SLICE}"), "--", START, "--look", known]);
    }
    Ok(systemd_run)
}

/// A pipe that holds `parts` and then ends.
fn filled(parts: &[&[u8]]) -> io::Result<File> {
    let (reader, mut writer) = io::pipe()?;
    let size = parts.iter().map(|part| part.len()).sum::<usize>().max(1);
    let size = libc::c_int::try_from(size).map_err(io::Error::other)?;
    // SAFETY: the call changes the size of the pipe and touches no memory.
    checked(unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, size) })?;
    for part in parts {
        writer.write_all(part)?;
    }
    Ok(File::from(OwnedFd::from(reader)))
}

/// How many bytes are left in `pipe`: fewer than were put in once the starter took the request.
fn unread(pipe: &File) -> Option<usize> {
    let mut left: libc::c_int = -1;
    // SAFETY: the kernel writes one int into `left`.
    let asked = unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut left) };
    usize::try_from(left).ok().filter(|_| asked == 0)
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

pub struct Terminal {
    pub master: OwnedFd,
    pub slave: File,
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
    /// Where it is, when the one who asked said so: `recagent open` looks for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    /// Their number: the text can hold a secret.
    arguments: usize,
    folder: String,
    changed: &'a [&'a str],
    #[serde(flatten)]
    by: &'a By<'a>,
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

/// The first `most` letters: the record has room for many starts, and people choose names.
fn beginning(text: &str, most: usize) -> String {
    text.chars().take(most).collect()
}

pub fn now() -> u64 {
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
