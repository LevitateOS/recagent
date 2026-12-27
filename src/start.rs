//! recagent-start UNIT: the first program of a mark. It runs as the person, reads what the
//! launcher left for the unit, and becomes the program with exactly the arguments,
//! environment, folder and umask of the one who asked.
//!
//! `recagent-start --look AGENT` is the same behind the walls of `look` (`recagent::look`), which
//! hide what the launcher leaves for a mark: there the request comes first on standard input. It
//! tries the walls before it starts anything. AGENT is the agent program whose folder it copies,
//! or empty.
//!
//! `recagent-start --find PROGRAM` runs as the person and prints `missing` when a start would not
//! find the program. It starts nothing.
//!
//! `recagent-start --ended FILE` is the unit's ExecStopPost=, as root: it writes down how the
//! program ended, from what systemd says in the environment.

use std::ffi::{c_int, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use recagent::exec::{become_program, is_there};
use recagent::mark::account;
use recagent::system::has_systemd;
use recagent::{agents, look, power, walls};
use recagent::wire::{checked, Header, Request, HANDOVER, HEADER};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, why) = match args[..] {
        ["--version"] => {
            println!("recagent-start {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["--ended", file] => match ended(file) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => (1, format!("how the program ended could not be written down: {error}")),
        },
        ["--find", program] => {
            find(program);
            return ExitCode::SUCCESS;
        }
        ["--look", agent] => look(agent, None),
        // In a container: a process outside the walls to try them on.
        ["--look", agent, other] => match other.parse() {
            Ok(other) => look(agent, Some(other)),
            Err(_) => (125, "the walls could not be tried".to_owned()),
        },
        [unit] => start(unit),
        _ => (126, "the launcher starts this program. The command is `recagent run`".to_owned()),
    };
    // Standard error may be closed; the exit code still says it.
    let _ = writeln!(io::stderr(), "recagent: {why}");
    ExitCode::from(code)
}

fn find(program: &str) {
    let path = std::env::var_os("PATH").map(|path| [b"PATH=", path.as_encoded_bytes()].concat());
    let env: Vec<CString> = path.and_then(|path| CString::new(path).ok()).into_iter().collect();
    if CString::new(program).is_ok_and(|program| !is_there(&program, &env)) {
        let _ = writeln!(io::stdout(), "missing");
    }
}

/// Becomes the program. It returns only when it could not: an exit code and a sentence.
fn start(unit: &str) -> (u8, String) {
    let request = File::open(format!("{HANDOVER}/{unit}")).and_then(|mut pipe| read(&mut pipe));
    become_it(request.map_err(|error| ("the launcher's request could not be read".to_owned(), error)).and_then(prepare))
}

fn look(agent: &str, other: Option<libc::pid_t>) -> (u8, String) {
    // SAFETY: getuid has no preconditions and cannot fail.
    let Some(account) = account(unsafe { libc::getuid() }) else {
        return (125, "this account does not exist".to_owned());
    };
    // Without systemd this is part of the walls that are there already.
    if has_systemd() {
        if let Err(error) = walls::close_ways_out() {
            return (125, format!("the walls of `look` could not be made ({error}), so nothing was started"));
        }
    }
    if let Err(why) = look::check(&account.home, other) {
        return (125, format!("the walls of `look` do not hold on this system ({why}), so nothing was started"));
    }
    // SAFETY: descriptor 0 is open (Rust's start-up sees to that); it is never closed here,
    // because the program reads the rest of it.
    let mut input = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let request = read(&mut input).map_err(|error| ("the watcher's request could not be read".to_owned(), error));
    let copied = request.and_then(|(header, mut request)| {
        if let Some(copy) = agents::find(agent).and_then(|agent| agent.copy.as_ref()) {
            let folder = look::private_copy(&account.home, copy);
            request.env.push(folder.map_err(|error| (format!("the private copy of the folder of {agent} could not be made"), error))?);
        }
        Ok((header, request))
    });
    become_it(copied.and_then(prepare))
}

fn become_it(request: Result<Request, (String, io::Error)>) -> (u8, String) {
    match request {
        // Here and not earlier: the unit is there now, so a stop that this does not see yet
        // ends it (`recagent::stop`).
        // SAFETY: getuid has no preconditions and cannot fail.
        Ok(request) => match power::refusal(unsafe { libc::getuid() }, false) {
            Some(why) => (125, why),
            None => become_program(&request.args, &request.env),
        },
        Err((what, error)) => (126, format!("{what}: {error}")),
    }
}

fn prepare((header, request): (Header, Request)) -> Result<Request, (String, io::Error)> {
    if let Some(stream) = header.terminals.iter().position(|&terminal| terminal) {
        take_terminal(stream as c_int).map_err(|error| ("the new terminal could not be taken".to_owned(), error))?;
    }
    close_others().map_err(|error| ("the other open files could not be closed".to_owned(), error))?;
    // As the person, so this is a folder they may enter.
    // SAFETY: the folder is a C string.
    checked(unsafe { libc::chdir(request.folder.as_ptr()) })
        .map_err(|error| (format!("the folder {}", request.folder.to_string_lossy()), error))?;
    // SAFETY: umask only sets a number of this process.
    unsafe { libc::umask(header.umask as libc::mode_t) };
    default_signals();
    Ok(request)
}

/// Not one byte more than the request.
fn read(pipe: &mut File) -> io::Result<(Header, Request)> {
    let mut bytes = [0; HEADER];
    pipe.read_exact(&mut bytes)?;
    let header = Header::parse(&bytes).ok_or(io::ErrorKind::InvalidData)?;
    let mut payload = vec![0; header.length];
    pipe.read_exact(&mut payload)?;
    let request = Request::parse(&header, &payload).ok_or(io::ErrorKind::InvalidData)?;
    Ok((header, request))
}

/// Makes `stream` the terminal of this session, which systemd made for the unit. It is a
/// success when systemd has done it already.
fn take_terminal(stream: c_int) -> io::Result<()> {
    // SAFETY: neither call touches memory.
    unsafe {
        if libc::getsid(0) != libc::getpid() {
            return Err(io::Error::other("this process does not lead a session"));
        }
        checked(libc::ioctl(stream, libc::TIOCSCTTY, 0))?;
    }
    Ok(())
}

/// Closes everything but the standard streams.
fn close_others() -> io::Result<()> {
    // SAFETY: nothing in this program uses a descriptor above 2 any more.
    let result = unsafe { libc::syscall(libc::SYS_close_range, 3, libc::c_uint::MAX, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// systemd starts services with SIGPIPE ignored, and so does Rust.
fn default_signals() {
    // SAFETY: the action is a valid one (the default, no flags, an empty mask), and `none` is
    // an empty set. The numbers that cannot be changed answer with an error that means nothing.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        for signal in 1..=64 {
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}

/// Writes the exit status as a shell counts it: the program's own, or 128 and its signal.
fn ended(file: &str) -> io::Result<()> {
    let said = |name: &str| std::env::var(name).unwrap_or_default();
    let (code, status) = (said("EXIT_CODE"), said("EXIT_STATUS"));
    let number: Option<u8> = match code.as_str() {
        "exited" => status.parse().ok(),
        "killed" | "dumped" => signal_number(&status).map(|signal| 128 + signal),
        _ => None,
    };
    let number = number.ok_or_else(|| io::Error::other(format!("systemd says {code:?} {status:?}")))?;
    OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(file)?.write_all(number.to_string().as_bytes())
}

/// systemd names signals without SIG, and the real-time ones from RTMIN on.
fn signal_number(name: &str) -> Option<u8> {
    const NAMES: [&str; 31] = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM",
        "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO",
        "PWR", "SYS",
    ];
    if let Some(index) = NAMES.iter().position(|known| *known == name) {
        return u8::try_from(index + 1).ok();
    }
    // The C library of systemd counts RTMIN from 34.
    let above: u8 = match name.strip_prefix("RTMIN")? {
        "" => 0,
        text => text.strip_prefix('+')?.parse().ok()?,
    };
    above.checked_add(34).filter(|&signal| signal <= 64)
}
