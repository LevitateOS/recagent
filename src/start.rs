//! recagent-start UNIT: the first program of a mark. It runs as the person, reads what the
//! launcher left for the unit, and becomes the program with exactly the arguments,
//! environment, folder and umask of the one who asked.
//!
//! `recagent-start --ended UNIT` is the unit's ExecStopPost=, as root: it writes down how the
//! program ended, from what systemd says in the environment.

use std::ffi::c_int;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use recagent::exec::become_program;
use recagent::power;
use recagent::wire::{checked, Header, Request, HANDOVER, HEADER};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, why) = match args[..] {
        ["--version"] => {
            println!("recagent-start {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["--ended", unit] => match ended(unit) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => (1, format!("how {unit} ended could not be written down: {error}")),
        },
        [unit] => start(unit),
        _ => (126, "the launcher starts this program. The command is `recagent run`".to_owned()),
    };
    // Standard error may be closed; the exit code still says it.
    let _ = writeln!(io::stderr(), "recagent: {why}");
    ExitCode::from(code)
}

/// Becomes the program. It returns only when it could not: an exit code and a sentence.
fn start(unit: &str) -> (u8, String) {
    match prepare(unit) {
        // Here and not earlier: the unit is there now, so a stop that this does not see yet
        // ends it (`recagent::stop`).
        // SAFETY: getuid has no preconditions and cannot fail.
        Ok(request) => match power::refusal(unsafe { libc::getuid() }) {
            Some(why) => (125, why),
            None => become_program(&request.args, &request.env),
        },
        Err((what, error)) => (126, format!("{what}: {error}")),
    }
}

fn prepare(unit: &str) -> Result<Request, (String, io::Error)> {
    let (header, request) = read(unit).map_err(|error| ("the launcher's request could not be read".to_owned(), error))?;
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

fn read(unit: &str) -> io::Result<(Header, Request)> {
    let mut pipe = File::open(format!("{HANDOVER}/{unit}"))?;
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
fn ended(unit: &str) -> io::Result<()> {
    let said = |name: &str| std::env::var(name).unwrap_or_default();
    let (code, status) = (said("EXIT_CODE"), said("EXIT_STATUS"));
    let number: Option<u8> = match code.as_str() {
        "exited" => status.parse().ok(),
        "killed" | "dumped" => signal_number(&status).map(|signal| 128 + signal),
        _ => None,
    };
    let number = number.ok_or_else(|| io::Error::other(format!("systemd says {code:?} {status:?}")))?;
    let path = format!("{HANDOVER}/{unit}.end");
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(number.to_string().as_bytes())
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
