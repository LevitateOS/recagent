//! recagent: the command of the person. `recagent run PROGRAM` asks the launcher to start the
//! program in a mark, and until it ends stands between the person's terminal and the one the
//! program got. `list`, `stop`, `resume` and `notice` are for seeing and stopping what runs.

use std::ffi::{c_char, c_int, CStr, CString, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use recagent::exec::become_program;
use recagent::mark::{account_id, account_name, in_own_mark};
use recagent::wire::{self, checked, is_terminal, Request};
use recagent::{list, notice, power};

const HELP: &str = "\
Usage: recagent run PROGRAM [ARGUMENT...]
       recagent list [--all] [--json]
       recagent stop
       sudo recagent resume

run     Starts PROGRAM as your AI: sudo inside it asks for no password. It runs as you, in
        this folder and with this environment, on a terminal of its own. It and everything it
        started end when it ends, or when this command does. Only an administrator's AI can be
        started so.
list    Your AIs that run now. --all: everybody's.
stop    Ends all of them at once, and the services and timers they started with sudo. None can
        be started until you turn it on again. It asks for no password.
resume  Turns it on again.

An administrator can do both for somebody else: sudo recagent stop --user NAME, and
sudo recagent resume --user NAME. `recagent notice` shows what was started since it last did;
it runs when you log in.

Every start is written to /var/lib/recagent/marks.

The exit status of `run` is the program's own, or 128 and the number of the signal that ended
it. 125 means that recagent did not start it, 126 that it cannot be run, 127 that there is no
such program. The other commands end with 0 when they did all of it, else with 1.

  -h, --help     this text
  -V, --version  the version
";

/// The exit status when the program was not started.
const NOT_STARTED: u8 = 125;
/// How long to wait for the last output of a program that has ended.
const LAST_OUTPUT: c_int = 1000;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let first = args.first().and_then(|arg| arg.to_str());
    let said = match first {
        Some("-h" | "--help" | "help") => io::stdout().write_all(HELP.as_bytes()),
        Some("-V" | "--version") => writeln!(io::stdout(), "recagent {}", env!("CARGO_PKG_VERSION")),
        Some("run") => {
            let program = args[1..].strip_prefix(&[OsString::from("--")]).unwrap_or(&args[1..]);
            return match program.first() {
                Some(name) if !name.is_empty() => run(program),
                _ => fail("name the program to start, as in: recagent run claude"),
            };
        }
        Some(command @ ("list" | "stop" | "resume" | "notice")) => return look_after(command, &args[1..]),
        _ => return fail("the command is `recagent run PROGRAM`. `recagent --help` says more."),
    };
    if said.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn fail(why: &str) -> ExitCode {
    say(why);
    ExitCode::from(NOT_STARTED)
}

// ---------------------------------------------------------------- seeing and stopping

/// The commands but `run`.
fn look_after(command: &str, args: &[OsString]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    // SAFETY: neither has preconditions or can fail.
    let (uid, root) = unsafe { (libc::getuid(), libc::geteuid() == 0) };
    let done = match (command, &args[..]) {
        ("list", options) if options.iter().all(|option| matches!(*option, "--all" | "--json")) => {
            list::list(uid, options.contains(&"--all"), options.contains(&"--json"))
                .map_err(|error| format!("systemd did not say what runs ({error})."))
        }
        ("notice", []) => return seen(notice::notice(uid, false)),
        ("notice", ["--desktop"]) => return seen(notice::notice(uid, true)),
        ("stop", []) if !root => stop(None),
        ("stop", ["--user", name]) if !root => Err(format!("another account's AI needs an administrator: sudo recagent stop --user {name}")),
        ("resume", [] | ["--user", _]) if !root => Err(format!("this needs your password: {}", ["sudo recagent resume"].iter().chain(&args).copied().collect::<Vec<_>>().join(" "))),
        ("stop", [] | ["--user", _]) => whose(args.get(1).copied()).and_then(|uid| stop(Some(uid))),
        ("resume", [] | ["--user", _]) => whose(args.get(1).copied()).and_then(resume),
        _ => Err(format!("`recagent {command}` does not know that. `recagent --help` says more.")),
    };
    match done {
        Ok(text) if io::stdout().write_all(text.as_bytes()).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(why) => {
            say(&why);
            ExitCode::FAILURE
        }
    }
}

/// A login goes on whatever became of the notice.
fn seen(result: io::Result<()>) -> ExitCode {
    if result.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// For root: the account it names, else the one that called sudo.
fn whose(name: Option<&str>) -> Result<u32, String> {
    let uid = match name {
        Some(name) => CString::new(name).ok().and_then(|name| account_id(&name)).ok_or(format!("there is no account {name}."))?,
        None => std::env::var("SUDO_UID").ok().and_then(|uid| uid.parse().ok()).unwrap_or(0),
    };
    if uid == 0 {
        return Err("name the account whose AI it is: --user NAME".to_owned());
    }
    Ok(uid)
}

/// Asks for the stop, of the own account or as root of `uid`, and waits for its end.
fn stop(uid: Option<u32>) -> Result<String, String> {
    let socket = UnixStream::connect(wire::STOP_SOCKET).map_err(|error| {
        format!("nothing was stopped: {} does not answer ({error}). An administrator can start it: sudo systemctl start recagent-stop.socket", wire::STOP_SOCKET)
    })?;
    if let Some(uid) = uid {
        writeln!(&socket, "{uid}").map_err(|error| format!("nothing was stopped: the request could not be sent ({error})."))?;
    }
    match wire::read_frame(&socket) {
        Ok((wire::STOPPED, text, _)) => Ok(String::from_utf8_lossy(&text).into_owned() + "\n"),
        Ok((_, why, _)) => Err(String::from_utf8_lossy(&why).into_owned()),
        Err(error) => Err(format!("the connection broke ({error}). Run it again: a stop that is done does no harm.")),
    }
}

fn resume(uid: u32) -> Result<String, String> {
    let name = account_name(uid);
    match power::turn_on(uid) {
        Ok(true) => Ok(format!("{name}'s AI is on again. Start it with: recagent run PROGRAM\n")),
        Ok(false) => Ok(format!("{name}'s AI was on already.\n")),
        Err(error) => Err(format!("{name}'s AI could not be turned on again ({error}).")),
    }
}

// ---------------------------------------------------------------- starting

/// One line on standard error, which may be closed.
fn say(what: &str) {
    let _ = writeln!(io::stderr(), "recagent: {what}");
}

fn run(program: &[OsString]) -> ExitCode {
    let args: Vec<CString> = program.iter().filter_map(|arg| CString::new(arg.clone().into_vec()).ok()).collect();
    let env = environment();
    // The word of a system that lies about it costs nothing: the program then starts as it
    // would without this command.
    if in_own_mark() {
        let (code, why) = become_program(&args, &env);
        say(&why);
        return ExitCode::from(code);
    }
    let folder = match std::env::current_dir() {
        Ok(folder) => CString::new(folder.into_os_string().into_vec()).unwrap_or_default(),
        Err(error) => return fail(&format!("this folder cannot be used ({error}). Go to another one and try again.")),
    };

    let terminals = [0, 1, 2].map(is_terminal);
    let mut terminal = Terminal::find(terminals);
    if terminal.is_none() && terminals.contains(&true) {
        return fail("the terminal could not be opened.");
    }
    let (rows, columns) = terminal.as_ref().map_or((0, 0), |terminal| terminal.size());
    // SAFETY: umask only swaps a number of this process, which has one thread.
    let umask = unsafe {
        let umask = libc::umask(0o077);
        libc::umask(umask);
        umask
    };
    let request = Request { folder, args, env };
    let Some(message) = request.encode(terminals, umask, rows, columns) else {
        return fail("the arguments and the environment are too large together (4 MiB at most).");
    };
    let signals = match signals() {
        Ok(signals) => signals,
        Err(error) => return fail(&format!("the signals could not be set up ({error}).")),
    };

    let socket = match UnixStream::connect(wire::SOCKET) {
        Ok(socket) => socket,
        Err(error) => {
            return fail(&format!(
                "the launcher does not answer at {} ({error}). An administrator can start it: sudo systemctl start recagent.socket",
                wire::SOCKET
            ))
        }
    };
    // A terminal is named, not sent: the program must not share it with the person's others.
    let streams: Vec<RawFd> = (0..3).filter(|&stream| !terminals[stream as usize]).collect();
    // The launcher may refuse before it has read everything; its answer says why.
    let _ = wire::send(&socket, &message, &streams);
    drop(message);
    let master = match wire::read_frame(&socket) {
        Ok((wire::STARTED, note, master)) => {
            if !note.is_empty() {
                say(&String::from_utf8_lossy(&note));
            }
            master.map(File::from)
        }
        Ok((_, why, _)) => return fail(&String::from_utf8_lossy(&why)),
        Err(error) => {
            return fail(&format!(
                "the launcher ended the connection ({error}). It takes 64 programs of one account at a time; `sudo journalctl -u recagent.socket` has more."
            ))
        }
    };

    let outcome = relay(&socket, &signals, master, terminal.as_mut());
    // The terminal is as it was before anything more is said.
    drop(terminal);
    match outcome {
        Ok(Outcome::Ended(status)) => ExitCode::from(status),
        Ok(Outcome::Refused(why)) => fail(&why),
        Err(error) => {
            say(&format!("the connection to the launcher broke ({error}), and the program is stopped."));
            ExitCode::from(NOT_STARTED)
        }
    }
}

/// The environment as it is, with entries that Rust leaves out.
fn environment() -> Vec<CString> {
    extern "C" {
        static environ: *const *const c_char;
    }
    let mut entries = Vec::new();
    // SAFETY: `environ` is null or an array of C strings with a null at the end, and nothing
    // in this program, which has one thread, changes it.
    unsafe {
        let mut entry = environ;
        while !entry.is_null() && !(*entry).is_null() {
            entries.push(CStr::from_ptr(*entry).to_owned());
            entry = entry.add(1);
        }
    }
    entries
}

/// The signals that end this command or concern its terminal, as a file to read them from.
fn signals() -> io::Result<File> {
    // SAFETY: `set` is made empty before it is filled and used, and signalfd returns a new
    // descriptor that belongs to this process alone.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGWINCH, libc::SIGCONT] {
            libc::sigaddset(&mut set, signal);
        }
        checked(libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()))?;
        Ok(File::from_raw_fd(checked(libc::signalfd(-1, &set, libc::SFD_CLOEXEC))?))
    }
}

fn next_signal(signals: &mut File) -> io::Result<c_int> {
    let mut record = [0; size_of::<libc::signalfd_siginfo>()];
    signals.read_exact(&mut record)?;
    // Its first field, ssi_signo.
    Ok(c_int::from_ne_bytes([record[0], record[1], record[2], record[3]]))
}

// ---------------------------------------------------------------- the person's terminal

struct Terminal {
    /// What the person types comes from here, when this command may read it.
    input: Option<File>,
    output: File,
    /// How it was before this command changed it.
    before: Option<libc::termios>,
}

impl Terminal {
    /// The person's terminal, when one of the standard streams is one.
    fn find(terminals: [bool; 3]) -> Option<Self> {
        let named = [1, 2, 0].into_iter().find(|&stream| terminals[stream as usize])?;
        // The program may ask on its terminal (`/dev/tty`) also when its input is a file.
        let own = OpenOptions::new().read(true).write(true).open("/dev/tty").ok();
        let input = if terminals[0] { duplicate(0) } else { own.as_ref().and_then(|own| own.try_clone().ok()) };
        // Standard input may be open for reading alone.
        let output = if named == 0 { own.or_else(|| duplicate(0)) } else { duplicate(named) }?;
        Some(Self { input, output, before: None })
    }

    fn size(&self) -> (u16, u16) {
        let mut size = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: the kernel writes a winsize into `size`.
        unsafe { libc::ioctl(self.output.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
        (size.ws_row, size.ws_col)
    }

    /// Hands every key to the program, Ctrl-C included. Not from the background: a command
    /// started with `&` leaves the terminal alone, as any other does.
    fn take(&mut self) {
        let Some(input) = &self.input else { return };
        let fd = input.as_raw_fd();
        // SAFETY: `modes` is of the type these calls read and write, all-zero is a valid one,
        // and the other calls touch no memory.
        unsafe {
            let front = libc::tcgetpgrp(fd);
            if front >= 0 && front != libc::getpgrp() {
                // Nor is there anything to put back: the shell did that.
                self.before = None;
                return;
            }
            let mut modes: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut modes) != 0 {
                return;
            }
            let before = *self.before.get_or_insert(modes);
            modes = before;
            libc::cfmakeraw(&mut modes);
            libc::tcsetattr(fd, libc::TCSADRAIN, &modes);
        }
    }

    /// Whether this command has a terminal to read, but not the use of it.
    fn is_behind(&self) -> bool {
        self.before.is_none() && self.input.is_some()
    }

    /// The descriptor to wait on for keys, when this command has the terminal.
    fn keys(&self) -> Option<RawFd> {
        self.before.as_ref().and(self.input.as_ref()).map(AsRawFd::as_raw_fd)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if let (Some(before), Some(input)) = (&self.before, &self.input) {
            // SAFETY: `before` is what tcgetattr filled in.
            unsafe { libc::tcsetattr(input.as_raw_fd(), libc::TCSADRAIN, before) };
        }
    }
}

fn duplicate(stream: RawFd) -> Option<File> {
    // SAFETY: the call returns a new descriptor that belongs to this process alone.
    unsafe {
        let fd = checked(libc::fcntl(stream, libc::F_DUPFD_CLOEXEC, 3)).ok()?;
        Some(OwnedFd::from_raw_fd(fd).into())
    }
}

// ---------------------------------------------------------------- until the program ends

enum Outcome {
    Ended(u8),
    Refused(String),
}

/// Waits for the program's end, and until then carries keys to its terminal and output from
/// it. Leaving, for whatever reason, closes the connection, which ends the program.
fn relay(socket: &UnixStream, signals: &File, mut master: Option<File>, mut terminal: Option<&mut Terminal>) -> io::Result<Outcome> {
    let mut signals = signals.try_clone()?;
    if let Some(master) = &master {
        // A program that does not read its keys must not keep its output from being read.
        // SAFETY: the calls touch no memory.
        unsafe {
            let flags = checked(libc::fcntl(master.as_raw_fd(), libc::F_GETFL))?;
            checked(libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK))?;
        }
        if let Some(terminal) = terminal.as_mut() {
            terminal.take();
        }
    }
    let mut typed: Vec<u8> = Vec::new();
    loop {
        let keys = match (&master, &terminal) {
            (Some(_), Some(terminal)) if typed.is_empty() => terminal.keys(),
            _ => None,
        };
        let more = if typed.is_empty() { 0 } else { libc::POLLOUT };
        // In the background, look once a second whether `fg` has changed that.
        let behind = master.is_some() && terminal.as_ref().is_some_and(|terminal| terminal.is_behind());
        let [end, signal, key, output] = wait(
            [
                (Some(socket.as_raw_fd()), libc::POLLIN),
                (Some(signals.as_raw_fd()), libc::POLLIN),
                (keys, libc::POLLIN),
                (master.as_ref().map(AsRawFd::as_raw_fd), libc::POLLIN | more),
            ],
            if behind { 1000 } else { -1 },
        )?;
        if let (true, Some(terminal)) = (behind, terminal.as_mut()) {
            terminal.take();
        }

        if signal != 0 {
            match next_signal(&mut signals)? {
                libc::SIGWINCH => resize(master.as_ref(), terminal.as_deref()),
                libc::SIGCONT => {
                    // The shell has put its own settings back meanwhile.
                    if let (Some(_), Some(terminal)) = (&master, terminal.as_mut()) {
                        terminal.take();
                    }
                    resize(master.as_ref(), terminal.as_deref());
                }
                signal => return Ok(Outcome::Ended(128 + signal as u8)),
            }
        }
        if key != 0 {
            if let Some(terminal) = terminal.as_mut() {
                let mut bytes = [0; 4096];
                match terminal.input.as_mut().map(|input| input.read(&mut bytes)) {
                    Some(Ok(count)) if count > 0 => typed.extend_from_slice(&bytes[..count]),
                    Some(Err(error)) if retry(&error) => {}
                    // The terminal is gone.
                    _ => return Ok(Outcome::Ended(128 + libc::SIGHUP as u8)),
                }
            }
        }
        if output & !libc::POLLOUT != 0 && !copy_output(&mut master, terminal.as_deref_mut()) {
            return Ok(Outcome::Ended(128 + libc::SIGHUP as u8));
        }
        if let (false, Some(program)) = (typed.is_empty(), master.as_mut()) {
            match program.write(&typed) {
                Ok(count) => drop(typed.drain(..count)),
                Err(error) if retry(&error) => {}
                Err(_) => typed.clear(),
            }
        }
        if end != 0 {
            let outcome = match wire::read_frame(socket)? {
                (wire::ENDED, status, _) => Outcome::Ended(status.first().copied().unwrap_or(NOT_STARTED)),
                (_, why, _) => Outcome::Refused(String::from_utf8_lossy(&why).into_owned()),
            };
            // What it wrote last is still in the terminal.
            while let Some(program) = &master {
                let [output] = wait([(Some(program.as_raw_fd()), libc::POLLIN)], LAST_OUTPUT)?;
                if output == 0 || !copy_output(&mut master, terminal.as_deref_mut()) {
                    break;
                }
            }
            return Ok(outcome);
        }
    }
}

/// Copies what the program wrote. Forgets the master when the program's end of it is closed;
/// false when the person's terminal is gone.
fn copy_output(master: &mut Option<File>, terminal: Option<&mut Terminal>) -> bool {
    let (Some(program), Some(terminal)) = (master.as_mut(), terminal) else { return true };
    let mut bytes = [0; 16384];
    match program.read(&mut bytes) {
        Ok(count) if count > 0 => write_all(&mut terminal.output, &bytes[..count]),
        Err(error) if retry(&error) => true,
        _ => {
            *master = None;
            true
        }
    }
}

/// Another program may have set the person's terminal not to block.
fn write_all(output: &mut File, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match output.write(bytes) {
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if wait([(Some(output.as_raw_fd()), libc::POLLOUT)], -1).is_err() {
                    return false;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

fn retry(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
}

/// The kernel tells the program with SIGWINCH.
fn resize(master: Option<&File>, terminal: Option<&Terminal>) {
    if let (Some(master), Some(terminal)) = (master, terminal) {
        let (ws_row, ws_col) = terminal.size();
        let size = libc::winsize { ws_row, ws_col, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: the kernel reads a winsize from `size`.
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }
}

/// Waits until one of `watched` is ready, `limit` milliseconds at most, or without a limit
/// for -1. What happened to each; nothing for the ones that are absent.
fn wait<const N: usize>(watched: [(Option<RawFd>, i16); N], limit: c_int) -> io::Result<[i16; N]> {
    // The kernel passes over a descriptor below 0.
    let mut polled = watched.map(|(fd, events)| libc::pollfd { fd: fd.unwrap_or(-1), events, revents: 0 });
    loop {
        // SAFETY: `polled` is an array of N entries, which the kernel fills in.
        match checked(unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, limit) }) {
            Ok(_) => return Ok(polled.map(|entry| entry.revents)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}
