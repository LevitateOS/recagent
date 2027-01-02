//! Without systemd: the one service of recagent, `recagent-launcher --serve`. It is the OpenRC
//! service `recagent`, and in a container the container's own first process or a child of it
//! (`crate::keeper`). It listens on the
//! three sockets and starts the same launcher, stop switch and watcher that systemd starts
//! elsewhere (`dist/*.socket`, `dist/*.path`), with the same limits. Each ends with it.

use std::collections::HashMap;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crate::unit::{self, blocked, can_have_groups, end_with, keep};
use crate::wire::{self, checked};
use crate::{rules, system};

pub const LAUNCHER: &str = "/usr/libexec/recagent/recagent-launcher";
/// The folders that `dist/recagent.conf` describes for systemd.
const FOLDERS: [(&str, u32); 8] = [
    ("/run/recagent", 0o755),
    ("/run/recagent/marks", 0o711),
    ("/run/recagent/sudo", 0o700),
    ("/run/recagent/ledger", 0o700),
    ("/var/lib/recagent", 0o755),
    ("/var/lib/recagent/off", 0o755),
    ("/var/lib/recagent/ledger", 0o700),
    ("/var/lib/recagent/rules", 0o700),
];
/// The most connections to a socket.
const MOST: usize = 256;
const LONGEST_STOP: Duration = Duration::from_secs(180);
/// How long to wait before a watcher that failed is started again.
const AGAIN: Duration = Duration::from_secs(10);
/// How long the AIs get to end when this does.
const PROMISED: Duration = Duration::from_secs(10);
/// How long this takes to end at most.
const ENDING: Duration = Duration::from_secs(12);
/// What Podman ends a container with that has `--systemd=always`: SIGRTMIN+3.
const POWER_OFF: libc::c_int = 37;

#[derive(Clone, Copy, PartialEq)]
enum What {
    Launcher(u32),
    Stop(u32, Instant),
    Watcher,
    /// Of a container (`crate::keeper`).
    Keeper,
}

pub fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("recagent does not serve: {error}");
            ExitCode::FAILURE
        }
    }
}

fn listen(path: &str) -> io::Result<UnixListener> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let socket = UnixListener::bind(path)?;
    // A client that is gone before it is taken keeps nobody waiting.
    socket.set_nonblocking(true)?;
    fs::set_permissions(path, Permissions::from_mode(0o666))?;
    Ok(socket)
}

fn serve() -> io::Result<()> {
    let ends = [libc::SIGTERM, libc::SIGINT, POWER_OFF];
    let signals = blocked(&[&ends[..], &[libc::SIGCHLD]].concat())?;
    // SAFETY: the call reads the set and returns a new descriptor.
    let mut signals = File::from(unsafe { OwnedFd::from_raw_fd(checked(libc::signalfd(-1, &signals, libc::SFD_CLOEXEC))?) });
    for (folder, mode) in FOLDERS {
        fs::create_dir_all(folder)?;
        fs::set_permissions(folder, Permissions::from_mode(mode))?;
    }
    // Beside a program of the person's own nobody asked for that.
    if system::is_container() && std::process::id() == 1 && !can_have_groups() {
        eprintln!("`recagent run` cannot give an AI root here. {}.", system::NEEDS);
    }
    let sockets = [listen(wire::SOCKET)?, listen(wire::STOP_SOCKET)?, listen(rules::SOCKET)?];
    let mut children: HashMap<libc::pid_t, What> = HashMap::new();
    let mut number = 0_u64;
    let mut watch_from = Instant::now();
    let mut keep_from = Instant::now();
    loop {
        let watched = children.values().any(|what| *what == What::Watcher);
        let rests = Instant::now() < watch_from;
        if !watched && !rests && has_rules() {
            start(&mut children, What::Watcher, &["--watch-on", &sockets[2].as_raw_fd().to_string()], None, Some(sockets[2].as_raw_fd()));
            // Not at once again when it could not be started.
            watch_from = Instant::now() + AGAIN;
            continue;
        }
        let kept = !system::is_container() || children.values().any(|what| *what == What::Keeper);
        if !kept && Instant::now() >= keep_from {
            start(&mut children, What::Keeper, &["--keep"], None, None);
            keep_from = Instant::now() + AGAIN;
            continue;
        }
        let count = |stops: bool| children.values().filter(|what| matches!(what, What::Stop(..)) == stops && !matches!(what, What::Watcher | What::Keeper)).count();
        let open = [count(false) < MOST, count(true) < MOST, !watched && !rests];
        let fds = [0, 1, 2].map(|socket| if open[socket] { sockets[socket].as_raw_fd() } else { -1 });
        let limited = rests || !kept || count(true) > 0 || !open[0] || !open[1];
        let [launcher, stop, rule, signal] = wait([fds[0], fds[1], fds[2], signals.as_raw_fd()], if limited { 1000 } else { -1 })?;

        if signal {
            let mut record = [0; size_of::<libc::signalfd_siginfo>()];
            io::Read::read_exact(&mut signals, &mut record)?;
            // Its first field, ssi_signo.
            let signal = libc::c_int::from_ne_bytes([record[0], record[1], record[2], record[3]]);
            if ends.contains(&signal) {
                return end(children);
            }
        }
        for (what, failed) in collect(&mut children) {
            if what == What::Watcher {
                watch_from = Instant::now() + if failed { AGAIN } else { Duration::ZERO };
            }
        }
        for (pid, what) in &children {
            if matches!(what, What::Stop(_, until) if Instant::now() > *until) {
                // SAFETY: the call touches no memory, and the child is not reaped yet.
                unsafe { libc::kill(*pid, libc::SIGKILL) };
            }
        }
        if launcher {
            number += 1;
            take(&sockets[0], &mut children, 64, What::Launcher, &format!("recagent@{number}"));
        }
        if stop {
            take(&sockets[1], &mut children, 8, |uid| What::Stop(uid, Instant::now() + LONGEST_STOP), "--stop");
        }
        if rule {
            start(&mut children, What::Watcher, &["--watch-on", &sockets[2].as_raw_fd().to_string()], None, Some(sockets[2].as_raw_fd()));
            watch_from = Instant::now() + AGAIN;
        }
    }
}

fn has_rules() -> bool {
    // A draft that was left behind is no rule.
    let is_rules = |entry: fs::DirEntry| entry.file_name().as_encoded_bytes().ends_with(b".json");
    fs::read_dir("/var/lib/recagent/rules").is_ok_and(|entries| entries.flatten().any(is_rules))
}

/// Takes one connection and starts a launcher with it, unless its account has `most` already.
fn take(socket: &UnixListener, children: &mut HashMap<libc::pid_t, What>, most: usize, what: impl Fn(u32) -> What, arg: &str) {
    let Ok((client, _)) = socket.accept() else { return };
    let Ok(peer) = wire::peer(&client) else { return };
    let what = what(peer.uid);
    let own = children.values().filter(|other| match (what, other) {
        (What::Launcher(uid), What::Launcher(other)) | (What::Stop(uid, _), What::Stop(other, _)) => uid == *other,
        _ => false,
    });
    if own.count() < most && client.set_nonblocking(false).is_ok() {
        start(children, what, &[arg], Some(OwnedFd::from(client)), None);
    }
}

fn start(children: &mut HashMap<libc::pid_t, What>, what: What, args: &[&str], client: Option<OwnedFd>, socket: Option<RawFd>) {
    let mut command = Command::new(LAUNCHER);
    // The agent of a container may need what the container was given.
    if what != What::Keeper {
        command.env_clear();
    }
    command.current_dir("/").args(args).stdin(client.map_or_else(Stdio::null, Stdio::from));
    let parent = std::process::id();
    // SAFETY: the closure makes system calls alone; `none` is an empty set.
    unsafe {
        command.pre_exec(move || {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            checked(libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()))?;
            socket.map_or(Ok(()), keep)?;
            end_with(parent, libc::SIGTERM)
        });
    }
    match command.spawn() {
        // `collect` waits for it.
        Ok(child) => drop(children.insert(child.id() as libc::pid_t, what)),
        Err(error) => eprintln!("{LAUNCHER} {} could not be started: {error}", args.join(" ")),
    }
}

/// Every process that ended, and whether it failed. In a container also those whose parent is
/// gone, which come to its first process.
fn collect(children: &mut HashMap<libc::pid_t, What>) -> Vec<(What, bool)> {
    let mut ended = Vec::new();
    loop {
        let mut status = 0;
        // SAFETY: the kernel writes one int into `status`.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            return ended;
        }
        ended.extend(children.remove(&pid).map(|what| (what, status != 0)));
    }
}

/// Ends the AIs, and waits for them. The watcher goes first, so that no rule starts another one or
/// tells the person of this end. The launchers go last: they write down how each one ended.
fn end(mut children: HashMap<libc::pid_t, What>) -> io::Result<()> {
    let until = Instant::now() + ENDING;
    let marks = || -> Vec<PathBuf> {
        let slices = ["agent.slice", crate::mark::LOOK_SLICE].map(|slice| fs::read_dir(format!("/sys/fs/cgroup/{slice}")));
        let units = slices.into_iter().flatten().flatten().flatten();
        units.map(|unit| unit.path()).filter(|unit| unit.is_dir()).collect()
    };
    for (pid, _) in children.iter().filter(|(_, what)| matches!(what, What::Watcher | What::Keeper)) {
        // SAFETY: the call touches no memory, and the child is not reaped yet.
        unsafe { libc::kill(*pid, libc::SIGTERM) };
    }
    let running = marks();
    for mark in &running {
        unit::send(mark, 0, false);
    }
    let kill = Instant::now() + PROMISED;
    while Instant::now() < kill && !marks().is_empty() {
        collect(&mut children);
        std::thread::sleep(Duration::from_millis(50));
    }
    for mark in marks() {
        let _ = fs::write(mark.join("cgroup.kill"), "1");
    }
    // A moment to write it down.
    let written = Instant::now() + Duration::from_secs(1);
    while !running.is_empty() && Instant::now() < written && !children.is_empty() {
        collect(&mut children);
        std::thread::sleep(Duration::from_millis(50));
    }
    for pid in children.keys() {
        // SAFETY: the call touches no memory, and the child is not reaped yet.
        unsafe { libc::kill(*pid, libc::SIGTERM) };
    }
    while Instant::now() < until && (!children.is_empty() || !marks().is_empty()) {
        collect(&mut children);
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Which of `fds` can be read, after `limit` milliseconds at most, or without a limit for -1.
fn wait<const N: usize>(fds: [RawFd; N], limit: libc::c_int) -> io::Result<[bool; N]> {
    let mut polled = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    // SAFETY: `polled` is an array of N entries, which the kernel fills in.
    match checked(unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, limit) }) {
        Err(error) if error.kind() != io::ErrorKind::Interrupted => Err(error),
        _ => Ok(polled.map(|entry| entry.revents != 0)),
    }
}
