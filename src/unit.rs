//! Without systemd: the control group of one AI, from its start to its end. `recagent-launcher
//! --unit` does what systemd-run and the unit do elsewhere: it makes the group, starts the
//! program in it as the person, ends all of it when the program ends, takes too long, or the
//! launcher goes away, and writes down how the program ended.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::zeroed;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use crate::launch::May;
use crate::mark::{account, control_group, group_id, groups, MARK_GROUP};
use crate::system::is_container;
use crate::wire::checked;
use crate::{exec, walls};

const LAUNCHER: &str = "/usr/libexec/recagent/recagent-launcher";
/// How long what is left may take to end after SIGTERM. Then it is killed.
const ENDING: Duration = Duration::from_secs(10);

/// The command that starts `program` in `unit` and ends when it has. It has the standard streams
/// of the program, and says what goes wrong on this process's standard error.
pub fn command(unit: &str, uid: u32, may: May, end: &Path, longest: Option<Duration>, program: &[&str]) -> io::Result<Command> {
    let log = duplicate(2)?;
    let parent = std::process::id();
    let mut command = Command::new(LAUNCHER);
    command
        .env_clear()
        .current_dir("/")
        .args(["--unit", unit, &uid.to_string(), if may == May::Fix { "fix" } else { "look" }])
        .arg(end)
        .args([longest.map_or(0, |longest| longest.as_secs()).to_string(), log.as_raw_fd().to_string()])
        .args(program);
    // SAFETY: the closure makes system calls alone, on numbers it owns.
    unsafe { command.pre_exec(move || keep(log.as_raw_fd()).and_then(|()| end_with(parent, libc::SIGTERM))) };
    Ok(command)
}

/// A copy of `fd` that belongs to this process alone.
pub fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: the call returns a new descriptor.
    unsafe { Ok(OwnedFd::from_raw_fd(checked(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3))?)) }
}

/// Has `fd` stay open in the program that is started.
pub fn keep(fd: RawFd) -> io::Result<()> {
    // SAFETY: the call sets a flag of the descriptor and touches no memory.
    checked(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }).map(|_| ())
}

/// Sends this process `signal` when `parent`, which started it, ends.
pub fn end_with(parent: u32, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: neither call touches memory.
    unsafe {
        checked(libc::prctl(libc::PR_SET_PDEATHSIG, signal as libc::c_ulong, 0, 0, 0))?;
        // It was gone already.
        if libc::getppid() as u32 != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

struct Unit<'a> {
    name: &'a str,
    uid: u32,
    may: May,
    end: &'a str,
    longest: Option<Duration>,
    program: Vec<CString>,
}

/// `recagent-launcher --unit NAME UID MAY END LONGEST LOG PROGRAM...`
pub fn main(args: &[String]) -> ExitCode {
    let [name, uid, may, end, longest, log, program @ ..] = args else { return ExitCode::FAILURE };
    let (Ok(uid), Ok(longest), Ok(log)) = (uid.parse(), longest.parse(), log.parse::<RawFd>()) else { return ExitCode::FAILURE };
    let unit = Unit {
        name,
        uid,
        may: if may == "fix" { May::Fix } else { May::Look },
        end,
        longest: (longest > 0).then(|| Duration::from_secs(longest)),
        program: program.iter().filter_map(|word| CString::new(word.as_str()).ok()).collect(),
    };
    // SAFETY: the launcher opened this descriptor for this process, and nothing else uses it.
    let mut log = unsafe { File::from_raw_fd(log) };
    match unit.run(&log) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(log, "{name}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `what` with the error.
fn naming(what: &str) -> impl Fn(io::Error) -> io::Error + '_ {
    move |error| io::Error::new(error.kind(), format!("{what}: {error}"))
}

impl Unit<'_> {
    fn run(&self, log: &File) -> io::Result<()> {
        // SAFETY: the calls below change this process alone, which has one thread.
        checked(unsafe { libc::fcntl(log.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        let signals = blocked(&[libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGCHLD])?;

        let group = control_group(self.name);
        make_group(&group)?;
        let result = self.start_and_wait(log, &signals, &group);
        remove(&group);
        result
    }

    fn start_and_wait(&self, log: &File, signals: &libc::sigset_t, group: &Path) -> io::Result<()> {
        let look = self.may == May::Look;
        let mut flags = libc::SIGCHLD;
        let mut other = None;
        if look {
            flags |= libc::CLONE_NEWNS | libc::CLONE_NEWIPC;
            if is_container() {
                // The kernel gives a container no namespace of root's.
                flags |= libc::CLONE_NEWUSER;
                other = Some(another_process(self.uid)?);
            } else {
                flags |= libc::CLONE_NEWPID;
                walls::close_loopback(group).map_err(naming("the wall in front of this computer's network"))?;
            }
        }
        let (mut wait, go) = io::pipe()?;
        // SAFETY: with these flags and no stack, clone is a fork: the child gets a copy of the
        // memory of this process, which has one thread.
        let child = unsafe { libc::syscall(libc::SYS_clone, flags as libc::c_ulong, 0, 0, 0, 0) };
        if child == 0 {
            drop(go);
            let error = self.become_it(&mut wait, other.as_ref().map(|other| other.0));
            let _ = writeln!(&*log, "{}: {error}", self.name);
            // SAFETY: the call ends this process at once, without what the parent has to do at its end.
            unsafe { libc::_exit(125) };
        }
        let child = checked(libc::c_int::try_from(child).unwrap_or(-1)).map_err(naming("the program's process"))?;
        drop(wait);

        let ready = fs::write(group.join("cgroup.procs"), child.to_string())
            .map_err(naming("the control group"))
            .and_then(|()| if flags & libc::CLONE_NEWUSER != 0 { same_accounts(child) } else { Ok(()) })
            .and_then(|()| (&go).write_all(b"!"));
        // The program ends when nobody writes any more, and the log is this process's own.
        drop(go);
        leave_streams(log)?;
        let status = self.wait(child, signals, group, ready.is_err());
        ready?;
        let number = match status {
            status if libc::WIFEXITED(status) => libc::WEXITSTATUS(status),
            status => 128 + libc::WTERMSIG(status),
        };
        OpenOptions::new().write(true).create(true).truncate(true).open(self.end)?.write_all(number.to_string().as_bytes())
    }

    /// Waits for the program, and then ends what is left of the group.
    fn wait(&self, child: libc::c_int, signals: &libc::sigset_t, group: &Path, end_now: bool) -> libc::c_int {
        let until = self.longest.map(|longest| Instant::now() + longest);
        let mut ended = None;
        let mut ending = end_now;
        while ended.is_none() && !ending {
            let left = until.map_or(Duration::from_secs(3600), |until| until.saturating_duration_since(Instant::now()));
            let signal = next_signal(signals, left);
            ending = signal != libc::SIGCHLD && (signal > 0 || until.is_some_and(|until| Instant::now() >= until));
            ended = reaped(child);
        }
        send(group, child, ended.is_none());
        let last = Instant::now() + ENDING;
        while Instant::now() < last && !(ended.is_some() && is_empty(group)) {
            next_signal(signals, Duration::from_millis(50));
            ended = ended.or_else(|| reaped(child));
        }
        let _ = fs::write(group.join("cgroup.kill"), "1");
        ended.unwrap_or_else(|| {
            let mut status = 0;
            // SAFETY: the first call touches no memory, and the second writes one int. The child
            // is not reaped yet, so its number is still its own.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                while libc::waitpid(child, &mut status, 0) < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {}
            }
            status
        })
    }

    /// Becomes the program. It returns only when it could not.
    fn become_it(&self, wait: &mut impl Read, other: Option<libc::pid_t>) -> io::Error {
        let made = || -> io::Result<()> {
            // Until the control group is right, and the accounts of a new user namespace.
            wait.read_exact(&mut [0]).map_err(naming("the control group"))?;
            let account = account(self.uid).ok_or_else(|| io::Error::other("the account does not exist"))?;
            let mut groups = groups(&account).ok_or_else(|| io::Error::other("the groups of the account cannot be read"))?;
            let look = self.may == May::Look;
            // SAFETY: the calls change this process alone; `none` is an empty set, and `files` and
            // `groups` are read with their own sizes.
            unsafe {
                checked(libc::setsid())?;
                let mut none: libc::sigset_t = zeroed();
                libc::sigemptyset(&mut none);
                checked(libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()))?;
                // As systemd has it. A container may not be allowed to.
                let files = libc::rlimit { rlim_cur: 1024, rlim_max: 524_288 };
                libc::setrlimit(libc::RLIMIT_NOFILE, &files);
                if look {
                    walls::build(&account, self.uid).map_err(naming("a wall of files"))?;
                    // The keys of the session stay outside.
                    libc::syscall(libc::SYS_keyctl, 1 /* KEYCTL_JOIN_SESSION_KEYRING */, 0, 0, 0, 0);
                    walls::drop_bounding_capabilities()?;
                } else {
                    groups.push(group_id(MARK_GROUP).ok_or(io::ErrorKind::NotFound)?);
                }
                checked(libc::setgroups(groups.len() as _, groups.as_ptr()))?;
                checked(libc::setresgid(account.group, account.group, account.group))?;
                checked(libc::setresuid(self.uid, self.uid, self.uid))?;
            }
            if look {
                walls::clear_capabilities()?;
                walls::close_calls(is_container()).map_err(naming("a wall of system calls"))?;
            }
            Ok(())
        }();
        if let Err(error) = made {
            return error;
        }
        let mut program = self.program.clone();
        if let Some(other) = other {
            program.extend(CString::new(other.to_string()));
        }
        io::Error::other(exec::become_program(&program, &[]).1)
    }
}

// ---------------------------------------------------------------- the group

fn make_group(group: &Path) -> io::Result<()> {
    if let Some(slice) = group.parent() {
        match fs::create_dir(slice) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(naming("the control group")(error)),
            _ => {}
        }
    }
    fs::create_dir(group).map_err(naming("the control group"))
}

/// Whether control groups can be made here: a container has them only when it was made so.
pub fn can_have_groups() -> bool {
    let slice = Path::new("/sys/fs/cgroup/agent.slice");
    fs::create_dir(slice).map_or_else(|error| error.kind() == io::ErrorKind::AlreadyExists, |()| true)
        && CString::new("/sys/fs/cgroup/agent.slice").is_ok_and(|slice| {
            // SAFETY: `slice` is a C string.
            unsafe { libc::access(slice.as_ptr(), libc::W_OK) == 0 }
        })
}

fn is_empty(group: &Path) -> bool {
    !fs::read_to_string(group.join("cgroup.events")).is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

/// Root in a mark can make groups below it.
fn below(group: &Path) -> Vec<std::path::PathBuf> {
    let entries = fs::read_dir(group).into_iter().flatten().flatten();
    entries.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir())).map(|entry| entry.path()).collect()
}

fn processes(group: &Path) -> Vec<libc::pid_t> {
    let own = fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
    let mut all: Vec<libc::pid_t> = own.lines().filter_map(|pid| pid.parse().ok()).filter(|pid| *pid > 0).collect();
    all.extend(below(group).iter().flat_map(|group| processes(group)));
    all
}

/// SIGTERM and SIGHUP, as systemd sends them, to all of the group, and to the program when it
/// has left.
pub fn send(group: &Path, child: libc::pid_t, runs: bool) {
    let mut all = processes(group);
    if runs && !all.contains(&child) {
        all.push(child);
    }
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGCONT] {
        for pid in &all {
            // SAFETY: the call touches no memory.
            unsafe { libc::kill(*pid, signal) };
        }
    }
}

fn remove(group: &Path) {
    // What was killed is gone some milliseconds later.
    for _ in 0..100 {
        for group in below(group) {
            remove_empty(&group);
        }
        match fs::remove_dir(group) {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => std::thread::sleep(Duration::from_millis(20)),
            _ => return,
        }
    }
}

fn remove_empty(group: &Path) {
    for group in below(group) {
        remove_empty(&group);
    }
    let _ = fs::remove_dir(group);
}

// ---------------------------------------------------------------- processes

/// The signals of `list`, blocked, so that they wait to be read.
pub fn blocked(list: &[libc::c_int]) -> io::Result<libc::sigset_t> {
    // SAFETY: `set` is made empty before it is filled and used.
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigemptyset(&mut set);
        for signal in list {
            libc::sigaddset(&mut set, *signal);
        }
        checked(libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()))?;
        Ok(set)
    }
}

/// The next of `signals` within `limit`, or a number below 1.
fn next_signal(signals: &libc::sigset_t, limit: Duration) -> libc::c_int {
    // SAFETY: all-zero is a valid timespec, and both are of the types the call reads.
    unsafe {
        let mut time: libc::timespec = zeroed();
        time.tv_sec = limit.as_secs() as _;
        time.tv_nsec = limit.subsec_nanos() as _;
        libc::sigtimedwait(signals, std::ptr::null_mut(), &time)
    }
}

/// How `child` ended, once it has.
fn reaped(child: libc::pid_t) -> Option<libc::c_int> {
    let mut status = 0;
    // SAFETY: the kernel writes one int into `status`.
    (unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child).then_some(status)
}

/// Lets go of the program's streams, whose other ends wait for their end.
fn leave_streams(log: &File) -> io::Result<()> {
    let nothing = OpenOptions::new().read(true).write(true).open("/dev/null")?;
    // SAFETY: the calls replace descriptors that nothing here holds as its own.
    unsafe {
        checked(libc::dup2(nothing.as_raw_fd(), 0))?;
        checked(libc::dup2(nothing.as_raw_fd(), 1))?;
        checked(libc::dup2(log.as_raw_fd(), 2))?;
    }
    Ok(())
}

/// Gives the new user namespace of `child` the accounts of this one, each as itself.
fn same_accounts(child: libc::pid_t) -> io::Result<()> {
    for map in ["uid_map", "gid_map"] {
        let own = fs::read_to_string(format!("/proc/self/{map}"))?;
        let same: String = own
            .lines()
            .filter_map(|line| {
                let mut numbers = line.split_whitespace();
                let (first, count) = (numbers.next()?, numbers.nth(1)?);
                Some(format!("{first} {first} {count}\n"))
            })
            .collect();
        fs::write(format!("/proc/{child}/{map}"), same).map_err(naming("the accounts of the walls"))?;
    }
    Ok(())
}

/// A process of the account outside the walls, on which `look::check` tries them. It ends with
/// this value.
struct Other(libc::pid_t);

impl Drop for Other {
    fn drop(&mut self) {
        // SAFETY: the child is not reaped before this, so its number is still its own.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

fn another_process(uid: u32) -> io::Result<Other> {
    let account = account(uid).ok_or(io::ErrorKind::NotFound)?;
    // SAFETY: this process has one thread, and the child makes system calls alone.
    unsafe {
        let child = checked(libc::fork())?;
        if child == 0 {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0);
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(account.group, account.group, account.group) != 0
                || libc::setresuid(uid, uid, uid) != 0
            {
                libc::_exit(1);
            }
            // As open to the account's other processes as an ordinary program is. Changing the
            // account also cleared the signal for the parent's end.
            libc::prctl(libc::PR_SET_DUMPABLE, 1 as libc::c_ulong, 0, 0, 0);
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0);
            let mut none: libc::sigset_t = zeroed();
            libc::sigemptyset(&mut none);
            libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
            // The pipes and the agent's streams are the parent's.
            libc::syscall(libc::SYS_close_range, 0, libc::c_uint::MAX, 0);
            loop {
                libc::pause();
            }
        }
        // Until it is the person's, for some thousandths of a second.
        for _ in 0..500 {
            if fs::read_to_string(format!("/proc/{child}/status")).is_ok_and(|status| status.contains(&format!("\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(Other(child))
    }
}

// ---------------------------------------------------------------- another account

/// Has `command`, a program of root's, run without root's rights over the system, and end with
/// this process or after `seconds`. Outside a container, which cannot give it that, it also has
/// the file system read-only and hides `/home` (and `/var/home` when present), matching
/// `ProtectHome=yes` on systemd.
pub fn without_rights(command: &mut Command, seconds: u32) {
    let parent = std::process::id();
    let read_only = !is_container();
    // SAFETY: the closure makes system calls alone, on numbers and static C strings it owns.
    unsafe {
        command.pre_exec(move || {
            if read_only {
                checked(libc::unshare(libc::CLONE_NEWNS))?;
                walls::read_only()?;
                for home in [c"/var/home", c"/home"] {
                    let mut st: libc::stat = zeroed();
                    if libc::lstat(home.as_ptr(), &raw mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                        let _ = libc::mount(
                            c"tmpfs".as_ptr(),
                            home.as_ptr(),
                            c"tmpfs".as_ptr(),
                            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
                            c"mode=0000".as_ptr().cast(),
                        );
                    }
                }
            }
            walls::drop_capabilities()?;
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0))?;
            libc::alarm(seconds);
            end_with(parent, libc::SIGKILL)
        });
    }
}

/// Has `command` run as the account `uid`, with its groups and no way to more rights, optionally
/// changing into `dir` after dropping privileges, and end with this process or after `seconds`.
/// `read_only_root` (used for `recmcp events` without systemd) gives it a private mount
/// namespace with a read-only filesystem and a fresh `/tmp`.
pub fn as_account_isolated(command: &mut Command, uid: u32, dir: Option<CString>, seconds: Option<u32>, read_only_root: bool) -> io::Result<()> {
    let account = account(uid).ok_or(io::ErrorKind::NotFound)?;
    let groups = groups(&account).ok_or(io::ErrorKind::NotFound)?;
    let group = account.group;
    let parent = std::process::id();
    let isolate = read_only_root && !is_container();
    // SAFETY: the closure makes system calls alone, on numbers and memory it owns.
    unsafe {
        command.pre_exec(move || {
            if isolate {
                checked(libc::unshare(libc::CLONE_NEWNS))?;
                walls::read_only()?;
                let _ = libc::mount(
                    c"tmpfs".as_ptr(),
                    c"/tmp".as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c"mode=1777".as_ptr().cast(),
                );
            }
            checked(libc::setgroups(groups.len() as _, groups.as_ptr()))?;
            checked(libc::setresgid(group, group, group))?;
            checked(libc::setresuid(uid, uid, uid))?;
            walls::clear_capabilities()?;
            if let Some(dir) = &dir {
                checked(libc::chdir(dir.as_ptr()))?;
            }
            checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0))?;
            if let Some(seconds) = seconds {
                libc::alarm(seconds);
            }
            end_with(parent, libc::SIGKILL)
        });
    }
    Ok(())
}

/// Has `command` run as the account `uid`, with its groups and no way to more rights, optionally
/// changing into `dir` after dropping privileges, and end with this process or after `seconds`.
pub fn as_account(command: &mut Command, uid: u32, dir: Option<CString>, seconds: Option<u32>) -> io::Result<()> {
    as_account_isolated(command, uid, dir, seconds, false)
}
