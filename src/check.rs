//! recagent-check: the check of the person's AI mark (docs/ai-accounts.md, sections 3, 4 and
//! 11). sudo's PAM stack runs it through pam_exec: `auth` in the authentication step,
//! `session` in the session step. It answers with its exit code alone, 0 yes and 1 no. It
//! reads no environment, and every error is a no.
//!
//! `opened` and `closed`, in the session step too, note what a sudo in a mark leaves with
//! systemd (`recagent::ledger`). Their answer decides nothing.

use std::io::{self, Write};
use std::os::unix::net::UnixDatagram;
use std::process::ExitCode;

use recagent::mark::{account_name, group_id, is_admin, mark_owner, ptrace_is_limited, same_namespace, MARK_GROUP};
use recagent::system::{is_container, system, System};
use recagent::{ledger, power};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(arg), None) = (args.next(), args.next()) else {
        return ExitCode::FAILURE;
    };
    let yes = match arg.to_str() {
        // The builder asks every tool for its name and version.
        Some("--version") => writeln!(
            std::io::stdout(),
            "recagent-check {}",
            env!("CARGO_PKG_VERSION")
        )
        .is_ok(),
        Some("auth") => may_become_root(),
        // Of any account's mark, and for root too: root in a mark may call sudo again, and
        // that call must skip pam_systemd as well, or its root process leaves the mark.
        Some("session") => caller_mark().is_some(),
        Some("opened") => note(opened),
        Some("closed") => note(ledger::closed),
        _ => false,
    };
    if yes {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The real user is not root, the caller is in a mark of that user and has its group,
/// attaching to processes is limited, the user is an administrator now, and their AI is not
/// stopped.
fn may_become_root() -> bool {
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    uid != 0
        && caller_mark() == Some(uid)
        && has_mark_group()
        && (is_container() || ptrace_is_limited())
        && is_admin(uid)
        && power::is_on(uid).unwrap_or(false)
}

/// A sudo in a mark of `uid` opens its session.
fn opened(uid: u32) -> io::Result<()> {
    if system() == System::Openrc {
        log(uid);
    }
    ledger::opened(uid)
}

/// journald names the unit on every line by itself; the syslog of AcornOS does not, so this says
/// which AI the sudo is of. Whatever goes wrong, sudo goes on.
fn log(uid: u32) {
    let Ok(cgroups) = std::fs::read_to_string("/proc/self/cgroup") else {
        return;
    };
    let unit = cgroups.trim_end().rsplit('/').next().unwrap_or_default();
    // authpriv.info
    let line = format!(
        "<86>recagent: sudo of {} in {unit} (process {})",
        account_name(uid),
        std::os::unix::process::parent_id()
    );
    let _ = UnixDatagram::unbound().and_then(|log| {
        log.set_nonblocking(true)?;
        log.send_to(line.as_bytes(), "/dev/log")
    });
}

/// Has the ledger of the caller's mark note this sudo.
fn note(how: fn(u32) -> io::Result<()>) -> bool {
    let Some(uid) = caller_mark() else {
        return false;
    };
    // The real user is still the person, whose programs could end this one, and the limits are
    // the caller's.
    // SAFETY: neither call touches memory but `limit`, which is of the type setrlimit reads.
    let root = unsafe {
        for (what, most) in [
            (libc::RLIMIT_FSIZE, libc::RLIM_INFINITY),
            (libc::RLIMIT_AS, libc::RLIM_INFINITY),
            (libc::RLIMIT_CPU, libc::RLIM_INFINITY),
            (libc::RLIMIT_NOFILE, 1024),
        ] {
            let limit = libc::rlimit { rlim_cur: most, rlim_max: most };
            libc::setrlimit(what, &limit);
        }
        libc::setresuid(0, 0, 0) == 0
    };
    root && how(uid).is_ok()
}

/// Whether [`MARK_GROUP`] is among the supplementary groups of this process.
fn has_mark_group() -> bool {
    let Some(mark) = group_id(MARK_GROUP) else {
        return false;
    };
    // SAFETY: with a size of 0 getgroups writes nothing and returns the number of groups.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let Ok(size) = usize::try_from(count) else {
        return false;
    };
    let mut groups: Vec<libc::gid_t> = vec![0; size];
    // SAFETY: `groups` has room for `count` entries, and the call writes no more.
    let found = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    usize::try_from(found).is_ok_and(|found| groups.iter().take(found).any(|&gid| gid == mark))
}

/// The account whose mark the caller is in.
fn caller_mark() -> Option<u32> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let owner = mark_owner(&cgroups)?;
    // A cgroup path is relative to the reader's cgroup namespace, so it says something only
    // in the first one; and only the first user namespace's accounts are the system's.
    (same_namespace("self", "cgroup") && same_namespace("self", "user")).then_some(owner)
}
