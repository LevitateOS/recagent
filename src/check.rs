//! recagent-check: the check of the person's AI mark (docs/ai-accounts.md, sections 3, 4 and
//! 11). sudo's PAM stack runs it through pam_exec: `auth` in the authentication step,
//! `session` in the session step. It answers with its exit code alone, 0 yes and 1 no. It
//! reads no environment, and every error is a no.

use std::io::Write;
use std::process::ExitCode;

use recagent::mark::{group_id, is_admin, mark_owner, ptrace_is_limited, same_namespace, MARK_GROUP};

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
        _ => false,
    };
    if yes {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The real user is not root, the caller is in a mark of that user and has its group,
/// attaching to processes is limited, and the user is an administrator now.
fn may_become_root() -> bool {
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    uid != 0
        && caller_mark() == Some(uid)
        && has_mark_group()
        && ptrace_is_limited()
        && is_admin(uid)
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
