//! recagent-check: the check of the person's AI mark (docs/ai-accounts.md, sections 3, 4 and
//! 11). sudo's PAM stack runs it through pam_exec: `auth` in the authentication step,
//! `session` in the session step. It answers with its exit code alone, 0 yes and 1 no. It
//! reads no environment, and every error is a no.

use std::ffi::{CStr, CString, OsStr};
use std::io::Write;
use std::process::ExitCode;

/// The group whose members may use sudo.
const ADMIN_GROUP: &CStr = c"wheel";
/// The group the launcher gives a mark, with no members. The sudoers settings of marked
/// processes (`/etc/sudoers.d/agent-mark`) are scoped to it, and sudo-rs looks for it in the
/// process's supplementary groups alone, so the real group does not count here either: no
/// sudo without a password runs without those settings.
const MARK_GROUP: &CStr = c"agentmark";
/// Yama's limit on attaching to a process. Below 1 any program of the person may attach to
/// the agent and use its root (hole 9).
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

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

/// Whether [`PTRACE_SCOPE`] holds a number of at least 1.
fn ptrace_is_limited() -> bool {
    std::fs::read_to_string(PTRACE_SCOPE).is_ok_and(|text| {
        let text = text.trim();
        text.bytes().all(|byte| byte.is_ascii_digit())
            && text.parse::<u32>().is_ok_and(|scope| scope >= 1)
    })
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

/// The gid of the group `name`.
fn group_id(name: &CStr) -> Option<libc::gid_t> {
    // SAFETY: the name is a C string; the result is null or a group entry that stays valid
    // until the next call of this kind, and its gid is copied out at once.
    unsafe {
        let group = libc::getgrnam(name.as_ptr());
        (!group.is_null()).then(|| (*group).gr_gid)
    }
}

/// The account whose mark the caller is in.
fn caller_mark() -> Option<u32> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let owner = mark_owner(&cgroups)?;
    // A cgroup path is relative to the reader's cgroup namespace, so it says something only
    // in the first one; and only the first user namespace's accounts are the system's.
    (same_namespace("cgroup") && same_namespace("user")).then_some(owner)
}

/// Whether the caller is in the same namespace of `kind` as process 1.
fn same_namespace(kind: &str) -> bool {
    let link = |process: &str| std::fs::read_link(format!("/proc/{process}/ns/{kind}")).ok();
    matches!((link("self"), link("1")), (Some(own), Some(first)) if own.as_os_str() == OsStr::new(&first))
}

/// The uid in the text of /proc/<pid>/cgroup, when its path is exactly a mark's:
/// `/agent.slice/agent-<uid>-<n>.service`, from the root of the tree, with no cgroup below.
fn mark_owner(cgroups: &str) -> Option<u32> {
    let mut paths = cgroups
        .split('\n')
        .filter_map(|line| line.strip_prefix("0::"));
    let (path, None) = (paths.next()?, paths.next()) else {
        return None;
    };
    let name = path
        .strip_prefix("/agent.slice/agent-")?
        .strip_suffix(".service")?;
    let (uid, number) = name.split_once('-')?;
    if !is_number(uid) || !is_number(number) {
        return None;
    }
    uid.parse().ok().filter(|&uid| uid != 0)
}

/// Decimal digits only: no sign and no leading zero.
fn is_number(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// Whether the account `uid` is in [`ADMIN_GROUP`] by the group database as it is now, not
/// by the groups this process was started with.
fn is_admin(uid: u32) -> bool {
    let Some((name, primary)) = account(uid) else {
        return false;
    };
    let Some(admin) = group_id(ADMIN_GROUP) else {
        return false;
    };
    groups_of(&name, primary).is_some_and(|groups| groups.contains(&admin))
}

/// The name and primary group of the account `uid`.
fn account(uid: u32) -> Option<(CString, libc::gid_t)> {
    // SAFETY: the result is null or an entry that stays valid until the next call of this
    // kind; its name, a C string, is copied out at once. The program has one thread.
    unsafe {
        let entry = libc::getpwuid(uid);
        if entry.is_null() || (*entry).pw_name.is_null() {
            return None;
        }
        Some((CStr::from_ptr((*entry).pw_name).to_owned(), (*entry).pw_gid))
    }
}

/// Every group of the account `name`, whose primary group is `primary`.
fn groups_of(name: &CStr, primary: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let mut count: libc::c_int = 64;
    // A second round with the size the first one asked for.
    for _ in 0..2 {
        let size = usize::try_from(count).ok()?;
        let mut groups: Vec<libc::gid_t> = vec![0; size];
        // SAFETY: `groups` has room for `count` entries, and the call writes no more.
        let found =
            unsafe { libc::getgrouplist(name.as_ptr(), primary, groups.as_mut_ptr(), &mut count) };
        if found >= 0 {
            groups.truncate(usize::try_from(count).ok()?);
            return Some(groups);
        }
    }
    None
}
