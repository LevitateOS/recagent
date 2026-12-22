//! What the check, the client and the launcher ask about a mark and an account.

use std::ffi::{CStr, CString, OsStr};

/// The group whose members may use sudo.
pub const ADMIN_GROUP: &CStr = c"wheel";
/// The group the launcher gives a mark, with no members. The sudoers settings of marked
/// processes (`/etc/sudoers.d/agent-mark`) are scoped to it, and sudo-rs looks for it in the
/// process's supplementary groups alone, so the real group does not count here either: no
/// sudo without a password runs without those settings.
pub const MARK_GROUP: &CStr = c"agentmark";
/// The slice of every mark, from the root of the cgroup tree.
pub const SLICE: &str = "/agent.slice/";
/// The folder of the marks' control groups.
pub const MARKS: &str = "/sys/fs/cgroup/agent.slice";
/// Yama's limit on attaching to a process. Below 1 any program of the person may attach to
/// the agent and use its root (hole 9).
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Whether [`PTRACE_SCOPE`] holds a number of at least 1.
pub fn ptrace_is_limited() -> bool {
    std::fs::read_to_string(PTRACE_SCOPE).is_ok_and(|text| {
        let text = text.trim();
        text.bytes().all(|byte| byte.is_ascii_digit())
            && text.parse::<u32>().is_ok_and(|scope| scope >= 1)
    })
}

/// The gid of the group `name`.
pub fn group_id(name: &CStr) -> Option<libc::gid_t> {
    // SAFETY: the name is a C string; the result is null or a group entry that stays valid
    // until the next call of this kind, and its gid is copied out at once.
    unsafe {
        let group = libc::getgrnam(name.as_ptr());
        (!group.is_null()).then(|| (*group).gr_gid)
    }
}

/// Whether `process`, a pid, a pid/task/tid or `self`, is in the same namespace of `kind` as
/// process 1.
pub fn same_namespace(process: &str, kind: &str) -> bool {
    let link = |process: &str| std::fs::read_link(format!("/proc/{process}/ns/{kind}")).ok();
    matches!((link(process), link("1")), (Some(own), Some(first)) if own.as_os_str() == OsStr::new(&first))
}

/// The uid in the text of /proc/<pid>/cgroup, when its path is exactly a mark's:
/// `/agent.slice/agent-<uid>-<n>.service`, from the root of the tree, with no cgroup below.
pub fn mark_owner(cgroups: &str) -> Option<u32> {
    let mut paths = cgroups
        .split('\n')
        .filter_map(|line| line.strip_prefix("0::"));
    let (path, None) = (paths.next()?, paths.next()) else {
        return None;
    };
    unit_owner(path.strip_prefix(SLICE)?)
}

/// The uid in the name of a mark's unit: `agent-<uid>-<n>.service` and nothing else.
pub fn unit_owner(unit: &str) -> Option<u32> {
    let (uid, number) = unit
        .strip_prefix("agent-")?
        .strip_suffix(".service")?
        .split_once('-')?;
    if !is_number(uid) || !is_number(number) {
        return None;
    }
    uid.parse().ok().filter(|&uid| uid != 0)
}

/// Whether this process runs in a mark of its own account.
pub fn in_own_mark() -> bool {
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|cgroups| mark_owner(&cgroups) == Some(uid))
}

/// Decimal digits only: no sign and no leading zero.
fn is_number(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// Whether the account `uid` is in [`ADMIN_GROUP`] by the group database as it is now, not
/// by the groups this process was started with.
pub fn is_admin(uid: u32) -> bool {
    let Some((name, primary)) = account(uid) else {
        return false;
    };
    let Some(admin) = group_id(ADMIN_GROUP) else {
        return false;
    };
    groups_of(&name, primary).is_some_and(|groups| groups.contains(&admin))
}

/// The name and primary group of the account `uid`.
pub fn account(uid: u32) -> Option<(CString, libc::gid_t)> {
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

/// The uid of the account `name`.
pub fn account_id(name: &CStr) -> Option<u32> {
    // SAFETY: as in `account`; the uid is copied out at once.
    unsafe {
        let entry = libc::getpwnam(name.as_ptr());
        (!entry.is_null()).then(|| (*entry).pw_uid)
    }
}

/// How people know the account `uid`.
pub fn account_name(uid: u32) -> String {
    account(uid).map_or_else(|| uid.to_string(), |(name, _)| name.to_string_lossy().into_owned())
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
