//! What the check, the client and the launcher ask about a mark and an account.

use std::ffi::{CStr, CString, OsStr};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::system;

/// The group whose members may use sudo.
pub const ADMIN_GROUP: &CStr = c"wheel";
/// The group the launcher gives a mark, with no members. The sudoers settings of marked
/// processes (`/etc/sudoers.d/agent-mark`) are scoped to it, and sudo-rs looks for it in the
/// process's supplementary groups alone, so the real group does not count here either: no
/// sudo without a password runs without those settings.
pub const MARK_GROUP: &CStr = c"agentmark";
/// The slice of every mark, from the root of the cgroup tree.
pub const SLICE: &str = "/agent.slice/";
/// Where the AIs that may only look run (`crate::look`): outside every mark.
pub const LOOK_SLICE: &str = "agentlook.slice";
/// Yama's limit on attaching to a process. Below 1 any program of the person may attach to
/// the agent and use its root (hole 9).
const PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// The C library keeps one answer at a time about accounts and groups.
static DATABASE: Mutex<()> = Mutex::new(());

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
    let _one = DATABASE.lock();
    // SAFETY: the name is a C string; the result is null or a group entry that stays valid
    // until the next call of this kind, which the lock holds off, and its gid is copied out.
    unsafe {
        let group = libc::getgrnam(name.as_ptr());
        (!group.is_null()).then(|| (*group).gr_gid)
    }
}

/// Whether `process`, a pid, a pid/task/tid or `self`, is in the same namespace of `kind` as
/// process 1.
pub fn same_namespace(process: &str, kind: &str) -> bool {
    let link = |process: &str| read_link_as_its_owner(&format!("/proc/{process}/ns/{kind}"));
    matches!((link(process), link("1")), (Some(own), Some(first)) if own.as_os_str() == OsStr::new(&first))
}

/// Reads a link in /proc of a process, which the kernel shows to root with all its rights and to
/// the account of that process. In a container root has not all of them, so there it asks as
/// that account.
pub fn read_link_as_its_owner(link: &str) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let read = std::fs::read_link(link);
    // SAFETY: geteuid has no preconditions and cannot fail.
    if read.is_ok() || !crate::system::is_container() || unsafe { libc::geteuid() } != 0 {
        return read.ok();
    }
    let owner = std::fs::metadata(std::path::Path::new(link).ancestors().find(|folder| folder.join("status").is_file())?).ok()?;
    // SAFETY: the calls change what files this thread may open, and put it back. They touch no
    // memory.
    unsafe {
        let group = libc::setfsgid(owner.gid());
        let user = libc::setfsuid(owner.uid());
        let read = std::fs::read_link(link).ok();
        libc::setfsuid(user as libc::uid_t);
        libc::setfsgid(group as libc::gid_t);
        read
    }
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
    owner(unit, "agent-")
}

/// The same for the unit of any AI, `look-<uid>-<n>.service` too, which has no mark.
pub fn ai_owner(unit: &str) -> Option<u32> {
    unit_owner(unit).or_else(|| owner(unit, "look-"))
}

/// The control group of the unit of an AI.
pub fn control_group(unit: &str) -> PathBuf {
    let slice = if unit.starts_with("look-") { LOOK_SLICE } else { "agent.slice" };
    PathBuf::from("/sys/fs/cgroup").join(slice).join(unit)
}

fn owner(unit: &str, prefix: &str) -> Option<u32> {
    let (uid, number) = unit
        .strip_prefix(prefix)?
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

/// Whether this process runs behind the walls of `look`.
pub fn is_looking() -> bool {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    cgroups.lines().any(|line| line.strip_prefix("0::/").and_then(|path| path.strip_prefix(LOOK_SLICE)).is_some_and(|rest| rest.starts_with('/')))
}

/// When the process `pid` started, in the kernel's ticks since the computer did. With the pid it
/// names one process: a later one with the same pid has another.
pub fn born(pid: i32) -> std::io::Result<u64> {
    let about = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The name before it can hold spaces and brackets.
    let since = about.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(19)?.parse().ok());
    since.ok_or_else(|| std::io::ErrorKind::InvalidData.into())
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
    let Some(account) = account(uid) else {
        return false;
    };
    let Some(admin) = group_id(ADMIN_GROUP) else {
        return false;
    };
    groups_of(&account.name, account.group).is_some_and(|groups| groups.contains(&admin))
}

pub struct Account {
    pub name: CString,
    pub group: libc::gid_t,
    pub home: CString,
    pub shell: CString,
}

/// The account `uid`.
pub fn account(uid: u32) -> Option<Account> {
    let _one = DATABASE.lock();
    // SAFETY: the result is null or an entry that stays valid until the next call of this
    // kind, which the lock holds off; its C strings are copied out before that.
    unsafe {
        let entry = libc::getpwuid(uid);
        if entry.is_null() || [(*entry).pw_name, (*entry).pw_dir, (*entry).pw_shell].iter().any(|text| text.is_null()) {
            return None;
        }
        let copy = |text| CStr::from_ptr(text).to_owned();
        let entry = &*entry;
        Some(Account { name: copy(entry.pw_name), group: entry.pw_gid, home: copy(entry.pw_dir), shell: copy(entry.pw_shell) })
    }
}

/// The uid of the account `name`.
pub fn account_id(name: &CStr) -> Option<u32> {
    let _one = DATABASE.lock();
    // SAFETY: as in `account`; the uid is copied out at once.
    unsafe {
        let entry = libc::getpwnam(name.as_ptr());
        (!entry.is_null()).then(|| (*entry).pw_uid)
    }
}

/// How people know the account `uid`.
pub fn account_name(uid: u32) -> String {
    account(uid).map_or_else(|| uid.to_string(), |account| account.name.to_string_lossy().into_owned())
}

/// `purpose`, and the command for it about the account `uid`, for who reads it: that person, or
/// with `other` root acting for somebody else. `command` is as an administrator types it about
/// their own account.
pub fn next_step(purpose: &str, command: &str, uid: u32, other: bool) -> String {
    let command = &system::typed(command);
    if system::is_container() {
        // One account, whose root is the person outside.
        return format!("{purpose}: {command}");
    }
    let sudo = command.starts_with("sudo ") || command.starts_with("doas ");
    if !other && (!sudo || is_admin(uid)) {
        return format!("{purpose}: {command}");
    }
    let mut named = if sudo { command.to_owned() } else { format!("sudo {command}") };
    if command.contains(" recmcp ") {
        named += &format!(" --account {}", account_name(uid));
    } else if !command.starts_with("sudo journalctl ") && !command.starts_with("sudo grep ") {
        named += &format!(" --user {}", account_name(uid));
    }
    let who = if other { "" } else { ", an administrator runs" };
    format!("{purpose}{who}: {named}")
}

/// The groups of the account.
pub fn groups(account: &Account) -> Option<Vec<libc::gid_t>> {
    groups_of(&account.name, account.group)
}

/// Every group of the account `name`, whose primary group is `primary`.
fn groups_of(name: &CStr, primary: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let _one = DATABASE.lock();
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
