//! The walls of `look` without systemd (docs/ai-accounts.md, section 15): what `crate::look` asks
//! systemd for, made by root before it becomes the person. `crate::unit` has given the process
//! its own namespaces of mounts and of IPC, and of processes or, in a container, of users.
//! `crate::look::check` tries all of it from inside.

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::mark::Account;
use crate::system::is_container;
use crate::wire::checked;

fn path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn answer(result: libc::c_long) -> io::Result<libc::c_int> {
    checked(libc::c_int::try_from(result).unwrap_or(-1))
}

// ---------------------------------------------------------------- files

/// The nodes of the new /dev.
const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
const LOCKED: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;

/// What is mounted at `from`, or the file there, to be put somewhere else.
fn taken(from: &Path) -> io::Result<OwnedFd> {
    let from = path(from)?;
    // SAFETY: `from` is a C string, and the call returns a new descriptor.
    unsafe {
        let flags = libc::OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint;
        Ok(OwnedFd::from_raw_fd(answer(libc::syscall(libc::SYS_open_tree, libc::AT_FDCWD, from.as_ptr(), flags))?))
    }
}

/// Puts it at `to`, a file or a folder that is there.
fn put(taken: &OwnedFd, to: &Path) -> io::Result<()> {
    let to = path(to)?;
    // SAFETY: both paths are C strings.
    let moved = unsafe {
        libc::syscall(libc::SYS_move_mount, taken.as_raw_fd(), c"".as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::MOVE_MOUNT_F_EMPTY_PATH)
    };
    answer(moved).map(|_| ())
}

fn empty(at: &Path, flags: libc::c_ulong, options: &str) -> io::Result<()> {
    let (place, options) = (path(at)?, CString::new(options)?);
    // SAFETY: all four are C strings.
    checked(unsafe { libc::mount(c"tmpfs".as_ptr(), place.as_ptr(), c"tmpfs".as_ptr(), flags, options.as_ptr().cast()) })
        .map(|_| ())
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", at.display())))
}

/// Makes the whole file system read-only, for this process and what it becomes. It has to have
/// a namespace of mounts of its own. It makes system calls alone, so a `pre_exec` can call it.
pub fn read_only() -> io::Result<()> {
    // SAFETY: the paths are C strings and `read_only` is what mount_setattr reads, with its size.
    unsafe {
        // Nothing that is mounted from here on shows up on the other side.
        checked(libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()))?;
        let read_only = libc::mount_attr { attr_set: libc::MOUNT_ATTR_RDONLY, attr_clr: 0, propagation: 0, userns_fd: 0 };
        answer(libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            c"/".as_ptr(),
            libc::AT_RECURSIVE,
            &raw const read_only,
            size_of::<libc::mount_attr>(),
        ))?;
    }
    Ok(())
}

/// True when every `nameserver` entry in `text` points to loopback (so a local
/// DNS stub is configured, which `close_loopback()` drops inside `look`).
fn only_loopback_dns(text: &str) -> bool {
    let mut saw_any = false;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = parts.next() else { continue };
        saw_any = true;
        let loopback = addr.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return false;
        }
    }
    saw_any
}

/// Finds an upstream resolv.conf file when `/etc/resolv.conf` points to a
/// loopback stub (matching `crate::look::walls`, plus NetworkManager/upstream
/// fallbacks so internet DNS keeps working if a local `.local`/DNS stub runs
/// on `127.0.0.1`).
fn upstream_resolv(canonical: &Path) -> Option<PathBuf> {
    if canonical.ends_with("stub-resolv.conf") {
        let sibling = canonical.with_file_name("resolv.conf");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let text = fs::read_to_string(canonical).ok()?;
    if !only_loopback_dns(&text) {
        return None;
    }
    for candidate in [
        "/run/NetworkManager/no-stub-resolv.conf",
        "/run/NetworkManager/resolv.conf",
        "/run/systemd/resolve/resolv.conf",
    ] {
        let p = Path::new(candidate);
        if p.is_file() && fs::read_to_string(p).is_ok_and(|t| !t.trim().is_empty() && !only_loopback_dns(&t)) {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Makes the whole file system read-only, and the places that a program needs to write in new
/// and empty.
pub fn build(account: &Account, uid: u32) -> io::Result<()> {
    read_only()?;

    // Taken out of the folders that are covered below.
    let devices = DEVICES.map(|name| taken(&Path::new("/dev").join(name)));
    // The names of the network's servers, when their file is in the hidden /run
    // or when `/etc/resolv.conf` points at a loopback stub that `close_loopback` blocks.
    let resolv_canon = fs::canonicalize("/etc/resolv.conf").ok();
    let upstream = resolv_canon.as_deref().and_then(upstream_resolv);
    let names = match (&resolv_canon, &upstream) {
        (_, Some(up)) => Some((PathBuf::from("/etc/resolv.conf"), up.clone())),
        (Some(file), None) if file.starts_with("/run") => Some((file.clone(), file.clone())),
        _ => None,
    };
    let names = names.map(|(target, source)| taken(&source).map(|fd| (target, fd))).transpose()?;

    empty(Path::new("/dev"), libc::MS_NOSUID | libc::MS_NOEXEC, "mode=0755,size=64k")?;
    for (name, device) in DEVICES.iter().zip(devices) {
        let node = Path::new("/dev").join(name);
        File::create(&node)?;
        put(&device?, &node)?;
    }
    for (name, stream) in [("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")] {
        std::os::unix::fs::symlink(stream, Path::new("/dev").join(name))?;
    }
    fs::create_dir(Path::new("/dev/shm"))?;
    for place in ["/dev/shm", "/tmp", "/var/tmp"] {
        empty(Path::new(place), LOCKED, "mode=1777")?;
    }
    empty(Path::new("/run"), LOCKED, "mode=0755")?;
    if let Some((file, names)) = names {
        if file.starts_with("/run") {
            fs::create_dir_all(file.parent().unwrap_or(Path::new("/run")))?;
            File::create(&file)?;
        }
        put(&names, &file)?;
    }
    let private = Path::new("/run/agent");
    fs::create_dir(private)?;
    empty(private, LOCKED, &format!("mode=0700,uid={uid},gid={}", account.group))?;

    // With a key it could go to another computer, and from there back to this one.
    let keys = PathBuf::from(std::ffi::OsStr::from_bytes(account.home.to_bytes())).join(".ssh");
    match fs::symlink_metadata(&keys) {
        Ok(about) if about.is_dir() => empty(&keys, LOCKED | libc::MS_RDONLY, "mode=0000")?,
        Ok(_) => put(&taken(Path::new("/dev/null"))?, &keys)?,
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
        Err(error) => return Err(error),
    }

    if !is_container() {
        // Of the new namespace of processes.
        let flags = LOCKED | libc::MS_NOEXEC;
        // SAFETY: all are C strings.
        checked(unsafe { libc::mount(c"proc".as_ptr(), c"/proc".as_ptr(), c"proc".as_ptr(), flags, std::ptr::null()) })?;
    }
    std::env::set_current_dir("/")
}

// ---------------------------------------------------------------- rights

/// Drops bounding and ambient capabilities and locks `SECBIT_NOROOT` while `CAP_SETPCAP` is still
/// held. Call [`clear_capabilities`] after any `setresuid`/`setresgid` transition to zero
/// effective, permitted, and inheritable sets.
pub fn drop_bounding_capabilities() -> io::Result<()> {
    const SECBIT_NOROOT: libc::c_ulong = 1 << 0;
    const SECBIT_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
    // SAFETY: the calls touch no memory.
    unsafe {
        let cur = libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0);
        if cur >= 0 {
            let want = (cur as libc::c_ulong) | SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
            match checked(libc::prctl(libc::PR_SET_SECUREBITS, want, 0, 0, 0)) {
                Err(error) if error.raw_os_error() == Some(libc::EPERM) => {}
                other => {
                    other?;
                }
            }
        }
    }
    for capability in 0..64 as libc::c_ulong {
        // SAFETY: the call touches no memory.
        match checked(unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) }) {
            // The kernel has no more of them.
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) && capability > 0 => break,
            other => other?,
        };
    }
    // SAFETY: the call touches no memory.
    checked(unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0) }).map(|_| ())
}

/// Zeroes effective, permitted, and inheritable capability sets so nothing can be inherited across
/// `execve` (including for UID 0).
pub fn clear_capabilities() -> io::Result<()> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [
        CapData { effective: 0, permitted: 0, inheritable: 0 },
        CapData { effective: 0, permitted: 0, inheritable: 0 },
    ];
    // SAFETY: `hdr` and `data` match the kernel `_LINUX_CAPABILITY_VERSION_3` ABI and outlive the call.
    answer(unsafe { libc::syscall(libc::SYS_capset, &raw const hdr, data.as_ptr()) }).map(|_| ())
}

/// No program this process becomes can have a right of root's again.
pub fn drop_capabilities() -> io::Result<()> {
    drop_bounding_capabilities()?;
    clear_capabilities()
}

// ---------------------------------------------------------------- system calls

/// Those that are refused: other processes, the kernel, mounts, namespaces, keys, and io_uring,
/// which makes sockets that the filter does not see.
const REFUSED: &[libc::c_long] = &[
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_ptrace,
    libc::SYS_pidfd_getfd,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_open_by_handle_at,
];
const NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;
/// From <linux/audit.h>.
const X86_64: u32 = 0xc000_003e;

/// Closes system calls for good. `scoped`: other processes are not hidden, so the kernel keeps
/// this one from signalling and attaching to them.
pub fn close_calls(scoped: bool) -> io::Result<()> {
    // SAFETY: the call touches no memory.
    checked(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) })?;
    if scoped {
        scope()?;
    }

    let mut rules = vec![
        // Its flags are in memory, which a filter cannot read. Programs then use clone.
        is(libc::SYS_clone3 as u32, 0, 1),
        refuse(libc::ENOSYS),
        is(libc::SYS_clone as u32, 0, 4),
        load(16),
        step(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, NAMESPACES, 0, 1),
        refuse(libc::EPERM),
        end(libc::SECCOMP_RET_ALLOW),
        is(libc::SYS_socket as u32, 0, 6),
        load(16),
        is(libc::AF_INET as u32, 3, 0),
        is(libc::AF_INET6 as u32, 2, 0),
        is(libc::AF_NETLINK as u32, 1, 0),
        refuse(libc::EAFNOSUPPORT),
        end(libc::SECCOMP_RET_ALLOW),
        // Allow personality(0xffffffff) queries, refuse any personality change.
        is(libc::SYS_personality as u32, 0, 4),
        load(16),
        is(0xffff_ffff, 1, 0),
        refuse(libc::EPERM),
        end(libc::SECCOMP_RET_ALLOW),
    ];
    rules.extend(ways_out());
    for call in REFUSED {
        rules.extend([is(*call as u32, 0, 1), refuse(libc::EPERM)]);
    }
    filter(rules)
}

/// The part of [`close_calls`] that systemd has no property for, so `recagent-start` adds it to
/// its walls. It needs `no_new_privs`.
pub fn close_ways_out() -> io::Result<()> {
    filter(ways_out().to_vec())
}

/// No pair of sockets that sends to any address, and no broadcast.
fn ways_out() -> [libc::sock_filter; 14] {
    [
        is(libc::SYS_socketpair as u32, 0, 6),
        load(24),
        step(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xf, 0, 0),
        is(libc::SOCK_STREAM as u32, 2, 0),
        is(libc::SOCK_SEQPACKET as u32, 1, 0),
        refuse(libc::EPERM),
        end(libc::SECCOMP_RET_ALLOW),
        is(libc::SYS_setsockopt as u32, 0, 6),
        load(24),
        is(libc::SOL_SOCKET as u32, 0, 2),
        load(32),
        is(libc::SO_BROADCAST as u32, 1, 0),
        end(libc::SECCOMP_RET_ALLOW),
        refuse(libc::EPERM),
    ]
}

// Where the parts of `seccomp_data` are: the number at 0, the architecture at 4, the arguments
// from 16 on, 8 bytes each.

fn load(at: u32) -> libc::sock_filter {
    step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0, 0)
}

fn is(value: u32, yes: u8, no: u8) -> libc::sock_filter {
    step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, value, yes, no)
}

fn end(action: u32) -> libc::sock_filter {
    step(libc::BPF_RET | libc::BPF_K, action, 0, 0)
}

fn refuse(error: libc::c_int) -> libc::sock_filter {
    end(libc::SECCOMP_RET_ERRNO | error as u32)
}

/// Sets a filter of `rules`, each of which finds the number of the call loaded and leaves it so.
/// What none of them ends is allowed.
fn filter(rules: Vec<libc::sock_filter>) -> io::Result<()> {
    let mut filter = vec![
        load(4),
        is(X86_64, 1, 0),
        refuse(libc::EPERM),
        load(0),
        // The numbers of x32.
        step(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 0x4000_0000, 0, 1),
        refuse(libc::EPERM),
    ];
    filter.extend(rules);
    filter.push(end(libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog { len: filter.len() as libc::c_ushort, filter: filter.as_mut_ptr() };
    // SAFETY: `program` names the filter and its length, and both outlive the call.
    checked(unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &raw const program, 0, 0) }).map(|_| ())
}

fn step(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code: code as u16, jt, jf, k }
}

/// Landlock: no signal to a process outside, no attaching to it, and no abstract socket of it.
fn scope() -> io::Result<()> {
    /// `struct landlock_ruleset_attr` of <linux/landlock.h>.
    #[repr(C)]
    struct Rules {
        files: u64,
        network: u64,
        scoped: u64,
    }
    const VERSION: u32 = 1;
    /// Abstract sockets and signals.
    const SCOPED: u64 = 1 | 2;
    let old = "the computer's Linux is older than 6.12 or has no Landlock, which `look` needs in a container";
    // SAFETY: the first call reads no memory with a null and this flag, the second reads `rules`
    // with its own size and returns a new descriptor, and the third takes that one.
    unsafe {
        let version = libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<Rules>(), 0, VERSION);
        if version < 6 {
            return Err(io::Error::other(old));
        }
        let rules = Rules { files: 0, network: 0, scoped: SCOPED };
        let set = answer(libc::syscall(libc::SYS_landlock_create_ruleset, &raw const rules, size_of::<Rules>(), 0))?;
        let set = OwnedFd::from_raw_fd(set);
        answer(libc::syscall(libc::SYS_landlock_restrict_self, set.as_raw_fd(), 0)).map(|_| ())
    }
}

// ---------------------------------------------------------------- this computer's own network

/// Has the kernel drop what the processes of `group` send or get over `lo`, by which this
/// computer reaches all its own addresses.
pub fn close_loopback(group: &Path) -> io::Result<()> {
    /// The parts of `union bpf_attr` that the two calls read.
    #[repr(C)]
    #[derive(Default)]
    struct Load {
        kind: u32,
        steps: u32,
        program: u64,
        license: u64,
        log: [u32; 6],
        name: [u8; 16],
        interface: u32,
        attach: u32,
    }
    #[repr(C)]
    struct Attach {
        group: u32,
        program: u32,
        kind: u32,
        flags: u32,
    }
    const LOAD: libc::c_int = 5;
    const ATTACH: libc::c_int = 8;
    /// BPF_PROG_TYPE_CGROUP_SKB.
    const PACKET: u32 = 8;
    /// Other programs may be on the group too.
    const MULTI: u32 = 2;
    // One instruction: the code, the two registers, a distance, a number.
    let step = |code: u8, registers: u8, distance: i16, number: i32| -> u64 {
        u64::from(code) | u64::from(registers) << 8 | u64::from(distance as u16) << 16 | u64::from(number as u32) << 32
    };
    // Drop loopback (`ifindex == 1`), IPv4 multicast (`224.0.0.0/4`), and IPv6 multicast (`ff00::/8`).
    let steps = [
        //  0: r6 = r1 (__sk_buff *)
        step(0xbf, 0x16, 0, 0),
        //  1: r2 = packet->ifindex, 40 bytes into `struct __sk_buff`. `lo` is always 1.
        step(0x61, 0x62, 40, 0),
        //  2: if r2 == 1 goto drop (30)
        step(0x15, 0x02, 27, 1),
        //  3: *(u32*)(r10 - 4) = 0
        step(0x62, 0x0a, -4, 0),
        //  4: r2 = packet->protocol, 16 bytes into `struct __sk_buff` (network byte order)
        step(0x61, 0x62, 16, 0),
        //  5: if r2 == htons(ETH_P_IP) goto ipv4 (8)
        step(0x15, 0x02, 2, 0x0008),
        //  6: if r2 == htons(ETH_P_IPV6) goto ipv6 (19)
        step(0x15, 0x02, 12, 0xdd86),
        //  7: goto allow (28)
        step(0x05, 0x00, 20, 0),
        //  8: ipv4: call bpf_skb_load_bytes(skb, 16, fp - 4, 1) (IPv4 dst first octet)
        step(0xbf, 0x61, 0, 0),
        step(0xb7, 0x02, 0, 16),
        step(0xbf, 0xa3, 0, 0),
        step(0x07, 0x03, 0, -4),
        step(0xb7, 0x04, 0, 1),
        step(0x85, 0x00, 0, 26),
        // 14: if r0 != 0 goto allow (28)
        step(0x55, 0x00, 13, 0),
        // 15: r2 = *(u8*)(r10 - 4); if (r2 & 0xf0) == 0xe0 goto drop (30)
        step(0x71, 0xa2, -4, 0),
        step(0x57, 0x02, 0, 0xf0),
        step(0x15, 0x02, 12, 0xe0),
        // 18: goto allow (28)
        step(0x05, 0x00, 9, 0),
        // 19: ipv6: call bpf_skb_load_bytes(skb, 24, fp - 4, 1) (IPv6 dst first octet)
        step(0xbf, 0x61, 0, 0),
        step(0xb7, 0x02, 0, 24),
        step(0xbf, 0xa3, 0, 0),
        step(0x07, 0x03, 0, -4),
        step(0xb7, 0x04, 0, 1),
        step(0x85, 0x00, 0, 26),
        // 25: if r0 != 0 goto allow (28)
        step(0x55, 0x00, 2, 0),
        // 26: r2 = *(u8*)(r10 - 4); if r2 == 0xff goto drop (30)
        step(0x71, 0xa2, -4, 0),
        step(0x15, 0x02, 2, 0xff),
        // 28: allow: return 1
        step(0xb7, 0x00, 0, 1),
        step(0x95, 0x00, 0, 0),
        // 30: drop: return 0
        step(0xb7, 0x00, 0, 0),
        step(0x95, 0x00, 0, 0),
    ];
    let folder = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(group)?;
    // BPF_CGROUP_INET_INGRESS and BPF_CGROUP_INET_EGRESS.
    for direction in [0, 1] {
        let load = Load {
            kind: PACKET,
            steps: steps.len() as u32,
            program: steps.as_ptr() as u64,
            license: c"GPL".as_ptr() as u64,
            attach: direction,
            ..Load::default()
        };
        // SAFETY: both calls read a structure with its own size, and `load` names memory that
        // outlives it. The first returns a new descriptor.
        unsafe {
            let program = answer(libc::syscall(libc::SYS_bpf, LOAD, &raw const load, size_of::<Load>()))?;
            let program = OwnedFd::from_raw_fd(program);
            let attach = Attach { group: folder.as_raw_fd() as u32, program: program.as_raw_fd() as u32, kind: direction, flags: MULTI };
            answer(libc::syscall(libc::SYS_bpf, ATTACH, &raw const attach, size_of::<Attach>()))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- from inside a container

/// Whether this process can do nothing to `other`, one of the same account outside the walls.
pub fn is_kept_from(other: libc::pid_t) -> bool {
    let closed = |name: &str| File::open(format!("/proc/{other}/{name}")).is_err();
    // SAFETY: the call touches no memory.
    let signal = unsafe { libc::kill(other, 0) };
    signal != 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        && closed("environ")
        && closed("mem")
        && fs::read_dir(format!("/proc/{other}/root")).is_err()
        // The folder shows the numbers of its open files, and nothing of what they are.
        && fs::read_link(format!("/proc/{other}/fd/0")).is_err()
}
