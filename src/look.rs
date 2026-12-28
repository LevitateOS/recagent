//! The walls of an AI that may only look (docs/ai-accounts.md, section 14): it runs as the
//! person, reads what they can read, reaches the network, and changes nothing that lasts.
//!
//! What is not named here is closed: the whole file system is read-only, `/run`, `/tmp` and the
//! shared memory are new and empty, it sees no process but its own, and it can make no Unix
//! socket and reach nothing on this computer over the network. So it cannot ask any program
//! outside the walls to do something for it: not the person's systemd or session bus, not
//! systemd, not the launcher, not an SSH agent or a terminal multiplexer, not sshd.
//!
//! systemd passes over a limit that this kernel lacks, so [`check`] tries each inside, before
//! the agent program starts. Without systemd `crate::walls` makes them.

use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::agents::Copy;
use crate::launch::{no, Answer};
use crate::mark::{account, group_id, MARK_GROUP};
use crate::walls::is_kept_from;

/// The one folder on no disk that is the agent program's own.
const PRIVATE: &str = "/run/agent";
/// Where the end of the program is written: a file of root's, which is outside the walls too.
pub const ENDED: &str = "/run/ended";
/// The largest file of an agent program that is copied.
const LARGEST: u64 = 16 << 20;

const WALLS: &[&str] = &[
    // No set-uid program, no right of root's, no namespace to get around the rest.
    "NoNewPrivileges=yes",
    "CapabilityBoundingSet=",
    "RestrictNamespaces=yes",
    "RestrictSUIDSGID=yes",
    // Files. /dev is not part of `strict`, so its shared memory and terminals are named.
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    "TemporaryFileSystem=/run:mode=0755",
    "TemporaryFileSystem=/tmp:mode=1777",
    "TemporaryFileSystem=/var/tmp:mode=1777",
    "TemporaryFileSystem=/dev/shm:mode=1777",
    "InaccessiblePaths=-/dev/pts",
    "PrivateDevices=yes",
    // A disk that is mounted later does not show up writable.
    "MountFlags=private",
    "BindReadOnlyPaths=-/run/log/journal",
    // Other programs of the person.
    "PrivatePIDs=yes",
    "PrivateIPC=yes",
    "KeyringMode=private",
    "ProtectControlGroups=yes",
    // No Unix socket at all, of any path or abstract name. io_uring would make one all the same.
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~@keyring io_uring_setup io_uring_enter io_uring_register",
    "SystemCallErrorNumber=EPERM",
    // This computer's own addresses, the outer ones too, are all reached through `lo`.
    "RestrictNetworkInterfaces=~lo",
    // The kernel hands what goes to a group of listeners to those on this computer too.
    "IPAddressDeny=multicast",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictRealtime=yes",
    "LockPersonality=yes",
];

/// The properties of the unit for the account `uid`.
pub fn walls(uid: u32) -> Answer<Vec<String>> {
    let Some(account) = account(uid) else {
        return no("The account does not exist.");
    };
    let home = account.home.to_string_lossy().into_owned();
    // systemd reads spaces, quotes and colons in a path as its own.
    if !home.starts_with('/') || home.len() < 2 || home.len() > 4096 || !home.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte)) {
        return no(format!("The home folder {home:?} has a name that the walls of `look` cannot be built around."));
    }
    let mut walls: Vec<String> = WALLS.iter().map(|&wall| wall.to_owned()).collect();
    walls.push(format!("TemporaryFileSystem={PRIVATE}:mode=0700,uid={uid},gid={}", account.group));
    // With a key it could go to another computer, and from there back to this one.
    walls.push(format!("InaccessiblePaths=-{home}/.ssh"));
    // The names of the network's servers, when their file is in the hidden /run. systemd's own
    // answers on 127.0.0.53, which is closed, so what it asks itself takes its place.
    if let Ok(names) = fs::canonicalize("/etc/resolv.conf") {
        if names.starts_with("/run") {
            let real = if names.ends_with("stub-resolv.conf") { names.with_file_name("resolv.conf") } else { names.clone() };
            walls.push(format!("BindReadOnlyPaths=-{}:{}", real.display(), names.display()));
        }
    }
    Ok(walls)
}

/// Tries the walls from inside. The answer is the first that does not hold. A container has no
/// namespace of processes and no wall in front of `lo` (`crate::walls`), so there it tries what
/// it can do to `other`, a process outside.
pub fn check(home: &CStr, other: Option<libc::pid_t>) -> Result<(), &'static str> {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let is = |name: &str, value: &str| status.lines().any(|line| line.strip_prefix(name).is_some_and(|rest| rest.trim() == value));
    let mark = group_id(MARK_GROUP).map(|group| group.to_string());
    let groups = status.lines().find_map(|line| line.strip_prefix("Groups:"));
    let fails = |path: &str| fs::symlink_metadata(path).is_err();
    let silent = |own: &str, to: &str| UdpSocket::bind(own).and_then(|socket| socket.send_to(b"?", to)).is_err();
    let mut pair = [-1; 2];
    // SAFETY: `pair` has room for the two descriptors.
    let paired = unsafe {
        let rc = libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr());
        if rc == 0 {
            libc::close(pair[0]);
            libc::close(pair[1]);
        }
        rc == 0
    };
    let broadcasts = UdpSocket::bind("0.0.0.0:0").is_ok_and(|socket| socket.set_broadcast(true).is_ok());
    // SAFETY: none of these calls touches memory but `home`, which is a C string.
    let (first, socket_blocked, home_error, namespace) = unsafe {
        let socket = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let socket_error = if socket >= 0 {
            libc::close(socket);
            None
        } else {
            io::Error::last_os_error().raw_os_error()
        };
        let writable = libc::access(home.as_ptr(), libc::W_OK);
        let home_error = if writable == 0 { None } else { io::Error::last_os_error().raw_os_error() };
        (libc::getpid() == 1, socket < 0 && socket_error == Some(libc::EAFNOSUPPORT), home_error, libc::unshare(libc::CLONE_NEWUSER))
    };
    let walls = [
        (is("NoNewPrivs:", "1") && is("CapBnd:", "0000000000000000") && is("Seccomp:", "2"), "it could get rights"),
        (groups.is_some_and(|groups| !groups.split_whitespace().any(|group| Some(group) == mark.as_deref())), "it has the group of a mark"),
        (namespace != 0, "it could make a namespace"),
        (other.map_or(first, is_kept_from), if other.is_none() { "it could see other processes" } else { "it could reach into other processes" }),
        (socket_blocked, "it could reach other programs through a socket"),
        (other.is_some() || (silent("0.0.0.0:0", "127.0.0.1:9") && silent("[::]:0", "[::1]:9")), "it could reach this computer's own network services"),
        // In a container no cgroup BPF wall stands in front of the groups of listeners.
        (!paired && !broadcasts && (other.is_some() || silent("0.0.0.0:0", "239.255.255.250:9")), "it could send to other programs by a pair of sockets or to the whole network"),
        (home_error == Some(libc::EROFS), "it could write in the home folder"),
        (fails("/run/dbus") && fails("/run/user") && fails("/run/recagent"), "it could see the folders of running services"),
    ];
    walls.iter().find(|(holds, _)| !holds).map_or(Ok(()), |(_, why)| Err(why))
}

/// Makes the private folder of the agent program, and returns the variable that names it.
pub fn private_copy(home: &CStr, copy: &Copy) -> io::Result<CString> {
    let home = Path::new(home.to_str().map_err(io::Error::other)?);
    for (from, name) in copy.files {
        let mut text = Vec::new();
        // Not blocking, should it be a pipe.
        match OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(home.join(from)) {
            Ok(file) if file.metadata()?.is_file() => file.take(LARGEST + 1).read_to_end(&mut text)?,
            Ok(_) => return Err(io::Error::other(format!("~/{from} is no file"))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io::Error::new(error.kind(), format!("~/{from}: {error}"))),
        };
        if text.len() as u64 > LARGEST {
            return Err(io::Error::other(format!("~/{from} is larger than 16 MiB")));
        }
        if *name == copy.sign_in {
            let mut sign_in = serde_json::from_slice(&text).map_err(|_| io::Error::other(format!("~/{from} is not the JSON it should be")))?;
            keep_from_renewing(&mut sign_in);
            text = serde_json::to_vec(&sign_in)?;
        }
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(Path::new(PRIVATE).join(name))?.write_all(&text)?;
    }
    CString::new(format!("{}={PRIVATE}", copy.variable)).map_err(io::Error::other)
}

/// Empties what the program would renew the sign-in with. It works once: used in a copy that is
/// thrown away, it would sign the person out.
fn keep_from_renewing(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, value) in fields {
                if matches!(name.as_str(), "refreshToken" | "refresh_token" | "refresh") {
                    *value = "".into();
                } else {
                    keep_from_renewing(value);
                }
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(keep_from_renewing),
        _ => {}
    }
}
