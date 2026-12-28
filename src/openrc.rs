//! What an account's AI can leave behind without systemd, for `crate::ledger`: services of
//! OpenRC, and the changes that recmcp was making, whose helper has a control group of its own,
//! `/recmcp.PID`. A container has neither. And what BusyBox's crond runs as root on AcornOS,
//! which is no service: the stop names it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::system::{system, System};
use crate::systemd::ask;

const STATE: &str = "/run/openrc";
const SCRIPTS: &str = "/etc/init.d";
pub const RUNLEVELS: &str = "/etc/runlevels";
const GROUPS: &str = "/sys/fs/cgroup";
/// The scripts that root's crontab runs by the clock, in a folder for each period.
const PERIODIC: &str = "/etc/periodic";
pub const CRONTAB: &str = "/etc/crontabs/root";

/// Whether `name` can be a service's. Root passes these names on.
pub fn is_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with(['-', '.']) && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.+@:-".contains(&byte))
}

fn names(folder: &str) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    entries.filter_map(|entry| entry.file_name().into_string().ok()).filter(|name| is_name(name)).collect()
}

fn is_change(name: &str) -> bool {
    name.strip_prefix("recmcp.").is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
}

fn group(name: &str) -> PathBuf {
    PathBuf::from(GROUPS).join(if is_change(name) { name.to_owned() } else { format!("openrc.{name}") })
}

fn lives(group: &std::path::Path) -> bool {
    fs::read_to_string(group.join("cgroup.events")).is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

/// The services that run, and the changes that are being made.
pub fn running() -> BTreeSet<String> {
    let services = ["started", "starting", "inactive"].into_iter().flat_map(|state| names(&format!("{STATE}/{state}")));
    services.chain(names(GROUPS).into_iter().filter(|name| is_change(name) && lives(&group(name)))).collect()
}

/// Every service there is, and every link that starts one with the computer.
pub fn files() -> BTreeSet<String> {
    let scripts = names(SCRIPTS).into_iter().map(|name| format!("{SCRIPTS}/{name}"));
    let links = names(RUNLEVELS).into_iter().flat_map(|level| {
        let level = format!("{RUNLEVELS}/{level}");
        names(&level).into_iter().map(move |name| format!("{level}/{name}"))
    });
    scripts.chain(links).collect()
}

/// The periodic scripts and root's crontab, each with a fingerprint of what it says.
pub fn jobs() -> BTreeMap<String, String> {
    if system() != System::Openrc {
        return BTreeMap::new();
    }
    let scripts = names(PERIODIC).into_iter().flat_map(|period| {
        let period = format!("{PERIODIC}/{period}");
        names(&period).into_iter().map(move |name| format!("{period}/{name}"))
    });
    let files = scripts.chain([CRONTAB.to_owned()]).filter(|path| fs::metadata(path).is_ok_and(|about| about.is_file()));
    let print = |path: String| {
        let digest = Sha256::digest(fs::read(&path).ok()?);
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Some((path, hex))
    };
    files.filter_map(print).collect()
}

/// Stops those of `names` that run, with what is left of them. The first answer is what was
/// stopped, the second what runs on. `filed`: those the AI made or turned on. One that starts by
/// itself and that the AI did not turn on is the system's.
pub fn stop(names: &[String], filed: &BTreeSet<String>, patience: Duration) -> (Vec<String>, Vec<String>) {
    let all = running();
    let files = files();
    let starts_itself = |name: &str| files.iter().any(|path| path.starts_with(RUNLEVELS) && path.rsplit('/').next() == Some(name));
    let own = names.iter().filter(|name| all.contains(*name) && *name != "recagent" && (filed.contains(*name) || !starts_itself(name)));
    let own: Vec<String> = own.cloned().collect();
    for name in &own {
        if !is_change(name) {
            let _ = ask("/sbin/rc-service", &["--quiet", name, "stop"], patience);
        }
        // OpenRC ends the program it knows, and not what that one started.
        let _ = fs::write(group(name).join("cgroup.kill"), "1");
        if !is_change(name) && running().contains(name) {
            let _ = ask("/sbin/rc-service", &["--quiet", name, "zap"], patience);
        }
    }
    // The kernel needs some milliseconds.
    std::thread::sleep(Duration::from_millis(if own.is_empty() { 0 } else { 200 }));
    let still = running();
    own.into_iter().partition(|name| !still.contains(name) && !lives(&group(name)))
}
