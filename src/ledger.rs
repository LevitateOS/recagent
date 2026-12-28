//! What an account's AI left with systemd: units it started and unit files it made, which live
//! on when its mark ends (docs/ai-accounts.md, section 11, hole 7).
//!
//! sudo's PAM session step runs recagent-check when a sudo in a mark opens and when it closes.
//! At the open this notes which units run and which unit files there are; what is new at the
//! close is the AI's. A sudo that was killed never closes: the next one, the end of the mark or
//! the stop closes it then. Nothing here comes from the caller but which mark it is in, by the
//! kernel.
//!
//! Without systemd these are the services of OpenRC (`crate::openrc`), and on AcornOS the cron
//! jobs, which the stop only names.
//!
//! It goes by time, so it also counts what somebody else started while a sudo of the AI was
//! open, and it misses what a unit of the AI's starts later by itself. Root in a mark can change
//! the ledger. It is for stopping an AI that hides nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use crate::mark::{account, ai_owner};
use crate::openrc;
use crate::system::has_systemd;
use crate::systemd::{is_running, property, show, systemctl};

/// What there was at the open of each sudo, `<uid>-<pid>-<start time>`.
const OPEN: &str = "/run/recagent/sudo";
/// The units that were started, by uid. They end with this boot, and so does this.
const STARTED: &str = "/run/recagent/ledger";
/// The units with a new file or a new link, by uid.
const FILED: &str = "/var/lib/recagent/ledger";
/// Where root puts unit files and `enable` puts links.
const PLACES: [&str; 3] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system"];
/// The kinds of unit that run something or start one that does.
const KINDS: [&str; 5] = ["service", "timer", "socket", "path", "scope"];
/// How long systemd may take to list the units, and the units to stop. Then they are killed.
const PATIENCE: Duration = Duration::from_secs(10);
/// The launcher's, the stop switch's and the watcher's own units. An AI that makes a rule starts
/// the last one through its sudo.
const OURS: [&str; 3] = ["recagent@.service", "recagent-stop@.service", "recagent-watch.service"];
/// The transient units of the watcher, which are bound to it (`crate::watch`).
const WATCHERS: [&str; 2] = ["recagent-events-", "recagent-tell-"];

#[derive(serde::Serialize, serde::Deserialize)]
struct System {
    running: BTreeSet<String>,
    /// Paths of unit files and links.
    files: BTreeSet<String>,
    /// The cron jobs of AcornOS, by path, with a fingerprint of each.
    jobs: BTreeMap<String, String>,
}

fn look() -> io::Result<System> {
    if !has_systemd() {
        return Ok(System { running: openrc::running(), files: openrc::files(), jobs: openrc::jobs() });
    }
    let text = list_units(&[])?;
    // The name, whether it is loaded, and its state.
    let running = text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let name = words.next().filter(|name| is_unit(name))?;
        (words.nth(1)? != "failed").then(|| name.to_owned())
    });
    Ok(System { running: running.collect(), files: files(), jobs: BTreeMap::new() })
}

/// A line for each unit of [`KINDS`] that `systemctl list-units` shows with `options`.
fn list_units(options: &[&str]) -> io::Result<String> {
    let kinds = format!("--type={}", KINDS.join(","));
    let args = [&["list-units", "--plain", "--no-legend", "--no-pager", "--full", &kinds], options].concat();
    let (good, text) = systemctl(&args, PATIENCE)?;
    if good { Ok(text) } else { Err(io::Error::other("systemctl list-units failed")) }
}

fn files() -> BTreeSet<String> {
    if !has_systemd() {
        return openrc::files();
    }
    let mut found = BTreeSet::new();
    let entries = |folder: &str| fs::read_dir(folder).into_iter().flatten().flatten();
    for place in PLACES {
        for entry in entries(place) {
            let Ok(name) = entry.file_name().into_string() else { continue };
            let path = format!("{place}/{name}");
            if name.ends_with(".wants") || name.ends_with(".requires") {
                let links = entries(&path).filter_map(|link| link.file_name().into_string().ok());
                found.extend(links.filter(|link| is_unit(link)).map(|link| format!("{path}/{link}")));
            } else if is_unit(&name) {
                found.insert(path);
            }
        }
    }
    found
}

/// Whether `name` can be a unit's of one of [`KINDS`]. Root passes these names on, so nothing
/// that systemctl reads as an option or a pattern is one.
fn is_unit(name: &str) -> bool {
    if !has_systemd() {
        return openrc::is_name(name);
    }
    !name.starts_with('-')
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
        && name.rsplit_once('.').is_some_and(|(stem, kind)| !stem.is_empty() && KINDS.contains(&kind))
}

fn unit_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The unit this process runs in, by the kernel. It is never the AI's, though it is new to a
/// sudo that is still open, and stopping it would end this program halfway.
fn own_unit() -> Option<String> {
    let cgroups = fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = cgroups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let group = unit_of(path);
    Some(group.strip_prefix("openrc.").unwrap_or(group).to_owned())
}

// ---------------------------------------------------------------- the sudos of a mark

/// A sudo in a mark of `uid` opens its session: the parent of this process.
pub fn opened(uid: u32) -> io::Result<()> {
    let sudo = parent(uid)?;
    let now = look()?;
    settle(uid, &now, |_| false)?;
    // Written whole before it has its name.
    let draft = format!("{OPEN}/.{sudo}");
    private(OpenOptions::new().write(true).truncate(true), &draft)?.write_all(&serde_json::to_vec(&now)?)?;
    fs::rename(draft, format!("{OPEN}/{sudo}"))
}

/// It closes.
pub fn closed(uid: u32) -> io::Result<()> {
    let sudo = parent(uid)?;
    settle(uid, &look()?, |open| open == sudo)
}

/// A mark of `uid` ended, and the sudos that were killed with it.
pub fn ended(uid: u32) -> io::Result<()> {
    if open_sudos(uid)?.iter().any(|sudo| is_gone(sudo)) {
        settle(uid, &look()?, |_| false)?;
    }
    Ok(())
}

fn parent(uid: u32) -> io::Result<String> {
    // SAFETY: getppid has no preconditions and cannot fail.
    let pid = unsafe { libc::getppid() };
    let started = started(pid).ok_or(io::ErrorKind::NotFound)?;
    Ok(format!("{uid}-{pid}-{started}"))
}

/// When the process started, by the kernel's clock. Nothing when it is gone or only waits for
/// its parent to notice.
fn started(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name before the last bracket can hold anything. Then the state, and 18 more.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?;
    if matches!(state, "Z" | "X") {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

fn open_sudos(uid: u32) -> io::Result<Vec<String>> {
    let names = fs::read_dir(OPEN)?.flatten().filter_map(|entry| entry.file_name().into_string().ok());
    Ok(names.filter(|name| name.starts_with(&format!("{uid}-"))).collect())
}

fn is_gone(sudo: &str) -> bool {
    let mut numbers = sudo.split('-').skip(1);
    let (pid, since) = (numbers.next().and_then(|pid| pid.parse().ok()), numbers.next().and_then(|since| since.parse().ok()));
    pid.is_none_or(|pid| started(pid) != since)
}

/// Closes the sudos of `uid` that are gone and those that `ends` names: what is there now and
/// was not at their open is the AI's.
fn settle(uid: u32, now: &System, ends: impl Fn(&str) -> bool) -> io::Result<()> {
    forget_former(uid)?;
    let mut units = BTreeSet::new();
    let mut filed = BTreeSet::new();
    let mut jobs = BTreeMap::new();
    let known = read(FILED, uid)?;
    let sudos: Vec<String> = open_sudos(uid)?.into_iter().filter(|sudo| ends(sudo) || is_gone(sudo)).collect();
    for sudo in &sudos {
        // Another one may have closed it just now.
        let Ok(text) = fs::read(format!("{OPEN}/{sudo}")) else { continue };
        let Ok(then) = serde_json::from_slice::<System>(&text) else { continue };
        units.extend(now.running.difference(&then.running).filter(|unit| ai_owner(unit).is_none()).cloned());
        // Turning on what ran before, and is not the AI's, does not make it the AI's. What the
        // AI started in an earlier sudo ran before this one too, so it does then.
        let started = read(STARTED, uid)?;
        let new = now.files.difference(&then.files).map(|path| unit_of(path));
        filed.extend(new.filter(|&unit| !then.running.contains(unit) || started.contains(unit) || known.contains(unit)).map(str::to_owned));
        for (path, print) in &now.jobs {
            let before = then.jobs.get(path);
            if before != Some(print) {
                jobs.entry(path.clone()).or_insert_with(|| before.cloned().unwrap_or_else(|| "-".to_owned()));
            }
        }
    }
    // A timer's service runs later, when nobody looks.
    let starters: Vec<String> = units.iter().filter(|unit| has_systemd() && !unit.ends_with(".service") && !unit.ends_with(".scope")).cloned().collect();
    for unit in show("Triggers", &starters).unwrap_or_default() {
        units.extend(property(&unit, "Triggers").split_whitespace().filter(|unit| is_unit(unit)).map(str::to_owned));
    }
    if let Some(own) = own_unit() {
        units.remove(&own);
        filed.remove(&own);
    }
    add(STARTED, uid, &units)?;
    add(FILED, uid, &filed)?;
    add_jobs(uid, jobs)?;
    for sudo in sudos {
        let _ = fs::remove_file(format!("{OPEN}/{sudo}"));
    }
    Ok(())
}

// ---------------------------------------------------------------- the ledger

fn private(how: &mut OpenOptions, path: &str) -> io::Result<File> {
    how.create(true).mode(0o600).open(path)
}

/// The units in a ledger, one on a line.
fn read(ledger: &str, uid: u32) -> io::Result<BTreeSet<String>> {
    match fs::read_to_string(format!("{ledger}/{uid}")) {
        Ok(text) => Ok(text.lines().filter(|line| is_unit(line)).map(str::to_owned).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(error),
    }
}

// Whose the ledgers are is in `<uid>.account` beside the lasting one: a number is given out
// again once its account is gone.

fn name_of(uid: u32) -> Option<Vec<u8>> {
    account(uid).map(|account| account.name.into_bytes())
}

/// Discards the ledgers that another account left, which had the number before.
fn forget_former(uid: u32) -> io::Result<()> {
    let signed = format!("{FILED}/{uid}.account");
    let former = match fs::read(&signed) {
        Ok(name) => name,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if former.is_empty() || name_of(uid).is_none_or(|name| name == former) {
        return Ok(());
    }
    for path in [format!("{STARTED}/{uid}"), format!("{FILED}/{uid}"), format!("{FILED}/{uid}.cron"), signed] {
        match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Writes down whose the ledgers of `uid` are. When that fails, on a full disk perhaps, the
/// ledger is written all the same: one without a name counts as the account's own.
fn sign(uid: u32) {
    if let Some(name) = name_of(uid) {
        let file = private(OpenOptions::new().write(true).truncate(true), &format!("{FILED}/{uid}.account"));
        let _ = file.and_then(|mut file| file.write_all(&name));
    }
}

/// Adds what the ledger does not have. A sudo waits for this, so it does not wait for the disk:
/// a crash that loses the line most likely loses the unit file too.
fn add(ledger: &str, uid: u32, units: &BTreeSet<String>) -> io::Result<()> {
    let known = read(ledger, uid)?;
    let lines: String = units.difference(&known).map(|unit| format!("{unit}\n")).collect();
    if lines.is_empty() {
        return Ok(());
    }
    sign(uid);
    private(OpenOptions::new().append(true), &format!("{ledger}/{uid}"))?.write_all(lines.as_bytes())
}

/// The cron jobs that were made or changed: each path with the fingerprint from before the first
/// time, `-` when it was not there.
fn read_jobs(uid: u32) -> io::Result<BTreeMap<String, String>> {
    match fs::read_to_string(format!("{FILED}/{uid}.cron")) {
        Ok(text) => Ok(text.lines().filter_map(|line| line.split_once(' ')).map(|(print, path)| (path.to_owned(), print.to_owned())).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error),
    }
}

fn add_jobs(uid: u32, jobs: BTreeMap<String, String>) -> io::Result<()> {
    let known = read_jobs(uid)?;
    let new = jobs.iter().filter(|(path, _)| !known.contains_key(*path));
    let lines: String = new.map(|(path, print)| format!("{print} {path}\n")).collect();
    if lines.is_empty() {
        return Ok(());
    }
    sign(uid);
    private(OpenOptions::new().append(true), &format!("{FILED}/{uid}.cron"))?.write_all(lines.as_bytes())
}

/// Makes `units` the whole ledger.
fn replace(ledger: &str, name: &str, units: &BTreeSet<&String>) -> io::Result<()> {
    let draft = format!("{ledger}/.{name}");
    let mut file = private(OpenOptions::new().write(true).truncate(true), &draft)?;
    for unit in units {
        writeln!(file, "{unit}")?;
    }
    file.sync_all()?;
    fs::rename(draft, format!("{ledger}/{name}"))?;
    File::open(ledger)?.sync_all()
}

// ---------------------------------------------------------------- the stop

#[derive(Default)]
pub struct Stopped {
    pub units: Vec<String>,
    /// They run on.
    pub left: Vec<String>,
    /// They start again with the computer.
    pub again: Vec<String>,
    /// Cron jobs that were made or changed and are still so. They go on.
    pub jobs: Vec<String>,
    /// What could not be done.
    pub errors: Vec<String>,
}

/// Stops what the ledger of `uid` has. Every step goes on when one before it fails.
pub fn stop(uid: u32) -> Stopped {
    let mut stopped = Stopped::default();
    // Also when nothing can be looked up, and so nothing is settled.
    if let Err(error) = forget_former(uid) {
        stopped.errors.push(format!("the ledger of an account that had this number before could not be removed ({error})"));
    }
    let now = look();
    let settled = match &now {
        // Every mark is ended, so no sudo of one is open.
        Ok(now) => settle(uid, now, |_| true),
        Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
    };
    if let Err(error) = settled {
        stopped.errors.push(format!("what the AI started last could not be looked up ({error})"));
    }
    let mut ledger = |place: &str| {
        read(place, uid).unwrap_or_else(|error| {
            stopped.errors.push(format!("the ledger {place}/{uid} could not be read ({error})"));
            BTreeSet::new()
        })
    };
    let (started, filed) = (ledger(STARTED), ledger(FILED));
    let over = over(&started, &filed);
    // A template stands for the units made from it.
    let names: Vec<String> = started.union(&filed).filter(|unit| !over.contains(*unit)).map(|unit| unit.replace("@.", "@*.")).collect();
    if has_systemd() {
        stop_units(&names, &filed, &mut stopped);
    } else {
        (stopped.units, stopped.left) = openrc::stop(&names, &filed, PATIENCE);
    }

    let files = files();
    let enabled = files.iter().filter(|path| {
        !path.starts_with("/run/")
            && (path.starts_with(openrc::RUNLEVELS) || path.trim_start_matches('/').split('/').any(|part| part.ends_with(".wants") || part.ends_with(".requires")))
    });
    let again: BTreeSet<&str> = enabled.map(|path| unit_of(path)).filter(|unit| filed.contains(*unit)).collect();
    stopped.again = again.into_iter().map(str::to_owned).collect();

    // An enabled unit is back after a restart, so what has a file stays on the ledger.
    let there: BTreeSet<&str> = files.iter().map(|path| unit_of(path)).collect();
    let kept = filed.iter().filter(|unit| there.contains(unit.as_str())).collect();
    let left = started.iter().filter(|unit| stopped.left.contains(unit)).collect();
    // A job that is gone, or says again what it said before, is nothing of the AI's any more.
    let mut jobs = read_jobs(uid).unwrap_or_else(|error| {
        stopped.errors.push(format!("the ledger {FILED}/{uid}.cron could not be read ({error})"));
        BTreeMap::new()
    });
    let there = openrc::jobs();
    jobs.retain(|path, before| there.get(path).is_some_and(|now| now != before));
    stopped.jobs = jobs.keys().cloned().collect();
    let lines: Vec<String> = jobs.iter().map(|(path, before)| format!("{before} {path}")).collect();
    if stopped.errors.is_empty() {
        let user = uid.to_string();
        let cron = format!("{uid}.cron");
        for (place, name, units) in [(FILED, &user, kept), (STARTED, &user, left), (FILED, &cron, lines.iter().collect())] {
            if let Err(error) = replace(place, name, &units) {
                stopped.errors.push(format!("the ledger {place}/{name} could not be written ({error})"));
            }
        }
    }
    stopped
}

/// Those of `started` that ended and cannot come back: scopes and the `run-` units of systemd-run
/// that systemd no longer has. They have no file, so they are no second name of another unit
/// either. Each change through recmcp can leave one on the ledger, and systemctl looks each name
/// up by itself: a few hundred take longer than it may, and then nothing would be stopped.
fn over(started: &BTreeSet<String>, filed: &BTreeSet<String>) -> BTreeSet<String> {
    let once = |unit: &&String| (unit.starts_with("run-") || unit.ends_with(".scope")) && !filed.contains(*unit);
    let mut over: BTreeSet<String> = started.iter().filter(once).cloned().collect();
    if !has_systemd() || over.is_empty() {
        return BTreeSet::new();
    }
    // Also those that wait, as the service of a timer does. When this fails, all are asked about.
    let Ok(there) = list_units(&["--all"]) else { return BTreeSet::new() };
    for unit in there.lines().filter_map(|line| line.split_whitespace().next()) {
        over.remove(unit);
    }
    over
}

fn stop_units(names: &[String], filed: &BTreeSet<String>, stopped: &mut Stopped) {
    let running = |errors: &mut Vec<String>| match show("Id,LoadState,ActiveState,UnitFileState,FragmentPath,Slice,BindsTo", names) {
        Ok(units) => units,
        Err(error) => {
            errors.push(format!("systemd did not say what runs ({error})"));
            Vec::new()
        }
    };
    let own = own_unit();
    let units: Vec<_> = running(&mut stopped.errors)
        .into_iter()
        .filter(|unit| property(unit, "LoadState") != "not-found" && own.as_deref() != Some(property(unit, "Id")) && !is_the_systems(unit, filed))
        .collect();
    let ids: Vec<&str> = units.iter().map(|unit| property(unit, "Id")).filter(|id| is_unit(id)).collect();
    let ran: Vec<&str> = units.iter().filter(|unit| is_running(unit)).map(|unit| property(unit, "Id")).collect();
    if !ids.is_empty() {
        // All of them, so that a timer that goes off now starts nothing that stays.
        let _ = systemctl(&[&["stop", "--"], &ids[..]].concat(), PATIENCE);
        let still = |errors: &mut Vec<String>| -> Vec<String> {
            let units = running(errors);
            units.iter().filter(|unit| is_running(unit)).map(|unit| property(unit, "Id").to_owned()).filter(|id| ids.contains(&id.as_str())).collect()
        };
        let slow = still(&mut stopped.errors);
        if !slow.is_empty() {
            let slow: Vec<&str> = slow.iter().map(String::as_str).collect();
            let _ = systemctl(&[&["kill", "--signal=KILL", "--"], &slow[..]].concat(), PATIENCE);
            let _ = systemctl(&[&["stop", "--"], &slow[..]].concat(), PATIENCE);
            stopped.left = still(&mut stopped.errors);
        }
        stopped.units = ran.iter().filter(|id| !stopped.left.iter().any(|left| left == *id)).map(|&id| id.to_owned()).collect();
    }
}

/// Whether the unit is no AI's though it came while one had a sudo open: a login session and
/// the person's service manager, another AI, another launcher or stop switch, the watcher
/// and what is bound to it, or a unit of the release that starts by itself (something asks for
/// it, or it is turned on) and that the AI did not turn on.
fn is_the_systems(unit: &HashMap<String, String>, filed: &BTreeSet<String>) -> bool {
    let id = property(unit, "Id");
    // Instances of our templates serve other marks and other accounts. The file they are made
    // from says which they are, wherever it is installed, unless the AI made that file itself.
    let template = unit_of(property(unit, "FragmentPath"));
    property(unit, "Slice").starts_with("user-")
        || ai_owner(id).is_some()
        || (OURS.contains(&template) && !filed.contains(template))
        || (WATCHERS.iter().any(|name| id.starts_with(name)) && property(unit, "BindsTo") == "recagent-watch.service")
        || (matches!(property(unit, "UnitFileState"), "static" | "enabled")
            && Path::new(property(unit, "FragmentPath")).starts_with("/usr/lib/systemd")
            && !filed.contains(id))
}
