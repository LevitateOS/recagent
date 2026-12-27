//! `recagent stop`, the part of it that is root: ends everything an account's AI runs, and
//! keeps it off until `sudo recagent resume`. Taking power away is safe, so it asks nothing of
//! the one who connects, who may sit in a sandbox or in a mark, and every step goes on when one
//! before it fails.
//!
//! No mark that is being started gets by: its first program looks whether the AI is off when
//! its unit is there. Either it reads that it is, or it looked before this wrote it, and then
//! its unit is among those this ends.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::list::plain;
use crate::mark::{ai_owner, control_group, mark_owner, next_step, LOOK_SLICE};
use crate::system::has_systemd;
use crate::systemd::systemctl;
use crate::{ledger, openrc, power, record, wire};

/// How long a client may take to say its line and to take the answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// Killed units need no time but systemd's own.
const ENDING: Duration = Duration::from_secs(15);
/// A unit's ExecStopPost= still runs in its control group for some milliseconds after all of it
/// was killed, and `systemctl stop` has been back before that was over.
const SETTLING: Duration = Duration::from_secs(5);
/// Where sudo-rs remembers who gave a password.
const SUDO_RECORDS: &str = "/run/sudo-rs/ts";
/// What `recmcp allow` gave: a file for each account.
const GRANTS: &str = "/var/lib/recmcp/grants";

/// Answers one connection to [`wire::STOP_SOCKET`].
pub fn serve(client: &UnixStream) {
    let answer = whose(client).map(|(uid, other)| stop(uid, other));
    let (kind, text) = match answer {
        Ok((true, text)) => (wire::STOPPED, text),
        Ok((false, text)) => (wire::REFUSED, text),
        Err(error) => (wire::REFUSED, format!("Nothing was stopped: the request could not be read ({error}).")),
    };
    eprintln!("{text}");
    // A client that is gone, ended with its mark perhaps, needs no answer.
    let _ = client.set_write_timeout(Some(PATIENCE));
    let _ = wire::send(client, &wire::frame(kind, text.as_bytes()), &[]);
}

/// The account whose AI stops, and whether root asks it for somebody else.
fn whose(client: &UnixStream) -> io::Result<(u32, bool)> {
    client.set_nonblocking(false)?;
    let peer = wire::peer(client)?;
    if peer.uid != 0 {
        return Ok((peer.uid, false));
    }
    client.set_read_timeout(Some(PATIENCE))?;
    let mut line = String::new();
    BufReader::new(client.take(16)).read_line(&mut line)?;
    // Root says `own` when it is its caller's: an administrator who used sudo.
    let (uid, own) = match line.trim_end().strip_suffix(" own") {
        Some(uid) => (uid, true),
        None => (line.trim_end(), false),
    };
    Ok((uid.parse().map_err(io::Error::other)?, !own))
}

/// Whether all of it is stopped, and what to tell the person.
fn stop(uid: u32, other: bool) -> (bool, String) {
    let mut wrong = Vec::new();
    if let Err(error) = power::turn_off(uid) {
        wrong.push(format!("that it is off could not be written to /var/lib/recagent ({error}), so it can be started again"));
    }
    // Looked up while the marks are there: a parent that is gone names nobody.
    let sessions = sessions_of_marks(uid);
    let mut marks = kill_marks(uid, &mut wrong);
    for session in sessions {
        match fs::write(session.join("cgroup.kill"), "1") {
            Err(error) if error.kind() != io::ErrorKind::NotFound => wrong.push(format!("{} did not end ({error})", session.display())),
            _ => marks.extend(session.file_name().map(|name| {
                let name = name.to_string_lossy();
                // elogind's is a bare number.
                if has_systemd() { name.into_owned() } else { format!("login session {name}") }
            })),
        }
    }
    let left = ledger::stop(uid);
    wrong.extend(left.errors);
    match fs::remove_file(format!("{SUDO_RECORDS}/{uid}")) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            wrong.push(format!("sudo still remembers the last password ({error}). To end that: sudo -k"));
        }
        _ => {}
    }

    let whose = power::whose_ai(uid, other);
    let all = wrong.is_empty() && left.left.is_empty() && left.jobs.is_empty();
    let mut text = if all { format!("{whose} is stopped.") } else { format!("{whose} is not stopped completely.") };
    let allowed = recmcp_allows(uid);
    if marks.is_empty() && left.units.is_empty() && left.left.is_empty() && left.jobs.is_empty() {
        text += if allowed { " Nothing started with recagent was running." } else { " Nothing of it was running." };
    }
    let mut say = |what: &str, names: &[String]| {
        if !names.is_empty() {
            text += &format!("\n{what}: {}", names.join(", "));
        }
    };
    say("Ended", &marks);
    say("Stopped, started by it with sudo", &left.units);
    let jobs = left.jobs.iter().map(|job| match job.as_str() {
        openrc::CRONTAB => "root's crontab (to take out what it added: sudo crontab -e)".to_owned(),
        script => format!("{script} (to remove it: sudo rm {script})"),
    });
    say("Still running", &left.left.iter().cloned().chain(jobs).collect::<Vec<_>>());
    say("Not done", &wrong);
    say("These start again with the computer", &left.again);
    if !left.again.is_empty() {
        let off = if has_systemd() {
            format!("sudo systemctl disable {}", left.again.join(" "))
        } else {
            left.again.iter().map(|service| format!("sudo rc-update -a delete {service}")).collect::<Vec<_>>().join(" && ")
        };
        text += &format!("\nTo keep them off: {off}");
    }
    if allowed {
        // A grant of recmcp's is not the stop's to take: it is the person's, and so is ending it.
        let end = next_step("To end that", "sudo recmcp allow none", uid, other);
        text += &format!("\nrecmcp still lets this account's programs change the system. {end}");
    }
    text += &format!("\n{}", power::turn_on_again(uid, other));
    (all, text)
}

/// Whether a grant of recmcp's for `uid` is there and its time is not over.
fn recmcp_allows(uid: u32) -> bool {
    let text = fs::read(format!("{GRANTS}/{uid}.json")).ok();
    let grant: Option<serde_json::Value> = text.and_then(|text| serde_json::from_slice(&text).ok());
    // A null `until` is until it is removed.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    grant.is_some_and(|grant| grant.get("until").is_some_and(|until| until.is_null() || until.as_u64().is_some_and(|until| until > now)))
}

/// Ends the marks of `uid` and its AIs that may only look, and says which there were.
fn kill_marks(uid: u32, wrong: &mut Vec<String>) -> Vec<String> {
    let own = || -> Vec<String> {
        let folders = ["agent.slice", LOOK_SLICE].map(|slice| fs::read_dir(Path::new("/sys/fs/cgroup").join(slice)));
        let units = folders.into_iter().flatten().flatten().flatten().filter_map(|folder| folder.file_name().into_string().ok());
        units.filter(|unit| ai_owner(unit) == Some(uid)).collect()
    };
    let all = ["agent", "look"].map(|kind| format!("{kind}-{uid}-*.service"));
    let units = own();
    let mut killed = true;
    for unit in &units {
        // The kernel ends all of it at once, also what forks at that moment.
        if let Err(error) = fs::write(control_group(unit).join("cgroup.kill"), "1") {
            killed &= error.kind() == io::ErrorKind::NotFound;
        }
    }
    if !killed && has_systemd() {
        let _ = systemctl(&["kill", "--signal=KILL", "--", &all[0], &all[1]], ENDING);
    }
    if has_systemd() {
        let _ = systemctl(&["stop", "--", &all[0], &all[1]], ENDING);
    }

    let end = Instant::now() + SETTLING;
    let alive = loop {
        let alive: Vec<String> = own().into_iter().filter(|unit| units.contains(unit) && !is_empty(unit)).collect();
        if alive.is_empty() || Instant::now() >= end {
            break alive;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if !alive.is_empty() {
        wrong.push(format!("these did not end: {}", alive.join(", ")));
    }
    let starts = record::boot().and_then(|boot| Ok((boot, record::starts()?)));
    units
        .into_iter()
        .map(|unit| match &starts {
            Ok((boot, starts)) => match starts.iter().rfind(|start| start.unit == unit && start.boot == *boot) {
                Some(start) => format!("{} ({unit})", plain(&start.program)),
                None => unit,
            },
            Err(_) => unit,
        })
        .collect()
}

/// The control groups of the login sessions that were opened from inside a mark of `uid`, as
/// `sudo su -` does: su's session step moves it out of the mark.
fn sessions_of_marks(uid: u32) -> BTreeSet<PathBuf> {
    let mut processes: HashMap<i32, (i32, String)> = HashMap::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse().ok()) else { continue };
        let read = |name: &str| fs::read(entry.path().join(name)).map(|text| String::from_utf8_lossy(&text).into_owned());
        let (Ok(stat), Ok(cgroup)) = (read("stat"), read("cgroup")) else { continue };
        // The parent is the second field after the name, which ends with the last bracket.
        let parent = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)?.parse().ok());
        if let Some(parent) = parent {
            processes.insert(pid, (parent, cgroup));
        }
    }
    let from_mark = |mut pid: i32| {
        // As many steps as there are processes, should they change into a circle meanwhile.
        for _ in 0..processes.len() {
            let Some((parent, cgroup)) = processes.get(&pid) else { return false };
            if mark_owner(cgroup) == Some(uid) {
                return true;
            }
            pid = *parent;
        }
        false
    };
    processes
        .iter()
        .filter_map(|(pid, (_, cgroup))| {
            let path = cgroup.lines().find_map(|line| line.strip_prefix("0::/"))?;
            let name = path.rsplit('/').next()?;
            (is_session(path, name) && from_mark(*pid)).then(|| Path::new("/sys/fs/cgroup").join(path))
        })
        .collect()
}

/// Whether the control group at `path`, from the root of the tree, is a login session's: a
/// scope of systemd's, or elogind's, which is at the top and named by the session's number
/// alone.
fn is_session(path: &str, name: &str) -> bool {
    if has_systemd() {
        return name.starts_with("session-") && name.ends_with(".scope");
    }
    let number = name.strip_prefix('c').unwrap_or(name);
    path == name && !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether no process is left in the mark, or the mark itself.
fn is_empty(unit: &str) -> bool {
    match fs::read_to_string(control_group(unit).join("cgroup.events")) {
        Ok(events) => events.lines().any(|line| line == "populated 0"),
        // Removed while it was open.
        Err(error) => error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENODEV),
    }
}
