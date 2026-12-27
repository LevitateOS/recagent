//! `recagent list`: the AIs that run now, as the system has them, with what the record says of
//! their start.

use std::ffi::CStr;
use std::io;
use std::time::UNIX_EPOCH;

use crate::launch::May;
use crate::mark::{account_name, ai_owner, control_group, unit_owner, LOOK_SLICE};
use crate::system::has_systemd;
use crate::systemd::{is_running, property, show};
use crate::wire::HANDOVER;
use crate::{power, record};

#[derive(serde::Serialize)]
struct Mark {
    unit: String,
    uid: u32,
    account: String,
    /// Null when the record cannot be read, which is for administrators, or does not have it.
    program: Option<String>,
    /// Seconds since 1970.
    since: Option<u64>,
    /// The rule that started it. Null when a person did, or as for `program`.
    rule: Option<String>,
    /// `fix`: it is in a mark and has root through sudo. `look`: neither.
    may: May,
}

#[derive(serde::Serialize)]
struct Answer {
    /// Whether the AI of the one who asks may work. Null when that cannot be read.
    on: Option<bool>,
    marks: Vec<Mark>,
}

/// The text for the person, of their own marks or everybody's.
pub fn list(uid: u32, everybody: bool, json: bool) -> io::Result<String> {
    let marks = running((!everybody).then_some(uid))?;
    if json {
        let answer = Answer { on: power::is_on(uid).ok(), marks };
        return Ok(serde_json::to_string(&answer)? + "\n");
    }
    let mut text = String::new();
    if let Some(why) = power::refusal(uid, false) {
        text += &format!("{why}\n");
    }
    if marks.is_empty() {
        text += if everybody { "Nobody's AI is running.\n" } else { "No AI of yours is running.\n" };
        return Ok(text);
    }
    let mut rows = vec![["SINCE", "ACCOUNT", "PROGRAM", "UNIT"].map(str::to_owned)];
    rows.extend(marks.into_iter().map(|mark| {
        let mut program = mark.program.map_or_else(|| "not known".to_owned(), |program| plain(&program));
        if let Some(rule) = mark.rule {
            program += &format!(" (rule {}, may {})", plain(&rule), if mark.may == May::Fix { "fix" } else { "look" });
        }
        [mark.since.map_or_else(|| "-".to_owned(), local), mark.account, program, mark.unit]
    }));
    let width = |column: usize| rows.iter().map(|row| row[column].chars().count()).max().unwrap_or(0);
    let widths = [width(0), width(1), width(2)];
    for [since, account, program, unit] in &rows {
        text += &format!("{since:0$}  {account:1$}  {program:2$}  {unit}\n", widths[0], widths[1], widths[2]);
    }
    Ok(text)
}

/// Whether the program at `path` runs in a mark of `uid`, by root's record and the system.
pub fn runs(uid: u32, path: &str) -> io::Result<bool> {
    let boot = record::boot()?;
    let starts = record::starts()?;
    let units = if has_systemd() { units_of_systemd(Some(uid))? } else { groups(Some(uid)) };
    Ok(units.iter().any(|(name, _)| {
        unit_owner(name).is_some() && starts.iter().any(|start| start.unit == *name && start.boot == boot && start.path.as_deref() == Some(path))
    }))
}

fn running(uid: Option<u32>) -> io::Result<Vec<Mark>> {
    // Without the record there is still what the system says.
    let boot = record::boot()?;
    let starts = record::starts().unwrap_or_default();
    let units = if has_systemd() { units_of_systemd(uid)? } else { groups(uid) };
    let mut marks: Vec<Mark> = units
        .into_iter()
        .filter_map(|(name, entered)| {
            let uid = ai_owner(&name)?;
            let start = starts.iter().rfind(|start| start.unit == name && start.boot == boot);
            Some(Mark {
                uid,
                account: account_name(uid),
                program: start.map(|start| start.program.clone()),
                since: entered.or(start.map(|start| start.time)),
                rule: start.and_then(|start| start.rule.clone()),
                may: if unit_owner(&name).is_some() { May::Fix } else { May::Look },
                unit: name,
            })
        })
        .collect();
    marks.sort_by_key(|mark| mark.since);
    Ok(marks)
}

/// The units that run, each with the time it started.
fn units_of_systemd(uid: Option<u32>) -> io::Result<Vec<(String, Option<u64>)>> {
    let whose = uid.map_or_else(|| "*".to_owned(), |uid| format!("{uid}-*"));
    let patterns = ["agent", "look"].map(|kind| format!("{kind}-{whose}.service"));
    let units = show("Id,Slice,ActiveState,ActiveEnterTimestamp", &patterns)?;
    Ok(units
        .iter()
        .filter(|unit| matches!(property(unit, "Slice"), "agent.slice" | LOOK_SLICE) && is_running(unit))
        .map(|unit| {
            let entered = property(unit, "ActiveEnterTimestamp").strip_prefix('@').and_then(|time| time.parse().ok());
            (property(unit, "Id").to_owned(), entered)
        })
        .collect())
}

/// Without systemd: the control groups that have a process.
fn groups(uid: Option<u32>) -> Vec<(String, Option<u64>)> {
    let folders = ["agent.slice", LOOK_SLICE].map(|slice| std::fs::read_dir(format!("/sys/fs/cgroup/{slice}")));
    let names = folders.into_iter().flatten().flatten().flatten().filter_map(|folder| folder.file_name().into_string().ok());
    let runs = |name: &str| {
        let events = std::fs::read_to_string(control_group(name).join("cgroup.events")).unwrap_or_default();
        events.lines().any(|line| line == "populated 1")
    };
    let own = |name: &str| ai_owner(name).is_some_and(|owner| uid.is_none_or(|uid| uid == owner));
    // The launcher makes this file at the start and it is written at the end. Everybody can see
    // its time, and the record is not for all.
    let made = |name: &str| {
        let made = std::fs::metadata(format!("{HANDOVER}/{name}.end")).and_then(|file| file.modified()).ok()?;
        Some(made.duration_since(UNIX_EPOCH).ok()?.as_secs())
    };
    let running = names.filter(|name| own(name) && runs(name));
    running
        .map(|name| {
            let since = made(&name);
            (name, since)
        })
        .collect()
}

/// The name of `program`, a name or a path.
pub fn file_name(program: &str) -> &str {
    program.rsplit('/').next().filter(|name| !name.is_empty()).unwrap_or(program)
}

/// A program's name as text for a terminal: whoever started it chose the name.
pub fn plain(name: &str) -> String {
    let mut text: String = name.chars().take(60).map(|letter| if letter.is_control() { '?' } else { letter }).collect();
    if name.chars().nth(60).is_some() {
        text += "...";
    }
    text
}

/// A time as the person's clock has it.
pub fn local(time: u64) -> String {
    let mut text = [0; 32];
    let format: &CStr = c"%Y-%m-%d %H:%M";
    // SAFETY: all-zero is a valid tm, which localtime_r fills in unless it returns null;
    // strftime writes at most the given number of bytes, and the C string ends in them.
    unsafe {
        let mut parts: libc::tm = std::mem::zeroed();
        // libc warns about the name of its type for musl.
        let time = time as _;
        if libc::localtime_r(&time, &mut parts).is_null() || libc::strftime(text.as_mut_ptr(), text.len(), format.as_ptr(), &parts) == 0 {
            return "-".to_owned();
        }
        CStr::from_ptr(text.as_ptr()).to_string_lossy().into_owned()
    }
}
