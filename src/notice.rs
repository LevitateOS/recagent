//! `recagent notice`: at a login, that the person's AI is stopped, when it is, and the AIs that
//! were started for this account since the person last saw it. It is their own programs that show it and that remember what was shown, so
//! those can hide it; the record itself they cannot change.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

use crate::list::{file_name, local, plain};
use crate::mark::in_own_mark;
use crate::power;
use crate::record::{self, Start};

/// The most programs that are named.
const NAMED: usize = 8;

/// The last start that was shown.
#[derive(serde::Serialize, serde::Deserialize)]
struct Seen {
    time: u64,
    boot: String,
    n: u64,
}

/// Shows the stop and what is new, on standard output or as a notification of the desktop, and
/// remembers what of the starts was shown. `starts` leaves the stop out: a shell that is no login
/// does not repeat it.
pub fn notice(uid: u32, desktop: bool, starts: bool) -> io::Result<()> {
    // Nobody but the person counts as having seen it. A login must not wait, whatever hangs.
    if uid == 0 || in_own_mark() {
        return Ok(());
    }
    // SAFETY: alarm only sets a timer of this process, whose end is the default.
    unsafe { libc::alarm(if desktop { 30 } else { 2 }) };
    let stopped = if starts { None } else { power::refusal(uid, false) };
    let stays = stopped.is_some();
    let mut text = stopped.map_or_else(String::new, |why| why + "\n");
    // The record is closed to some accounts, which still hear of the stop.
    let new = unseen(uid);
    if let Ok(Some((started, ..))) = &new {
        text += started;
    }
    if !text.is_empty() {
        if desktop {
            notify(&text, stays)?;
        } else {
            io::stdout().write_all(text.as_bytes())?;
        }
    }

    let Some((_, file, seen)) = new? else { return Ok(()) };
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    let draft = file.with_extension("new");
    fs::write(&draft, serde_json::to_vec(&seen)?)?;
    fs::rename(draft, file)
}

/// The lines of the starts that were not shown, and what to remember, where, once they are.
fn unseen(uid: u32) -> io::Result<Option<(String, PathBuf, Seen)>> {
    let own: Vec<Start> = record::starts()?.into_iter().filter(|start| start.uid == uid).collect();
    let file = memory()?;
    let seen: Option<Seen> = fs::read(&file).ok().and_then(|text| serde_json::from_slice(&text).ok());
    let new = match &seen {
        None => &own[..],
        Some(seen) => match own.iter().position(|start| start.boot == seen.boot && start.n == seen.n) {
            Some(last) => &own[last + 1..],
            // The record has begun anew since.
            None => &own[own.iter().position(|start| start.time > seen.time).unwrap_or(own.len())..],
        },
    };
    Ok(new.last().map(|last| (lines(new), file, Seen { time: last.time, boot: last.boot.clone(), n: last.n })))
}

/// One for each program, the last one started first.
fn lines(new: &[Start]) -> String {
    let mut programs: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    for start in new {
        let mut name = plain(file_name(&start.program));
        if let Some(rule) = &start.rule {
            name += &format!(" by the rule {}", plain(rule));
        }
        let (count, last) = programs.entry(name).or_default();
        *count += 1;
        *last = start.time.max(*last);
    }
    let mut programs: Vec<_> = programs.into_iter().collect();
    programs.sort_by_key(|&(_, (_, last))| std::cmp::Reverse(last));
    let mut text = String::new();
    for (name, (count, last)) in programs.iter().take(NAMED) {
        let times = if *count == 1 { "at".to_owned() } else { format!("{count} times, last at") };
        text += &format!("Started as your AI: {name}, {times} {}\n", local(*last));
    }
    if programs.len() > NAMED {
        text += &format!("Started as your AI: {} other programs\n", programs.len() - NAMED);
    }
    // As the last of these starts found them.
    if let Some(start) = new.last().filter(|start| !start.changed.is_empty()) {
        text += &format!("Not as this release ships them: {}\n", plain(&start.changed.join(" ")));
    }
    text
}

fn memory() -> io::Result<PathBuf> {
    let absolute = |name: &str| env::var_os(name).map(PathBuf::from).filter(|path| path.is_absolute());
    let state = absolute("XDG_STATE_HOME").or_else(|| absolute("HOME").map(|home| home.join(".local/state")));
    Ok(state.ok_or(io::ErrorKind::NotFound)?.join("recagent/seen"))
}

/// `stays`: it stays on the screen until the person closes it.
fn notify(lines: &str, stays: bool) -> io::Result<()> {
    // At a login the desktop may not show notices yet. The alarm ends the tries.
    while !show(lines, stays)? {
        thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

/// One notification of the desktop. An error when there is no `notify-send`, and false when it
/// failed.
pub fn show(lines: &str, stays: bool) -> io::Result<bool> {
    // Its text may be read as markup.
    let text = lines.trim_end().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let status = Command::new("notify-send")
        .args(["--app-name=recagent", "--icon=dialog-information"])
        .args(stays.then_some("--expire-time=0"))
        .args(["--", "Your AI", &text])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}
