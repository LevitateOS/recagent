//! The record of every mark: a line of JSON before each start and one after its end. When it
//! is full it becomes the older record, whose place it takes, and the new one begins with the
//! starts of the marks that still run.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{fchown, FileExt, OpenOptionsExt, PermissionsExt};

use crate::mark::{ai_owner, born, control_group, group_id, ADMIN_GROUP};

pub const RECORDS: &str = "/var/lib/recagent/marks";
const OLDER: &str = "/var/lib/recagent/marks.1";
const NEW: &str = "/var/lib/recagent/marks.new";
const LOCK: &str = "/run/recagent/record.lock";
/// The most bytes in one of the two.
const FULL: u64 = 2 << 20;

/// What others need of a start.
#[derive(serde::Deserialize)]
pub struct Start {
    /// Seconds since 1970.
    pub time: u64,
    pub boot: String,
    pub uid: u32,
    pub n: u64,
    pub unit: String,
    /// The line of an end has none, so it does not read as a start.
    pub program: String,
    /// Where it is, when the one who asked said so.
    pub path: Option<String>,
    /// The rule that started it, when no person did.
    pub rule: Option<String>,
    /// The files of [`crate::launch`] that were not as the release ships them.
    #[serde(default)]
    pub changed: Vec<String>,
}

pub fn boot() -> io::Result<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned();
    if !crate::system::is_container() {
        return Ok(boot);
    }
    // That is the computer's. A container starts more often, and its marks count from 1 then.
    Ok(format!("{boot}-{}", born(1)?))
}

/// The starts on record, the oldest first.
pub fn starts() -> io::Result<Vec<Start>> {
    Ok(lines()?.into_iter().map(|(start, _)| start).collect())
}

/// Each start once, with its line.
fn lines() -> io::Result<Vec<(Start, Vec<u8>)>> {
    // The newer one first: what moves to the older one meanwhile is then read twice, not never.
    let newer = read(RECORDS)?;
    let older = read(OLDER)?;
    let mut seen = HashSet::new();
    Ok([older, newer]
        .iter()
        .flat_map(|text| text.split_inclusive(|&byte| byte == b'\n'))
        .filter_map(|line| Some((serde_json::from_slice::<Start>(line).ok()?, line.to_vec())))
        .filter(|(start, _)| seen.insert((start.boot.clone(), start.unit.clone())))
        .collect())
}

fn read(path: &str) -> io::Result<Vec<u8>> {
    match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        read => read,
    }
}

/// Adds a line, on the disk when this returns.
pub fn write(entry: &impl serde::Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(LOCK)?;
    lock.lock()?;
    if fs::metadata(RECORDS).is_ok_and(|now| now.len() + line.len() as u64 > FULL) {
        // A record that is too long is better than none.
        if let Err(error) = begin_anew() {
            eprintln!("{RECORDS} is full and could not be replaced: {error}");
        }
    }
    let mut file = open(OpenOptions::new().read(true).append(true), RECORDS)?;
    // A line that a full disk or a power cut left unfinished must not take this one with it.
    let mut last = *b"\n";
    if let Some(end) = file.metadata()?.len().checked_sub(1) {
        file.read_exact_at(&mut last, end)?;
    }
    if last != *b"\n" {
        line.insert(0, b'\n');
    }
    file.write_all(&line)?;
    file.sync_all()?;
    sync_folder()
}

fn begin_anew() -> io::Result<()> {
    let boot = boot()?;
    let mut file = open(OpenOptions::new().write(true).truncate(true), NEW)?;
    for (start, line) in lines()? {
        let runs = start.boot == boot && ai_owner(&start.unit).is_some() && control_group(&start.unit).is_dir();
        if runs {
            file.write_all(&line)?;
        }
    }
    file.sync_all()?;
    fs::rename(RECORDS, OLDER)?;
    fs::rename(NEW, RECORDS)?;
    sync_folder()
}

/// The file, for root to write and administrators to read.
fn open(how: &mut OpenOptions, path: &str) -> io::Result<File> {
    let file = how.create(true).mode(0o600).open(path)?;
    fchown(&file, Some(0), group_id(ADMIN_GROUP))?;
    file.set_permissions(fs::Permissions::from_mode(0o640))?;
    Ok(file)
}

/// A new file's name is on the disk once its folder is.
fn sync_folder() -> io::Result<()> {
    File::open("/var/lib/recagent")?.sync_all()
}
