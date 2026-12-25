//! Whether an account's AI may work: `recagent stop` turns it off and `sudo recagent resume`
//! on again. Off is a file of root's named by the uid, which everybody can see and which stays
//! over a restart.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

use crate::mark::{account_name, is_admin, next_step};
use crate::system::{folders_again, is_container};

const OFF: &str = "/var/lib/recagent/off";

fn file(uid: u32) -> PathBuf {
    PathBuf::from(format!("{OFF}/{uid}"))
}

/// Whether the AI of `uid` may work. Not being able to tell is an error, a missing folder too.
pub fn is_on(uid: u32) -> io::Result<bool> {
    if !fs::metadata(OFF)?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    match fs::symlink_metadata(file(uid)) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

/// How the AI of `uid` is turned on again, for that person, or with `other` for root acting for
/// somebody else.
pub fn turn_on_again(uid: u32, other: bool) -> String {
    if !other && is_admin(uid) && !is_container() {
        "To turn it on again, run in your own terminal: sudo recagent resume (it asks for your password)".to_owned()
    } else {
        next_step("To turn it on again", "sudo recagent resume", uid, other)
    }
}

/// How a sentence names that AI.
pub fn whose_ai(uid: u32, other: bool) -> String {
    if other { format!("{}'s AI", account_name(uid)) } else { "Your AI".to_owned() }
}

/// Why the AI of `uid` may not work: a sentence for that person, or with `other` for root acting
/// for somebody else. Nothing when it may.
pub fn refusal(uid: u32, other: bool) -> Option<String> {
    match is_on(uid) {
        Ok(true) => None,
        Ok(false) => Some(format!("{} is stopped. {}", whose_ai(uid, other), turn_on_again(uid, other))),
        Err(error) => Some(format!("Whether your AI is stopped could not be read from {OFF} ({error}), so nothing was started. An administrator can make the folder again: {}", folders_again())),
    }
}

/// Off, on the disk when this returns.
pub fn turn_off(uid: u32) -> io::Result<()> {
    match DirBuilder::new().mode(0o755).create(OFF) {
        Ok(()) => File::open("/var/lib/recagent")?.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    OpenOptions::new().write(true).create(true).truncate(false).mode(0o644).open(file(uid))?.sync_all()?;
    File::open(OFF)?.sync_all()
}

/// On again. False when it was on.
pub fn turn_on(uid: u32) -> io::Result<bool> {
    match fs::remove_file(file(uid)) {
        Ok(()) => File::open(OFF)?.sync_all().map(|()| true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
