//! On a system with two roots recab saves a copy of the settings in `/etc` before an AI with root
//! starts (docs/ai-accounts.md, section 7): both roots share `/etc`, so going back to the other
//! root does not undo what the AI changes there. The launcher may not write where this does, so
//! under systemd it is a unit of its own.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

use crate::system::has_systemd;

const RECAB: &str = "/usr/bin/recab";
/// The lock of recab and Recipe.
const LOCK: &str = "/run/lock/recab.lock";
/// recmcp's: when the settings were last saved or changed. recab keeps only 5 copies, so what
/// comes within [`ONE_STRETCH`] of it shares the copy.
const CHANGED: &str = "/run/recmcp.settings-changed";
const ONE_STRETCH: Duration = Duration::from_secs(3600);
/// How long a start waits for the save. Then the AI starts, and the save goes on.
const PATIENCE: Duration = Duration::from_secs(2);

/// The launcher's side, before the start of the AI in `unit`.
pub fn save_before(unit: &str) {
    let two_roots = ["/usr/lib/recab/immutable", "/var/lib/recab/installation.json"].iter().any(|mark| Path::new(mark).exists());
    if !two_roots || !Path::new(RECAB).exists() {
        return;
    }
    let own = "/usr/libexec/recagent/recagent-launcher";
    let mut command = if has_systemd() {
        let mut command = Command::new("/usr/bin/systemd-run");
        command.args(["--quiet", "--collect", "--wait"]).arg(format!("--unit=recagent-settings-{unit}")).args(["--", own]);
        command
    } else {
        Command::new(own)
    };
    command.env_clear().arg("--save-settings").stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return eprintln!("{unit}: the settings in /etc could not be saved first: {error}"),
    };
    let end = Instant::now() + PATIENCE;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `recagent-launcher --save-settings`, as root.
pub fn save() -> ExitCode {
    match saved() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("the settings in /etc were not saved: {error}");
            ExitCode::FAILURE
        }
    }
}

fn saved() -> io::Result<()> {
    // A time in the future counts as old: the clock was set back.
    let recent = fs::symlink_metadata(CHANGED).and_then(|about| about.modified()).is_ok_and(|at| at.elapsed().is_ok_and(|since| since < ONE_STRETCH));
    if !recent {
        // recab would wait for its lock, and then save what the AI has changed by then.
        match File::open(LOCK).map(|file| file.try_lock()) {
            Ok(Err(TryLockError::WouldBlock)) => return Err(io::Error::other("recab or Recipe is writing just now")),
            Ok(Err(TryLockError::Error(error))) => return Err(error),
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let done = Command::new(RECAB).args(["settings", "save", "--json"]).env_clear().stderr(Stdio::inherit()).output()?;
        if !done.status.success() {
            return Err(io::Error::other(format!("recab settings save ended with {}", done.status)));
        }
        // recab saves nothing where there is nothing to protect. Then the next one asks again.
        let answer: serde_json::Value = serde_json::from_slice(&done.stdout)?;
        if answer["name"].is_null() {
            return Ok(());
        }
    }
    let changed = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(CHANGED)?;
    changed.set_modified(SystemTime::now())
}
