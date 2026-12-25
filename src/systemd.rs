//! Asking systemd, through its own `systemctl`.

use std::collections::HashMap;
use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// How long a question may take. An answer comes within some hundredths of a second.
pub const QUESTION: Duration = Duration::from_secs(1);

/// What `systemctl` prints for `args`, and whether it ended well. It is an error when it takes
/// longer than `limit`; what it asked systemd for goes on.
pub fn systemctl(args: &[&str], limit: Duration) -> io::Result<(bool, String)> {
    ask("/usr/bin/systemctl", args, limit)
}

/// The same for another `program`.
pub fn ask(program: &str, args: &[&str], limit: Duration) -> io::Result<(bool, String)> {
    let mut child = Command::new(program)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (send, receive) = mpsc::channel();
    if let Some(mut output) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let read = output.read_to_end(&mut text).map(|_| text);
            // Nobody listens any more when it came too late.
            let _ = send.send(read);
        });
    }
    let read = receive.recv_timeout(limit);
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let text = read.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok((status.success(), String::from_utf8_lossy(&text).into_owned()))
}

/// The properties `wanted` of each unit in `units`, names or patterns of loaded units. A
/// pattern that fits none gives nothing, and a name that systemd does not know a unit that says
/// so. Times are `@` and seconds since 1970.
pub fn show(wanted: &str, units: &[String]) -> io::Result<Vec<HashMap<String, String>>> {
    // Without a name it would show systemd itself.
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["show", "--timestamp=unix", "--property", wanted, "--"];
    args.extend(units.iter().map(String::as_str));
    let (good, text) = systemctl(&args, QUESTION)?;
    if !good {
        // It gives up at the first name that is none, and an AI can make a file with any name.
        return match units {
            [_] => Err(io::Error::other("systemctl show failed")),
            _ => Ok(units.iter().flat_map(|unit| show(wanted, std::slice::from_ref(unit)).unwrap_or_default()).collect()),
        };
    }
    Ok(text
        .split("\n\n")
        .map(|unit| {
            let pairs = unit.lines().filter_map(|line| line.split_once('='));
            pairs.map(|(name, value)| (name.to_owned(), value.to_owned())).collect::<HashMap<_, _>>()
        })
        .filter(|unit| !unit.is_empty())
        .collect())
}

/// The property `name` of a unit from [`show`].
pub fn property<'a>(unit: &'a HashMap<String, String>, name: &str) -> &'a str {
    unit.get(name).map_or("", String::as_str)
}

pub fn is_running(unit: &HashMap<String, String>) -> bool {
    !matches!(property(unit, "ActiveState"), "" | "inactive" | "failed")
}
