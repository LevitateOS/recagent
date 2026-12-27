//! What happens on the computer, as `recmcp events` tells it: one line of JSON for each. Anybody
//! can make a service fail or fill a disk, so every field is checked here and a line with
//! anything else in it is dropped whole.

use serde_json::{json, Value};

use crate::mark::ai_owner;

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ServiceFailed,
    RootFellBack,
    ReleaseAvailable,
    DiskNearlyFull,
}

pub const KINDS: &str = "service_failed, disk_nearly_full, release_available, root_fell_back";

impl Kind {
    pub fn parse(name: &str) -> Option<Self> {
        serde_json::from_value(name.into()).ok()
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    event: Kind,
    at: u64,
    data: Value,
    #[serde(default)]
    held: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    service: String,
    result: String,
    failed_at: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Fallback {
    root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    back_to: Option<String>,
    how: String,
    found_at: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: String,
    serial: u64,
    installed_serial: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    checked_at: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    mount: String,
    percent: u8,
    size_bytes: u64,
    free_bytes: u64,
}

#[derive(Clone)]
pub struct Event {
    pub kind: Kind,
    /// It was so already when the watcher began to look.
    pub held: bool,
    /// What failed is an AI or a part of recagent.
    pub own: bool,
    /// Seconds since 1970.
    pub at: u64,
    /// The service or the mount point, for the filter of a rule.
    pub subject: Option<String>,
    /// The same for the same state, however often it is told.
    pub key: String,
    /// In few words, for the person.
    pub words: String,
    /// The line as the agent gets it, made anew from the checked fields.
    pub json: Value,
}

impl Event {
    pub fn read(line: &str) -> Option<Self> {
        let Line { event: kind, at, data, held } = serde_json::from_str(line).ok()?;
        let (subject, key, words, data) = match kind {
            Kind::ServiceFailed => {
                let mut service: Service = serde_json::from_value(data).ok()?;
                service.service = service_name(&service.service)?;
                only(&service.result, 40, b"-")?;
                time(&service.failed_at)?;
                let words = format!("{} failed ({})", service.service, service.result);
                (Some(service.service.clone()), service.service.clone(), words, json!(service))
            }
            Kind::RootFellBack => {
                let back: Fallback = serde_json::from_value(data).ok()?;
                let root = |name: &str| matches!(name, "A" | "B");
                if !root(&back.root) || !back.back_to.as_deref().is_none_or(root) || !matches!(back.how.as_str(), "restarted" | "next_start") {
                    return None;
                }
                time(&back.found_at)?;
                (None, back.found_at.clone(), format!("root {} did not start well", back.root), json!(back))
            }
            Kind::ReleaseAvailable => {
                let release: Release = serde_json::from_value(data).ok()?;
                only(&release.version, 64, b".+_-~")?;
                release.checked_at.as_deref().map_or(Some(()), time)?;
                (None, release.serial.to_string(), format!("release {} is available", release.version), json!(release))
            }
            Kind::DiskNearlyFull => {
                let disk: Disk = serde_json::from_value(data).ok()?;
                mount(&disk.mount).filter(|_| disk.percent <= 100)?;
                (Some(disk.mount.clone()), disk.mount.clone(), format!("the disk at {} is {}% full", disk.mount, disk.percent), json!(disk))
            }
        };
        let own = kind == Kind::ServiceFailed && subject.as_deref().is_some_and(|name| ai_owner(name).is_some() || name.starts_with("recagent"));
        Some(Self { kind, held, own, at, subject, key: format!("{} {key}", json!(kind)), words, json: json!({ "event": kind, "at": at, "data": data }) })
    }

    /// What `recagent rules try` gives the agent: made up, and marked so.
    pub fn made_up(kind: Kind, subject: Option<&str>, at: u64) -> Option<Self> {
        let when = "1970-01-01T00:00:00Z";
        let data = match kind {
            Kind::ServiceFailed => json!({ "service": subject.unwrap_or("example.service"), "result": "exit-code", "failed_at": when }),
            Kind::RootFellBack => json!({ "root": "B", "back_to": "A", "how": "restarted", "found_at": when }),
            Kind::ReleaseAvailable => json!({ "version": "0.0", "serial": 0, "installed_serial": 0 }),
            Kind::DiskNearlyFull => json!({ "mount": subject.unwrap_or("/"), "percent": 91, "size_bytes": 100, "free_bytes": 9 }),
        };
        let mut event = Self::read(&json!({ "event": kind, "at": at, "data": data }).to_string())?;
        event.json["only_a_try"] = true.into();
        event.words = "a try".to_owned();
        Some(event)
    }
}

/// The full name of a service, with `.service`.
pub fn service_name(name: &str) -> Option<String> {
    only(name, 256, b"@._:-+\\")?;
    // OpenRC's services have a name and no more.
    if !crate::system::has_systemd() {
        let name = name.strip_suffix(".service").unwrap_or(name);
        return (!name.starts_with('-') && !name.is_empty()).then(|| name.to_owned());
    }
    let whole = if name.ends_with(".service") { name.to_owned() } else { format!("{name}.service") };
    (!name.starts_with('-')).then_some(whole)
}

/// A mount point that reads as nothing else. recmcp writes `?` for every other character.
pub fn mount(path: &str) -> Option<()> {
    only(path, 256, b"/._-+@:?").filter(|()| path.starts_with('/'))
}

fn time(text: &str) -> Option<()> {
    only(text, 40, b":.+-")
}

/// Letters, digits and `more`, at least one and no more than `most`.
fn only(text: &str, most: usize, more: &[u8]) -> Option<()> {
    let good = !text.is_empty() && text.len() <= most && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || more.contains(&byte));
    good.then_some(())
}
