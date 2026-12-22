//! The rules that start an AI by themselves (docs/ai-accounts.md, section 14): what one says,
//! where an account's are kept, and how `recagent rules` asks for them.
//!
//! root's watcher alone reads and writes the files, one for each account. It answers
//! `recagent rules` on a socket: the account of the one who connects, by the kernel, may see its
//! rules and take them away, and root alone may make them.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use crate::agents;
use crate::events::{mount, service_name, Kind};
use crate::launch::May;

pub const SOCKET: &str = "/run/recagent/rules.sock";
const FOLDER: &str = "/var/lib/recagent/rules";
/// The most bytes in what one says to the other, and in a file.
pub const LARGEST: u64 = 1 << 20;
const MOST_RULES: usize = 32;
const LONGEST_INSTRUCTIONS: usize = 16 << 10;
pub const DAY: u64 = 24 * 60 * 60;

/// As it was asked for.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub event: Kind,
    /// Only this service. Without it every service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Only the disk that is mounted here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    /// A program of [`agents`], or else `command`, which reads the instructions on standard input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    pub instructions: String,
    pub may: May,
    /// The longest one run may take.
    pub longest_minutes: u64,
    /// The shortest time between two starts.
    pub pause_minutes: u64,
    /// The most starts in 24 hours.
    pub per_day: usize,
}

impl Rule {
    /// The rule, when all of it is right, else what is wrong with it.
    pub fn checked(mut self) -> Result<Self, String> {
        let wrong = |what: &str| Err(what.to_owned());
        if !is_name(&self.name) {
            return wrong("The name of a rule has letters, digits, - and _, 40 at most, and begins with a letter or a digit.");
        }
        if let Some(service) = &self.service {
            let name = service_name(service).filter(|_| self.event == Kind::ServiceFailed);
            let Some(name) = name else {
                return wrong("--service is the name of a service, such as nginx, and goes with the event service_failed.");
            };
            self.service = Some(name);
        }
        // Completion adds a slash, and the event names the folder without.
        if let Some(path) = &mut self.mount {
            path.truncate(path.trim_end_matches('/').len().max(1));
        }
        if self.mount.as_deref().is_some_and(|path| self.event != Kind::DiskNearlyFull || mount(path).is_none()) {
            return wrong("--mount is the folder where a disk is mounted, such as /home, and goes with the event disk_nearly_full.");
        }
        match (&self.agent, self.command.first()) {
            (Some(agent), None) if agents::find(agent).is_some_and(|known| known.name == agent) => {}
            (None, Some(program)) if !program.is_empty() && self.command.len() <= 256 => {}
            _ => return Err(format!("Name the agent: --agent with one of {}, or after -- a command that reads its instructions on standard input.", agents::names())),
        }
        if self.may == May::Look && self.program().and_then(agents::find).is_some_and(|agent| agent.copy.is_none()) {
            return Err(format!("{} does not work where it may only look: it needs a server of its own on this computer, and that way is closed there. Use another agent, or --may fix, which gives it root.", self.program().unwrap_or_default()));
        }
        let text = self.command.iter().chain([&self.instructions]).any(|text| text.contains('\0'));
        if text || self.instructions.trim().is_empty() || self.instructions.len() + self.command.iter().map(String::len).sum::<usize>() > LONGEST_INSTRUCTIONS {
            return wrong("The instructions are missing, or too long: 16 KiB at most, with --instructions or on standard input.");
        }
        if !(1..=240).contains(&self.longest_minutes) || !(1..=1440).contains(&self.pause_minutes) || !(1..=24).contains(&self.per_day) {
            return wrong("The limits: --longest 1 to 240 minutes, --pause 1 to 1440 minutes, --per-day 1 to 24.");
        }
        Ok(self)
    }

    fn program(&self) -> Option<&str> {
        self.agent.as_deref().or(self.command.first().map(String::as_str))
    }

    /// The event in the words of people.
    pub fn when(&self) -> String {
        match self.event {
            Kind::ServiceFailed => format!("when {} fails", self.service.as_deref().unwrap_or("a service")),
            Kind::DiskNearlyFull => match &self.mount {
                Some(mount) => format!("when the disk at {mount} is nearly full"),
                None => "when a disk is nearly full".to_owned(),
            },
            Kind::ReleaseAvailable => "when a new release is out".to_owned(),
            Kind::RootFellBack => "when a new root does not start well".to_owned(),
        }
    }

    /// The program and its arguments.
    pub fn arguments(&self) -> Vec<String> {
        match self.agent.as_deref().and_then(agents::find) {
            Some(agent) => [agent.name].iter().chain(agent.args).map(|&text| text.to_owned()).collect(),
            None => self.command.clone(),
        }
    }
}

pub fn is_name(name: &str) -> bool {
    name.len() <= 40
        && name.starts_with(|first: char| first.is_ascii_alphanumeric())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

// ---------------------------------------------------------------- the files

/// A rule and what became of it. All times are seconds since 1970.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub rule: Rule,
    pub added: u64,
    /// The boot in which it was made.
    pub made_in: String,
    /// The starts of the last 24 hours.
    pub starts: Vec<u64>,
    /// When the person was last told that it rests.
    pub told: u64,
    /// The boot in which it was started for each of `seen`.
    pub boot: String,
    pub seen: Vec<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Set {
    /// Their account. Another one that has got its number later has none of them.
    pub account: String,
    pub off: bool,
    pub rules: Vec<Kept>,
}

impl Set {
    fn checked(self) -> Result<Self, String> {
        for kept in &self.rules {
            kept.rule.clone().checked()?;
        }
        Ok(self)
    }

    /// Whether there is nothing to keep.
    pub fn is_nothing(&self) -> bool {
        self.rules.is_empty() && !self.off
    }

    pub fn put(&mut self, kept: Kept) -> Result<(), String> {
        match self.rules.iter().position(|other| other.rule.name == kept.rule.name) {
            Some(same) => self.rules[same] = kept,
            None if self.rules.len() < MOST_RULES => self.rules.push(kept),
            None => return Err(format!("There are {MOST_RULES} rules, which is the most. Remove one first.")),
        }
        Ok(())
    }
}

/// The rules of every account. One that cannot be read starts nothing, and says why.
pub fn load() -> io::Result<BTreeMap<u32, Result<Set, String>>> {
    let mut sets = BTreeMap::new();
    for entry in fs::read_dir(FOLDER)? {
        let Some(uid) = entry?.file_name().to_str().and_then(|name| name.strip_suffix(".json")?.parse().ok()) else { continue };
        let read = || -> io::Result<Set> {
            let mut text = Vec::new();
            File::open(path(uid))?.take(LARGEST + 1).read_to_end(&mut text)?;
            if text.len() as u64 > LARGEST {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            Ok(serde_json::from_slice(&text)?)
        };
        sets.insert(uid, read().map_err(|error| error.to_string()).and_then(Set::checked));
    }
    Ok(sets)
}

/// Writes the rules of `uid`, on the disk when this returns. Without a rule there is no file,
/// but when they are off.
pub fn save(uid: u32, set: &Set) -> io::Result<()> {
    if set.is_nothing() {
        return forget(uid);
    }
    let text = serde_json::to_vec(set)?;
    if text.len() as u64 > LARGEST {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let draft = format!("{FOLDER}/.{uid}.new");
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&draft)?;
    file.write_all(&text)?;
    file.sync_all()?;
    fs::rename(draft, path(uid))?;
    File::open(FOLDER)?.sync_all()
}

pub fn forget(uid: u32) -> io::Result<()> {
    match fs::remove_file(path(uid)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => File::open(FOLDER)?.sync_all(),
    }
}

fn path(uid: u32) -> String {
    format!("{FOLDER}/{uid}.json")
}

// ---------------------------------------------------------------- what the command says

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Do {
    List,
    Show(String),
    Remove(String),
    Off,
    On,
    Try(String),
    Add(Box<Rule>),
}

/// One line of JSON.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// Whose rules, when root asks.
    pub uid: Option<u32>,
    /// Root asks for somebody else than its own caller.
    #[serde(default)]
    pub other: bool,
    #[serde(rename = "do")]
    pub what: Do,
}

/// The answer, also of `--json`.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Said {
    pub ok: bool,
    /// For the person.
    pub text: String,
    /// False when the rules are turned off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Whether `recagent stop` is in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<Shown>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Shown {
    pub rule: Rule,
    pub added: u64,
    /// In the last 24 hours.
    pub starts: usize,
    /// `ready`, `running`, `waiting` or `resting`.
    pub state: String,
}

/// What the watcher answers to `ask`.
pub fn ask(ask: &Ask) -> Result<Said, String> {
    let gone = |error: io::Error| format!("The rules cannot be reached at {SOCKET} ({error}). An administrator can start their service: sudo systemctl start recagent-rules.socket");
    let mut socket = std::os::unix::net::UnixStream::connect(SOCKET).map_err(gone)?;
    let mut line = serde_json::to_vec(ask).map_err(|error| error.to_string())?;
    line.push(b'\n');
    socket.write_all(&line).map_err(gone)?;
    let mut text = Vec::new();
    socket.take(8 * LARGEST).read_to_end(&mut text).map_err(gone)?;
    serde_json::from_slice(&text).map_err(|_| "The answer about the rules broke off. Look with `recagent rules` whether it was done.".to_owned())
}
