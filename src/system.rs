//! What the marks run on: systemd (LevitateOS, EmberOS), OpenRC (AcornOS), or a container with
//! no init (AcornOCI). Without systemd recagent makes the control groups itself
//! (`crate::unit`), and `recagent-launcher --serve` takes the place of the sockets.

use std::ffi::CStr;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum System {
    Systemd,
    Openrc,
    Container,
}

/// The account of the container's person, which root becomes there.
pub const CONTAINER_ACCOUNT: &CStr = c"acorn";

/// The folders are root's, made by the init before anybody can sign in. The walls of `look` hide
/// /run, so systemd is known by its program too, and AcornOS by recagent's service, which the
/// container does not have.
pub fn system() -> System {
    static SYSTEM: OnceLock<System> = OnceLock::new();
    *SYSTEM.get_or_init(|| {
        if Path::new("/run/systemd/system").is_dir() || Path::new("/usr/lib/systemd/systemd").exists() {
            System::Systemd
        } else if Path::new("/run/openrc").is_dir() || Path::new("/etc/init.d/recagent").exists() {
            System::Openrc
        } else {
            System::Container
        }
    })
}

pub fn has_systemd() -> bool {
    system() == System::Systemd
}

pub fn is_container() -> bool {
    system() == System::Container
}

/// `command` as the person types it: in a container they are root from outside, and nobody there
/// has a password for sudo.
pub fn typed(command: &str) -> String {
    match command.strip_prefix("sudo ") {
        Some(command) if is_container() => format!("podman exec -it acornoci {command}"),
        // recmcp goes by doas there.
        Some(command) if system() == System::Openrc && command.starts_with("recmcp ") => format!("doas {command}"),
        _ => command.to_owned(),
    }
}

/// How the service behind a socket that does not answer is started. `unit` is systemd's name.
pub fn start_it(unit: &str) -> String {
    match system() {
        System::Systemd => format!("An administrator can start it: sudo systemctl start {unit}"),
        System::Openrc => "An administrator can start it: sudo rc-service recagent start".to_owned(),
        System::Container => NEEDS.to_owned(),
    }
}

/// What a container has to be made with for a mark.
pub const NEEDS: &str = "The container has to be made for it: with `--systemd=always` in place of `--init`, and with `recagent serve` as its command";

/// The command that makes the folders of recagent again.
pub fn folders_again() -> &'static str {
    match system() {
        System::Systemd => "sudo systemd-tmpfiles --create recagent.conf",
        System::Openrc => "sudo rc-service recagent restart",
        System::Container => "podman restart acornoci",
    }
}

pub fn group_again() -> &'static str {
    if has_systemd() { "sudo systemd-sysusers" } else { "sudo addgroup -S agentmark" }
}

/// The command that puts `name` in the administrator group (`wheel`).
pub fn add_admin(name: &str) -> String {
    if has_systemd() { format!("sudo usermod -aG wheel {name}") } else { format!("sudo addgroup {name} wheel") }
}

/// The command that shows what was logged under `tag`.
pub fn log_of(tag: &str) -> String {
    match system() {
        System::Systemd => format!("sudo journalctl -t {tag}"),
        System::Openrc => format!("sudo grep '{tag}: ' /var/log/messages"),
        System::Container => "podman logs acornoci".to_owned(),
    }
}

/// The same for the unit `unit`, or a pattern of units.
pub fn log_of_unit(unit: &str) -> String {
    if has_systemd() { format!("sudo journalctl -u {unit}") } else { log_of("recagent") }
}
