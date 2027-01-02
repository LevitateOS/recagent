//! recagent: the command of the person. `recagent run PROGRAM` asks the launcher to start the
//! program in a mark, and until it ends stands between the person's terminal and the one the
//! program got. `recagent open PROGRAM` is the same for the start scripts that Recipe makes.
//! `list`, `stop`, `resume` and `notice` are for seeing and stopping what runs.

use std::ffi::{c_char, c_int, CStr, CString, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, ExitCode, Stdio};

use recagent::exec::become_program;
use recagent::mark::{account, account_id, account_name, groups, in_own_mark, is_admin, is_looking, next_step};
use recagent::wire::{self, checked, is_terminal, Request};
use recagent::events::{Kind, KINDS};
use recagent::launch::{self, May};
use recagent::rules::{self, Ask, Do, Rule, Said, Shown};
use recagent::{agents, keeper, list, notice, power, serve, system, unit};

const HELP: &str = "\
Usage: recagent run PROGRAM [ARGUMENT...]
       recagent open PROGRAM [ARGUMENT...]
       recagent list [--all] [--json]
       recagent stop [--json]
       sudo recagent resume [--json]
       recagent notice [--starts | --desktop] [--json]
       recagent rules ...

run     Starts PROGRAM as your AI: sudo inside it asks for no password. Your
        password is asked once at each start, so start it from a terminal. It
        runs as you, in this folder and with this environment, on a terminal of
        its own. It and everything it started end when it ends, or when this
        command does. Only an administrator's AI can be started so.
open    The same, for the start scripts of the agents that Recipe installs: you
        type `claude`, or click it in the menu, and it starts as your AI. From
        the menu a window asks for your password. Without somebody to ask, as
        in a script, and where your AI cannot have root, PROGRAM starts as it
        would without recagent.
list    Your AIs that run now. --all: everybody's.
stop    Ends all of them at once, and the services and timers they started with
        sudo. On AcornOS it names the cron jobs they made or changed with sudo,
        which stay. None can be started until you turn it on again. It asks for
        no password.
resume  Turns it on again.
rules   What starts an AI by itself when something happens.
        `recagent rules --help` says more.

An administrator can stop and resume the AI of somebody else:
sudo recagent stop --user NAME, and sudo recagent resume --user NAME.
`recagent notice` says when your AI is stopped, and shows what was started since
it last did; it runs when you log in.

Every start is written to /var/lib/recagent/marks.

The exit status of `run` and `open` is the program's own, or 128 and the number
of the signal that ended it. 125 means that recagent did not start it, 126 that
it cannot be run, 127 that there is no such program. The other commands end with
0 when they did all of it, else with 1.

  -h, --help     this text
  -V, --version  the version
";

const RULES: &str = "\
Usage: recagent rules [list]
       recagent rules show NAME
       recagent rules remove NAME
       recagent rules off
       sudo recagent rules on
       sudo recagent rules try NAME
       sudo recagent rules add NAME --event EVENT --agent AGENT [OPTION...]
       sudo recagent rules add NAME --event EVENT [OPTION...] -- COMMAND...

A rule starts an AI by itself when something happens, with nobody there.

EVENT  service_failed, disk_nearly_full, release_available or root_fell_back
AGENT  claude, codex or opencode; or after -- any command that reads its
       instructions on standard input

`add` reads the instructions from standard input, or takes them from
--instructions TEXT. A rule with the same name is replaced. Its options:
  --service NAME  only when this service fails
  --mount FOLDER  only when the disk that is mounted here is nearly full
  --may look      it reads and changes nothing (the default; not with opencode)
  --may fix       it has root through sudo, to repair things
  --longest MIN   minutes one run may take (default 20)
  --pause MIN     minutes between two starts (default 10)
  --per-day N     starts in 24 hours (default 3)

remove, off  need no password. What runs already goes on; `recagent stop` ends
             it.
try          starts the agent now, with a made-up event. It counts as a start.

With --json every answer is one object. An administrator can add --user NAME to
each.
";

/// The exit status when the program was not started.
const NOT_STARTED: u8 = 125;
/// How long to wait for the last output of a program that has ended.
const LAST_OUTPUT: c_int = 1000;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let first = args.first().and_then(|arg| arg.to_str());
    // An `exec` in a container is root. The person's programs, and what they saw, are their
    // account's.
    if system::is_container() && is_root() && matches!(first, Some("run" | "open" | "notice")) {
        return become_the_account(&args);
    }
    let said = match first {
        Some("-h" | "--help" | "help") => io::stdout().write_all(help(HELP).as_bytes()),
        Some("serve") if system::is_container() && args.len() == 1 => {
            let (code, why) = become_program(&[c"/usr/libexec/recagent/recagent-launcher".to_owned(), c"--serve".to_owned()], &[]);
            say(&why);
            return ExitCode::from(code);
        }
        Some("serve") if system::is_container() && matches!(args.get(1).and_then(|arg| arg.to_str()), Some("-h" | "--help")) => {
            writeln!(
                io::stdout(),
                "Usage: recagent serve\n       recagent serve -- COMMAND [ARGUMENT...]\n\n\
Starts the container repair service and, when COMMAND is given, becomes COMMAND\n\
so it keeps process 1, signals, terminal and exit status."
            )
        }
        Some("serve") if system::is_container() && args.len() == 2 && args[1] == "--" => {
            return fail("name the command to start after `--`, as in: recagent serve -- /bin/sh");
        }
        Some("serve") if system::is_container() && args.len() > 2 && args[1] == "--" => {
            let command: Result<Vec<CString>, _> = args[2..].iter().map(|arg| CString::new(arg.as_encoded_bytes())).collect();
            let Ok(command) = command else { return fail("an argument has a zero byte.") };
            let (code, why) = keeper::beside(&command, &environment());
            say(&why);
            return ExitCode::from(code);
        }
        Some("-V" | "--version") => writeln!(io::stdout(), "recagent {}", env!("CARGO_PKG_VERSION")),
        Some("run" | "open") if matches!(args.get(1).and_then(|arg| arg.to_str()), Some("-h" | "--help")) => io::stdout().write_all(help(HELP).as_bytes()),
        Some(command @ ("run" | "open")) => {
            let how = if command == "open" { How::Open } else { How::Run };
            let program = args[1..].strip_prefix(&[OsString::from("--")]).unwrap_or(&args[1..]);
            return match program.first() {
                Some(name) if !name.is_empty() => run(program, how),
                _ => fail("name the program to start, as in: recagent run claude"),
            };
        }
        Some("rules") => return rules_of(&args[1..]),
        Some(command @ ("list" | "stop" | "resume" | "notice")) => return look_after(command, &args[1..]),
        None if args.is_empty() => io::stdout().write_all(help(HELP).as_bytes()),
        _ => return fail(&format!("there is no command `{}`. `recagent --help` shows them.", list::plain(&args[0].to_string_lossy()))),
    };
    if said.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// The text of `--help`, with what a container has otherwise.
fn help(text: &str) -> String {
    if !system::is_container() {
        return text.to_owned();
    }
    let text = text.replace("       sudo recagent", "       recagent").replace("EVENT  service_failed, disk_nearly_full, release_available or root_fell_back", "EVENT  disk_nearly_full, the one that can happen in a container");
    format!(
        "{text}
This is a container. From outside put `podman exec -it acornoci` before each
command: you are its administrator then, and need no password. `run` and `open`
start the program as the account acorn, and ask for no password. `recagent
serve -- COMMAND` is how the container starts COMMAND: when a disk is nearly full,
the agent program in the container finds the cause and repairs it by itself.
"
    )
}

/// Runs this command again as the account of the container, as if it had signed in.
fn become_the_account(args: &[OsString]) -> ExitCode {
    let Some(uid) = account_id(system::CONTAINER_ACCOUNT) else { return fail("this container has no account acorn.") };
    let (Some(account), Some(groups)) = (account(uid), account(uid).and_then(|account| groups(&account))) else {
        return fail("the account acorn could not be read.");
    };
    let own = agents::environment(&account);
    let name = |entry: &CStr| entry.to_bytes().split(|&byte| byte == b'=').next().map(<[u8]>::to_vec);
    let env: Vec<CString> = environment().into_iter().filter(|entry| !own.iter().any(|other| name(other) == name(entry))).chain(own.iter().cloned()).collect();
    // Without a folder of its own an `exec` begins in the image's.
    if std::env::current_dir().is_ok_and(|folder| folder == std::path::Path::new("/")) {
        // SAFETY: the folder is a C string.
        unsafe { libc::chdir(account.home.as_ptr()) };
    }
    // SAFETY: the calls change this process alone, and `groups` is read with its own size.
    let became = unsafe {
        checked(libc::setgroups(groups.len() as _, groups.as_ptr()))
            .and_then(|_| checked(libc::setresgid(account.group, account.group, account.group)))
            .and_then(|_| checked(libc::setresuid(uid, uid, uid)))
    };
    if let Err(error) = became {
        return fail(&format!("the account acorn could not be used ({error})."));
    }
    let args = args.iter().filter_map(|arg| CString::new(arg.clone().into_vec()).ok());
    let args: Vec<CString> = std::iter::once(c"/usr/bin/recagent".to_owned()).chain(args).collect();
    let (_, why) = become_program(&args, &env);
    fail(&why)
}

fn fail(why: &str) -> ExitCode {
    say(why);
    ExitCode::from(NOT_STARTED)
}

// ---------------------------------------------------------------- seeing and stopping

/// The commands but `run`.
fn look_after(command: &str, args: &[OsString]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    let json = args.contains(&"--json");
    let args: Vec<&str> = args.into_iter().filter(|a| *a != "--json").collect();
    let (uid, root) = (caller(), is_root());
    let done = match (command, &args[..]) {
        ("list", options) if options.iter().all(|option| *option == "--all") => {
            list::list(uid, options.contains(&"--all"), json)
                .map_err(|error| format!("the system did not say what runs ({error})."))
        }
        ("notice", []) => return seen_json(json, "notice", notice::notice(uid, false, false)),
        ("notice", ["--starts"]) => return seen_json(json, "notice", notice::notice(uid, false, true)),
        ("notice", ["--desktop"]) => return seen_json(json, "notice", notice::notice(uid, true, false)),
        ("stop", []) if !root => stop(None).map(|msg| format_action_json(json, "stop", uid, msg)),
        ("stop", ["--user", name]) if !root => Err(format!("another account's AI needs an administrator: {}", system::typed(&format!("sudo recagent stop --user {name}")))),
        ("resume", [] | ["--user", _]) if !root => {
            let typed = ["sudo recagent resume"].iter().chain(&args).copied().collect::<Vec<_>>().join(" ");
            Err(match (is_admin(uid), args.is_empty()) {
                _ if system::is_container() => format!("this needs root: {}", system::typed(&typed)),
                (true, _) => format!("this needs your password: {typed}"),
                (false, true) => next_step("this needs an administrator", &typed, uid, false),
                (false, false) => format!("this needs an administrator, who runs: {typed}"),
            })
        }
        ("stop", [] | ["--user", _]) => whose(args.get(1).copied()).and_then(|target| stop(Some(target)).map(|msg| format_action_json(json, "stop", target, msg))),
        ("resume", [] | ["--user", _]) => whose(args.get(1).copied()).and_then(|target| resume(target).map(|msg| format_action_json(json, "resume", target, msg))),
        _ => Err(format!("`recagent {command}` does not know that. `recagent --help` says more.")),
    };
    match done {
        Ok(text) if io::stdout().write_all(text.as_bytes()).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(why) => {
            if json {
                let _ = writeln!(io::stdout(), "{}", serde_json::json!({ "ok": false, "command": command, "text": why }));
            } else {
                say(&why);
            }
            ExitCode::FAILURE
        }
    }
}

fn format_action_json(json: bool, command: &str, uid: u32, text: String) -> String {
    if !json {
        return text;
    }
    let user = account_name(uid);
    serde_json::json!({ "ok": true, "command": command, "user": user, "text": text.trim_end() }).to_string() + "\n"
}

fn seen_json(json: bool, command: &str, result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => {
            if json {
                let _ = writeln!(io::stdout(), "{}", serde_json::json!({ "ok": true, "command": command }));
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if json {
                let _ = writeln!(io::stdout(), "{}", serde_json::json!({ "ok": false, "command": command, "text": error.to_string() }));
            }
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------- the rules

fn rules_of(args: &[OsString]) -> ExitCode {
    let args: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    let Some(args) = args else { return fail_rules(false, "the arguments are not text.") };
    let own = args.iter().position(|&arg| arg == "--").unwrap_or(args.len());
    if args[..own].iter().any(|arg| matches!(*arg, "-h" | "--help")) {
        return if io::stdout().write_all(help(RULES).as_bytes()).is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    let json = args[..own].contains(&"--json");
    let said = match question(&args).and_then(ask) {
        Ok(said) => said,
        Err(why) => return fail_rules(json, &why),
    };
    if !said.ok {
        return fail_rules(json, &said.text);
    }
    let text = if json {
        serde_json::to_string(&said).unwrap_or_default() + "\n"
    } else {
        // The question was right, so the account is there.
        let user = args.iter().position(|&arg| arg == "--user").and_then(|at| args.get(at + 1));
        let uid = if is_root() { whose(user.copied()).unwrap_or(0) } else { caller() };
        in_words(&said, args.first() == Some(&"show"), uid, uid != caller())
    };
    if io::stdout().write_all(text.as_bytes()).is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn fail_rules(json: bool, why: &str) -> ExitCode {
    if json {
        let said = Said { text: why.to_owned(), ..Said::default() };
        let _ = writeln!(io::stdout(), "{}", serde_json::to_string(&said).unwrap_or_default());
    } else {
        say(why);
    }
    ExitCode::FAILURE
}

/// Asks the watcher, and says when the account does not have the program of the rule that is
/// added or tried.
fn ask(ask: Ask) -> Result<Said, String> {
    // Only root adds and tries, and names the account then.
    let Some(uid) = ask.uid else { return rules::ask(&ask) };
    let whom = || if ask.other { account_name(uid) } else { "you".to_owned() };
    let missing = |rule: &Rule| rule.arguments().into_iter().next().filter(|program| lacks(uid, program)).map(|program| list::plain(&program));
    match &ask.what {
        // Looked for before, because a try uses up one of the starts.
        Do::Try(name) => {
            let show = Ask { uid: ask.uid, other: ask.other, what: Do::Show(name.clone()) };
            let shown = rules::ask(&show).ok().and_then(|said| said.rules).unwrap_or_default();
            match shown.first().and_then(|shown| missing(&shown.rule)) {
                Some(program) => Err(format!("{program} is not installed for {} yet, so the rule {name} was not tried and no start was used. Install it, then try again.", whom())),
                None => rules::ask(&ask),
            }
        }
        Do::Add(rule) => {
            let mut said = rules::ask(&ask)?;
            if let Some(program) = missing(rule).filter(|_| said.ok) {
                said.text += &format!(" {program} is not installed for {} yet: install it before the event comes.", whom());
            }
            Ok(said)
        }
        _ => rules::ask(&ask),
    }
}

/// Whether the account `uid` has no `program` where the start of a rule looks for it. A unit of
/// that account's looks, so root follows none of their files and runs none. Not being able to
/// tell is a no.
fn lacks(uid: u32, program: &str) -> bool {
    let Some(account) = account(uid) else { return false };
    if !system::has_systemd() {
        let mut look = Command::new(launch::START);
        look.env_clear().args(["--find", program]).stdin(Stdio::null()).stderr(Stdio::null());
        look.envs(agents::environment(&account).into_iter().filter_map(|entry| {
            let (name, value) = entry.to_str().ok()?.split_once('=')?;
            Some((name.to_owned(), value.to_owned()))
        }));
        return unit::as_account(&mut look, uid, Some(account.home), Some(10)).is_ok()
            && look.output().is_ok_and(|said| said.status.success() && said.stdout == b"missing\n");
    }
    let mut look = Command::new("/usr/bin/systemd-run");
    look.env_clear()
        .args(["--quiet", "--collect", "--wait", "--pipe", "--expand-environment=no"])
        .arg(format!("--unit=recagent-find-{}.service", std::process::id()))
        .args(["-p", &format!("User={uid}"), "-p", "WorkingDirectory=~", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=10"]);
    for variable in agents::environment(&account) {
        look.arg(OsString::from_vec([b"--setenv=", variable.as_bytes()].concat()));
    }
    look.args(["--", launch::START, "--find", program]).stdin(Stdio::null()).stderr(Stdio::null());
    look.output().is_ok_and(|said| said.status.success() && said.stdout == b"missing\n")
}

/// What the arguments ask of the watcher.
fn question(args: &[&str]) -> Result<Ask, String> {
    let mut words = Vec::new();
    let mut options: Vec<(&str, &str)> = Vec::new();
    let mut command = Vec::new();
    let mut rest = args.iter();
    while let Some(&arg) = rest.next() {
        match arg {
            "--json" => {}
            "--" => command = rest.by_ref().map(|&arg| arg.to_owned()).collect(),
            "--user" | "--event" | "--service" | "--mount" | "--agent" | "--instructions" | "--may" | "--longest" | "--pause" | "--per-day" => {
                let value = rest.next().ok_or_else(|| format!("{arg} needs a value. `recagent rules --help` says more."))?;
                if options.iter().any(|(name, _)| *name == arg) {
                    return Err(format!("{arg} is there twice."));
                }
                options.push((arg, value));
            }
            word if !word.starts_with('-') => words.push(word),
            _ => return Err(format!("{arg} is no option. `recagent rules --help` says more.")),
        }
    }
    let option = |name: &str| options.iter().find(|(known, _)| *known == name).map(|(_, value)| *value);
    let what = words.first().copied().unwrap_or("list");
    if what != "add" && (!command.is_empty() || options.iter().any(|(name, _)| *name != "--user")) {
        return Err(format!("`recagent rules {what}` takes no such option. `recagent rules --help` says more."));
    }

    let root = is_root();
    if !root && (matches!(what, "add" | "on" | "try") || option("--user").is_some()) {
        let why = if matches!(what, "add" | "on" | "try") { "a rule starts an AI later, so this needs root" } else { "the rules of another account need an administrator" };
        let administrator = is_admin(caller());
        let mut typed = words.join(" ");
        let user = option("--user").map(str::to_owned).or_else(|| (!administrator).then(|| account_name(caller())));
        if let Some(user) = user {
            typed += &format!(" --user {user}");
        }
        if what == "add" {
            typed += " ...";
        }
        let who = match what {
            _ if system::is_container() => "Run the same from outside",
            _ if administrator => "Run the same with sudo",
            "add" => "An administrator can make it",
            _ => "An administrator runs",
        };
        return Err(format!("{why}. {who}: {}", system::typed(&format!("sudo recagent rules {}", typed.trim_start()))));
    }
    let uid = if root { Some(whose(option("--user"))?) } else { None };
    let other = uid.is_some_and(|uid| uid != caller());

    let what = match words[..] {
        [] | ["list"] => Do::List,
        ["off"] => Do::Off,
        ["on"] => Do::On,
        ["show", name] => Do::Show(name.to_owned()),
        ["remove", name] => Do::Remove(name.to_owned()),
        ["try", name] => Do::Try(name.to_owned()),
        ["add", name] => {
            let number = |name: &str, usual: u64| match option(name) {
                None => Ok(usual),
                Some(text) => text.parse().map_err(|_| format!("{name} needs a whole number.")),
            };
            let event = option("--event").and_then(Kind::parse).filter(|kind| !system::is_container() || *kind == Kind::DiskNearlyFull);
            let kinds = if system::is_container() { "disk_nearly_full, the one that can happen in a container" } else { KINDS };
            let event = event.ok_or_else(|| format!("name the event: --event with one of {kinds}."))?;
            let may = match option("--may") {
                None | Some("look") => May::Look,
                Some("fix") => May::Fix,
                Some(_) => return Err("--may is look or fix.".to_owned()),
            };
            let text = |name: &str| option(name).map(str::to_owned);
            let mut rule = Rule {
                name: name.to_owned(),
                event,
                service: text("--service"),
                mount: text("--mount"),
                agent: text("--agent"),
                command,
                instructions: text("--instructions").unwrap_or_else(|| "?".to_owned()),
                may,
                longest_minutes: number("--longest", 20)?,
                pause_minutes: number("--pause", 10)?,
                per_day: usize::try_from(number("--per-day", 3)?).unwrap_or(usize::MAX),
            };
            // Before it waits for the instructions.
            rule = rule.checked()?;
            if option("--instructions").is_none() {
                if is_terminal(0) {
                    say(&format!("type the instructions for {}, and end them with Ctrl+D on a line of its own:", rule.agent.as_deref().unwrap_or("the command").trim()));
                }
                let mut read = Vec::new();
                io::stdin().take(rules::LARGEST).read_to_end(&mut read).map_err(|error| format!("the instructions could not be read ({error})."))?;
                rule.instructions = String::from_utf8(read).map_err(|_| "the instructions are not text.".to_owned())?;
                rule = rule.checked()?;
            }
            Do::Add(Box::new(rule))
        }
        _ => return Err("`recagent rules` does not know that. `recagent rules --help` says more.".to_owned()),
    };
    Ok(Ask { uid, other, what })
}

fn in_words(said: &Said, all: bool, uid: u32, other: bool) -> String {
    let mut text = if said.text.is_empty() { String::new() } else { said.text.clone() + "\n" };
    let Some(shown) = &said.rules else { return text };
    if said.on == Some(false) {
        text += &format!("The rules are off. {}\n", next_step("To turn them on", "sudo recagent rules on", uid, other));
    }
    if shown.is_empty() {
        text += "There is no rule. `recagent rules --help` says how to make one.\n";
    }
    for Shown { rule, added, starts, state } in shown {
        let word = |value: serde_json::Result<serde_json::Value>| value.ok().and_then(|name| name.as_str().map(str::to_owned)).unwrap_or_default();
        let filter = rule.service.as_ref().or(rule.mount.as_ref()).map(|filter| format!(" {filter}")).unwrap_or_default();
        let agent = rule.agent.clone().unwrap_or_else(|| rule.command.join(" "));
        let (event, may) = (word(serde_json::to_value(rule.event)), word(serde_json::to_value(rule.may)));
        let count = |number: usize| if number == 1 { "start" } else { "starts" };
        if !all {
            text += &format!("{}: {} it starts {}, may {may}. {state}, {starts} of {} {} in 24 hours\n", rule.name, rule.when(), list::plain(&agent), rule.per_day, count(rule.per_day));
            continue;
        }
        text += &format!(
            "Rule:          {}\nEvent:         {event}{filter}\nAgent:         {}\nMay:           {may}\nLimits:        {} min a run, {} min between starts, {} {} in 24 hours\nMade:          {}\nNow:           {state}, {starts} {} in the last 24 hours\nInstructions:\n{}\n",
            rule.name,
            printable(&agent),
            rule.longest_minutes,
            rule.pause_minutes,
            rule.per_day,
            count(rule.per_day),
            list::local(*added),
            count(*starts),
            printable(rule.instructions.trim_end())
        );
    }
    text
}

/// Text for a terminal: an AI may have written it.
fn printable(text: &str) -> String {
    text.chars().map(|letter| if letter.is_control() && !matches!(letter, '\n' | '\t') { '?' } else { letter }).collect()
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The account of the person at the keyboard: behind sudo the one that called it, and 0 when
/// that is root itself.
fn caller() -> u32 {
    if is_root() {
        let sudo = std::env::var("SUDO_UID").ok().and_then(|uid| uid.parse().ok());
        let named = |name: &CStr| account_id(name).filter(|&uid| uid != 0);
        let doas = || std::env::var("DOAS_USER").ok().and_then(|name| named(&CString::new(name).ok()?));
        let container = || system::is_container().then(|| named(system::CONTAINER_ACCOUNT)).flatten();
        sudo.or_else(doas).or_else(container).unwrap_or(0)
    } else {
        // SAFETY: getuid has no preconditions and cannot fail.
        unsafe { libc::getuid() }
    }
}

/// For root: the account it names, else the one that called sudo.
fn whose(name: Option<&str>) -> Result<u32, String> {
    let uid = match name {
        Some(name) => CString::new(name).ok().and_then(|name| account_id(&name)).ok_or(format!("there is no account {name}."))?,
        None => caller(),
    };
    if uid == 0 {
        return Err("name the account whose AI it is: --user NAME".to_owned());
    }
    Ok(uid)
}

/// Asks for the stop, of the own account or as root of `uid`, and waits for its end.
fn stop(uid: Option<u32>) -> Result<String, String> {
    let socket = UnixStream::connect(wire::STOP_SOCKET).map_err(|error| {
        format!("nothing was stopped: {} does not answer ({error}). {}", wire::STOP_SOCKET, system::start_it("recagent-stop.socket"))
    })?;
    if let Some(uid) = uid {
        let own = if uid == caller() { " own" } else { "" };
        writeln!(&socket, "{uid}{own}").map_err(|error| format!("nothing was stopped: the request could not be sent ({error})."))?;
    }
    match wire::read_frame(&socket) {
        Ok((wire::STOPPED, text, _)) => Ok(String::from_utf8_lossy(&text).into_owned() + "\n"),
        Ok((_, why, _)) => Err(String::from_utf8_lossy(&why).into_owned()),
        Err(error) => Err(format!("the connection broke ({error}). Run it again: a stop that is done does no harm.")),
    }
}

fn resume(uid: u32) -> Result<String, String> {
    let name = account_name(uid);
    match power::turn_on(uid) {
        Ok(true) if uid == caller() => Ok(format!("{name}'s AI is on again. Start it with: recagent run PROGRAM\n")),
        Ok(true) => Ok(format!("{name}'s AI is on again. {name} starts it with: recagent run PROGRAM\n")),
        Ok(false) => Ok(format!("{name}'s AI was on already.\n")),
        Err(error) => Err(format!("{name}'s AI could not be turned on again ({error}).")),
    }
}

// ---------------------------------------------------------------- starting

/// One line on standard error, which may be closed.
fn say(what: &str) {
    let _ = writeln!(io::stderr(), "recagent: {what}");
}

/// How a program is started as the person's AI.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// `recagent run`: so, or not at all.
    Run,
    /// `recagent open`, which Recipe's start scripts use in place of the program itself: where
    /// nobody can be asked, or it cannot be an AI's, it starts as if recagent were not there.
    Open,
}

/// Set to 1 by the menu entries that Recipe makes. The program never gets it.
const WINDOW: &[u8] = b"RECAGENT_WINDOW=";

/// Why the program was not started: a sentence for the person.
enum NotStarted {
    /// Before anybody was asked for a password.
    Unasked(String),
    /// After that, or because the AI is stopped.
    Refused(String),
}
use NotStarted::{Refused, Unasked};

fn run(program: &[OsString], how: How) -> ExitCode {
    let args: Vec<CString> = program.iter().filter_map(|arg| CString::new(arg.clone().into_vec()).ok()).collect();
    let (marks, env): (Vec<CString>, Vec<CString>) = environment().into_iter().partition(|entry| entry.to_bytes().starts_with(WINDOW));
    let terminals = [0, 1, 2].map(is_terminal);
    // A start from a menu: what the person has to know goes to their desktop too.
    let from_menu = how == How::Open && !terminals.contains(&true) && marks.iter().any(|entry| entry.to_bytes() == [WINDOW, b"1"].concat());
    let tell = |what: &str| {
        say(what);
        if from_menu {
            let _ = notice::show(what, false);
        }
    };
    let directly = || {
        // Rust ignores this signal, and the program would too.
        // SAFETY: the call sets the default action, which is always a valid one.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        let (code, why) = become_program(&args, &env);
        tell(&why);
        ExitCode::from(code)
    };
    // The word of a system that lies about it costs nothing: the program then starts as it
    // would without this command.
    if in_own_mark() {
        return directly();
    }
    if how == How::Open {
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        if is_root() || !is_admin(uid) {
            return directly();
        }
        // Where a sandbox hides whether it is, the launcher looks.
        if power::is_on(uid).is_ok_and(|on| !on) {
            tell(&power::refusal(uid, false).unwrap_or_default());
            return ExitCode::from(NOT_STARTED);
        }
        // In a container nobody is asked. An AI that may only look has no way to the launcher.
        let asks = !system::is_container() || is_looking();
        if asks && !from_menu && !terminals.contains(&true) {
            return directly();
        }
        // Many desktop apps allow one copy: a second start hands over to the first and ends.
        if from_menu && list::runs(uid, &args[0].to_string_lossy()).unwrap_or(false) {
            return directly();
        }
    }
    match start(&args, &env, terminals, from_menu, &tell) {
        Ok(status) => status,
        Err(Unasked(why)) if how == How::Open => {
            // The reason is a sentence of its own here.
            let (first, rest) = why.split_at(why.chars().next().map_or(0, char::len_utf8));
            let name = list::plain(list::file_name(&args[0].to_string_lossy()));
            tell(&format!("{name} starts without root. {}{rest}", first.to_uppercase()));
            directly()
        }
        Err(Unasked(why) | Refused(why)) => {
            tell(&why);
            ExitCode::from(NOT_STARTED)
        }
    }
}

/// Has the launcher start the program in a mark, and stays until it has ended.
fn start(args: &[CString], env: &[CString], terminals: [bool; 3], from_menu: bool, tell: &dyn Fn(&str)) -> Result<ExitCode, NotStarted> {
    let folder = match std::env::current_dir() {
        Ok(folder) => CString::new(folder.into_os_string().into_vec()).unwrap_or_default(),
        Err(error) => return Err(Unasked(format!("this folder cannot be used ({error}). Go to another one and try again."))),
    };

    let mut terminal = Terminal::find(terminals);
    if terminal.is_none() && terminals.contains(&true) {
        return Err(Unasked("the terminal could not be opened.".to_owned()));
    }
    let (rows, columns) = terminal.as_ref().map_or((0, 0), |terminal| terminal.size());
    // SAFETY: umask only swaps a number of this process, which has one thread.
    let umask = unsafe {
        let umask = libc::umask(0o077);
        libc::umask(umask);
        umask
    };
    let request = Request { folder, args: args.to_vec(), env: env.to_vec() };
    let Some(message) = request.encode(terminals, umask, rows, columns) else {
        return Err(Unasked("the arguments and the environment are too large together (4 MiB at most).".to_owned()));
    };

    let socket = UnixStream::connect(wire::SOCKET).map_err(|error| {
        Unasked(format!("the launcher does not answer at {} ({error}). {}", wire::SOCKET, system::start_it("recagent.socket")))
    })?;
    // A terminal is named, not sent: the program must not share it with the person's others.
    let streams: Vec<RawFd> = (0..3).filter(|&stream| !terminals[stream as usize]).collect();
    // The launcher may refuse before it has read everything; its answer says why.
    let _ = wire::send(&socket, &message, &streams);
    drop(message);
    let mut answer = wire::read_frame(&socket);
    let token = match &answer {
        Ok((wire::ASK, token, _)) => Some(token.clone()),
        Ok((wire::STARTED, ..)) => None,
        // Before the signals are blocked, which the program would get so.
        _ => return Err(not_started(answer, Unasked)),
    };
    if let Some(token) = &token {
        if from_menu {
            // The launcher asks, in a window. Should this command end meanwhile, the window goes.
            let _ = wire::send(&socket, &[wire::WINDOW], &[]);
            answer = wire::read_frame(&socket);
        } else {
            ask_password(&args[0].to_string_lossy(), token).map_err(Refused)?;
        }
    }
    // Not before the password: a blocked Ctrl-C would not end the question for it.
    let signals = signals().map_err(|error| Refused(format!("the signals could not be set up ({error}).")))?;
    if token.is_some() && !from_menu {
        // A launcher that stopped waiting says why in its answer.
        let _ = wire::send(&socket, &[wire::DONE], &[]);
        answer = wire::read_frame(&socket);
    }
    let master = match answer {
        Ok((wire::STARTED, note, master)) => {
            if !note.is_empty() {
                tell(&String::from_utf8_lossy(&note));
            }
            master.map(File::from)
        }
        _ => return Err(not_started(answer, Refused)),
    };

    let outcome = relay(&socket, &signals, master, terminal.as_mut());
    // The terminal is as it was before anything more is said.
    drop(terminal);
    match outcome {
        Ok(Outcome::Ended(status)) => Ok(ExitCode::from(status)),
        Ok(Outcome::Refused(why)) => Err(Refused(why)),
        Err(error) => Err(Refused(format!("the connection to the launcher broke ({error}), and the program is stopped."))),
    }
}

/// What an answer that is no start says. `kind` is what it is, but that the AI is stopped.
fn not_started(answer: io::Result<(u8, Vec<u8>, Option<OwnedFd>)>, kind: fn(String) -> NotStarted) -> NotStarted {
    match answer {
        Ok((wire::OFF, why, _)) => Refused(String::from_utf8_lossy(&why).into_owned()),
        Ok((_, why, _)) => kind(String::from_utf8_lossy(&why).into_owned()),
        Err(error) => kind(format!(
            "the launcher ended the connection ({error}). It takes 64 programs of one account at a time; `{}` has more.",
            system::log_of_unit("recagent.socket")
        )),
    }
}

/// Has the person give their password to sudo, which then notes for the launcher that they
/// did. With a command `-k` makes sudo pass over a password it remembers. It asks on the
/// terminal itself.
fn ask_password(program: &str, token: &[u8]) -> Result<(), String> {
    let token = std::str::from_utf8(token).ok().filter(|token| wire::is_token(token));
    let Some(token) = token else { return Err("the launcher did not ask in a way this command understands, so nothing was started.".to_owned()) };
    say(&format!("this starts {} as your AI. It then has root without asking again.", list::plain(list::file_name(program))));
    let asked = Command::new("/usr/bin/sudo")
        .args(["-k", "--", serve::LAUNCHER, "--yes", token])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status();
    if asked.is_ok_and(|status| status.success()) {
        Ok(())
    } else {
        Err("not started: the password was not given. Without a terminal it cannot be asked for, so start it from a terminal.".to_owned())
    }
}

/// The environment as it is, with entries that Rust leaves out.
fn environment() -> Vec<CString> {
    extern "C" {
        static environ: *const *const c_char;
    }
    let mut entries = Vec::new();
    // SAFETY: `environ` is null or an array of C strings with a null at the end, and nothing
    // in this program, which has one thread, changes it.
    unsafe {
        let mut entry = environ;
        while !entry.is_null() && !(*entry).is_null() {
            entries.push(CStr::from_ptr(*entry).to_owned());
            entry = entry.add(1);
        }
    }
    entries
}

/// The signals that end this command or concern its terminal, as a file to read them from.
fn signals() -> io::Result<File> {
    // SAFETY: `set` is made empty before it is filled and used, and signalfd returns a new
    // descriptor that belongs to this process alone.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGWINCH, libc::SIGCONT] {
            libc::sigaddset(&mut set, signal);
        }
        checked(libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()))?;
        Ok(File::from_raw_fd(checked(libc::signalfd(-1, &set, libc::SFD_CLOEXEC))?))
    }
}

fn next_signal(signals: &mut File) -> io::Result<c_int> {
    let mut record = [0; size_of::<libc::signalfd_siginfo>()];
    signals.read_exact(&mut record)?;
    // Its first field, ssi_signo.
    Ok(c_int::from_ne_bytes([record[0], record[1], record[2], record[3]]))
}

// ---------------------------------------------------------------- the person's terminal

struct Terminal {
    /// What the person types comes from here, when this command may read it.
    input: Option<File>,
    output: File,
    /// How it was before this command changed it.
    before: Option<libc::termios>,
    /// Standard output goes elsewhere, perhaps to another program that writes to this terminal.
    piped: bool,
}

impl Terminal {
    /// The person's terminal, when one of the standard streams is one.
    fn find(terminals: [bool; 3]) -> Option<Self> {
        let named = [1, 2, 0].into_iter().find(|&stream| terminals[stream as usize])?;
        // The program may ask on its terminal (`/dev/tty`) also when its input is a file.
        let own = OpenOptions::new().read(true).write(true).open("/dev/tty").ok();
        let input = if terminals[0] { duplicate(0) } else { own.as_ref().and_then(|own| own.try_clone().ok()) };
        // Standard input may be open for reading alone.
        let output = if named == 0 { own.or_else(|| duplicate(0)) } else { duplicate(named) }?;
        Some(Self { input, output, before: None, piped: !terminals[1] })
    }

    fn size(&self) -> (u16, u16) {
        let mut size = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: the kernel writes a winsize into `size`.
        unsafe { libc::ioctl(self.output.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
        (size.ws_row, size.ws_col)
    }

    /// Hands every key to the program, Ctrl-C included. Not from the background: a command
    /// started with `&` leaves the terminal alone, as any other does.
    fn take(&mut self) {
        let Some(input) = &self.input else { return };
        let fd = input.as_raw_fd();
        // SAFETY: `modes` is of the type these calls read and write, all-zero is a valid one,
        // and the other calls touch no memory.
        unsafe {
            let front = libc::tcgetpgrp(fd);
            if front >= 0 && front != libc::getpgrp() {
                // Nor is there anything to put back: the shell did that.
                self.before = None;
                return;
            }
            let mut modes: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut modes) != 0 {
                return;
            }
            let before = *self.before.get_or_insert(modes);
            modes = before;
            libc::cfmakeraw(&mut modes);
            // What that other program writes keeps its line ends.
            if self.piped {
                modes.c_oflag = before.c_oflag;
            }
            libc::tcsetattr(fd, libc::TCSADRAIN, &modes);
        }
    }

    /// Whether this command has a terminal to read, but not the use of it.
    fn is_behind(&self) -> bool {
        self.before.is_none() && self.input.is_some()
    }

    /// The descriptor to wait on for keys, when this command has the terminal.
    fn keys(&self) -> Option<RawFd> {
        self.before.as_ref().and(self.input.as_ref()).map(AsRawFd::as_raw_fd)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if let (Some(before), Some(input)) = (&self.before, &self.input) {
            // SAFETY: `before` is what tcgetattr filled in.
            unsafe { libc::tcsetattr(input.as_raw_fd(), libc::TCSADRAIN, before) };
        }
    }
}

fn duplicate(stream: RawFd) -> Option<File> {
    // SAFETY: the call returns a new descriptor that belongs to this process alone.
    unsafe {
        let fd = checked(libc::fcntl(stream, libc::F_DUPFD_CLOEXEC, 3)).ok()?;
        Some(OwnedFd::from_raw_fd(fd).into())
    }
}

// ---------------------------------------------------------------- until the program ends

enum Outcome {
    Ended(u8),
    Refused(String),
}

/// Waits for the program's end, and until then carries keys to its terminal and output from
/// it. Leaving, for whatever reason, closes the connection, which ends the program.
fn relay(socket: &UnixStream, signals: &File, mut master: Option<File>, mut terminal: Option<&mut Terminal>) -> io::Result<Outcome> {
    let mut signals = signals.try_clone()?;
    if let Some(master) = &master {
        // A program that does not read its keys must not keep its output from being read.
        // SAFETY: the calls touch no memory.
        unsafe {
            let flags = checked(libc::fcntl(master.as_raw_fd(), libc::F_GETFL))?;
            checked(libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK))?;
        }
        if let Some(terminal) = terminal.as_mut() {
            terminal.take();
        }
        // The person's terminal may have another size than before the password.
        resize(Some(master), terminal.as_deref());
    }
    let mut typed: Vec<u8> = Vec::new();
    loop {
        let keys = match (&master, &terminal) {
            (Some(_), Some(terminal)) if typed.is_empty() => terminal.keys(),
            _ => None,
        };
        let more = if typed.is_empty() { 0 } else { libc::POLLOUT };
        // In the background, look once a second whether `fg` has changed that.
        let behind = master.is_some() && terminal.as_ref().is_some_and(|terminal| terminal.is_behind());
        let [end, signal, key, output] = wait(
            [
                (Some(socket.as_raw_fd()), libc::POLLIN),
                (Some(signals.as_raw_fd()), libc::POLLIN),
                (keys, libc::POLLIN),
                (master.as_ref().map(AsRawFd::as_raw_fd), libc::POLLIN | more),
            ],
            if behind { 1000 } else { -1 },
        )?;
        if let (true, Some(terminal)) = (behind, terminal.as_mut()) {
            terminal.take();
        }

        if signal != 0 {
            match next_signal(&mut signals)? {
                libc::SIGWINCH => resize(master.as_ref(), terminal.as_deref()),
                libc::SIGCONT => {
                    // The shell has put its own settings back meanwhile.
                    if let (Some(_), Some(terminal)) = (&master, terminal.as_mut()) {
                        terminal.take();
                    }
                    resize(master.as_ref(), terminal.as_deref());
                }
                signal => return Ok(Outcome::Ended(128 + signal as u8)),
            }
        }
        if key != 0 {
            if let Some(terminal) = terminal.as_mut() {
                let mut bytes = [0; 4096];
                match terminal.input.as_mut().map(|input| input.read(&mut bytes)) {
                    Some(Ok(count)) if count > 0 => typed.extend_from_slice(&bytes[..count]),
                    Some(Err(error)) if retry(&error) => {}
                    // The terminal is gone.
                    _ => return Ok(Outcome::Ended(128 + libc::SIGHUP as u8)),
                }
            }
        }
        if output & !libc::POLLOUT != 0 && !copy_output(&mut master, terminal.as_deref_mut()) {
            return Ok(Outcome::Ended(128 + libc::SIGHUP as u8));
        }
        if let (false, Some(program)) = (typed.is_empty(), master.as_mut()) {
            match program.write(&typed) {
                Ok(count) => drop(typed.drain(..count)),
                Err(error) if retry(&error) => {}
                Err(_) => typed.clear(),
            }
        }
        if end != 0 {
            let outcome = match wire::read_frame(socket)? {
                (wire::ENDED, status, _) => Outcome::Ended(status.first().copied().unwrap_or(NOT_STARTED)),
                (_, why, _) => Outcome::Refused(String::from_utf8_lossy(&why).into_owned()),
            };
            // What it wrote last is still in the terminal.
            while let Some(program) = &master {
                let [output] = wait([(Some(program.as_raw_fd()), libc::POLLIN)], LAST_OUTPUT)?;
                if output == 0 || !copy_output(&mut master, terminal.as_deref_mut()) {
                    break;
                }
            }
            return Ok(outcome);
        }
    }
}

/// Copies what the program wrote. Forgets the master when the program's end of it is closed;
/// false when the person's terminal is gone.
fn copy_output(master: &mut Option<File>, terminal: Option<&mut Terminal>) -> bool {
    let (Some(program), Some(terminal)) = (master.as_mut(), terminal) else { return true };
    let mut bytes = [0; 16384];
    match program.read(&mut bytes) {
        Ok(count) if count > 0 => write_all(&mut terminal.output, &bytes[..count]),
        Err(error) if retry(&error) => true,
        _ => {
            *master = None;
            true
        }
    }
}

/// Another program may have set the person's terminal not to block.
fn write_all(output: &mut File, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match output.write(bytes) {
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if wait([(Some(output.as_raw_fd()), libc::POLLOUT)], -1).is_err() {
                    return false;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

fn retry(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
}

/// The kernel tells the program with SIGWINCH.
fn resize(master: Option<&File>, terminal: Option<&Terminal>) {
    if let (Some(master), Some(terminal)) = (master, terminal) {
        let (ws_row, ws_col) = terminal.size();
        let size = libc::winsize { ws_row, ws_col, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: the kernel reads a winsize from `size`.
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }
}

/// Waits until one of `watched` is ready, `limit` milliseconds at most, or without a limit
/// for -1. What happened to each; nothing for the ones that are absent.
fn wait<const N: usize>(watched: [(Option<RawFd>, i16); N], limit: c_int) -> io::Result<[i16; N]> {
    // The kernel passes over a descriptor below 0.
    let mut polled = watched.map(|(fd, events)| libc::pollfd { fd: fd.unwrap_or(-1), events, revents: 0 });
    loop {
        // SAFETY: `polled` is an array of N entries, which the kernel fills in.
        match checked(unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, limit) }) {
            Ok(_) => return Ok(polled.map(|entry| entry.revents)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}
