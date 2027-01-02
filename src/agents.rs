//! The agent programs that recagent can start with nobody there: how each runs once without
//! asking anything, and what it needs in a private copy where its AI may only look.

use std::ffi::CString;

use crate::mark::Account;

pub struct Agent {
    pub name: &'static str,
    /// It reads its instructions on standard input, asks for no permission and ends by itself.
    pub args: &'static [&'static str],
    /// Nothing when it cannot work inside the walls of `look`.
    pub copy: Option<Copy>,
}

/// The folder of an agent program, made anew for one run. The rest of the original stays
/// readable where it is.
pub struct Copy {
    /// The variable that names it to the program.
    pub variable: &'static str,
    /// Paths in the home folder, and their names in the copy.
    pub files: &'static [(&'static str, &'static str)],
    /// The one of them, by its name in the copy, that holds the sign-in, as JSON.
    pub sign_in: &'static str,
}

pub(crate) const AGENTS: [Agent; 3] = [
    Agent {
        name: "claude",
        args: &["-p", "--dangerously-skip-permissions"],
        copy: Some(Copy {
            variable: "CLAUDE_CONFIG_DIR",
            files: &[
                (".claude/.credentials.json", ".credentials.json"),
                (".claude/settings.json", "settings.json"),
                (".claude/CLAUDE.md", "CLAUDE.md"),
                (".claude.json", ".claude.json"),
            ],
            sign_in: ".credentials.json",
        }),
    },
    Agent {
        name: "codex",
        // The walls or the mark are its limits: its own sandbox needs what they take away.
        args: &["exec", "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox", "-"],
        copy: Some(Copy {
            variable: "CODEX_HOME",
            files: &[(".codex/auth.json", "auth.json"), (".codex/config.toml", "config.toml"), (".codex/AGENTS.md", "AGENTS.md")],
            sign_in: "auth.json",
        }),
    },
    Agent {
        name: "opencode",
        // Without --standalone the person's own background server does the work, outside the mark.
        args: &["run", "--standalone", "--auto"],
        // It talks to its own server over 127.0.0.1, which the walls close.
        copy: None,
    },
];

/// The agent program that `program`, a name or a path, is.
pub fn find(program: &str) -> Option<&'static Agent> {
    let name = program.rsplit('/').next()?;
    AGENTS.iter().find(|agent| agent.name == name)
}

pub fn names() -> String {
    AGENTS.map(|agent| agent.name).join(", ")
}

/// The environment of an agent that no session starts: from the account alone.
pub fn environment(account: &Account) -> Vec<CString> {
    let home = account.home.to_bytes();
    let path: Vec<Vec<u8>> = [
        // Recipe's, as the login profile has them, then where people install agent programs.
        "~/.local/share/recipe/profile/bin",
        "/var/lib/recipe/profile/bin",
        "/usr/lib/recipe/profile/bin",
        "~/.local/bin",
        "~/.opencode/bin",
        "~/.bun/bin",
        "~/.npm-global/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/usr/sbin",
        // Folders of their own on AcornOS, and the same two elsewhere.
        "/bin",
        "/sbin",
    ]
    .iter()
    .map(|folder| match folder.strip_prefix('~') {
        Some(below) => [home, below.as_bytes()].concat(),
        None => folder.as_bytes().to_vec(),
    })
    .collect();
    let path = path.join(&b':');
    let name = account.name.to_bytes();
    [("HOME", home), ("USER", name), ("LOGNAME", name), ("SHELL", account.shell.to_bytes()), ("PATH", &path), ("LANG", b"C.UTF-8")]
        .into_iter()
        .filter_map(|(variable, value)| CString::new([variable.as_bytes(), b"=", value].concat()).ok())
        .collect()
}
