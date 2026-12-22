# recagent

The person's AI and root (`docs/ai-accounts.md`), on the systems with sudo and
systemd: LevitateOS and EmberOS.

A mark is the control group `/agent.slice/agent-<uid>-<n>.service`, seen from
the first cgroup and user namespaces. root's launcher makes it, and sudo asks no
password inside it.

| Program | Who runs it | What it does |
|---|---|---|
| `/usr/bin/recagent` | the person | `recagent run PROGRAM [ARGUMENT...]` starts a program in a mark |
| `/usr/libexec/recagent/recagent-launcher` | systemd, as root, for each connection | decides, records, starts the unit |
| `/usr/libexec/recagent/recagent-start` | systemd, in the mark | as the person: becomes the program; as root, `--ended`: notes how it ended |
| `/usr/libexec/recagent/recagent-check` | sudo's PAM stack | says whether the caller is in a mark |

## recagent run

The program runs as the person, with their groups and `agentmark`, and with the
arguments, environment, folder and umask of the caller. It has a session of its
own. Where a standard stream of the caller is a terminal it gets a new terminal,
which the command relays; pipes and files are passed as they are. Everything in
the mark ends when the program ends, or when the command does. Inside a mark of
the same account `recagent run` just starts the program.

| Exit status | |
|---|---|
| the program's own, or 128 + its signal | it ran |
| 125 | recagent did not start it; standard error says why |
| 126, 127 | it cannot be run; there is no such program |

The launcher refuses, each with a sentence that says what to do: root; an
account outside `wheel`; a caller with `no_new_privs`, without the full
capability bounding set, or in a user, pid, mount or cgroup namespace of its own;
a caller in a mark; `ptrace_scope` 0; a request that is not whole within 5
seconds, is over 4 MiB, or sends a terminal along; a start it cannot record. An
error in any of these checks is a refusal too. One account can have 64 running.

| File | |
|---|---|
| `/run/recagent/launcher.sock` | the socket, for everybody |
| `/run/recagent/number` | the last mark's number of this boot |
| `/run/recagent/marks/` | the request on its way to the program, in a pipe that marks alone can open |
| `/var/lib/recagent/marks` | a line of JSON before each start and one after its end, for `wheel` |
| `/usr/share/recagent/` | the release's `/etc/pam.d/sudo`, `sudo-session` and `/etc/sudoers.d/agent-mark`; the launcher names those that differ, and starts the program |

The units and the folders' tmpfiles rule are in `dist/`. The record has the
program's name and the number of its arguments, not their text.

## recagent-check

`distro/builder/os-recipes/sudo.rhai` writes the PAM lines.

| Call | Yes (exit 0) when |
|---|---|
| `recagent-check auth` | the real user is not root, the caller is in a mark of that user with `agentmark` among its supplementary groups, Yama's `ptrace_scope` is at least 1, and the user is in `wheel` now |
| `recagent-check session` | the caller is in a mark of any user |

Every other call and every error is a no (exit 1).

`agentmark` is a system group without members. `/etc/sudoers.d/agent-mark`
(`distro/builder/os-recipes/sudo-rs/agent-mark.sudoers`) scopes sudo's settings
for marked processes to it, so the person's own terminals keep sudo's memory.
