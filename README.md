# recagent

The person's AI and root (`docs/ai-accounts.md`), on the systems with sudo and
systemd: LevitateOS and EmberOS.

A mark is the control group `/agent.slice/agent-<uid>-<n>.service`, seen from
the first cgroup and user namespaces. root's launcher makes it, and sudo asks no
password inside it.

| Program | Who runs it | What it does |
|---|---|---|
| `/usr/bin/recagent` | the person | `recagent run PROGRAM [ARGUMENT...]` starts a program in a mark; `list`, `stop`, `resume` and `notice` |
| `/usr/libexec/recagent/recagent-launcher` | systemd, as root, for each connection | decides, records, starts the unit; with `--stop` it is the stop switch |
| `/usr/libexec/recagent/recagent-start` | systemd, in the mark | as the person: becomes the program; as root, `--ended`: notes how it ended |
| `/usr/libexec/recagent/recagent-check` | sudo's PAM stack | says whether the caller is in a mark, and notes what a sudo in one leaves behind |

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
account outside `wheel`; an account whose AI is stopped, or where that cannot be
read; a caller with `no_new_privs`, without the full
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
| `/var/lib/recagent/marks.1` | the record before that one. At 2 MiB the record begins anew, with the starts of the marks that still run |
| `/run/recagent/stop.sock` | the stop switch, for everybody |
| `/var/lib/recagent/off/<uid>` | that account's AI is stopped |
| `/run/recagent/sudo/`, `/run/recagent/ledger/`, `/var/lib/recagent/ledger/` | what each open sudo in a mark found, the units an AI started, and those it made a file or a link for |
| `/usr/share/recagent/` | the release's `/etc/pam.d/sudo`, `sudo-session` and `/etc/sudoers.d/agent-mark`; the launcher names those that differ, and starts the program |

The units and the folders' tmpfiles rule are in `dist/`. The record has the
program's name and the number of its arguments, not their text.

## recagent list

The marks that run now, from systemd, with the program from the record: the
account's own, or with `--all` everybody's. It needs no root. Outside `wheel` the
record is closed and the program is "not known". `--json` prints
`{"on": true, "marks": [{"unit", "uid", "account", "program", "since"}]}`, with
`since` in seconds since 1970; `on` says whether the caller's AI may work.

## recagent stop, sudo recagent resume

`recagent stop` asks for no password and works from any process of the account,
in a sandbox and in a mark too. Connecting to `stop.sock` is the whole request.
The socket is not the launcher's, because an AI that holds all its account's
connections there must not keep the person from stopping it. In this order root

1. writes that the AI is off, on the disk;
2. kills every mark of the account with `cgroup.kill`, and the login sessions
   opened from inside one (`sudo su -`);
3. stops the units on the account's ledger, and kills those that take longer than
   ten seconds;
4. removes what sudo remembers of the account;
5. says what it ended and stopped, and which units start again with the computer.
   It removes and disables no file.

A mark that is being started does not get by: `recagent-start` looks whether the
AI is off when its unit is there, so either it sees that, or its unit was there
for step 2.

While it is off the launcher refuses and `recagent-check auth` says no.
`sudo recagent resume` turns it on again. An administrator does both for another
account with `--user NAME`.

### The ledger

sudo's session step runs `recagent-check opened` and `recagent-check closed`. The
first notes the units that run and the unit files there are, the second puts what
is new on the ledger, with the service of a new timer. A sudo that was killed is
closed by the next one, by the end of the mark or by the stop. Whatever goes wrong
there, sudo goes on.

It goes by time, not by who asked systemd:

- What anybody else starts while the AI has a sudo open counts as the AI's. A
  long root shell in a mark makes that likely. Login sessions, other marks and
  the release's own units that start by themselves are left alone.
- What the AI's units start later by themselves is missed, and so are a unit
  that ran before and got another file, cron and at jobs, and what the AI starts
  without sudo in the person's own service manager (`systemd-run --user`), which
  has no root.
- Root in a mark can change the ledger and the record, and leave its control
  group. The stop is for an AI that does not hide.

A unit that recmcp starts for a call from inside a mark comes from a sudo of that
mark, so it is on the ledger.

## recagent notice

One line for each program that was started as the person's AI since they last saw
it, and nothing when there is none. `/etc/profile.d/recagent-notice.sh` runs it in
interactive login shells and `/etc/xdg/autostart/recagent-notice.desktop` with
`--desktop`, through `notify-send`, where that is installed. It gives up after two
seconds (30 on the desktop). What was shown is in
`~/.local/state/recagent/seen`, so the person's own programs can hide it.

## recagent-check

`distro/builder/os-recipes/sudo.rhai` writes the PAM lines.

| Call | Yes (exit 0) when |
|---|---|
| `recagent-check auth` | the real user is not root, the caller is in a mark of that user with `agentmark` among its supplementary groups, Yama's `ptrace_scope` is at least 1, the user is in `wheel` now, and their AI is not stopped |
| `recagent-check session` | the caller is in a mark of any user |
| `recagent-check opened`, `closed` | the ledger has noted it; nothing depends on the answer |

Every other call and every error is a no (exit 1).

`agentmark` is a system group without members. `/etc/sudoers.d/agent-mark`
(`distro/builder/os-recipes/sudo-rs/agent-mark.sudoers`) scopes sudo's settings
for marked processes to it, so the person's own terminals keep sudo's memory.
