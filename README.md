# recagent

Give your AI agent root on your own computer, see what runs, and stop all of it
with one command.

```sh
recagent run claude      # or codex, opencode, any program
recagent list            # which AIs run now
recagent stop            # end them all, and the services they started
sudo recagent resume     # allow them again
```

An agent that you installed with Recipe needs no `recagent run`: type `claude`, or
click it in the menu, and it starts as your AI.

Your agent runs as you. Your password is asked once, when it starts; `sudo`
inside it then asks for nothing. Your own terminals keep asking.
Every start is recorded, and when the agent ends, the programs it started end
with it. What it started as a service stays until you run `recagent stop`. A
rule can also start an agent by itself when a service fails, a disk is nearly
full, a new release is out or the computer fell back to its other root. Only an
administrator's agent can have root.

An agent with root can do everything you can do with `sudo`. recagent does not
limit that; it makes it visible and lets you stop it. The stop is for an agent
that does not hide itself.

recagent is made for [LevitateOS](https://github.com/LevitateOS/LevitateOS),
EmberOS, AcornOS and the container AcornOCI. It relies on the sudo and PAM
settings of those systems and is not a program to install on another
distribution. The design and its reasons are in
[docs/ai-accounts.md](https://github.com/LevitateOS/LevitateOS/blob/master/docs/ai-accounts.md) of the LevitateOS repository.

## Get and build it

recagent is built inside the LevitateOS repository, with the crates it shares.
You need Rust 1.93 or newer.

```sh
git clone --recurse-submodules https://github.com/LevitateOS/LevitateOS.git
cd LevitateOS
cargo build --release -p recagent
```

This makes `recagent`, `recagent-launcher`, `recagent-start` and `recagent-check`
in `target/release`. The services that go with them are in `dist/`.

## How it works

This describes the systems with systemd. "Without systemd" says what differs on
AcornOS and in AcornOCI.

A mark is the control group `/agent.slice/agent-<uid>-<n>.service`, seen from
the first cgroup and user namespaces. root's launcher makes it, and sudo asks no
password inside it.

| Program | Who runs it | What it does |
|---|---|---|
| `/usr/bin/recagent` | the person | `recagent run PROGRAM [ARGUMENT...]` starts a program in a mark, `recagent open` does so for the start scripts of Recipe; `list`, `stop`, `resume`, `notice` and `rules` |
| `/usr/libexec/recagent/recagent-launcher` | systemd, as root, for each connection | decides, records, starts the unit; with `--stop` it is the stop switch, and with `--watch` the watcher of the rules. With `--yes`, run through sudo by `recagent run`, it notes that the password was given |
| `/usr/libexec/recagent/recagent-start` | systemd, in the mark | as the person: becomes the program, with `--look` behind the walls below; as root, `--ended`: notes how it ended |
| `/usr/libexec/recagent/recagent-check` | sudo's PAM stack | says whether the caller is in a mark, and notes what a sudo in one leaves behind |

## recagent run

The launcher starts nothing before the person has given their password. It checks
the caller and the request, then sends the client a number of 32 hex digits. The
client says which program it starts and runs `sudo -k -- recagent-launcher --yes
NUMBER`, so sudo asks on the terminal, also when it remembers a password. That
leaves `/run/recagent/yes-NUMBER`, which only root can write. The client then
sends one byte, and the launcher starts the program only when the file is there
and is root's; it removes it. It waits 10 minutes. Without a terminal the
password cannot be asked for, and nothing starts. Inside a mark, in a container
and for a rule nothing is asked. An account that sudoers lets use sudo without a
password is not asked either.

The program runs as the person, with their groups and `agentmark`, and with the
arguments, environment, folder and umask of the caller. It has a session of its
own. Where a standard stream of the caller is a terminal it gets a new terminal,
which the command relays; pipes and files are passed as they are. Everything in
the mark ends when the program ends, or when the command does. Inside a mark of
the same account `recagent run` just starts the program.

On a system with two roots recab saves a copy of the settings in `/etc` before an AI with root
starts, also one that a rule starts (`recab settings save`, under systemd in a unit
`recagent-settings-*`): both roots share `/etc`. It shares recmcp's rule, so what comes within an
hour of the last save or change makes no new copy. The start waits two seconds for it at most. While
recab or Recipe is writing, nothing is saved and the AI starts all the same; the log says so.

| Exit status | |
|---|---|
| the program's own, or 128 + its signal | it ran |
| 125 | recagent did not start it; standard error says why |
| 126, 127 | it cannot be run; there is no such program |

The launcher refuses, each with a sentence that says what to do: root; an
account outside `wheel`; an account whose AI is stopped, or where that cannot be
read; a caller with `no_new_privs`, without the full
capability bounding set, or in a user, pid, mount or cgroup namespace of its own;
a caller in a mark; `ptrace_scope` 0; a start without the password; a request that is not whole within 5
seconds, is over 4 MiB, or sends a terminal along; a start it cannot record. An
error in any of these checks is a refusal too. One account can have 64 running.

| File | |
|---|---|
| `/run/recagent/launcher.sock` | the socket, for everybody |
| `/run/recagent/yes-NUMBER` | root's yes for one start, until the launcher has looked |
| `/run/recagent/number` | the last mark's number of this boot |
| `/run/recagent/marks/` | the request on its way to the program, in a pipe that marks alone can open |
| `/var/lib/recagent/marks` | a line of JSON before each start and one after its end, for `wheel` |
| `/var/lib/recagent/marks.1` | the record before that one. At 2 MiB the record begins anew, with the starts of the marks that still run |
| `/run/recagent/stop.sock` | the stop switch, for everybody |
| `/var/lib/recagent/off/<uid>` | that account's AI is stopped |
| `/run/recagent/sudo/`, `/run/recagent/ledger/`, `/var/lib/recagent/ledger/` | what each open sudo in a mark found, the units an AI started, and those it made a file or a link for |
| `/usr/share/recagent/` | the release's `/etc/pam.d/sudo`, `sudo-session` and `/etc/sudoers.d/agent-mark`; the launcher names those that differ, and starts the program |

The units, the folders' tmpfiles rule and the polkit action are in `dist/`. The record
has the program's name, its path when it was started by one, and the number of its
arguments, not their text.

## recagent open

`recagent open PROGRAM [ARGUMENT...]` is what the start scripts use that Recipe makes
for the agents it installs. PROGRAM is the full path in the package; the question,
`list`, the notice and the record say its name. It is `recagent run`, but where that
cannot ask or start, the program starts as it would without recagent. In this order:

| When | Then |
|---|---|
| it is in a mark of the same account | the program starts there, and nothing is asked |
| root, or an account outside `wheel`, starts it | the program starts, without a word |
| the account's AI is stopped | nothing starts, and it says so |
| none of the standard streams is a terminal, as in a script, and it is not a start from a menu | the program starts without root, without a word |
| the launcher does not answer, or refuses before it asked for the password | the program starts without root, and one line says why |
| the password is not given, or something goes wrong after the question | nothing starts, and it says so |

In a container nobody is asked, so the fourth line does not count there.

A menu entry starts the script with `RECAGENT_WINDOW=1`, which the program never gets.
Without a terminal a window of the desktop then asks for the password. The launcher
itself has polkit ask (`pkcheck`, the action `org.levitateos.recagent.start`), about the
process that connected to it, and starts nothing without polkit's yes. Each start asks.
It has 10 minutes, and the window goes when the command does. What goes wrong is shown
as a notification too, where `notify-send` is installed. A program that runs in a mark
of the account already, by its full path, starts without a question and without a mark:
a desktop app that allows one copy then hands over to the one that runs.

## recagent list

The AIs that run now, in a mark or to look only, from systemd, with the program and
the rule from the record: the account's own, or with `--all` everybody's. It needs no root. Outside `wheel` the
record is closed and the program is "not known". `--json` prints
`{"on": true, "marks": [{"unit", "uid", "account", "program", "since", "rule", "may"}]}`, with
`since` in seconds since 1970; `on` says whether the caller's AI may work.

## recagent stop, sudo recagent resume

`recagent stop` asks for no password and works from any process of the account,
in a sandbox and in a mark too. Connecting to `stop.sock` is the whole request.
The socket is not the launcher's, because an AI that holds all its account's
connections there must not keep the person from stopping it. In this order root

1. writes that the AI is off, on the disk;
2. kills every mark of the account and every AI that may only look with `cgroup.kill`, and the login sessions
   opened from inside one (`sudo su -`);
3. stops the units on the account's ledger, and kills those that take longer than
   ten seconds;
4. removes what sudo remembers of the account;
5. says what it ended and stopped, and which units start again with the computer.
   It removes and disables no file.

A mark that is being started does not get by: `recagent-start` looks whether the
AI is off when its unit is there, so either it sees that, or its unit was there
for step 2.

The stop leaves what `recmcp allow` gave: recmcp still lets a program of the
account that was started without recagent change the system. Where such a grant
has not ended, the answer says so and names `sudo recmcp allow none` (`doas` on
AcornOS).

While it is off the launcher refuses and `recagent-check auth` says no.
`sudo recagent resume` turns it on again. An administrator does both for another
account with `--user NAME`. A command that recagent names is one its reader can
use: with `--user NAME` when it is about another account, and for an account
outside `wheel` as what an administrator runs.

### The ledger

sudo's session step runs `recagent-check opened` and `recagent-check closed`. The
first notes the units that run and the unit files there are, the second puts what
is new on the ledger, with the service of a new timer. A sudo that was killed is
closed by the next one, by the end of the mark or by the stop. Whatever goes wrong
there, sudo goes on.

The ledger is discarded once another account has its number.

It goes by time, not by who asked systemd:

- What anybody else starts while the AI has a sudo open counts as the AI's. A
  long root shell in a mark makes that likely. Login sessions, other AIs, the
  watcher of the rules with what is bound to it, and the release's own units that start by themselves are left alone.
- What the AI's units start later by themselves is missed, and so are a unit
  that ran before and got another file, cron and at jobs (AcornOS: see "Without
  systemd"), and what the AI starts
  without sudo in the person's own service manager (`systemd-run --user`), which
  has no root.
- Root in a mark can change the ledger and the record, and leave its control
  group. The stop is for an AI that does not hide.

A unit that recmcp starts for a call from inside a mark comes from a sudo of that
mark, so it is on the ledger.

## recagent rules

A rule starts an agent by itself when something happens, with nobody there
([docs/ai-accounts.md](https://github.com/LevitateOS/LevitateOS/blob/master/docs/ai-accounts.md), section 14). `recagent rules --help` has every option.

```
sudo recagent rules add web --event service_failed --service nginx --agent claude \
    --instructions "Find out why nginx failed. Say what to do."
```

`add` says when the account has no such program yet, and `try` then refuses
without using up a start: a unit of the account's looks for it as a start does
(`recagent-start --find`).

`add`, `try` and `on` need root: in a mark sudo gives it, elsewhere the refusal
names the command. `list`, `show`, `remove` and `off` do not. The account is the
caller's, for root the one that called sudo, or `--user NAME`. `add --may fix`
is refused for an account outside `wheel`. `off` stays when the last rule is
removed.

`--json` prints `{"ok", "text"}` and ends with 1 when `ok` is false. `list` and
`show` add `on`, `stopped` and `rules`: `[{"rule": {"name", "event", "service"?,
"mount"?, "agent"? or "command"?, "instructions", "may", "longest_minutes",
"pause_minutes", "per_day"}, "added", "starts", "state"}]`, with `state` one of
`ready`, `running`, `waiting` and `resting`.

| Program | How a rule starts it | `look` |
|---|---|---|
| `claude` | `claude -p --dangerously-skip-permissions` | yes |
| `codex` | `codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox -` | yes |
| `opencode` | `opencode run --standalone --auto` | no: it needs a server of its own on 127.0.0.1 |
| `-- COMMAND` | as it is | yes |

Each reads the instructions on standard input, and after them the event, as a line
of JSON that is named as data. The environment is made from the account; what is set
in `~/.bashrc` alone is not there. What the agent says is in the journal under
`recagent-NAME`.

### The watcher

`recagent-watch.service` runs while there is a rule or the rules of an account are
off (`recagent-watch.path`) or somebody asks (`recagent-rules.socket`), and ends
ten seconds after that, when its agents have ended and its messages are sent.
It runs `recmcp events` as an account of its own that can read the journal, checks
every field, and drops a line with anything else in it. A failed unit of an AI or
of recagent wakes nobody.

- One agent of an account runs at a time, and the others wait. A rule that waits
  keeps its newest event. A restart of the watcher forgets what waits.
- The starts of the last 24 hours are written before each start, so the limits hold
  over a restart. A rule at its limit says until when it rests, once in 24 hours.
- What was so already when the watcher starts wakes a rule once in a boot. In the
  boot in which the rule was made, what was so before it does not wake it; for a
  release or a disk, and on AcornOS for a failed service, whose time is that of
  the look, that is everything the watcher finds already there.
- Events wake a rule once the network is up: `recagent-watch.service` waits for
  `network-online.target`, so a `recagent rules` in the first seconds of a boot
  waits too. On AcornOS the watcher notices events from its start, and acts on them
  once there is a default route, or two minutes after the computer started.
- Before a start, after its end, and for a new rule the person gets a message through
  `recmcp tell`. No start, record or other rule waits for it; the message of the
  end is sent after that of the start.
- The record gets a line for each new or removed rule, and the starts and ends that
  a mark has, with the rule and the event.

| File | |
|---|---|
| `/run/recagent/rules.sock` | the socket, for everybody; the kernel says who asks |
| `/var/lib/recagent/rules/<uid>.json` | that account's rules, for root alone. When it is not as it should be, none of them starts anything |

### `--may fix` and `--may look`

`fix` is a mark, made in the same way as for `recagent run`, wheel included.

`look` is the unit `/agentlook.slice/look-<uid>-<n>.service`: the person, with no
mark, no `agentmark` and no way to root. The whole file system is read-only; `/run`,
`/tmp`, `/var/tmp` and the shared memory are new and empty; it sees its own processes
alone, has no terminal, and can make no Unix socket, no namespace and no connection to
this computer. So it cannot ask another program to act for it. `recagent-start` tries
the walls first and starts nothing when one does not hold, because systemd passes over
a limit that the kernel lacks.

The agent program gets a copy of its settings and sign-in in `/run/agent`, which is
gone when it ends. The copy cannot renew the sign-in: a renewal works once, and would
sign the person out. An agent whose sign-in has run out fails until the person has
used the program again.

What `look` does not close: it can read what the person can read, but `~/.ssh`, and
send it over the network. A model on this computer itself cannot be reached, and
`systemctl` does not answer.

## Without systemd

The commands, their words and what they do are the same on AcornOS and in AcornOCI
([docs/ai-accounts.md](https://github.com/LevitateOS/LevitateOS/blob/master/docs/ai-accounts.md), section 15).

- `recagent-launcher --serve` listens on the three sockets and starts itself for each
  connection, and the watcher while there is something to watch. On AcornOS the OpenRC
  service `recagent` runs it. In AcornOCI it is the container's command, `recagent
  serve`, and also collects ended processes. When it stops, every AI ends.
- `recagent-launcher --unit` makes the control group, with the same name and place,
  starts the program in it and ends the rest: SIGTERM, and ten seconds later
  `cgroup.kill`.
- The ledger has OpenRC's services and recmcp's control groups `/recmcp.PID`. A
  container has neither.
- On AcornOS it also notes root's crontab and the scripts in `/etc/periodic` that were made or
  changed while a sudo of a mark was open. The stop names those that are still so under `Still
  running`, each with the command that removes it, says that the AI is not stopped completely, and
  removes nothing.
- `src/walls.rs` makes the walls of `look`. In a container a user namespace and Landlock
  (Linux 6.12 or newer) take the place of the process namespace, and network services in
  the container itself can be reached.
- `recmcp events` runs as the account `recagent-events`.
- On AcornOS each `sudo` in a mark leaves a line `recagent: sudo of NAME in UNIT` in
  `/var/log/messages`.
- What the agent of a rule says is in `/var/log/messages` on AcornOS, and in `podman
  logs acornoci`.
- `recagent serve -- COMMAND` is the entrypoint of AcornOCI: a container that looks after itself
  (`src/keeper.rs`). It starts the service and becomes COMMAND. When a disk is 90% full the first of
  `claude`, `codex` and `opencode` that root finds runs as root of the container, in no mark, and repairs
  it. Nobody adds a rule, is asked or gets a message. The limits are in docs/ai-accounts.md, section 15.
- For a rule or `recagent run` a container can have one event, `disk_nearly_full`. It has to be made for
  recagent:

```sh
podman run -d --systemd=always --restart unless-stopped --name acornoci \
    -v acornoci-home:/var/home/acorn ghcr.io/levitateos/acornoci recagent serve
podman exec -it acornoci recagent run codex
```

An AcornOCI release from before recagent, 1.1 included, does not have it.

Nothing asks for a password there: `acorn` has none, and the command comes from
outside with `podman exec`.

There `ptrace_scope` is the computer's, and nothing asks for it. Where it is 0, another
program of `acorn` can take over a marked AI and with it root of the container.

## recagent notice

When the person's AI is stopped, the sentence of `recagent list` that says so,
each time. Then one line for each program that was started as the person's AI
since they last saw it, and after them the files of sudo that the last of these starts did not find
as the release ships them. Nothing when there is neither a stop nor a start.
`/etc/profile.d/recagent-notice.sh` runs it in interactive shells, with `--starts`,
which leaves the stop out, in those that are no login shell, and `/etc/xdg/autostart/recagent-notice.desktop` with
`--desktop`, through `notify-send`, where that is installed; a notification that
says the stop stays until it is closed. On the desktop a `notify-send`
that fails is tried again every half second. It gives up after two
seconds (30 on the desktop). What was shown is in
`~/.local/state/recagent/seen`, so the person's own programs can hide it.

## recagent-check

`distro/builder/os-recipes/sudo.rhai` writes the PAM lines, and for AcornOS
`alpine-apk-package-effects.rhai`.

| Call | Yes (exit 0) when |
|---|---|
| `recagent-check auth` | the real user is not root, the caller is in a mark of that user with `agentmark` among its supplementary groups, Yama's `ptrace_scope` is at least 1, the user is in `wheel` now, and their AI is not stopped |
| `recagent-check session` | the caller is in a mark of any user |
| `recagent-check opened`, `closed` | the ledger has noted it; nothing depends on the answer |

Every other call and every error is a no (exit 1).

`agentmark` is a system group without members. `/etc/sudoers.d/agent-mark`
(`distro/builder/os-recipes/sudo-rs/agent-mark.sudoers`) scopes sudo's settings
for marked processes to it, so the person's own terminals keep sudo's memory.

## Package

[recagent.rhai](recagent.rhai) is its Recipe package. There is one archive for systemd and one for OpenRC, each the installed tree: the trees LevitateOS's `install-tools` recipe makes of the four programs (`recagent` with [dist/](dist/)), and `usr/share/licenses/recagent/` with `LICENSE-MIT`, `LICENSE-APACHE` and the build's `THIRD-PARTY-LICENSES.txt`. The links that switch a service on are relative in the archive; Recipe refuses an absolute one.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option.
