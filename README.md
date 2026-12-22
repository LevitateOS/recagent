# recagent

The person's AI and root (`docs/ai-accounts.md`). The launcher is not built yet.

`recagent-check` is what sudo's PAM stack asks, on the systems with sudo and
systemd. It is installed at `/usr/libexec/recagent/recagent-check`, root:root
0755, and `distro/builder/os-recipes/sudo.rhai` writes the PAM lines.

| Call | Yes (exit 0) when |
|---|---|
| `recagent-check auth` | the real user is not root, the caller is in a mark of that user with `agentmark` among its supplementary groups, Yama's `ptrace_scope` is at least 1, and the user is in `wheel` now |
| `recagent-check session` | the caller is in a mark of any user |

A mark is the control group `/agent.slice/agent-<uid>-<n>.service`, seen from
the first cgroup and user namespaces. Every other call and every error is a no
(exit 1). `--version` prints the name and version.

`agentmark` is a system group without members. `/etc/sudoers.d/agent-mark`
(`distro/builder/os-recipes/sudo-rs/agent-mark.sudoers`) scopes sudo's settings
for marked processes to it, so the person's own terminals keep sudo's memory.
