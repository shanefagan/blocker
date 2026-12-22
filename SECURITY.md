# Security Policy

## Security Model

Blocker is designed around least privilege and auditability:

- **Unprivileged by default**: Reading `/etc/apparmor.d/`, `/etc/ufw/`, `/proc/net`, ELF headers, file capabilities, desktop/package/Flatpak metadata, and running Bubblewrap containers requires no root privileges.
- **Sandboxes are layered**: Bubblewrap namespaces, a filtered session bus (`xdg-dbus-proxy`), a seccomp filter, Landlock scoping of abstract Unix sockets and signals (Linux 6.12+), and secret scrubbing of the environment. Bubblewrap only applies to launches through Blocker's `.desktop` override; AppArmor is the layer the kernel enforces on every `exec`.
- **Minimal, transactional Polkit surface**: privileged writes go through `/usr/lib/blocker/blocker-apply` via `pkexec` (`auth_admin`, no cached grant) with strict allowlists (`/etc/apparmor.d/*` outside shared abstractions/tunables, `/etc/apparmor/flags.d/99-blocker.conf`, `apparmor_parser`, `ufw`, typed `firewall-cmd` port and service changes, auditd's `log_group` (only `root`, `wheel`, `sudo` or `adm`, which also sets the current files in `/var/log/audit` to that group, and `/etc/tmpfiles.d/zz-blocker-audit-log.conf`, one line that keeps that folder readable after a reboot) and its `max_log_file` / `num_logs` (8–1024 MB, 2–99 files); Blocker never signals or restarts auditd, `systemctl` for `apparmor`/`ufw`, and `pacman -S` for `apparmor.d`). Every plan is validated and compiled before it changes anything, applied as one transaction with root-owned pre-images in `/var/lib/blocker/transactions/`, rolled back automatically on failure (a rollback that stops halfway can be tried again), and logged to the journal with the caller's UID.
- **Rollback by transaction ID**: the helper restores its own pre-images; the user's `~/.local/share/blocker/history.db` (`0600`) is only an index and cannot supply content to root.
- **Self-confined, honestly**: Blocker's AppArmor profile blocks its IP/raw networking, credential stores (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, keyrings) and writes to shell/login start-up files. Because Blocker talks to the session bus and starts sandboxed apps, the profile is defence in depth rather than a security boundary.
- **eBPF monitor**: opt-in only. It runs while Blocker is open, or all the time as `blocker-netmon.service` once you turn that on. It counts bytes and packets per program, detaches from the kernel when it stops, and shows each user only their own programs and the system's.
- **AI suggestions are review-only and off by default**: the optional `blocker-mcp` server refuses every request until the user enables it in the GUI, and no tool can change that setting. It can read app confinement and queue suggestions in a restricted vocabulary; it cannot apply changes or propose raw rules, custom arguments or weaker hardening. Each suggestion is accepted individually after its diff is shown, never in bulk. Once enabled, data returned by its read tools (app names, confinement settings, recent denials with home paths normalised to `@{HOME}`) goes to whichever AI provider your MCP client uses.

- **SELinux limits are typed.** A caller names a program, limits from a fixed list and a mode; the root helper writes the policy itself. It refuses programs that aren't root's own, links, setuid programs and anything that runs other programs (shells, interpreters, session tools).

## What a sandbox does not stop

- **A writable real home (`files.home: allow`) is the weakest setting.** Blocker's own folders, shell start-up files, autostart entries, launchers and `~/.local/bin` are mounted read-only there (`files.startup`), but a start-up file that doesn't exist yet can be created and a symlinked one replaced. Use a separate sandbox home where the app allows it.
- **Sound includes the microphone.** PulseAudio's socket doesn't separate the two, so `audio: allow` lets the app record as well as play.
- **Screen capture is only held back from sandboxes.** Sway, other wlroots desktops and KDE from Plasma 6.8 let every other app capture the screen and fake input without asking. System Security shows whether yours does.
- **SELinux limits are denials, not a sandbox.** The app's domain may do everything your login may, minus those limits. It could still ask another program to act for it, for example over the session bus, unless its sandbox prevents that.
- **Admin locks bind launches through Blocker**, not a program started directly. AppArmor in Enforce covers every launch.
- **Only the desktop app runs under Blocker's AppArmor profile.** `blockerctl` and `blocker-mcp` run as your user.

## What Blocker's own profile does not stop

These are by design, so reports about them alone are not vulnerabilities:

- **`bwrap`, `pasta` and `pkexec` run outside Blocker's AppArmor profile (`ux`).** An app started in a sandbox must not inherit the rules written for Blocker itself, and the Polkit helper has to run as root with its own checks.
- **A compromised Blocker can change how apps launch.** It writes your policy files, sandbox profiles and launcher overrides under `~/.config` and `~/.local/share`, and the next launch follows them. The same user account can edit those files directly, so confining Blocker harder would not protect them.
- **Root changes still need you.** Every change to the system goes through `pkexec` with `auth_admin` and no cached grant, and the helper re-validates the plan whoever sends it. A compromised Blocker can ask; it cannot approve.

Moving policy ownership into a root service (with policies the user process cannot write) is what would turn the profile into a boundary. Until then it limits what a bug in Blocker can reach, nothing more.

## Reporting a Vulnerability

If you discover a security vulnerability (especially in `blocker/helper/privileged_apply.py`, `blocker/helper/ebpf_monitor.py`, the Polkit policy, Bubblewrap command generation, the seccomp/Landlock/D-Bus proxy layers, or `blocker/mcp_server.py`):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories or email `shane@performativenonsense.com` with:
   - Affected component and version (`blocker --version`)
   - Steps to reproduce or proof of concept
   - Suggested mitigation, if any

You can expect an initial response within 72 hours.
