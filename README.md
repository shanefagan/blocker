# Blocker

Per-app permissions for native Linux apps, like Flatseal for everything that isn't a Flatpak.
Blocker shows what each app can reach and enforces your choices with **Bubblewrap** sandboxes
and, where they run, **AppArmor** or **SELinux** rules. It also shows which apps use the network and
manages **UFW** or **firewalld**. It is a Qt6 (PySide6) app for Linux desktops, with a
command line for the same tasks.

Bubblewrap alone is a complete setup. AppArmor features appear only when AppArmor is enabled in the
running kernel and its tools are installed; Blocker never asks you to turn it on.

## Screenshots

**Review:** what is worth doing next, one card at a time. Nothing changes until you apply the list at the end.

![Review](docs/screenshots/review.png)

**Applications:** each app's permissions, privilege level, portal grants, autostart helpers and network use.

![Applications](docs/screenshots/applications-workbench.png)

**Unused Apps:** idle packages, Flatpaks, and AppImages ranked by risk and size, protecting OS/desktop defaults and bootloader tools with one-click Ignore.

![Unused Apps](docs/screenshots/unused-apps.png)

**Network Radar:** live endpoints, listening ports and network-capable apps, with an optional live eBPF monitor.

![Network Radar](docs/screenshots/network-radar.png)

**Flow map:** the same data as a picture: LAN peers and listening ports, this machine, and the internet.

![Flow map](docs/screenshots/visual-flow-map.png)

**AppArmor:** profile modes, origins, denials turned into rules, and a check before Complain becomes Enforce.

![AppArmor](docs/screenshots/apparmor-policies.png)

**History:** every change with its diff, and rollback.

![History](docs/screenshots/history-rollback.png)

**System Posture:** Secure Boot, TPM, Lockdown, IOMMU, disk encryption and kernel hardening, read without root.

![System Posture](docs/screenshots/system-posture.png)

## What it does

### Permissions per app
- The **Permissions** tab lists what an app can reach, grouped like Flatseal: network, display,
  audio and video, devices, files, session bus and isolation. Each row says which layer enforces
  it: the launcher (Bubblewrap), the kernel (Blocker's AppArmor deny rules, which hold in Enforce
  and Complain mode), both, or nothing.
- Every row can be changed. Choices the kernel can also hold (such as **Blocked, also in kernel**)
  appear only when an AppArmor profile confines the app. Launcher changes save at once; kernel
  changes go through a diff review and one password prompt. Changes that weaken a sandbox ask first.
- **Protection** in the app list sums it up in plain words: None, Logging, On demand, Sandboxed,
  Kernel, Sandbox + kernel, or ⚠ Outside (a sandboxed app running without its sandbox).

### Root changes
- Root work goes through a small D-Bus service that starts on demand and exits when idle. Each plan is
  checked again on the root side and applied as one transaction. Polkit has an action for each kind of
  change, so changes that only make things stricter can be allowed without a password. See
  [docs/service.md](docs/service.md).

### Review
- Opens on what is worth doing next, one card at a time, the most useful first: ready-made sandboxes
  for apps you have, AppArmor profiles that ran quietly long enough to enforce, apps you don't use,
  leftovers, AI suggestions, and settings that drifted.
- Accept a card, put it off or never see it again. The list at the end is applied with one password,
  and can be undone in one go. **Try It Now** starts an app once in the sandbox a card proposes.
- The protection level is how much of what your apps could do is held back, worked out from what
  really confines each of them.

### When a limit gets in the way
- If a sandbox or AppArmor keeps an app from a file of yours, the app gets a card that says which
  folder it needs, and lets it have just that. Nothing changes until you accept it.
- Turn on **Tell me when an app can't open my files** and you hear about it as it happens, with a
  notification that opens the card. **Keep Blocker in the system tray** does the same for AppArmor.
  Both are on the Settings page, and off at first. See [docs/service.md](docs/service.md) for what is
  looked at and what isn't.

### Policy files
- Each app's permissions live in a small YAML file that says what the app may reach, not how a tool
  enforces it. Blocker renders it for Bubblewrap and, where you ask, as AppArmor deny rules: one
  description, several enforcers, like PipeWire over ALSA. Hand edits apply at the next launch.
- Files are layered: built-in presets, then admin files in `/etc/blocker` (which can lock keys),
  then yours in `~/.config/blocker`. Presets, `extends` and `when:` conditions (kernel, session,
  distribution, host, group, installed package, existing path) cover add-ons and differences
  between machines without a scripting language. See [docs/policy.md](docs/policy.md).

### Plan, apply, status
- Blocker compares the machine with its policy files and its own records, and lists what differs
  with the reason: a launcher to wrap or unwrap, a launcher a package update made stale, deny
  rules a policy asks for, a hand edit in Blocker's part of an AppArmor override, a profile mode
  that changed, or a profile copy behind its packaged original.
- The rail shows **Policy: in sync** or the number of changes, with a review dialog. `blockerctl
  plan`, `apply` and `status` do the same from a terminal or a timer. Applying runs as one
  transaction, then checks that each profile loaded in the mode its file says.

### Bubblewrap sandboxes
- Run an app sandboxed once (**Run in bwrap**), or wrap its launcher so every launch is sandboxed.
  The wrapped entry in `~/.local/share/applications` keeps a **Launch Without Blocker Sandbox**
  action. Five presets to start from: Offline App, Network App, Media Viewer, Strict Ephemeral,
  Strict Files.
- **Recommended sandboxes** for 65 common GNOME, KDE and other apps, learned from what Flathub grants
  the same apps and tighter where Blocker can be. **Relaxed** opens your files on every drive, but
  shows an app none of the hidden folders where other apps keep settings, sign-ins and games.
  **Strict** has only the usual folders. Nothing changes until you pick one, and Flatpaks
  themselves are left alone.
- **Files you pick reach the app, one at a time.** A sandboxed app uses the desktop's file chooser,
  and a file you double-click is handed over the same way (the document portal, as Flatpak does),
  so an app can open your documents without seeing the folder they're in.
- The session bus goes through `xdg-dbus-proxy` (portals, notifications, tray and screensaver
  only). A seccomp filter blocks `TIOCSTI`, nested user namespaces, keyrings and `bpf`. Landlock
  (Linux 6.12+) keeps apps away from Xwayland's abstract socket and other processes' signals. The
  desktop knows each sandbox as one (a Wayland security context), so apps in it can't capture the
  screen, fake input or read clipboard history without asking. Cameras are off unless allowed, also
  through PipeWire. Secrets are removed from the environment, and DNS works on systemd-resolved
  hosts. Per-app private networking through `pasta` is optional.
- Each app runs in its own systemd scope with its log in `~/.local/state/blocker/logs/`.
- **Verify Sandbox** (or `blockerctl probe APP_ID`) runs a probe inside the sandbox and checks
  every limit it promises.
- An app given your real home still can't change your shell start-up files, autostart entries,
  launchers or Blocker's own files, unless you allow it (`files.startup`; see
  [docs/policy.md](docs/policy.md#start-up-files) for its limits).
- Apps that start at login are sandboxed there too: Blocker wraps their autostart entry and puts it
  back when you unwrap the app.
- Blocker flags sandboxed apps running outside their sandbox and says how they were started (a
  terminal, autostart, D-Bus activation, the system launcher or another app).

### AppArmor
- Reads `/etc/apparmor.d` without root and shows each profile's origin (the `apparmor` package,
  the `apparmor.d` collection, a Blocker profile or your own) and mode.
- Changes modes without editing packaged files: `force-complain/` links where possible, and
  otherwise Blocker's own copy (`blocker.<name>`), which it flags when a package update changes
  the original. Where `aa-install` manages modes, choices are kept in
  `/etc/apparmor/flags.d/99-blocker.conf` so updates don't reset them.
- Turns recent denials into `local/` allow rules, with warnings for sensitive paths, or keeps
  them blocked with an explicit deny that AppArmor doesn't log. Suggested rules cover a device's
  class rather than its USB port, a folder rather than each file in it, and a stock abstraction
  where one fits (USB device details become `abstractions/devices-usb-read`). It suggests
  Enforce only after a profile has run quietly in Complain for 7 days. It reads the journal and,
  where auditd runs, `/var/log/audit/audit.log`. That file is root-only by default; until your
  admin group may read it (one reviewed change on the AppArmor page), Blocker says it can't see
  the log and never calls a profile ready to enforce. The 7 days count from when AppArmor was
  first seen applying the profile to the app, with use on 3 separate days.
- Keeps its own small summary of AppArmor's log (per profile and day, 30 days, in
  `~/.local/share/blocker/apparmor_digest.json`), read incrementally, so suggestions and the
  Enforce check outlive auditd's rotation. **AppArmor Log…** on the AppArmor page turns on a
  background summary (a systemd user timer and path unit that run `blockerctl digest` when
  auditd rotates its log and hourly, as you) and sets how much log auditd keeps, offering only
  sizes that fit the disk. Blocker says when auditd deleted log before it was read, and which
  profile filled it (a terminal in Complain mode logs everything run in it).
- For apps without a profile, suggests similar confined profiles to adapt, keeping the original
  copyright and licence header.
- Checks every staged change with `apparmor_parser` before asking for your password.

### SELinux
- Where SELinux runs (Fedora, RHEL, openSUSE), an app can get a domain of its own that may do what it
  could before, minus the limits you choose: network, cameras, USB devices, SSH and GPG keys. They hold
  however the app is started, in or outside its sandbox.
- **SELinux only logs** tries limits out first. Blocker asks the kernel what it really denies and says
  so when that isn't what you chose.
- Changes go through the same review, password and rollback. See [docs/selinux.md](docs/selinux.md).

### Network and firewall
- Finds apps that use the network from live sockets in `/proc/net`, sockets seen before, linked
  network libraries, desktop file categories, AppArmor rules and UFW presets. No root daemon.
- The optional network monitor counts traffic per program, never what is sent or to whom. Keep it on as a
  small system service with daily totals for 90 days (`blockerctl monitor on`, `blockerctl traffic`),
  or run it only while Blocker is open. Each user sees their own programs and the system's.
- Shows each app's live connections, and cuts an app's network in one click.
- Manages UFW rules and presets, or firewalld zones, services and ports, through the same review.
- Lists the ports each app listens on, what each port is usually for (and when that doesn't fit
  the app), and whether the firewall lets other machines in. Ports an app needs go in its policy
  (`inbound:`), and the plan opens them.
- Rates every app low, medium or high risk, with the reasons: root or extra privileges, ports
  other machines can reach, network use, X11, sensitive portal permissions, and what confines it.
  Mark your home network as trusted and ports only it can reach count much less; trust follows
  the network's router, so a laptop elsewhere isn't trusted on a look-alike network.

### Privileges and portals
- Sorts apps into root, elevated (file capabilities, setgid, Polkit helpers) and user level,
  listing the host groups a user-level app inherits. **Harden Access** drops those groups with
  `bwrap --unshare-user`.
- Shows which apps are recording the microphone, a camera or the screen, and which did before (from
  PipeWire and WirePlumber).
- Says whether your desktop makes apps ask before they capture the screen or fake input, and who
  doesn't have to.
- Lists and revokes saved portal permissions (screen sharing and what it covers, camera, microphone,
  background and more), and login autostart entries and `systemd --user` services.

### Unused apps and surface cleanup
- **Outdated & Duplicates** lists Flatpak runtimes and SDKs past their end of life, which Flatpak's own
  clean-up skips when you installed them yourself, with the apps that still use them. It also lists apps
  installed twice (a package or AppImage, and a Flatpak or Snap), runtimes installed for the system and
  again for you, and old Snap revisions. Blocker shows the command and never removes anything.
- Finds idle native packages, **Flatpaks** (system and `--user`, across branches), and **AppImages**
  (desktop-integrated and standalone) to reduce unused attack surface.
- Tracks activity without relying on filesystem `atime` (which is off on `noatime` Btrfs setups):
  combines Blocker's `app_seen.json` process ledger (including scripts, companion daemons, and
  mounted AppImages in `/proc/mounts`), read-only KDE Activity Manager history, active/historical
  `systemd --user` units, `flatpak ps`, and Blocker's AppArmor/network observation ledgers.
- Separates OS/desktop defaults, reverse dependencies, and bootloader/snapshot recovery tools (`limine*`,
  `grub*`, `snapper*`, etc.) from removable candidates so essential components never show unsafe
  uninstall commands, and includes a persistent **Ignore** toggle for apps you prefer to keep.

### History and rollback
- Every change is recorded in `~/.local/share/blocker/history.db` (mode `0600`) with its diff.
  The root helper keeps the files it replaces under `/var/lib/blocker/transactions`, so a rollback
  never takes content from the user's database.
- A change is flagged when a sandboxed app crashes right after it, when AppArmor denials follow
  it, or when a profile stops compiling. Denials caused by your own deny rules count as blocked
  as intended. Roll back one change or all flagged ones from the History page or the CLI.
- Changes to system files go through one `pkexec` call per batch. The helper validates and
  compiles the whole batch first, rolls it back if any step fails, and logs it to the journal.

### Optional AI suggestions (off by default)
- Tick **Enable MCP** in the rail to let an MCP client such as Claude Desktop or
  Claude Code use `blocker-mcp`. Until then every MCP tool refuses.
- Suggestions appear as **✦ AI suggestion** in the app list. Each shows the reasoning and the
  exact diff, and you accept or dismiss it on its own, never in bulk. The vocabulary is limited:
  no raw AppArmor rules, custom `bwrap` arguments or weaker settings. Needs the `mcp` package
  (`pip install 'blocker[mcp]'` or your distribution's `python-mcp`).

### Blocker's own confinement
Where AppArmor runs, Blocker ships its own profile in Enforce mode. It blocks networking, keeps
Blocker out of `~/.ssh`, `~/.gnupg`, cloud credentials and wallets, and limits its writes in your
home to its own folders and the files it manages. It is defence in depth, not a boundary; see
[SECURITY.md](SECURITY.md).

## Installing

Packages for Arch, Debian/Ubuntu and Fedora are attached to each
[release](https://github.com/shanefagan/blocker/releases), in two parts:

- **blocker-core**: `blockerctl`, the sandbox launcher, the root helper, policies and presets,
  and the optional MCP server. No Qt, so it fits servers and machines you manage remotely.
- **blocker**: the desktop app, on top of blocker-core.

To build and install from a checkout:

```bash
just install         # builds this distribution's packages (makepkg, dpkg-buildpackage or rpmbuild) and installs both
just install core    # blocker-core alone
just uninstall       # removes them; your policies, sandboxes and history stay in your home folder
```

### Removing it

Apps keep working when you remove Blocker: menu and login entries that start in a sandbox start the
app directly once Blocker is gone, and removing the package takes its SELinux limits away. To undo
the rest too, run `blockerctl undo-all` first, or use **Put Everything Back** on the Change History
page. It takes back the AppArmor profiles and rules Blocker made and lists everything before it does.
What stays is in `~/.config/blocker`, `~/.local/share/blocker` (separate homes of sandboxed apps, with
their files), `~/.local/state/blocker` and `~/.cache/blocker`.

## Command line

`blockerctl` does the same without the GUI (it never imports Qt, and blocker-core installs it
without the app), for SSH sessions, servers and timers. `blocker <command>` works too.

```bash
blocker                                     # the app
blockerctl status [--json]                  # layers, policy, plan, coverage and health (exit 2 or 3)
blockerctl plan [--diff] [--out FILE]       # changes that make the system match its policy (exit 2 if any)
blockerctl apply [FILE] [--yes]             # apply the plan as one transaction, then verify it
blockerctl unused [DAYS|never] [--all] [--json]  # idle distro, Flatpak & AppImage apps (default: 30 days)
blockerctl permissions APP_ID [--json]      # what an app can reach and which layer enforces each limit
blockerctl risk [APP_ID] [--json]           # apps rated low/medium/high with reasons; one app with its ports
blockerctl undo-all [--yes]                 # put back everything Blocker has in effect here
blockerctl digest                           # read what's new in AppArmor's log into Blocker's summary
blockerctl networks [--trust CIDR|current] [--untrust CIDR]  # the networks here, and which you trust
blockerctl coverage [--json]                # sandboxed apps running outside their sandbox (exit 3)
blockerctl cat-policy APP_ID                # an app's merged policy, with the file and line of each value
blockerctl check-policy                     # validate every policy file and preset
blockerctl lint APP_ID                      # settings that weaken an app's sandbox
blockerctl probe APP_ID                     # run the escape probe in an app's sandbox
blockerctl history                          # recent changes, with transaction IDs
blockerctl revert ID|last|problematic [--force]
blockerctl export DIR|FILE.json [--sign-key ~/.ssh/id_ed25519]
blockerctl import DIR|FILE.json             # a dry run; add --yes to apply
blockerctl check-install                    # every module imports (and the app's window builds, if installed)
blockerctl version
blocker-mcp                                 # the optional MCP server (stdio)
```

See `man blockerctl` for exit codes and the rest of the options.

## Files Blocker keeps

All of it is plain text you can keep in a private Git repository or a synced folder:

| What | Where |
| --- | --- |
| Your app policies and presets | `~/.config/blocker/policy.d/`, `~/.config/blocker/presets/` |
| Sandbox profiles (kept for older versions) | `~/.config/blocker/bwrap/*.json` |
| Wrapped launchers | `~/.local/share/applications/*.desktop` (marked `X-Blocker-Bwrap=true`) |
| AppArmor overrides and copies | `/etc/apparmor.d/local/*`, `/etc/apparmor.d/blocker.*` |
| AppArmor modes for `aa-install` | `/etc/apparmor/flags.d/99-blocker.conf` |
| UFW rules | `/etc/ufw/user.rules`, `/etc/ufw/user6.rules` |
| Who may read auditd's log (only if you allow it) | `log_group` and sizes in `/etc/audit/auditd.conf`, `/etc/tmpfiles.d/zz-blocker-audit-log.conf` |
| Change history | `~/.local/share/blocker/history.db` |

`blockerctl export ~/Sync/blocker-rules` writes your rules as files per layer, and
`export backup.json` as one file (optionally signed with an SSH key). `import`
shows what would change and applies only with `--yes`.

## Development

[`just`](https://github.com/casey/just) runs everything CI runs:

```bash
just dev          # .venv on top of the system PySide6, with ruff, bandit and pytest
just run          # Blocker from the source tree
just check        # lint, format check, bandit, tests and an offscreen start
just arch | deb | rpm    # packages in packaging/arch/, target/debian/, target/rpm/
just bump 0.16.0 "Summary"   # set a new version in every file that records it
```

See [CONTRIBUTING.md](CONTRIBUTING.md) (including translations) and [AGENTS.md](AGENTS.md) for
the architecture and the rules changes must keep.

## More

[Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Licence (MIT)](LICENSE)
