# Blocker

Application confinement, network exposure radar, and firewall workbench for Linux desktops — built with **Python** and **Qt6 / PySide6**, uniting **Bubblewrap (`bwrap`)**, **AppArmor**, and **UFW** or **firewalld** in one security control center.

## Screenshots

### Applications Workbench, Portals & Privilege Inspector
Inspect every native app's privilege tier (`Root`, `File Caps`, `Polkit`, inherited host groups), Wayland vs. XWayland session protocol, login autostart / `systemd --user` helpers, XDG Desktop Portal grants, network exposure, and confinement posture — with sortable columns, Bubblewrap quick-harden presets, and one-click hardening:

![Blocker Applications Workbench](docs/screenshots/applications-workbench.png)

### Network Radar, Live Endpoints & Optional Ephemeral eBPF Monitor
Spot live remote `IP:port` endpoints, listening ports, and network-capable binaries across `/proc/net`, ELF `DT_NEEDED` libraries, desktop metadata, and the opt-in `SYS_bpf` live monitor:

![Blocker Network Radar](docs/screenshots/network-radar.png)

### Optional Visual Flow Map (`✦ Visual Flow Map`)
Toggle an interactive, zero-idle-cost `QPainter` topology canvas (`LAN Peers & Listening Ports` ← `HOST` → `External WAN & DNS`) with offline ARP enrichment, animated packet flows, and amber highlights on unconfined WAN connections:

![Blocker Visual Flow Map](docs/screenshots/visual-flow-map.png)

### AppArmor 4.x Policy, Log Tuner & Local Overrides
AppArmor features appear only when AppArmor is enabled in the running kernel and its tools are installed. Without it, Blocker hides every AppArmor page, tab and AI-suggestion field and works with Bubblewrap and UFW alone; it never asks you to turn AppArmor on.

Manage enforcement modes (`Enforce`, `Complain`, `Unconfined Stub`, `Disabled`) with `apparmor.d` provenance, `aa-install` persistence, interactive `journalctl` denial/complaint tuning (`+ Allow Selected Rule in local/`), 7-day Complain soak advisor, and unprivileged `apparmor_parser` pre-validation:

![Blocker AppArmor Policies](docs/screenshots/apparmor-policies.png)

### SQLite Change History & Rollback
Every change is stored with full before/after unified diffs and inverse actions so anything problematic can be rolled back in one click:

![Blocker History & Rollback](docs/screenshots/history-rollback.png)

### System Security Posture (Secure Boot, TPM 2.0, Lockdown & Kernel Audit)
Unprivileged read-only status dashboard for UEFI Secure Boot, TPM 2.0, Kernel Lockdown LSM, IOMMU/DMA protection, LUKS encryption, active LSM stack, hardening sysctls, kernel security / unsigned module audit, and CPU mitigations:

![Blocker System Posture](docs/screenshots/system-posture.png)

## What It Does

- **One Permission List per App**
  - The **Permissions** tab lists what an app can reach, grouped like Flatseal (Network, Display, Audio and video, Devices, Files, Session bus, Isolation), and says for each limit which layer enforces it: the launcher (Bubblewrap), the kernel (Blocker's AppArmor deny rules, which hold in Enforce and Complain mode), both, or nothing. It also says when launcher limits apply at all: every launch from a wrapped launcher, or only via **Run in bwrap**.
  - Every row is editable. Choices that the kernel can also enforce (for example **Blocked, also in kernel**) appear only when an AppArmor profile confines the app. **Apply Changes** saves launcher changes to the app's sandbox right away and sends kernel changes through the usual diff review and password prompt; changes that weaken the sandbox ask first.
- **Policy Files: One Description, Several Enforcers**
  - Each app's sandbox is a small YAML file saying what the app may reach, not how a tool enforces it. Blocker renders it for Bubblewrap and, where you ask for it, AppArmor deny rules (the PipeWire-over-ALSA pattern). Everything you change in the app is saved there, and hand edits take effect at the next launch.
  - Layered like the rest of Linux: built-in and `/usr/share/blocker` presets, admin files in `/etc/blocker` (which can lock keys), then yours in `~/.config/blocker`. Presets, `extends`, and declarative `when:` conditions (kernel, session, distro, installed package, existing path) cover add-ons and per-machine differences without a scripting language. See [docs/policy.md](docs/policy.md).
- **Sandbox Coverage**
  - Flags wrapped apps running outside their sandbox and says how each instance was started (a terminal, autostart, D-Bus activation, its system launcher, another app).
  - Flags a stale sandboxed launcher when a package update changed the app's system launch command, with a one-click refresh.

- **Network Radar & Per-App Network Flagging**
  - Flags installed applications that are actively using or known to use network access across six local signals (no root daemon required):
    1. **Live `/proc/net` TCP & UDP sockets** mapped to user process file descriptors (active remote endpoints and local listening ports).
    2. **Historical socket ledger** (`~/.local/share/blocker/network_observed.json`, `0600`) remembering binaries previously seen holding open network sockets on your machine.
    3. **ELF `DT_NEEDED` shared library inspection** (`libcurl`, `libQt6Network`, `libsoup`, `libwebkit2gtk`, `libnss3`, `libssl`, `libtorrent-rasterbar`, Electron/CEF wrappers, etc.).
    4. **Desktop & URI scheme metadata** (`Network`, `WebBrowser`, `InstantMessaging`, `P2P`, `x-scheme-handler/http`, `magnet`, etc.).
    5. **AppArmor network declarations** and **UFW application port presets**.
    6. **Optional Ephemeral eBPF Live Monitor**: Built-in, zero-dependency `SYS_bpf` monitor (`raw_tp/sock_send_length` and `raw_tp/sock_recv_length`) that runs **only while Blocker is open and opted-in**. Tracks real-time per-executable IPv4/IPv6 TX/RX throughput, catches short-lived network bursts, and automatically detaches its kernel tracepoints the instant you stop it or close the window.
  - **Live Connections & Endpoints Drawer**: Inspect any selected app's active TCP/UDP remote `IP:port` endpoints, connection states, well-known service hints, and PIDs directly inside Network Radar.
  - **Optional `✦ Visual Flow Map`**: Switch to an interactive, zero-idle-cost `QPainter` topology canvas (`LAN Peers & Listening Ports` ← `HOST` → `External WAN & DNS`) with offline ARP enrichment, animated packet flows, and amber highlights on unconfined WAN connections.
  - Highlights **Unconfined Network Apps** so you can spot network-facing binaries running without container or MAC isolation and cut their network access (`bwrap --unshare-net` or AppArmor `deny network`) in one click.

- **Root vs. User-Level, Group & XDG Portal Permissions Inspector**
  - Classifies every desktop app by execution privilege: **Root-level** (`pkexec`/`sudo`/setuid-root/UID 0), **Elevated** (Linux `security.capability` file capabilities, setgid, or Polkit root helper policies), or **User-level** with its full list of inherited host supplementary groups (`wheel`, `sys`, `storage`, `i2c`, `uucp`, `plugdev`, `rfkill`, `network`, `video`, `render`, etc.).
  - **XDG Desktop Portal Store**: Inspects and revokes persisted Wayland/freedesktop portal permissions (`ScreenCast`, `Camera`, `Microphone`, `Remote Desktop`, `Background`, `Global Shortcuts`, etc.) directly over session D-Bus.
  - **Login Autostart & `systemd --user` Background Helpers**: Detects `~/.config/autostart/`, `/etc/xdg/autostart/`, and enabled `systemd --user` services that start at login outside `.desktop` launcher overrides, with one-click user autostart toggling.
  - Lets you strip host groups and file capabilities in one click via Bubblewrap `--unshare-user` (**🔒 Harden Access**).

- **Bubblewrap (`bwrap`) Container Workbench (Unprivileged)**
  - 2-column container matrix with 4 one-click **Quick-Harden Presets** (**Offline Local App**, **Browser / Electron**, **GPU / Media Viewer**, **Strict Ephemeral**), covering namespaces (`--share-net` / `--unshare-net`, `--unshare-user`, `--unshare-pid`, `--unshare-ipc`, `--clearenv`), session sockets (Wayland with native toolkit flags, X11/XWayland, PipeWire/PulseAudio, D-Bus), hardware nodes (`/dev/dri`, `/dev/nvidia*`, `/dev/video*`, `/dev/bus/usb`), and Home isolation (`Persistent Sandbox Home` with automatic read-only KDE/GTK theme passthrough, `Ephemeral tmpfs Home`, or `Real Home` with `~/.ssh`/`~/.gnupg` masking).
  - **Wayland vs. XWayland Exposure Detection**: Flags running apps connected to `/tmp/.X11-unix` (XWayland) with a one-click **Force Wayland & Deny X11 (bwrap)** action.
  - Run applications sandboxed directly or toggle a `~/.local/share/applications/` `.desktop` override (which sets `DBusActivatable=false` and adds a right-click *"Launch Without Blocker Sandbox"* desktop action).

- **AppArmor 4.x Policy, `apparmor.d` Provenance & Complain → Enforce Flow**
  - Reads `/etc/apparmor.d/`, `/etc/apparmor.d/disable/`, and `/etc/apparmor.d/local/<profile>` without root, identifying profile origin (`apparmor` core, `apparmor.d` community suite, Blocker template, or local/custom).
  - **Similar-App Confinement Recommender & Cloner**: For apps without a profile (or with only an `unconfined` stub / fallback template), suggests confined peer profiles based on `.desktop` categories, MIME types, and runtime (e.g. adapting `konsole` for `ghostty`/`alacritty`) alongside the standalone Blocker baseline template, with an editable preview before staging in **Complain** mode.
  - Preserves original upstream Copyright & `GPL-2.0-only` license headers verbatim whenever cloning, upgrading, or modifying profiles.
  - Persists per-profile mode choices in `/etc/apparmor/flags.d/99-blocker.conf` so `apparmor.d-tools`'s `aa-install` pacman hook preserves Enforce/Complain settings across package updates and reboots.
  - Detects missing `apparmor.d` shared abstractions and lets you install `apparmor.d` from the repo, disable orphaned profiles, or explicitly apply a Blocker template.
  - **Interactive Denial & Complaint Log Tuner**: Parses recent `journalctl` `apparmor="DENIED"` / `"ALLOWED"` events into ready-to-use `local/` allow rules (normalizing `@{HOME}`, `@{run}/user/@{uid}`, capabilities, and sockets, with warnings on sensitive paths like `~/.ssh` or keyrings) so you can tune profiles in one click.
  - **Complain → Enforce Promotion & Logged Denials**: Tracks profile soak time and observed runs (`profile_seen.json`) alongside `journalctl` `ALLOWED` events, recommending promotion to **Enforce (Block + Audit Log)** only after a profile has soaked ≥ 7 days and been observed running quietly. Emits `audit deny` by default so blocked attempts are logged to `journalctl` and surfaced in History & Rollback.
  - Pre-validates all staged edits in memory via `apparmor_parser -S -K` before prompting for Polkit authentication.
  - **Self-Confined** (when AppArmor is active): ships its own AppArmor Enforce profile (`/etc/apparmor.d/blocker`) that blocks IP/raw networking, keeps out of `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube` and wallets, and only writes in your home to its own folders and the files it manages for you (launchers, autostart entries, exports you save). It is defence in depth, not a boundary: Blocker has to start `pkexec` and the apps you sandbox outside this profile.

- **Host Firewall Workbench (UFW or firewalld)**
  - UFW: reads `/etc/ufw/ufw.conf`, `/etc/default/ufw`, `/etc/ufw/user.rules`, `/etc/ufw/user6.rules` (decoding hex comments and `%20` app names), and `/etc/ufw/applications.d/` presets directly without root.
  - firewalld: when it manages the machine, the Firewall page shows the default and active zones, the services, ports and rich rules each one accepts, and stages port and service changes. They apply to the running firewall and the saved zone in one rollback-able transaction, without a `--reload` that would drop other runtime-only changes.

- **System Security Posture (UEFI, TPM 2.0, Lockdown & Kernel Hardening)**
  - Unprivileged read-only status dashboard for UEFI Secure Boot, TPM 2.0, Kernel Lockdown LSM, IOMMU/DMA protection, LUKS encryption, active LSM stack, Yama `ptrace_scope`, unprivileged eBPF/userns, ASLR, `kptr_restrict`/`dmesg_restrict`, kernel security & rejected unsigned module audit, and CPU speculative mitigations — highlighting platform/anti-cheat (`[EAC/Platform]`) prerequisites with Arch/CachyOS guidance and one-click report copying.

- **SQLite Change History, Issue Detection & One-Click Rollback**
  - Every Bubblewrap, AppArmor, and UFW change is stored over time in `~/.local/share/blocker/history.db` (SQLite WAL, `0600`) as an index of changes; root-owned pre-images live in the helper's transaction log under `/var/lib/blocker/transactions/`.
  - **Problematic Change Detection**: Automatically flags changes as `⚠ Problematic` when a sandboxed launch crashes within 2 seconds, when `journalctl` logs `apparmor="DENIED"` events for a modified profile after a change, or when a profile fails `apparmor_parser` validation. Denials caused by your own Blocker deny rules are recorded as *blocked as intended*, not as problems.
  - Revert any individual change (or batch-revert all problematic changes) from the **History & Rollback** page, the per-app alert banner, or the CLI (`blocker --history`, `blocker --revert-last`, `blocker --revert-problematic`, `blocker --revert <ID>`).

- **Transactional Polkit (`pkexec`) Queue & Diff Review**
  - Queues AppArmor and UFW changes, displays syntax-highlighted unified diffs and CLI commands (or exports a standalone `.sh` script), and applies everything in a single `pkexec` call.
  - The root helper validates and compiles the whole plan first, stores pre-images in root-owned `/var/lib/blocker/transactions/<txid>/`, rolls everything back if any step fails, and logs each transaction to the journal. Rollback is requested by transaction ID, so restore data never comes from the user-writable history database.

- **Sandbox Hardening (Bubblewrap)**
  - Session D-Bus goes through `xdg-dbus-proxy` (portals, notifications, tray and screensaver only); the PipeWire manager socket is never exposed; a seccomp filter blocks `TIOCSTI`, nested user namespaces, keyrings, `bpf` and friends; Landlock (Linux 6.12+) scopes abstract Unix sockets and signals so Xwayland's abstract socket is unreachable; secrets are scrubbed from the environment; DNS works on systemd-resolved hosts; optional per-app private networking through `pasta`.
  - Apps started from Blocker run in their own `app-blocker-<id>-<rand>.scope`, with logs in `~/.local/state/blocker/logs/`.

- **Optional AI Confinement Suggestions (MCP, off by default)**
  - Turn on **AI suggestions (MCP)** in the left rail to let an MCP client (for example Claude Desktop or Claude Code) use `blocker-mcp`. Until then every MCP tool refuses and nothing is shared.
  - Each suggestion shows up as **✦ AI suggestion** in the Applications list (and under the *✦ AI Suggestions to Review* filter). Open it to read the assistant's rationale and the exact diff (Bubblewrap profile, resulting `bwrap` command, AppArmor files), then **Accept This Suggestion** or **Dismiss** it. Suggestions are accepted one at a time, never in bulk; accepted ones are recorded in History & Rollback like any other change.
  - The vocabulary is restricted: no raw AppArmor rules, custom `bwrap` arguments, extra binds, or weaker hardening. Install with `pip install 'blocker[mcp]'` (or your distro's `python-mcp`).

- **Sandbox Escape Probe**
  - **✓ Verify Sandbox** (Bubblewrap tab) or `blockerctl --probe APP_ID` runs a small probe inside the app's sandbox and checks every restriction the profile promises: session bus reachability of `systemd --user`, the Xwayland abstract socket, the PipeWire manager socket, `TIOCSTI`, nested user namespaces, `keyctl`, `~/.ssh`, network and leaked secrets.

## Development & Checks

`just` drives development, linting, security scanning, testing, and multi-distro packaging (matching what CI runs):

```bash
just dev          # create .venv on top of system PySide6 + install ruff, bandit, pytest
just run          # launch Blocker from source
just check        # ruff lint + format check, bandit security scan, pytest, --check-install
```

## Installing on Arch / CachyOS

```bash
./install.sh              # build packaging/arch PKGBUILD with makepkg and install via pacman -U
./install.sh --uninstall  # remove the package (keeps saved profiles in ~/.config/blocker)
```

## CLI Reference

`blockerctl` is the same CLI without the GUI (no Qt import), for SSH sessions and timers; `blocker <option>` also works.

```bash
blocker                                   # launch the Qt6 workbench GUI
blockerctl --history                      # list recent recorded security changes (with transaction IDs)
blockerctl --revert-last [--force]        # revert the most recent active change
blockerctl --revert-problematic           # revert all changes flagged as problematic
blockerctl --revert <ID> [--force]        # revert a change (--force overwrites files changed since)
blockerctl --export-rules <dir|.json> [--sign-key ~/.ssh/id_ed25519]
blockerctl --import-rules <dir|.json>     # dry run: show diffs and lint findings
blockerctl --import-rules <src> --yes [--allowed-signers FILE] [--allow-dangerous]
blockerctl --lint-bwrap <APP_ID>          # flag settings that weaken a saved sandbox
blockerctl --permissions <APP_ID> [--json] # what an app can reach and which layer enforces each limit
blockerctl --coverage [--json]            # wrapped apps running outside their sandbox, stale launchers (exit 3)
blockerctl --status [--json]              # layers, policy, plan, coverage and health in one summary (exit 2/3)
blockerctl --plan [--diff] [--out FILE]   # changes that make the system match its policy (exit 2 if any)
blockerctl --apply [FILE] [--yes]         # apply the plan as one transaction, then verify it (docs/policy.md)
blockerctl --cat-policy <APP_ID>          # an app's merged policy, with the file and line of each value
blockerctl --check-policy                 # validate every policy file and preset
blockerctl --check-install                # verify imports and offscreen Qt6 initialization
blockerctl --version                      # print installed version
blocker-mcp                               # optional MCP suggestion server (stdio; see above)
```

## Backing Up & Syncing Your Personal Ruleset

All of Blocker's rules live in standard, plain-text files that you can version in a private Git repo or sync via Proton Drive, Google Drive, iCloud/rclone, Nextcloud, or Syncthing:

- **Policies**: `~/.config/blocker/policy.d/*.yaml` (your app policies) and `~/.config/blocker/presets/`
- **Bubblewrap profiles**: `~/.config/blocker/bwrap/*.json`, kept in step with the policies for older versions (and `~/.local/share/applications/*.desktop` for launcher overrides)
- **AppArmor local overrides**: `/etc/apparmor.d/local/*`
- **AppArmor persistent modes (`aa-install`)**: `/etc/apparmor/flags.d/99-blocker.conf`
- **UFW host rules**: `/etc/ufw/user.rules` and `/etc/ufw/user6.rules`
- **Change history & rollback DB**: `~/.local/share/blocker/history.db`

To snapshot or restore all personal rules into a single synced folder (or `.json` file) from the terminal:

```bash
# Export diffable per-layer files into a private repo or synced drive folder:
blocker --export-rules ~/Sync/blocker-rules

# Or export/import a single portable JSON file:
blocker --export-rules ~/blocker-backup.json
blocker --import-rules ~/blocker-backup.json
```

## Packaging & Releases

- **Arch / CachyOS**: `just arch` -> `packaging/arch/blocker-*.pkg.tar.zst`
- **Debian 13+ / Ubuntu 25.04+**: `just deb` -> `target/debian/blocker_*.deb`
- **Fedora**: `just rpm` -> `target/rpm/RPMS/noarch/blocker-*.rpm`
- **Bump version across all specs, changelogs & man pages**:
  ```bash
  just bump 0.6.0 "Summary of changes"
  ```

## Documentation & Community

- [Contributing Guide](CONTRIBUTING.md)
- [Agent & Architecture Guide](AGENTS.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [License (MIT)](LICENSE)
