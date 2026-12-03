# Changelog

All notable changes to **Blocker** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-03

### Added
- **Similar-App Confinement Recommender & Profile Cloner**:
  - Automatically scores and suggests healthy confined AppArmor profiles from similar apps (e.g. suggesting `konsole` for `ghostty`/`alacritty`, `signal-desktop.apparmor.d` for `discord`, `mpv` for `obs`) using `.desktop` `Categories=`, MIME/URI handlers, Electron runtime detection, and built-in profile archetypes while filtering out `flags=(unconfined)` stubs.
  - Adapts `@{name}`, `@{exec_path}`, `@{att}`, `@{lib_dirs}`, `@{config_dirs}`, `@{cache_dirs}`, attachment globs, target `~/.config`/`~/.cache`/`~/.local/share` rules, and `<local/...>` in safe **Complain** mode while preserving upstream copyright/`GPL-2.0-only` headers verbatim, with a live editable preview and `apparmor_parser -S -K` validation before staging.
  - Added **`⇄ Clone / Adapt from Similar App…`** on matched profiles (so existing stubs or generic templates can be upgraded too) and **`★ Copy from <App>`** entries in Bubblewrap's Quick-Harden Preset dropdown.

### Changed
- Refreshed documentation screenshots with strictly IANA RFC 5737 / RFC 7042 sanitized addresses and refined two-row application header badge sizing.

## [0.5.0] - 2026-12-01

### Added
- **Optional Visual Flow Map (`✦ Visual Flow Map`) in Network Radar**: Interactive native Qt `QPainter` topology canvas visualizing active desktop app connections in a zero-crossing **centered Host split-wing** layout (`LAN Peers & Listening Ports` ← `HOST · Apps` → `External WAN & DNS`), featuring:
  - Offline `/proc/net/arp` LAN interface & MAC enrichment, LAN service detection (`:8009` Google Cast, `:5353` mDNS, `:53317` LocalSend, `:1716` KDE Connect, `:8096` Jellyfin), known DNS resolvers, and automatic `+N More Endpoints` pooling.
  - Bandwidth-scaled glowing packet dots, arrival pulse rings, amber highlights on unconfined WAN flows, barycenter wire sorting, pan/zoom, `Pause FX`, click-to-focus, and zero background CPU cost when hidden.

## [0.4.3] - 2026-12-01

### Fixed
- **Symlink-Resolved `/proc/<pid>/net` AppArmor Access**: Because `/proc/net` is a symlink to `self/net` (`/proc/<pid>/net`), AppArmor mediated `/proc/net/{tcp,tcp6,udp,udp6,unix}` against `@{PROC}/[0-9]*/net/*`. Added `@{PROC}/[0-9]*/net/{tcp,tcp6,udp,udp6,unix,raw,snmp,sockstat} r,` (plus `@{PROC}/[0-9]*/mounts r,`, `/etc/iproute2/`, and `/sys/devices/**/dm/uuid r,`) to `/etc/apparmor.d/blocker` so live remote endpoints render under Enforce mode.

## [0.4.2] - 2026-12-01

### Fixed
- **Blocker Self-Confinement AppArmor Profile (`/etc/apparmor.d/blocker`)**: Added `ptrace (read),` (strictly read-only `PTRACE_MODE_READ` for `/proc/<pid>/{exe,fd}`), `@{PROC}/[0-9]*/attr/{,apparmor/}current r,`, and replaced `audit deny network raw,` with `audit deny network packet,` + `network netlink raw,` so live `/proc/net` endpoints, running PIDs, and `ss -x` Wayland/XWayland detection work while Blocker itself is confined in Enforce mode.

## [0.4.1] - 2026-12-01

### Fixed
- **Wrapper-Script Process & Socket Resolution**: Resolved shell launcher scripts (e.g. `/usr/bin/brave` → `/opt/brave-bin/brave`, `/usr/bin/discord`, `/usr/bin/steam`, `/usr/bin/signal-desktop`, `/usr/bin/antigravity`) and non-generic basenames so live `/proc/net` endpoints, running PIDs, eBPF traffic, and Wayland/XWayland detection match accurately.

## [0.4.0] - 2026-12-01

### Added
- **Actionable Network Radar — Live Connections & Endpoints**: Decodes IPv4/IPv6 `/proc/net/{tcp,tcp6,udp,udp6}` sockets into structured live endpoints (`Proto`, `State`, `Local`, `Remote Endpoint`, well-known `Service` hint, and `PID`) in a resizable bottom detail drawer in **Network Radar**.
- **Bubblewrap Quick-Harden Presets**: Added 4 one-click starting profiles (**Offline Local App**, **Browser / Electron**, **GPU / Media Viewer**, **Strict Ephemeral (tmpfs)**) in the Bubblewrap tab, plus automatic Wayland-native environment flags (`QT_QPA_PLATFORM=wayland`, `GDK_BACKEND=wayland`, `ELECTRON_OZONE_PLATFORM_HINT=wayland`, `MOZ_ENABLE_WAYLAND=1`) whenever `wayland=True` and `x11=False`.
- **Wayland vs. XWayland Exposure Detection**: Unprivileged `ss -x -H` + `/proc/<pid>/fd` peer-inode detector classifying running apps as **Wayland Native** or **⚠ XWayland (X11)**, with a **Running under XWayland** filter and a one-click **Force Wayland & Deny X11 (bwrap)** action.

### Changed
- Split GitHub Actions `release` workflow into `.github/workflows/release.yml` (triggered only on `v*` tags) so branch pushes in `ci.yml` never display a `Skipped` release job.

## [0.3.0] - 2026-12-01

### Added
- **Interactive AppArmor Denial & Complaint Log Tuner**: Parses `journalctl` `apparmor="DENIED"` / `"ALLOWED"` events into deduplicated AppArmor rules (normalized with `@{HOME}`, `@{run}/user/@{uid}`, `@{PROC}/@{pid}`, capabilities, and network sockets) with sensitive-path warnings (`~/.ssh`, `~/.gnupg`, keyrings, KWallet) and one-click **+ Allow Selected Rule in `local/`** directly inside the AppArmor editor, plus a **Has Recent Denials / Complaints** filter.
- **Login Autostart & `systemd --user` Background Helper Inspector**: Scans `~/.config/autostart/`, `/etc/xdg/autostart/`, and enabled `systemd --user` units, flags background helpers that bypass Bubblewrap `.desktop` launcher overrides, lets you toggle user login autostart directly, and adds a **Has Autostart / Background Helper** filter in Applications.
- **XDG Desktop Portal Permission Store**: Inspects and revokes persisted Wayland/freedesktop portal permissions (`ScreenCast`, `Camera`, `Microphone`, `Remote Desktop`, `Background`, `Global Shortcuts`, etc.) over session D-Bus in **Privilege, Groups & Portals**.
- **Headless CLI Ruleset Export & Import**: Added `blocker --export-rules <file-or-dir>` and `blocker --import-rules <file-or-dir>` for backing up or syncing Bubblewrap profiles, `/etc/apparmor/flags.d/99-blocker.conf`, `/etc/apparmor.d/local/*`, custom AppArmor profiles, and UFW rules via Git or cloud folders.
- **Kernel Security & Rejected Module Audit**: Added a `journalctl -k -b` audit check to **System Security Posture** surfacing Kernel Lockdown denials and unsigned/DKMS module rejections (e.g. `evdi`) with per-kernel `module_blacklist=<mod>` guidance, while gracefully handling `dmesg_restrict=1`.

### Fixed
- **Complain → Enforce 7-Day Soak & Observed-Run Guard**: `enforce_advisor.py` now requires a Complain-mode profile to have soaked for at least 7 days (file `mtime`) AND to have been observed running within the last 7 days (`~/.local/share/blocker/profile_seen.json`) with 0 `ALLOWED` complaints before recommending promotion to Enforce.
- **Orphaned & KDE-Hidden `.desktop` Entries**: Skips stale `.desktop` launchers whose `TryExec=`/`Exec=` binary no longer exists on disk and honors KDE Menu Editor (`~/.config/menus/applications-kmenuedit.menu`) `.hidden` exclusions.
- **Security Hardening Pass**: Closed `ufw --force reset` allowlist bypass in `privileged_apply.py`, protected `/etc/apparmor.d/{abstractions,tunables,abi,cache,.blocker-backups}` from overwrites, added symlink-safe `O_CREAT|O_EXCL|O_NOFOLLOW` atomic writes, `bwrap` `app_id` traversal validation + `0700` dirs, `CustomAppArmorPath` sanitization, shell heredoc delimiter rotation, and KWallet/keyring/PKI `audit deny` rules in Blocker's own AppArmor profile.
- **AppArmor LSM Detection & Clean Shutdown**: Fixed `AppArmor: Off` false negative under Blocker's own Enforce profile by reading `/sys/module/apparmor/parameters/enabled` and `/sys/kernel/security/lsm` first, and cancelled startup `QTimer` on close to prevent late `_StateRefreshWorker` thread races.

## [0.2.0] - 2026-11-30

### Added
- **System Security Posture View**: Unprivileged read-only dashboard inspecting UEFI Secure Boot (`efivarfs` SecureBoot + SetupMode), TPM 2.0 (`/sys/class/tpm/tpm0` + `/dev/tpmrm0`), Kernel Lockdown LSM (`none` / `integrity` / `confidentiality`), IOMMU/DMA protection, LUKS `dm-crypt` volumes, active LSM stack, Yama `ptrace_scope`, unprivileged eBPF/userns, ASLR, `kptr_restrict`/`dmesg_restrict`, and CPU speculative mitigations, with `[EAC/Platform]` tags, Arch/CachyOS guidance, left-rail summary, and one-click Markdown report copy.
- Updated Blocker's own AppArmor Enforce profile (`/etc/apparmor.d/blocker`) with read-only permissions for platform/kernel posture telemetry paths.

### Changed
- Replaced custom bold-on-checked filter buttons with native Qt/Breeze `QTabBar` tabs across **System Posture**, **Network Radar**, and **History & Rollback**, and refined AppArmor Enforcement State buttons to prevent text clipping.

## [0.1.2] - 2026-11-30

### Added
- Contextual **Impact & Risk Notice** banner in `ReviewChangesDialog` for high-impact changes (noisy AppArmor `Complain → Enforce`, `unconfined` stub → `Enforce`, enforcing core system/desktop components, UFW `default deny/reject outgoing`, disabling UFW, deleting SSH rules, or stopping security services).
- Live Bubblewrap implication hints explaining Persistent Sandbox Home, Ephemeral `tmpfs` Home, Real Home (RO), `--unshare-user` capability drops, and `.desktop` launcher override scope.

## [0.1.1] - 2026-11-30

### Added
- GitHub Issue Forms (`bug_report.yml`, `feature_request.yml`, `config.yml`) and Pull Request verification template.

### Changed
- Updated dev dependency floors in `pyproject.toml` to latest stable releases (`ruff>=0.17.6`, `bandit>=1.9.4`, `pytest>=9.2.0`).

## [0.1.0] - 2026-11-30

### Added
- **Applications Workbench**: Native PySide6/Qt6 interface uniting Bubblewrap sandboxing, AppArmor policy editing, privilege/group inspection, and UFW port presets, with clickable semantic column sorting (`Application`, `Priv`, `Net`, `Posture`).
- **Network Radar & Ephemeral eBPF Monitor**: Flags network-capable and live-socket applications across `/proc/net`, historical socket ledger, ELF `DT_NEEDED` libraries, desktop metadata, AppArmor/UFW rules, and an optional zero-dependency `SYS_bpf` live monitor that detaches on close.
- **Root vs. User-Level & Group Permissions Inspector**: Detects `pkexec`/`sudo`/setuid-root apps, Linux `security.capability` file capabilities, Polkit root helpers, and inherited host supplementary groups, with one-click Bubblewrap `--unshare-user` hardening.
- **AppArmor 4.x Policy Editor**:
  - Provenance tracking (`apparmor` core, `apparmor.d` community suite, Blocker template, local/custom).
  - Verbatim upstream copyright & `GPL-2.0-only` license header preservation.
  - Persistent mode overrides via `/etc/apparmor/flags.d/99-blocker.conf` so `aa-install` pacman hooks preserve Enforce/Complain choices across updates and reboots.
  - Quiet Complain → Enforce ("Block + Audit Log") promotion advisor with `audit deny` enabled by default.
  - Unprivileged `apparmor_parser -S -K` pre-validation and unified diff review.
- **Blocker Self-Confinement**: Ships `/etc/apparmor.d/blocker` Enforce profile blocking IP/raw networking and protecting user credentials.
- **UFW Host Firewall Workbench**: Unprivileged rule & preset inspection and queued rule management.
- **SQLite WAL History & Rollback**: Persistent change ledger (`~/.local/share/blocker/history.db`), automatic incident correlation (crashes, AppArmor denials, syntax errors), and GUI + CLI rollback (`--history`, `--revert-last`, `--revert-problematic`, `--revert <ID>`).
- **Packaging & CI**: Arch `PKGBUILD`, Debian `.deb`, Fedora `.rpm`, man pages, `install.sh`, `justfile`, and GitHub Actions CI.
