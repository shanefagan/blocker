# Changelog

All notable changes to **Blocker** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
