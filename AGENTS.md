# AGENTS.md — Developer & Coding Agent Guide for Blocker

This document captures the architecture, invariants, and verification workflow for coding agents and human contributors working on **Blocker**.

## Project Overview

Blocker is a native **Python 3.12+ / PySide6 (Qt6)** Linux security workbench targeting **Arch / CachyOS** (with Debian and Fedora packaging) that unifies:
- **Bubblewrap (`bwrap`)** unprivileged user-namespace sandboxing (`~/.config/blocker/bwrap/*.json` + `~/.local/share/applications/` `.desktop` overrides).
- **AppArmor 4.x** profile inspection, local overrides (`/etc/apparmor.d/local/<profile>`), `apparmor.d` provenance & `aa-install` mode persistence (`/etc/apparmor/flags.d/99-blocker.conf`), and Complain → Enforce promotion.
- **UFW** host firewall rule & application preset management.
- **Network Radar & Ephemeral eBPF Monitor** (zero-dependency `SYS_bpf` monitor that runs only while Blocker is open and opted-in).
- **Privilege & Group Intelligence** (root wrappers, Linux `security.capability` xattrs, Polkit policies, and host supplementary groups).
- **SQLite WAL Change History & Rollback** (`~/.local/share/blocker/history.db`, `0600`) with GUI & CLI rollback.

## Directory Layout

- `blocker/models.py` — Shared dataclasses and enums (`AppArmorProfile`, `BwrapProfile`, `UfwState`, `DesktopApp`, `AppNetworkReport`, `AppPrivilegeReport`, `PrivilegedAction`).
- `blocker/backends/` — Pure Python system backends (no Qt widget imports):
  - `apparmor.py` — Profile parser, header/license preservation, `audit deny` serializer, `aa-install` `flags.d` writer, unprivileged `apparmor_parser -S -K` validator.
  - `autostart_intel.py` — `~/.config/autostart/`, `/etc/xdg/autostart/`, and `systemd --user` background helper scanner & toggle.
  - `bwrap.py` — Pure Bubblewrap argv builder, quick-harden presets, profile loader/linter, `.desktop` override generator, systemd-scope launcher.
  - `sandbox_launch.py` — Live launch plumbing: `xdg-dbus-proxy`, seccomp memfd, Landlock pre-exec, optional `pasta`.
  - `seccomp_filter.py` — Dependency-free classic-BPF seccomp blocklist (x86_64/i386/aarch64).
  - `landlock.py` — Landlock ABI detection and abstract-socket/signal scoping via `ctypes`.
  - `privileged_client.py` — The only client of the root helper (pkexec invocation, result parsing, transaction manifests).
  - `firewall.py` — Firewall backend detection (`ufw`, `firewalld`, `nftables`) and backend protocol.
  - `desktop_apps.py` — `.desktop` scanner joining AppArmor, UFW, Bubblewrap, network, privilege, portal, autostart, and display-session telemetry.
  - `display_intel.py` — Unprivileged `ss -x -H` + `/proc/<pid>/fd` Wayland vs. XWayland display protocol detector.
  - `ebpf_client.py` — Qt/subprocess client for `blocker/helper/ebpf_monitor.py`.
  - `enforce_advisor.py` — `journalctl` + 7-day soak + observed-run (`profile_seen.json`) evaluator for Complain → Enforce promotion.
  - `flow_graph.py` — Offline ARP reader and LAN/Host/WAN topology builder for the optional Radar Visual Flow Map.
  - `history_db.py` — SQLite WAL ledger, inverse action generator, incident detector, and rollback executor.
  - `log_tuner.py` — `journalctl` `apparmor="DENIED"/"ALLOWED"` parser generating deduplicated `local/` allow rule suggestions.
  - `net_intel.py` — `/proc/net` socket mapper, ELF `DT_NEEDED` reader, and network exposure classifier.
  - `polkit.py` — `ChangeQueue`, unified diff formatter, shell exporter, and thread-safe `pkexec` runner.
  - `portal_intel.py` — Session D-Bus XDG Desktop Portal Permission Store inspector & revocation client.
  - `priv_intel.py` — Pure-Python `security.capability` xattr decoder, Polkit XML scanner, and host group classifier.
  - `profile_cloner.py` — `.desktop` category/MIME/runtime similarity recommender and header-preserving AppArmor/Bubblewrap profile cloner.
  - `sync_bundle.py` — Portable JSON/folder ruleset backup & import engine (`--export-rules`, `--import-rules`).
  - `system_posture.py` — Unprivileged UEFI Secure Boot, TPM 2.0, Kernel Lockdown, IOMMU, LUKS, LSM, sysctl, kernel security audit, and CPU mitigation scanner.
  - `ufw.py` — Unprivileged `/etc/ufw/` parser and `ufw` command builder.
- `blocker/helper/` — Privileged helpers invoked via `pkexec`:
  - `privileged_apply.py` — Strict allowlisted executor for `/etc/apparmor.d/*`, `/etc/apparmor/flags.d/99-blocker.conf`, `apparmor_parser`, `ufw`, `systemctl`, and `pacman -S apparmor.d`.
  - `ebpf_monitor.py` — Standalone `SYS_bpf` tracepoint monitor (`raw_tp/sock_send_length`, `raw_tp/sock_recv_length`).
- `blocker/cli.py` — Qt-free argparse CLI (`blockerctl`, and `blocker --<option>`).
- `blocker/suggestions.py` / `blocker/suggestion_apply.py` / `blocker/mcp_server.py` — Opt-in AI suggestion inbox, per-suggestion diff/accept logic, and the `blocker-mcp` server.
- `blocker/backends/sandbox_probe.py` — In-sandbox escape probe (`blockerctl --probe`, **✓ Verify Sandbox**).
- `blocker/xdg_dirs.py` — Localized XDG user directories.
- `blocker/ui/` — PySide6/Qt6 workbench UI (`main_window.py`, `app_page.py`, `radar_page.py`, `flow_canvas.py`, `apparmor_page.py`, `apparmor_editor.py`, `ufw_page.py`, `history_page.py`, `posture_page.py`, `diff_dialog.py`, `widgets.py`).
- `packaging/` — Arch `PKGBUILD`, Debian `debian/`, Fedora `blocker.spec`, AppArmor profile `packaging/apparmor/blocker`, Polkit policy, `.desktop` file, man pages, and `bump-version.sh`.
- `tests/` — `pytest` suite (`test_blocker.py`, `test_versions.py`).

## Critical Invariants (Do Not Break)

1. **Never block the Qt GUI thread**: All `pkexec`, `pacman`, `apparmor_parser` batch operations, `journalctl` scans, and full system refreshes must run in `QThread` workers (`PkexecApplyWorker`, `_RevertWorker`, `_StateRefreshWorker`, `_NetTickWorker`), or `run_off_gui_thread()` for one-off calls. Wait cleanly for workers in `closeEvent` / `_shutdown_workers()`.
2. **Preserve upstream AppArmor copyright & GPLv2 headers**: Whenever upgrading or rewriting an existing AppArmor profile, preserve its leading copyright / author / `SPDX-License-Identifier` header verbatim via `extract_header_comments()`. Never label a Blocker-generated fallback template as an upstream repo profile.
3. **Maintain `aa-install` mode persistence**: On Arch/CachyOS systems with `apparmor.d-tools`, `/usr/share/libalpm/hooks/apparmor.hook` runs `aa-install --install` on every `pacman` transaction. Always persist mode changes to `/etc/apparmor/flags.d/99-blocker.conf` so updates do not revert user choices.
4. **Strict, transactional Polkit helper**: `blocker/helper/privileged_apply.py` must reject path traversal outside `/etc/apparmor.d/` (except the exact flags.d and xdg tunable files), arbitrary `pacman` packages, and arbitrary shell commands; validate and compile a whole plan before changing anything; snapshot pre-images into `/var/lib/blocker/transactions/`; and roll back on failure. Rollback is only ever requested by transaction ID — never send restore content from the user's history DB to root.
5. **Ephemeral eBPF only**: Never install persistent eBPF daemons or couple to external tools; the eBPF monitor must detach automatically when stopped or when Blocker closes.
6. **Qt widget ergonomics**: Escape `&` as `&&` in `QPushButton` / `QCheckBox` labels; never mutate Qt widgets from worker threads.

7. **Sandbox side channels stay closed**: never bind the raw session bus (only the `xdg-dbus-proxy` socket unless `dbus_unfiltered` is set), never bind `pipewire-0-manager`, keep the seccomp filter, Landlock scope and secret scrubbing on by default, and keep `build_bwrap_argv()` pure (live fds come from `sandbox_launch.prepare_launch`).
8. **AI suggestions are data, not actions**: `blocker-mcp` must refuse every tool while the GUI opt-in is off, and may only queue suggestions in the vocabulary validated by `blocker/suggestions.py`. Never add an MCP tool that applies changes or toggles the opt-in, never add bulk accept: each suggestion is accepted individually from its diff (`blocker/suggestion_apply.py`). Render assistant text as plain text.
9. **MAC layers are optional, never prescribed**: Bubblewrap is a complete option on its own. AppArmor UI, data loading and MCP fields appear only when `blocker.backends.mac.detect_mac_support()` reports AppArmor usable (enabled in the running kernel, tools installed); otherwise hide them rather than showing "off" states or advice to enable it. SELinux support must go through the same `MacSupport` seam.

10. **Policy files are the source of truth**: every path that saves an app's sandbox (Bubblewrap tab, Permissions tab, presets, AI suggestions, History reverts, imports) must also update the user's policy through `blocker.policy_render` (`sync_user_policy`, `sync_user_policy_from_json`), or the next load undoes it. Policies describe access, never a tool's flags; renderers in `policy_render.py` translate. Policies only add AppArmor deny rules; removing one is an explicit user choice. Locks count only in vendor and admin layers. No scripting in policies: extend the declarative `when:` conditions instead. Parse only with `policy._Loader` (safe, no aliases, YAML 1.2 booleans).

11. **Words and colours go through one place each**: user-visible text is `tr("...")` / `trn()` from `blocker.i18n` with named `{placeholders}` and `.format(name=...)` (never f-strings inside `tr`); data translated later is marked `N_()`. JSON and MCP output stay English. Colours come from `blocker/ui/theme.py` only: status tones for meaning, palette roles (`muted()`, `hairline()`, `tint()`, `accent_text()`) for everything else; widgets restyle on `ApplicationPaletteChange`.
12. **firewalld changes are typed**: only `firewall-cmd --permanent --zone=Z --add|remove-port|service=...`, validated again in the helper, applied permanently and at runtime, with the zone file snapshotted for rollback. Rich rules and targets are read-only in Blocker.

## Standard Verification Commands

Always run before committing:

```bash
just fmt          # ruff check --fix + ruff format
just check        # ruff check, ruff format --check, bandit, pytest, blocker --check-install
just arch         # optional: verify Arch PKGBUILD builds and passes check()
just clean        # remove build artifacts before committing
```

When bumping versions, always use `just bump <version> "<summary>"` so `pyproject.toml`, `blocker/__init__.py`, `PKGBUILD`, `debian/changelog`, `blocker.spec`, and man pages stay in sync (enforced by `tests/test_versions.py`).
