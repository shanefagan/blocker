# AGENTS.md — Developer & Coding Agent Guide for Blocker

This document captures the architecture, invariants, and verification workflow for coding agents and human contributors working on **Blocker**.

## Project Overview

Blocker is a **Python 3.12+ / PySide6 (Qt6)** Linux desktop app, with a Qt-free CLI, that gives native apps Flatseal-style permissions. It targets **Arch / CachyOS** first and ships Debian and Fedora packages. It combines:
- **Policy files** (YAML, layered vendor → `/etc/blocker` → `~/.config/blocker`) that describe what each app may reach, rendered for each enforcement layer.
- **Bubblewrap (`bwrap`)** sandboxes, launched once or through wrapped `.desktop` launchers in `~/.local/share/applications/`.
- **AppArmor 4.x** (only where it runs): profile inspection, Blocker's `local/` overrides, copies of packaged profiles, `aa-install` mode persistence and the Complain → Enforce check.
- **A plan** that compares the machine with the policy files and Blocker's records, applies the difference as one transaction and verifies it.
- **UFW or firewalld** management, the **Network Radar** and an opt-in **ephemeral eBPF monitor**.
- **Privilege, portal and autostart inspection**, and **System Posture** (Secure Boot, TPM, Lockdown, sysctls).
- **SQLite change history** (`~/.local/share/blocker/history.db`, `0600`) with rollback through root-owned transactions.

## Directory Layout

- `blocker/models.py` — Shared dataclasses and enums.
- `blocker/policy.py` — Policy file loader, layers, presets, `when:` conditions, locks, minimal-diff user writes. `blocker/policy_render.py` — renders a resolved policy for Bubblewrap and AppArmor and maps Permissions-tab rows to policy keys.
- `blocker/permissions.py` / `blocker/permission_edit.py` — The per-app permission list, protection labels, and turning row choices into sandbox and AppArmor changes.
- `blocker/plan.py` — Desired state: builds the plan, applies it (root changes first, one transaction), verifies loaded modes. `blocker/status.py` — `status` summary.
- `blocker/review.py` — The Review flow's cards, protection level and applying of accepted cards; `ui/review_page.py` shows it. A card only proposes: every change goes through the same functions as elsewhere, and the level is worked out from protection labels, never from clicks.
- `blocker/undo_all.py` — `blockerctl undo-all`: everything Blocker has in effect, and putting it back. A new kind of lasting change must be added here.
- `blocker/cli.py` — Qt-free argparse CLI (`blockerctl`, and `blocker <command>`).
- `blocker/scan_cache.py` — Answers from slow checks, kept in `~/.cache/blocker` with a stamp of what they depend on (Blocker's version, the package database, included files). Use it for a slow question whose answer rarely changes, never for live state such as running programs or loaded profiles.
- `blocker/settings.py` — Blocker's own preferences (`~/.config/blocker/settings.json`).
- `blocker/i18n.py` — gettext (`tr`, `trn`, `N_`); templates in `po/`, compiled catalogues in `blocker/locale/`.
- `blocker/suggestions.py` / `blocker/suggestion_apply.py` / `blocker/mcp_server.py` — Opt-in AI suggestion inbox, per-suggestion diff and accept, and the `blocker-mcp` server.
- `blocker/backends/` — System backends, no Qt widgets:
  - `apparmor.py` — Profile parser, header preservation, `local/` override serializer, profile copies, `aa-install` flags writer, unprivileged `apparmor_parser` validation.
  - `bwrap.py` — Pure `bwrap` argv builder, presets, profile loader and linter, launcher wrapping, systemd-scope launch. `sandbox_launch.py` — live launch plumbing (`xdg-dbus-proxy`, seccomp memfd, Landlock, `pasta`). `seccomp_filter.py`, `landlock.py` — the filters themselves. `sandbox_probe.py` — the in-sandbox escape probe.
  - `launcher_exec.py` — Everything about wrapped menu and autostart entries: writing, reading and undoing them. They must start the app when Blocker is gone, and must never skip the sandbox when a program misreads the line, so the runner's path is written out in it. `userns.py` — whether the system stops Bubblewrap (Ubuntu), and the AppArmor profile that allows it.
  - `hidden_home.py` — `files.private: own`: which hidden folders are the app's, the desktop's or another app's, and which ones an app made under another name. What it hides loses what the app writes there, so when an app's own folder is missed, add the name to `ALSO_OWN`. `drives.py` — other drives (`files.drives`) and what stays hidden on them.
  - `missing_files.py` — Files of yours that a sandbox or AppArmor keeps from an app, and the smallest change that lets it: the listener in each sandbox's launcher, what AppArmor logged, the notification. `app_link.py` — asking on the desktop and bringing Blocker up from outside it.
  - `coverage.py` — Running instances of sandboxed apps outside their sandbox.
  - `desktop_apps.py` — `.desktop` scanner joining every other signal into `DesktopApp`.
  - `selinux.py` — SELinux limits as a kernel layer: `SelinuxConfinement` reads like an `AppArmorProfile` where permissions, plan and protection need one, and its limits come from the kernel's answers (`/sys/fs/selinux/access`), never from what was configured.
  - `mac.py` — Which MAC layers are usable (`detect_mac_support()`).
  - `polkit.py` — `ChangeQueue`, diff formatting, shell export, `pkexec` runner. `privileged_client.py` — the only client of the root helper.
  - `history_db.py` — SQLite ledger, inverse actions, incident detection, rollback.
  - `firewall.py` (backend detection), `ufw.py`, `firewalld.py` (D-Bus reads, typed `firewall-cmd` changes). `inbound.py` — ports each app listens on, their usual services and the firewall's verdict. `networks.py` — the networks this machine is on (`ip -j`) and the ones you trust (settings, tied to the router's hardware address). `risk.py` — the low/medium/high rating.
  - `audit_log.py` — Where AppArmor logs (journal or auditd's `/var/log/audit`), whether it's readable, auditd's settings and the typed `log_group` / `audit_retention` changes. `log_digest.py` — Blocker's incremental per-day summary of that log (inode + offset, journal cursor, watched spans, losses) and the optional background units in `packaging/systemd/`.
  - `wayland_context.py` — What the compositor offers apps outside a sandbox, and the security context that makes it hold back from ours (a minimal hand-written Wayland client). `media_intel.py` — who records the microphone, a camera or the screen, now (`pw-dump`, open devices) and before (WirePlumber, Blocker's own record). `screen_grants.py` — what a saved screen-sharing grant covers (KDE's and GNOME's formats).
  - `proc_sockets.py`, `net_intel.py`, `display_intel.py`, `flow_graph.py` — Network exposure, Wayland vs XWayland, the flow map.
  - `unused_apps.py` — Idle packages, Flatpaks and AppImages: activity from many sources, protected OS and boot packages, uninstall commands. `autostart_wrap.py` — sandboxes the login autostart entries of apps set to `every-launch`.
  - `helper/service.py`, `helper/authz.py` — The D-Bus system service (`packaging/blockerd`) and which Polkit action a change needs.
  - `portal_files.py` — Portal identity for sandboxes, and files handed over through the document portal.
  - `priv_intel.py`, `portal_intel.py`, `autostart_intel.py` — Privilege tiers, portal permission store (jeepney), login autostart.
  - `log_tuner.py`, `enforce_advisor.py`, `profile_cloner.py` — Denials to rules, the Complain soak check, similar-profile suggestions. `rule_shapes.py` — makes suggested rules worth keeping: machine-specific segments to apparmor.d variables (globs only for reads where those aren't defined), stock abstractions for what they cover, `folder/*` for five or more files (never a shallow or sensitive folder), and the silent `deny` for Keep Blocked.
  - `sync_bundle.py` — Rule export and import. `system_posture.py` — read-only platform and kernel checks.
- `blocker/helper/` — Run as root, by systemd or `pkexec`: `privileged_apply.py` (the transactional, allowlisted helper), `selinux_module.py` (writes and loads one SELinux domain per app from typed input), `ebpf_monitor.py` and `netmon.py`, `filewatch.py` (which files a sandbox's app can't open) and `btf.py` (the kernel's own type information).
- `blocker/preferences.py` — Blocker's own switches, for the Settings page and `blockerctl settings`. Each reads what is really the case.
- `blocker/ui/` — The Qt6 app. `presence.py` keeps it to one instance and in the tray. `theme.py` holds every colour; `plan_dialog.py`, `diff_dialog.py` review changes before applying; `ebpf_client.py` drives the eBPF monitor helper over `QProcess`.
- `blocker/selfcheck.py` — `--check-install`: every core module imports, and with the app installed its window builds offscreen.
- `blocker/data/presets/` — Built-in policy presets.
- `packaging/` — Two packages from one build, the same split in every format: **blocker-core** (all of `blocker/` but `app.py`, `ui/` and `icons/`, plus `blockerctl`, `blocker-bwrap-exec`, `blocker-mcp`, the root helpers, the Polkit policy, the systemd user units and their man pages) and **blocker** (the Qt app: those three, `/usr/bin/blocker`, the `.desktop` file, icon, `blocker.1` and Blocker's AppArmor profile, which confines `/usr/bin/blocker`). Arch `PKGBUILD` (split package, + `blocker.install`), Debian `debian/`, Fedora `blocker.spec` (`blocker-core` subpackage), Blocker's AppArmor profile, Polkit policy, `.desktop` file, man pages, `bump-version.sh`, `i18n.py`.
- `tools/vm/` — `vm.sh DISTRO SCRIPT PACKAGES` installs, uses and removes Blocker in a real Fedora, Debian or Ubuntu VM (needs KVM; CI runs it). Put checks both families share in `lib.sh`.
- `tests/` — `pytest` suite, one file per area (`test_policy.py`, `test_plan.py`, `test_apparmor_modes.py`, `test_permissions.py`, `test_versions.py`, …). `conftest.py` gives every test private policy layers.

## Critical Invariants (Do Not Break)

1. **Never block the Qt GUI thread**: All `pkexec`, `pacman`, `apparmor_parser` batch operations, `journalctl` scans, plan building and full system refreshes must run in `QThread` workers (`PkexecApplyWorker`, `_RevertWorker`, `_StateRefreshWorker`, `_NetTickWorker`), or `run_off_gui_thread()` for one-off calls. Wait cleanly for workers in `closeEvent` / `_shutdown_workers()`.
2. **Preserve upstream AppArmor copyright & GPLv2 headers**: Whenever upgrading or rewriting an existing AppArmor profile, preserve its leading copyright / author / `SPDX-License-Identifier` header verbatim via `extract_header_comments()`. Never label a Blocker-generated fallback template as an upstream repo profile.
3. **Maintain `aa-install` mode persistence**: On Arch/CachyOS systems with `apparmor.d-tools`, `/usr/share/libalpm/hooks/apparmor.hook` runs `aa-install --install` on every `pacman` transaction. Always persist mode changes to `/etc/apparmor/flags.d/99-blocker.conf` so updates do not revert user choices.
4. **Strict, transactional Polkit helper**: `blocker/helper/privileged_apply.py` must reject path traversal outside `/etc/apparmor.d/` (except the exact flags.d and xdg tunable files, and `/etc/audit/auditd.conf` plus `/etc/tmpfiles.d/zz-blocker-audit-log.conf` through the typed `audit_log_group` / `audit_retention` actions only), arbitrary `pacman` packages, and arbitrary shell commands; validate and compile a whole plan before changing anything; snapshot pre-images into `/var/lib/blocker/transactions/`; and roll back on failure. Rollback is only ever requested by transaction ID — never send restore content from the user's history DB to root.
5. **eBPF stays small and optional**: nothing pinned to bpffs, no external tools. By itself it counts bytes and packets per process and nothing else. File names (`filewatch.py`) are noted only for a sandbox whose own launcher asks, go only to that launcher, and are never written to disk; the setting is off by default. The monitor either ends with the app (`ebpf_monitor.py`) or runs as `blocker-netmon.service` (`netmon.py`), which is off until someone turns it on. The service gives each user only their own programs' traffic and the system's (`SO_PEERCRED`), and gets no more privileges than its unit lists.
6. **Qt widget ergonomics**: Escape `&` as `&&` in `QPushButton` / `QCheckBox` labels; never mutate Qt widgets from worker threads.

7. **Sandbox side channels stay closed**: never bind the raw session bus (only the `xdg-dbus-proxy` socket unless `dbus_unfiltered` is set), never bind `pipewire-0-manager`, bind `pipewire-0` only with the camera permission, give the sandbox a Wayland security context unless `wayland_control` is set, keep the seccomp filter, Landlock scope and secret scrubbing on by default, and keep `build_bwrap_argv()` pure (live fds come from `sandbox_launch.prepare_launch`).
8. **AI suggestions are data, not actions**: `blocker-mcp` must refuse every tool while the GUI opt-in is off, and may only queue suggestions in the vocabulary validated by `blocker/suggestions.py`. Never add an MCP tool that applies changes or toggles the opt-in, never add bulk accept: each suggestion is accepted individually from its diff (`blocker/suggestion_apply.py`). Render assistant text as plain text.
9. **MAC layers are optional, never prescribed**: Bubblewrap is a complete option on its own. AppArmor UI, data loading and MCP fields appear only when `blocker.backends.mac.detect_mac_support()` reports AppArmor usable (enabled in the running kernel, tools installed); otherwise hide them rather than showing "off" states or advice to enable it. SELinux support must go through the same `MacSupport` seam.

10. **Policy files are the source of truth**: every path that saves an app's sandbox (Bubblewrap tab, Permissions tab, presets, AI suggestions, History reverts, imports) must also update the user's policy through `blocker.policy_render` (`sync_user_policy`, `sync_user_policy_from_json`), or the next load undoes it. Policies describe access, never a tool's flags; renderers in `policy_render.py` translate. Policies only add AppArmor deny rules; removing one is an explicit user choice. Locks count only in vendor and admin layers. No scripting in policies: extend the declarative `when:` conditions instead. Parse only with `policy._Loader` (safe, no aliases, YAML 1.2 booleans).

11. **Words and colours go through one place each**: user-visible text is `tr("...")` / `trn()` from `blocker.i18n` with named `{placeholders}` and `.format(name=...)` (never f-strings inside `tr`); data translated later is marked `N_()`. JSON and MCP output stay English. Colours come from `blocker/ui/theme.py` only: status tones for meaning, palette roles (`muted()`, `hairline()`, `tint()`, `accent_text()`) for everything else; the main window restyles everything on `ApplicationPaletteChange` (`theme.repolish()` calls each widget's `restyle()`).
12. **firewalld changes are typed**: only `firewall-cmd --permanent --zone=Z --add|remove-port|service=...`, validated again in the helper, applied permanently and at runtime, with the zone file snapshotted for rollback. Rich rules and targets are read-only in Blocker.
13. **Plans are the reconciliation path**: anything Blocker can find drifted from the policy files or its own records (wrapped launchers, policy kernel rules, Blocker's `local/` section, modes in `99-blocker.conf`, stale `blocker.<name>` copies) belongs in `blocker/plan.py` as a `PlanItem` with a plain reason. Root changes stay `PrivilegedAction`s applied in one helper transaction; never edit a packaged profile file where a link or a copy can reach the mode.
14. **Never read silence as safety**: anything that judges a profile from AppArmor's log (Enforce readiness, suggestions) must read it through `blocker.backends.log_digest`, and treat an unreadable auditd log (`AuditLogState.blind`) as "unknown", never as "no complaints". The only root changes to auditd are the typed `audit_log_group` (root, wheel, sudo or adm) and `audit_retention` (8–1024 MB × 2–99 files) actions, and nothing in Blocker signals, stops or restarts auditd: on some kernels a restarted auditd can't set the audit flag and exits. The audit package's tmpfiles rule makes `/var/log/audit` root-only at every boot, so `audit_log_group` also writes a `z` line in `/etc/tmpfiles.d/zz-blocker-audit-log.conf`, which sorts after `audit.conf` and so runs after it; a file that sorts before it would lose to the package's own `z` line.
15. **blocker-core stays Qt-free**: nothing outside `blocker/app.py` and `blocker/ui/` may import PySide6, even lazily, so `blockerctl`, the helper and a future web or fleet front end run on machines without Qt. A module that needs Qt goes in `blocker/ui/`. `tests/test_packaging_split.py` imports every core module with PySide6 unavailable and checks that each package format splits the same files.
16. **Test under Blocker's own profile**: the app runs confined, `blockerctl` doesn't, so a new tool or path can work in one and fail silently in the other. Add it to `packaging/apparmor/blocker` and run `just confined` (CI does). Sandboxes start only through `blocker-bwrap-exec`, which leaves the profile before it turns on Landlock.
17. **Limits fail closed**: when what enforces a limit is missing (`pasta`, the D-Bus proxy), the app starts with less access and a warning, never with more.
18. **Recommendations are offers**: `data/apps/*.yaml` are presets with `for:`, never vendor policies, so shipping one can't change (or seem to change) an app until its user extends it. Edit `tools/flathub_recommend.py` and regenerate rather than editing the files. Blocker never wraps Flatpaks.
19. **Portal identity stays with the proxy**: `/.flatpak-info` exists only in the root folder of the sandbox's `xdg-dbus-proxy`, never in the app's, and the sandbox gets `doc/by-app/<id>`, never `doc/`.
20. **Nothing starts inside a sandbox that should start outside**: `blocker/backends/open_outside.py` hands links and files to the OpenURI portal. A nested `blocker-bwrap-exec` must never try to start a sandbox.
21. **The service decides for itself**: `blocker/helper/service.py` never trusts what a caller says a change is. `authz.py` derives the Polkit action from the change and the files on disk, again under the lock before applying, and writes the prompt's text. `tighten` is a short list of forms known to be stricter; when unsure, a change isn't. A new action kind needs its action in `authz.py`, the Polkit file and docs/service.md. pkexec is a fallback only while nothing can have been applied.
22. **Good containment on a working system beats perfect containment**: when a limit breaks an app or needs a fix upstream, leave that limit out, or the app alone, rather than ship something fragile. Say plainly what isn't covered. Limits Blocker does claim must still hold (17).

## Standard Verification Commands

Always run before committing:

```bash
just fmt          # ruff check --fix + ruff format
just check        # ruff check, ruff format --check, bandit, pytest, blocker --check-install
just arch         # optional: verify Arch PKGBUILD builds and passes check()
just clean        # remove build artifacts before committing
```

When bumping versions, always use `just bump <version> "<summary>"` so `pyproject.toml`, `blocker/__init__.py`, `PKGBUILD`, `debian/changelog`, `blocker.spec`, and man pages stay in sync (enforced by `tests/test_versions.py`).
