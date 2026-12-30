# SPDX-License-Identifier: MIT

Name:           blocker
Version:        0.44.0
Release:        1%{?dist}
Summary:        Per-app permissions for native Linux apps (Bubblewrap, AppArmor, firewall)
BuildArch:      noarch

License:        MIT
URL:            https://github.com/shanefagan/blocker
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  python3-devel
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3-hatchling
BuildRequires:  python3-pytest
BuildRequires:  python3-pyside6
BuildRequires:  python3-pyyaml
BuildRequires:  python3-jeepney
BuildRequires:  desktop-file-utils
BuildRequires:  systemd-rpm-macros

Requires:       %{name}-core = %{version}-%{release}
Requires:       python3dist(pyside6)
Requires:       hicolor-icon-theme

%description
Blocker gives native Linux apps Flatseal-style permissions. It shows what each
app can reach and enforces your choices with Bubblewrap sandboxes and, where
AppArmor runs, AppArmor rules, described once in layered YAML policy files. It
also finds apps that use the network, manages UFW or firewalld and records
every change for rollback. This package is the Qt desktop app; the command line
and the root helper are in blocker-core.

%package core
Summary:        Per-app permissions for native Linux apps: command line and root helper
Requires:       python3dist(pyyaml)
Requires:       python3dist(jeepney)
Requires:       bubblewrap
Requires:       xdg-dbus-proxy
Requires:       polkit
Recommends:     passt
Recommends:     (ufw or firewalld)
Suggests:       %{name}

%description core
Blocker gives native Linux apps Flatseal-style permissions, enforced with
Bubblewrap sandboxes and, where AppArmor runs, AppArmor rules, described once
in layered YAML policy files. This package holds everything that works without
Qt: blockerctl with plan, apply and status, the sandbox launcher, the
transactional root helper, the policy presets and the optional MCP server. It
suits servers and remote management; install blocker for the desktop app.

%prep
%autosetup

%generate_buildrequires
%pyproject_buildrequires

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files blocker
install -Dpm0755 blocker/helper/privileged_apply.py %{buildroot}%{_prefix}/lib/blocker/blocker-apply
install -Dpm0755 blocker/helper/ebpf_monitor.py %{buildroot}%{_prefix}/lib/blocker/blocker-ebpf-monitor
install -Dpm0755 packaging/blockerd %{buildroot}%{_prefix}/lib/blocker/blockerd
install -Dpm0755 packaging/blocker-netmon %{buildroot}%{_prefix}/lib/blocker/blocker-netmon
install -Dpm0644 -t %{buildroot}%{_unitdir} packaging/systemd/blockerd.service packaging/systemd/blocker-netmon.service
install -Dpm0644 packaging/dbus/com.performativenonsense.Blocker1.service \
    %{buildroot}%{_datadir}/dbus-1/system-services/com.performativenonsense.Blocker1.service
install -Dpm0644 packaging/dbus/com.performativenonsense.Blocker1.conf \
    %{buildroot}%{_datadir}/dbus-1/system.d/com.performativenonsense.Blocker1.conf
install -Dpm0644 packaging/blocker.desktop %{buildroot}%{_datadir}/applications/blocker.desktop
install -Dpm0644 packaging/com.performativenonsense.blocker.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/com.performativenonsense.blocker.policy
install -Dpm0644 -t %{buildroot}%{_sysconfdir}/apparmor.d packaging/apparmor/blocker packaging/apparmor/blocker-sandbox
install -Dpm0644 blocker/icons/blocker.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/blocker.svg
install -Dpm0644 packaging/man/blocker.1 %{buildroot}%{_mandir}/man1/blocker.1
install -Dpm0644 packaging/man/blocker-bwrap-exec.1 %{buildroot}%{_mandir}/man1/blocker-bwrap-exec.1
install -Dpm0644 packaging/man/blockerctl.1 %{buildroot}%{_mandir}/man1/blockerctl.1
install -Dpm0644 packaging/man/blocker-mcp.1 %{buildroot}%{_mandir}/man1/blocker-mcp.1
install -Dpm0644 -t %{buildroot}%{_userunitdir} packaging/systemd/blocker-log-digest.service \
    packaging/systemd/blocker-log-digest.timer packaging/systemd/blocker-log-digest.path

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/blocker.desktop
export QT_QPA_PLATFORM=offscreen
export PYTHONPATH=%{buildroot}%{python3_sitelib}
%pytest -q -p no:cacheprovider tests

%post
# Load Blocker's own AppArmor profile where AppArmor runs (not on SELinux-only systems)
if [ -d /sys/kernel/security/apparmor ] && [ -x /usr/sbin/apparmor_parser ]; then
    /usr/sbin/apparmor_parser -r -T -W %{_sysconfdir}/apparmor.d/blocker 2>/dev/null || :
fi

%preun
if [ "$1" -eq 0 ] && [ -d /sys/kernel/security/apparmor ] && [ -x /usr/sbin/apparmor_parser ]; then
    /usr/sbin/apparmor_parser -R %{_sysconfdir}/apparmor.d/blocker 2>/dev/null || :
fi

%post core
%systemd_post blocker-netmon.service
if [ -d /sys/kernel/security/apparmor ] && [ -x /usr/sbin/apparmor_parser ]; then
    /usr/sbin/apparmor_parser -r -T -W %{_sysconfdir}/apparmor.d/blocker-sandbox 2>/dev/null || :
fi

%preun core
%systemd_preun blocker-netmon.service
if [ "$1" -eq 0 ] && [ -d /sys/kernel/security/apparmor ] && [ -x /usr/sbin/apparmor_parser ]; then
    /usr/sbin/apparmor_parser -R %{_sysconfdir}/apparmor.d/blocker-sandbox 2>/dev/null || :
fi
# Without this, apps with SELinux limits would keep them with no way left to change them
if [ "$1" -eq 0 ] && [ -d /var/lib/blocker/selinux ]; then
    %{python3} -I -m blocker.helper.selinux_module remove-all || :
fi

%postun core
%systemd_postun_with_restart blocker-netmon.service

%files core -f %{pyproject_files}
%license LICENSE
%doc README.md docs/*.md
%exclude %{python3_sitelib}/blocker/app.py
%exclude %{python3_sitelib}/blocker/__pycache__/app.*
%exclude %{python3_sitelib}/blocker/ui/
%exclude %{python3_sitelib}/blocker/icons/
%{_bindir}/blocker-bwrap-exec
%{_bindir}/blockerctl
%{_bindir}/blocker-mcp
%{_prefix}/lib/blocker/blocker-apply
%{_prefix}/lib/blocker/blocker-ebpf-monitor
%{_prefix}/lib/blocker/blockerd
%{_unitdir}/blockerd.service
%{_unitdir}/blocker-netmon.service
%{_prefix}/lib/blocker/blocker-netmon
%{_datadir}/dbus-1/system-services/com.performativenonsense.Blocker1.service
%{_datadir}/dbus-1/system.d/com.performativenonsense.Blocker1.conf
%{_datadir}/polkit-1/actions/com.performativenonsense.blocker.policy
%{_mandir}/man1/blocker-bwrap-exec.1*
%{_mandir}/man1/blockerctl.1*
%{_mandir}/man1/blocker-mcp.1*
%{_userunitdir}/blocker-log-digest.service
%{_userunitdir}/blocker-log-digest.timer
%{_userunitdir}/blocker-log-digest.path
%config(noreplace) %{_sysconfdir}/apparmor.d/blocker-sandbox

%files
%license LICENSE
%{_bindir}/blocker
%{python3_sitelib}/blocker/app.py
%{python3_sitelib}/blocker/__pycache__/app.*
%{python3_sitelib}/blocker/ui/
%{python3_sitelib}/blocker/icons/
%{_datadir}/applications/blocker.desktop
%config(noreplace) %{_sysconfdir}/apparmor.d/blocker
%{_datadir}/icons/hicolor/scalable/apps/blocker.svg
%{_mandir}/man1/blocker.1*

%changelog
* Wed Dec 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.44.0-1
- Signed packages; suggested AppArmor rules no longer miss half of a rename

* Sat Dec 26 2026 Shane Fagan <shane@performativenonsense.com> - 0.43.0-1
- Sandboxes made from an app's own package

* Fri Dec 25 2026 Shane Fagan <shane@performativenonsense.com> - 0.42.0-1
- Next to no cost while nobody looks, and updates named as a reason

* Fri Dec 25 2026 Shane Fagan <shane@performativenonsense.com> - 0.41.0-1
- Notices when AppArmor has gone off, and says how to get it back

* Fri Dec 25 2026 Shane Fagan <shane@performativenonsense.com> - 0.40.1-1
- No HTML escapes in what is shown

* Fri Dec 25 2026 Shane Fagan <shane@performativenonsense.com> - 0.40.0-1
- What SELinux denied, and what to do about it

* Thu Dec 24 2026 Shane Fagan <shane@performativenonsense.com> - 0.39.0-1
- What to do when an app doesn't start in its sandbox

* Thu Dec 24 2026 Shane Fagan <shane@performativenonsense.com> - 0.38.1-1
- The package builds on every desktop

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.38.0-1
- A report for when something doesn't work

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.37.1-1
- Releases carry the packages only

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.37.0-1
- GNOME and Sway, settings and screen readers in sandboxes, and what stays the same from 1.0 on

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.36.0-1
- Plain words, simpler pages, start-up files held, a short README and a guide

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.35.0-1
- Settings page, missing files noticed, Internet only fixed

* Wed Dec 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.34.1-1
- Icons for every page, on GNOME too

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.34.0-1
- Relaxed and Strict sandboxes, other drives, safer Flatpak clean-up

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.33.0-1
- Review page, protection level, undo-all, launchers that outlive Blocker, Ubuntu 24.04 sandboxes

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.32.0-1
- SELinux holds network, camera, USB and key limits where it runs

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.31.0-1
- Sandboxed apps have to ask before capturing the screen or faking input; shows who records

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.30.1-1
- Much faster start: slow checks are kept until something they depend on changes

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.30.0-1
- The network monitor can stay on, with traffic per program

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.29.0-1
- A D-Bus system service with a Polkit action for each kind of change

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.28.0-1
- Links and files open outside the sandbox, settings copied on first run

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.27.0-1
- Outdated Flatpak runtimes and apps installed twice

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.26.0-1
- Recommended sandboxes learned from Flathub, files you pick work in a sandbox

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.25.0-1
- Review fixes: start-up files, UFW rules, trusted networks

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.24.0-1
- Trusted networks

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.23.1-1
- Narrow Keep Blocked, udev subsystems, root-only profiles

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.23.0-1
- Rules worth keeping, Keep Blocked, what fills the log

* Mon Dec 21 2026 Shane Fagan <shane@performativenonsense.com> - 0.22.1-1
- Keep the audit log folder readable after reboots

* Sun Dec 20 2026 Shane Fagan <shane@performativenonsense.com> - 0.22.0-1
- Unused Apps surface reduction (native packages, Flatpak, AppImage), OS/desktop defaults & bootloader protection, persistent ignore rules, and command-based CLI

* Sun Dec 20 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.5-1
- Fix clipped tab bars, AppArmor desktop refresh, and MCP UX

* Sun Dec 20 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.4-1
- Set XDG_RUNTIME_DIR in clearenv test

* Sun Dec 20 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.3-1
- Security and state-tracking fixes

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.2-1
- Fix the Fedora package check

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.1-1
- Fix the Debian and Fedora package builds

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.21.0-1
- Two packages, blocker-core and blocker; private files hidden in sandboxes

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.20.3-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.20.2-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.20.1-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.20.0-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.0-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.5-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.4-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.3-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.2-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.1-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.0-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.17.0-1
- New release.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.5-1
- aa-install flags names

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.4-1
- KTorrent mount point fix

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.3-1
- Dogfooding follow-ups

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.2-1
- Dogfooding fixes

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.1-1
- Ship the 0.16.0 changes

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.0-1
- Docs, security and wording pass

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.15.0-1
- Plan, apply, status

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.14.1-1
- Ship the 0.14.0 changes

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.14.0-1
- Packaged profiles stay untouched in every mode

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.13.0-1
- firewalld support, a translatable interface, plain protection labels, colours from the desktop palette, portal store over D-Bus, smaller functions.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.0-1
- Policy files: one YAML description of each app's sandbox, layered (built-in, /etc/blocker, ~/.config/blocker) with presets, conditions and admin locks, rendered for Bubblewrap and AppArmor.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.11.0-1
- Editable Permissions tab (launcher and, where AppArmor confines the app, kernel choices per row); Complain-mode deny rules now count as enforced.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.10.0-1
- Permissions tab (one list per app, with what enforces each limit), stale sandboxed launcher detection, and a rail that no longer clips labels.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.9.1-1
- Package check() no longer fails under apparmor.d's makepkg profile (live coverage test skips when ptrace read is denied).

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.9.0-1
- Sandbox coverage (wrapped apps running outside their sandbox), force-complain links instead of editing packaged AppArmor profiles, and a tighter self-profile.

* Sat Dec 19 2026 Shane Fagan <shane@performativenonsense.com> - 0.8.0-1
- AppArmor features appear only when AppArmor is enabled and working; Bubblewrap and UFW stand on their own, and blocker-mcp never mentions AppArmor without it.

* Fri Dec 18 2026 Shane Fagan <shane@performativenonsense.com> - 0.7.1-1
- AppArmor changes are saved, with a clear note, when the running kernel has AppArmor off; helper errors are one plain sentence with the raw output behind Show Details.

* Fri Dec 18 2026 Shane Fagan <shane@performativenonsense.com> - 0.7.0-1
- Sandbox hardening (filtered D-Bus, seccomp, Landlock), transactional root helper with rollback by transaction ID, escape probe, Qt-free blockerctl, and opt-in review-only AI suggestions over MCP

* Thu Dec 03 2026 Shane Fagan <shane@performativenonsense.com> - 0.6.0-1
- Add similar-app confinement recommender & profile cloner for AppArmor and Bubblewrap

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.5.0-1
- Add optional Visual Flow Map to Network Radar with centered split-wing LAN/WAN topology

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.3-1
- Allow /proc/<pid>/net symlink targets in Blocker AppArmor profile for live socket endpoints

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.2-1
- Fix Blocker self-confinement AppArmor profile for /proc/<pid>/{exe,fd} and ss -x inspection

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.1-1
- Resolve wrapper scripts and basenames for live sockets, PIDs, eBPF, and Wayland detection

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.0-1
- Add live Network Radar endpoints, Bubblewrap quick-harden presets, and Wayland/XWayland detection

* Tue Dec 01 2026 Shane Fagan <shane@performativenonsense.com> - 0.3.0-1
- Add AppArmor log tuner, autostart/systemd-user inspector, XDG Portal store, CLI ruleset export/import, 7-day Enforce soak advisor, and kernel security audit

* Mon Nov 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.2.0-1
- Add System Security Posture view and native QTabBar filter tabs

* Mon Nov 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.1.2-1
- Add contextual impact and risk warnings for AppArmor, UFW, and Bubblewrap

* Mon Nov 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.1.1-1
- Add GitHub issue/PR templates and update dev dependency floors

* Mon Nov 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.1.0-1
- Initial release: Bubblewrap container workbench, AppArmor 4.x policy editor, UFW firewall manager, and Network Radar
