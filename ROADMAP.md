# Road to 1.0

1.0 means: it keeps its promises on the systems we say it supports, it can be removed without a
trace, and policies, commands and interfaces written for 1.0 keep working in every 1.x.

## Must be done

- [ ] **Uninstalling doesn't break apps.** Sandboxed apps' menu and autostart entries start
      `/usr/bin/blocker-bwrap-exec`; once that is gone they don't start. (Confirmed on 0.32.0.) They
      have to fall back to the app itself, and one command should put everything back: launchers,
      autostart entries, AppArmor copies, SELinux modules.
- [ ] **Ubuntu and Debian in a real VM**, like Fedora now. Ubuntu since 23.10 restricts the user
      namespaces Bubblewrap needs, so sandboxes may not start there. Find out, then fix it or say so
      plainly in the app.
- [ ] **A second and third desktop.** Everything was tried on KDE. Run the app, the sandbox, the
      Wayland security context and the portals on GNOME and on Sway.
- [ ] **Two things never tried for real:** a sandboxed app starting at login, and a link clicked in a
      sandboxed app opening outside through the desktop's own portal.
- [ ] **Formats that stay.** Write down what 1.x keeps stable (policy files, `blockerctl` output with
      `--json` and its exit codes, the D-Bus interface, the history database) and test it against
      files saved by older versions.
- [ ] **A review of everything that runs as root**, from the start and by itself: the helper, the
      service, the SELinux module writer and the network monitor. Feed them malformed input.
- [ ] **A first start that explains itself:** what Blocker found, what it suggests doing first, and
      that nothing changes until you say so.
- [ ] **Docs for people who don't know the project:** known limits in one place, new screenshots, and
      a README half as long.

## Should be done

- [ ] SELinux denials turned into readable suggestions, as AppArmor's are.
- [ ] Say when an app was updated since you set its permissions.
- [ ] Measure what Blocker costs while idle, with the network monitor on, and set a limit in CI.
- [ ] `blockerctl report`: what a bug report needs, with nothing private in it.

## Decisions

- [ ] Where people get it: AUR, COPR and a PPA or only GitHub releases. The accounts are Shane's.

## After 1.0

- A web interface on the system service, for one remote machine; read-only first.
- Managing several machines.
- Translations: the texts are ready, `po/blocker.pot` is the template.

## Done on the way

- [x] Sandboxes the desktop recognises, so apps have to ask before capturing the screen (0.31.0)
- [x] SELinux as a kernel layer, tested on Fedora in CI (0.32.0)
- [x] System service with its own permissions for each kind of change (0.29.0)
- [x] First refresh in under 2 seconds on a desktop with 98 apps (0.30.1)
