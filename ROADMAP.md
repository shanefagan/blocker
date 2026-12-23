# Road to 1.0

1.0 means: it keeps its promises on the systems we say it supports, it can be removed without a
trace, and policies, commands and interfaces written for 1.0 keep working in every 1.x.

## Must be done

- [ ] **A second and third desktop.** Everything was tried on KDE. Run the app, the sandbox, the
      Wayland security context and the portals on GNOME and on Sway.
- [ ] **Formats that stay.** Write down what 1.x keeps stable (policy files, `blockerctl` output with
      `--json` and its exit codes, the D-Bus interface, the history database) and test it against
      files saved by older versions.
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
- Without AppArmor, and on Ubuntu 25.04 and later: keep apps from creating start-up files that don't exist yet.
- Translations: the texts are ready, `po/blocker.pot` is the template.

## Done on the way

- [x] Docs for people who don't know the project: a short README, a guide by page and
      [what Blocker can't do](docs/limits.md) in one place (0.36.0)
- [x] An app that may write your home folder can't leave something there that runs outside its sandbox,
      where AppArmor runs (0.36.0)
- [x] A review of everything that runs as root: the helper, the service, the SELinux module writer
      and the monitor, each fed malformed input in `tests/test_root_input.py` (0.35.0)
- [x] Removing Blocker breaks nothing, and `blockerctl undo-all` puts everything back (0.33.0)
- [x] Installed, used and removed on real Debian 13, Ubuntu 24.04 and 26.04 and Fedora in CI, with
      sandboxed apps started from the menu and at login, and a link clicked in one (0.33.0)
- [x] A first start that explains itself, and the Review page (0.33.0)
- [x] Sandboxes the desktop recognises, so apps have to ask before capturing the screen (0.31.0)
- [x] SELinux as a kernel layer, tested on Fedora in CI (0.32.0)
- [x] System service with its own permissions for each kind of change (0.29.0)
- [x] First refresh in under 2 seconds on a desktop with 98 apps (0.30.1)
