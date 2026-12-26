# Road to 1.0

1.0 means: it keeps its promises on the systems we say it supports, it can be removed without a
trace, and policies, commands and interfaces written for 1.0 keep working in every 1.x.

## Must be done

Nothing left. What remains is using it for a while.

## Should be done

Nothing left either.

## Decisions

- [x] Where people get it: GitHub releases, and the AUR once it takes new accounts again.

## After 1.0

- A web interface on the system service, for one remote machine; read-only first.
- Managing several machines.
- Without AppArmor, and on Ubuntu 25.04 and later: keep apps from creating start-up files that don't exist yet.
- Translations: the texts are ready, `po/blocker.pot` is the template.

## Done on the way

- [x] A sandbox for apps nobody knows one for, made from their package or by their maintainer. An update that
      wants more has to ask (0.43.0)
- [x] Says when an app was updated since you set its permissions, and when that is the likely reason why it
      stopped working (0.42.0)
- [x] Costs next to nothing while nobody looks at it, with a limit in CI for the network monitor, the background
      process and an open window (0.42.0)
- [x] Says when AppArmor was on and isn't any more: which apps it held, what turned it off, and
      [the way back](docs/guide.md#when-apparmor-goes-off) (0.41.0)
- [x] SELinux denials turned into [readable suggestions](docs/selinux.md#what-it-denied) (0.40.0)
- [x] [What Can I Do?](docs/guide.md#an-app-doesnt-start-in-its-sandbox): finds the one limit that keeps an app
      from starting, and a mark goes away once the app starts (0.39.0)
- [x] [`blockerctl report`](docs/guide.md#when-something-doesnt-work): what a bug report needs, with nothing
      private in it (0.38.0)
- [x] GNOME and Sway: the app, sandboxed apps, screen capture and the portals, in CI on the newest version
      of both (0.37.0)
- [x] [What stays the same](docs/stable.md) in every 1.x, with a record of it and files from versions since
      0.3 that have to keep working (0.37.0)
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
