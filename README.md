# Blocker

Per-app permissions for native Linux apps, like Flatseal for everything that isn't a Flatpak.

Blocker shows what each app on your desktop can reach, and holds it to what you choose. **Bubblewrap**
sandboxes do most of it. Where **AppArmor** or **SELinux** runs, the kernel can hold some limits too, and
**UFW** or **firewalld** decide who may connect. None of them is required: Bubblewrap alone is a complete
setup, and Blocker never asks you to turn on the others.

![Review](docs/screenshots/review.png)

## What you do with it

- **Review.** Blocker lists what is worth doing next, one card at a time: a tried sandbox for an app you
  have, a profile that is ready to enforce, an app you haven't opened in months. You accept, skip or never
  see it again. Nothing changes until the list at the end, and all of it can be undone.
- **Set permissions.** For each app: network, screen, microphone, camera, USB, files and folders, and what
  holds each limit. 67 common apps come with a recommended sandbox to start from, and Blocker can make one for
  others from what their package contains.
- **Fix what a limit breaks.** When a sandbox keeps an app from a file of yours, a card offers to let it
  have that folder and nothing else. A notification can tell you as it happens.
- **See the network.** Which apps are online, what they listen on, whether your firewall lets others in.
  Cut one off with a click.
- **Clean up.** Apps you don't use, installed twice or past their end of life. Blocker shows the command
  and never removes anything itself.
- **Undo.** Every change is in History with its diff. `blockerctl undo-all` puts back everything.

![Applications](docs/screenshots/applications-workbench.png)

The [guide](docs/guide.md) goes through each page.

## What protects an app

| | Holds | When |
| --- | --- | --- |
| **Sandbox** (Bubblewrap) | files, network, devices, screen capture, the session bus, other processes | on every start from the menu or at login, once you say so |
| **AppArmor** | network, devices, folders, keys; plus your start-up files for sandboxed apps | however the app is started |
| **SELinux** | network, cameras, USB, SSH and GPG keys | however the app is started |
| **Firewall** | connections from other machines | always |

A sandbox is more than namespaces: a filtered session bus, a seccomp filter, Landlock, a Wayland security
context so the app has to ask before it captures the screen, and a clean environment. `blockerctl probe
APP_ID` starts a small program in an app's sandbox that tries to get out, and says which limits hold.

No sandbox stops everything. [What Blocker can't do](docs/limits.md) says plainly what these don't.

## Installing

Each [release](https://github.com/shanefagan/blocker/releases) has packages for Arch, Debian, Ubuntu and
Fedora, in two parts:

- **blocker**: the desktop app.
- **blocker-core**: `blockerctl`, the sandbox launcher and the root helper. No Qt, so it also fits servers.

Or build and install from a checkout:

```bash
just install         # builds this distribution's packages and installs both
just install core    # blocker-core alone
just uninstall
```

Next to each package from 0.44.0 on is a signature by the maintainer's key,
`351BB1F42821DB17E8150A8F4E29164D00A85202`. apt and dnf don't look at it, so check it yourself or let
[tagalong](https://github.com/shanefagan/tagalong) do it, which also keeps Blocker up to date:

```bash
tagalong add https://github.com/shanefagan/blocker --key 351BB1F42821DB17E8150A8F4E29164D00A85202
```

[Checking a download](SECURITY.md#checking-a-download) has the way by hand.

**Removing it** breaks nothing: menu and login entries start their apps directly once Blocker is gone. Run
`blockerctl undo-all` first to take the rest back too, or use **Put Everything Back** on the History page.

## Command line

`blockerctl` does the same without the app, for terminals, servers and timers.

```bash
blockerctl status                    # what is in effect, and what needs attention
blockerctl permissions APP_ID        # what an app can reach, and what holds each limit
blockerctl recommend APP_ID --use    # start from the recommended sandbox
blockerctl plan                      # what would change to match your policy files
blockerctl apply
blockerctl probe APP_ID              # try to get out of an app's sandbox
blockerctl history
blockerctl revert last
```

`man blockerctl` has all of it.

## Your settings are files

Each app's permissions are a small YAML file that says what the app may reach, not how a tool enforces it.
Blocker turns it into a sandbox and, where you ask, kernel rules. Edit it by hand, keep it in Git, or let an
administrator set defaults and locks in `/etc/blocker`. See [policy files](docs/policy.md).

## More

- [Guide](docs/guide.md), [policy files](docs/policy.md), [the system service and network
  monitor](docs/service.md), [SELinux](docs/selinux.md), [what Blocker can't do](docs/limits.md), [what stays
  the same](docs/stable.md) for scripts and policy files
- [Security policy](SECURITY.md), [road to 1.0](ROADMAP.md), [changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md), with translations, and [AGENTS.md](AGENTS.md) for the architecture

[MIT licence](LICENSE)
