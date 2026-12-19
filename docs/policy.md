# Policy files

Blocker keeps each app's sandbox in a small YAML file. The files describe **what an app may
reach** (network, display, audio, folders, the session bus), not how a particular tool enforces
it. Blocker then renders that one description for each enforcement layer it can use: Bubblewrap
for launches through the sandbox, and AppArmor deny rules where you ask the kernel to hold a limit
too. It follows the PipeWire pattern: one friendly policy on top, with plugins that speak to
the lower layers.

You never have to write one. Every change made in the app (the Permissions tab, the Bubblewrap
tab, presets, accepted AI suggestions, History reverts, rule imports) is saved to your policy
file. Editing a file by hand is equally supported, and takes effect at the app's next launch.

## Where the files live

Files are read in three layers, weakest first. A later layer overrides an earlier one key by key.

| Layer  | Directories                                            | Who writes it           |
|--------|--------------------------------------------------------|-------------------------|
| vendor | Blocker's built-in presets, `/usr/share/blocker/`      | Blocker, distributions  |
| admin  | `/etc/blocker/`                                        | the machine's admin     |
| user   | `~/.config/blocker/` (`$XDG_CONFIG_HOME/blocker/`)     | you, and Blocker for you |

Each directory can hold `policy.d/*.yaml` (policies) and `presets/*.yaml` (presets that policies
extend). Within a layer, files apply in file-name order, so `00-defaults.yaml` comes before
`org.mozilla.firefox.yaml`. Blocker writes your choices to
`~/.config/blocker/policy.d/<desktop id>.yaml`.

## A policy

```yaml
blocker: 1                      # schema version
app: org.kde.okular             # desktop file ID without .desktop, or "*" for every app
description: PDF viewer, offline
extends: offline-app            # start from a preset (or a list of presets)
sandbox: every-launch           # every-launch | on-demand | off

permissions:
  network: block                # block | internet-only | allow
  display: {wayland: allow, x11: block}
  audio: block
  camera: block
  gpu: allow
  usb: block
  system-bus: block
  files:
    home: sandbox               # empty | sandbox | read-only | allow
    documents: ro               # hidden | ro | rw   (downloads, documents, pictures,
    downloads: rw               #                     music, videos, desktop)
    keys: hidden                # ~/.ssh, ~/.gnupg and similar: hidden | allow
    extra:
      - {path: "${XDG_DOCUMENTS_DIR}/Papers", mode: rw}
  session-bus:
    mode: filtered              # block | filtered | unfiltered
    talk: [org.freedesktop.Notifications, org.kde.StatusNotifierWatcher]
  isolation:
    processes: hidden           # hidden | visible
    groups: drop                # drop | keep (host supplementary groups)
    secrets: remove             # clear | remove | keep (tokens and agent sockets in the environment)
    syscalls: block             # block | allow (the seccomp filter)

launcher:                       # Bubblewrap-only settings
  landlock: true
  args: []                      # extra bwrap arguments (flagged by --lint-bwrap)
```

Every key is optional. A key nobody sets keeps Blocker's built-in default for the app.

Instead of `app:`, a policy can name apps by their desktop IDs or binaries, which helps when the
same program is packaged under different IDs:

```yaml
match:
  binaries: [firefox, librewolf]
  desktop-ids: [org.mozilla.firefox]
```

## Which layer enforces a limit

Limits are enforced by the launcher (Bubblewrap) unless you ask for the kernel too:

```yaml
enforce: launcher               # the default for the whole file
permissions:
  network: {access: block, enforce: [launcher, kernel]}
  files:
    private: {access: block, enforce: kernel}   # only AppArmor can hold this one
```

`enforce: auto` means every layer that can. Kernel enforcement needs an AppArmor profile that
confines the app; the Permissions tab then offers **Review Kernel Rules**, which stages Blocker's
deny rules for the usual diff review and password prompt. A policy only ever adds deny rules: one
is removed only when you pick a launcher-only choice in the app.

## Presets

A preset is a policy without `app:`. Blocker ships four, which also appear as Quick-Harden presets
in the app: `offline-app`, `network-app`, `media-viewer` and `strict-ephemeral`. Admins can add
their own in `/etc/blocker/presets/`, and a preset with the same name in a stronger layer
replaces a weaker one. Presets can extend other presets.

## Conditions

`when:` blocks apply only on machines where their condition holds. They cover the cases a
script would otherwise be needed for, such as an app with add-ons:

```yaml
when:
  - if: {exists: "~/.local/share/okular/plugins"}
    permissions: {network: internet-only}
  - if: {kernel: apparmor}
    enforce: [launcher, kernel]
  - if: {any: [{package: obs-studio}, {group: video}]}
    permissions: {camera: allow}
  - if: {not: {session: wayland}}
    permissions: {display: {x11: allow}}
```

| Condition | Holds when                                                                     |
|-----------|--------------------------------------------------------------------------------|
| `kernel`  | the named LSM is active and usable: `apparmor`, `selinux`, `landlock`          |
| `session` | `$XDG_SESSION_TYPE` is one of the names (`wayland`, `x11`)                     |
| `distro`  | `/etc/os-release` `ID` or `ID_LIKE` contains a name (`arch`, `debian`, `fedora`) |
| `host`    | the host name matches a shell pattern                                          |
| `group`   | you are in one of the groups                                                   |
| `exists`  | a path or glob exists (`~`, `${HOME}` and `${XDG_*_DIR}` are expanded)          |
| `package` | a package is installed (pacman, dpkg or rpm)                                   |
| `all`, `any`, `not` | combine other conditions                                             |

Several keys in one condition must all hold; a list value holds if any entry does. Blocks apply in
order, after the file's own settings. There is deliberately no scripting language.

## Locks (admins)

A vendor or admin file can lock keys so a user file cannot loosen them:

```yaml
# /etc/blocker/policy.d/00-baseline.yaml
app: "*"
permissions:
  files: {keys: hidden}
  isolation: {syscalls: block}
locked: [files.keys, isolation.syscalls]
```

A user value that is looser than a locked one is ignored with a warning; a stricter one still
applies. Locks in user files are ignored. The Permissions tab shows locked rows without a choice, and
names the file that locks them.

## Checking and debugging

```bash
blockerctl --check-policy               # validate every policy and preset (exit 1 on errors)
blockerctl --cat-policy org.kde.okular  # the merged result, with the file and line of each value
```

A file that cannot be used never breaks Blocker: it is reported (with file and line) and skipped,
and the other files still apply. If Blocker has to rewrite a user file it cannot read, it keeps
the old one as `<name>.yaml.bak`.

Files are YAML 1.2 style: only `true` and `false` are booleans (so `sandbox: off` means "off"),
aliases are refused, and a file may be at most 256 KiB.

`BLOCKER_NO_POLICY=1` turns the policy layer off and uses the saved Bubblewrap profiles in
`~/.config/blocker/bwrap/` alone. Those JSON profiles are still written alongside the policy so
older Blocker versions keep working.
