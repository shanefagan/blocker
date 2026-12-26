# Policy files

Blocker keeps each app's sandbox in a small YAML file. The files describe **what an app may
reach** (network, display, audio, folders, the session bus), not how a particular tool enforces
it. Blocker then renders that one description for each enforcement layer it can use: Bubblewrap
for launches through the sandbox, and AppArmor deny rules where you ask the kernel to hold a limit
too. It follows the PipeWire pattern: one friendly policy on top, with plugins that speak to
the lower layers.

You never have to write one. Every change made in the app (the Permissions tab, the Sandbox
tab, presets, accepted AI suggestions, History reverts, rule imports) is saved to your policy
file. Editing a file by hand is equally supported, and takes effect at the app's next launch.

## Where the files live

Files are read in three layers, weakest first. A later layer overrides an earlier one key by key.

| Layer  | Directories                                            | Who writes it           |
|--------|--------------------------------------------------------|-------------------------|
| vendor | Blocker's built-in presets, `/usr/share/blocker/`      | Blocker, distributions  |
| admin  | `/etc/blocker/`                                        | the machine's admin     |
| user   | `~/.config/blocker/` (`$XDG_CONFIG_HOME/blocker/`)     | you, and Blocker for you |

Each directory can hold `policy.d/*.yaml` (policies), `apps/*.yaml` ([recommendations](#recommended-sandboxes)) and `presets/*.yaml` (presets that policies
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
  display: {wayland: allow, x11: block, control: block}  # control: see Screen, camera and microphone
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
    drives: ro                  # other drives and network folders: hidden | ro | rw
    private: own                # other apps' hidden folders in a real home: own | hidden | allow (see below)
    startup: read-only          # shell start-up, autostart, launchers in a real home: read-only | allow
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
  inbound:                      # ports other machines may connect to (see Incoming connections)
    - 6881/both
    - {port: 1714-1764, proto: both, from: 192.168.1.0/24}

launcher:                       # Bubblewrap-only settings
  landlock: true
  args: []                      # extra bwrap arguments (blockerctl lint flags them)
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
    private: {access: hidden, enforce: [launcher, kernel]}
```

Where SELinux runs instead of AppArmor, it can hold `network`, `camera`, `usb` and `files.keys`; the plan
says which others only the sandbox holds (see [selinux.md](selinux.md)).

`enforce: auto` means every layer that can. With AppArmor, kernel enforcement needs a profile that
confines the app; the Permissions tab then offers **Review Kernel Rules**, which stages Blocker's
deny rules for the usual diff review and password prompt. A policy only ever adds deny rules: one
is removed only when you pick a launcher-only choice in the app.

## Presets

A preset is a policy without `app:`. Blocker ships five, which the Sandbox tab offers
under **Start from**: `offline-app`, `network-app`, `media-viewer`, `strict-ephemeral` and `strict-files`. Admins can add
their own in `/etc/blocker/presets/`, and a preset with the same name in a stronger layer
replaces a weaker one. Presets can extend other presets.

## Recommended sandboxes

Blocker ships presets for single apps in `apps/*.yaml`, next to `presets/`. Each names its app with
`for:` (desktop IDs or program names). A
recommendation is offered only for its app, and does nothing until you use it: pick
**★ Recommended…** in the app, or

```bash
blockerctl recommend                      # what there is for the apps installed here
blockerctl recommend org.kde.kate --use   # your policy for Kate now extends it
blockerctl recommend org.kde.kate --use --strict
```

A recommendation comes in two levels, which the Review page lets you compare:

- **Relaxed**, the default. An app that works with files sees all of yours, wherever you keep them,
  other drives included. It doesn't see the hidden folders of other apps, your keys or game
  libraries, which it never needed. An app that only reads files on Flathub only reads them here.
- **Strict** has the usual folders (Downloads, Documents and so on) and a home of its own. A file
  from anywhere else reaches it when you open it, one at a time. In your policy this is one more
  preset: `extends: [org.kde.kate, strict-files]`.

Your policy then holds `extends: [org.kde.kate]` and only what you change yourself. A later Blocker
that improves the recommendation improves your app too, and your changes still win. The launcher
stays as it was, so you can try the sandbox before you wrap it.

They come from the permissions on Flathub, for the packages your distribution installs (Flatpaks
are never changed). `tools/flathub_recommend.py` writes them, with these differences:

- An app that gets all your files on Flathub gets your home and other drives here, without
  [other apps' hidden folders](#private-files), keys or [start-up files](#start-up-files). Music
  players and download managers get other drives too.
- The system bus, names that lead out of the sandbox (such as `org.freedesktop.Flatpak`) and
  "all devices" are left out. A few apps get the camera or USB instead.
- X11 is allowed only for apps without Wayland support.
- An app that doesn't get your home has its own, so it starts with fresh settings. Blocker offers to
  copy its current ones in first, as does `blockerctl copy-settings APP_ID`.
- Browsers, mail and chat apps built on a browser, Steam, virtual machines and disk tools have no
  recommendation, because they need a sandbox of their own or the whole system.

GNOME apps keep their settings in dconf, one database for the whole desktop, commands it runs included.
A sandboxed app doesn't get at it. It gets a settings file of its own instead, as in a Flatpak, which
starts with what it has in dconf now. What it saves stays there and doesn't come back when you turn the
sandbox off. Fonts, clock and accessibility settings of the desktop are copied in at every start. An app
whose policy lets it `talk` to `ca.desrt.dconf` keeps using dconf.

If an app also has an AppArmor profile that starts helpers in profiles of their own, those helpers
can't start inside a sandbox. GIMP with the profile from `apparmor.d` stops at start-up this way.

Blocker doesn't recommend a sandbox there; the app keeps its AppArmor profile.

Admins can add their own in `/etc/blocker/apps/`.

### Apps nobody knows a sandbox for

For any other app, Blocker can make one from what its package contains. It reads the files and starts nothing:

- the libraries a program is linked to, the functions it calls and the Rust crates in it
- the modules a Python program imports, followed through its own package
- what its menu entry says about files, links and what kind of app it is

What nothing points to stays blocked, and each permission comes with what points to it:

```
$ blockerctl recommend chimp-loop
chimp-loop: No network, its own home
  Blocker made it from what the package contains, without starting it. It can miss something.
  What points to its needs: sound (PySide6.QtMultimedia).
  …
```

**★ Make a Sandbox…** on the app's page does the same. For apps you install with
[tagalong](https://github.com/shanefagan/tagalong), it is on the **Review** page by itself.

Compared with what Flathub gives 55 well-known apps, it finds the camera, sound and network of most, and rarely
claims one that isn't there. It can't see what an app only does through a plug-in or a program it starts. Blocker
offers none where the files can't tell (Java, JavaScript, .NET), or where a sandbox would be in the way: browsers
and apps built on one, terminals, file managers, development tools, and apps that change the system.

### For maintainers

You know better what your app needs. Put a recommendation into your package as
`/usr/share/blocker/apps/<desktop ID>.yaml`, and it is offered in place of what Blocker would make:

```yaml
blocker: 1
for: [org.example.Radio, radio]     # the desktop ID, and the program's name if it differs
description: Network and sound
extends: recommended-base           # recommended-kde for KDE apps
permissions:
  network: allow
  audio: allow
```

`blockerctl recommend APP_ID --draft` prints one to start from, made from your installed package. Try it with
`blockerctl recommend APP_ID --use` and `blocker-bwrap-exec --app-id APP_ID`. One that leaves a way out of the
sandbox, such as an unfiltered session bus, isn't offered.

### After an update

A sandbox that comes from a package, or was made from one, is copied when you accept it, to
`~/.config/blocker/apps/`. Otherwise an update could widen the app's own sandbox. If a new version wants more,
the app doesn't get it. Blocker shows what it is on the **Review** page, and you tick what it may have.
`blockerctl recommend APP_ID` says it too.

## Files you pick

A sandbox that hides your folders can still open the file you choose:

- The app's file chooser is the desktop's own (`GTK_USE_PORTAL`, `PLASMA_INTEGRATION_USE_PORTAL`).
  It shows all your files, and only the one you pick reaches the app.
- A file you open with the app from the file manager or a terminal is handed over the same way when
  the sandbox can't see it. The app can write to it if you can.

Things a sandboxed app opens go the other way: a link, a mail address or a file for another
sandboxed app is opened outside, by your default app, with that app's own limits. Files from the
sandbox's own `/tmp`, such as one you open in an archive, are read-only copies there. An app without
a sandbox that isn't a browser or mail app runs inside the sandbox of the one that opened it.

Files you pick or open appear to the app under `/run/user/<id>/doc/`, where it sees its own files only. It needs
`xdg-desktop-portal` and the filtered session bus; without them the app starts as before and hidden
files don't open. An app with its own file dialog shows its sandbox's home instead. Grants are kept
by the portal: `flatpak documents` lists them and `flatpak document-unexport` ends one.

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
applies. Locks in user files are ignored. Locks hold for launches through Blocker: they set what a
sandbox may do, and don't stop a user from starting the program directly. AppArmor in Enforce is
the layer that does. The Permissions tab shows locked rows without a choice, and
names the file that locks them.

## Private files

With `files.home: allow` or `read-only`, the app sees your real home. Its hidden folders hold every
other app's settings, sessions, tokens and games. `files.private` says how much of that it sees:

- `own` shows only the app's own hidden folders and what every app needs: the desktop's look, fonts,
  the trash, recent files, plug-ins and the graphics driver's caches. Everything else in `~`,
  `~/.config`, `~/.local/share`, `~/.local/state`, `~/.cache` and `~/.var/app` looks empty. On other
  drives it hides hidden folders and Steam libraries.
- `hidden` hides a list of what is most worth stealing: browser profiles (Firefox, Brave, Chrome,
  Chromium, Vivaldi, Edge, Opera, LibreWolf), mail (Thunderbird, Evolution, KMail), chats (Signal,
  Discord, Telegram, Element), wallets and keyrings (KDE Wallet, GNOME Keyring, KDE Connect's pairing
  keys), tokens (`.netrc`, `.git-credentials`, Docker, `gh`, npm, PyPI, Cargo, rclone, Claude) and
  shell and tool history (bash, zsh, fish, Python, psql, MySQL, SQLite, less, vim).
- `allow` hides nothing.

Hidden folders become an empty tmpfs and files read as empty, so what an app writes there is gone
when it closes. An app keeps its own: Brave still sees `BraveSoftware`. What is its own is told by
name, the way apps name their folders. Kate and other editors also keep shells, Git and toolchains
for their terminal. If an app makes a folder under a name that says nothing about it, Blocker
remembers it after the first run (`~/.local/share/blocker/own_folders.json`). To show an app
something else, add it to `files.extra`.

With `own` and a read-only home, the app can still change its own settings. A hidden folder that
another app makes while this one is running is visible to it until it is started again. With a
separate sandbox home none of these exist in the first place.

With `enforce: [launcher, kernel]` AppArmor holds the list under `hidden` too, through its
`private-files-strict` abstraction. `blockerctl probe APP_ID` checks from inside the sandbox that
nothing hidden is readable.

## Other drives

`files.drives` gives an app the drives and network folders besides the one your system is on:
`/mnt`, `/media` and `/run/media` with whatever is mounted there later, and drives mounted elsewhere,
such as `/data`. For one folder on a drive, use `files.extra` instead.

## Screen, camera and microphone

Wayland keeps apps from seeing each other, but desktops offer extra interfaces for taskbars,
screenshot tools and remote control: capturing any window or the screen, faking mouse and keyboard,
listing windows and reading the clipboard's history. Sway and other wlroots desktops offer them to
every app, and so does KDE since Plasma 6.8. The exception is an app in a sandbox the desktop knows
about. `display.control: block` (the default) makes the sandbox known, the way Flatpak does (a
Wayland *security context*), so the app has to ask through the desktop's own dialog. Copy and paste
keep working. Use `allow` for an app that is itself a screenshot, remote control or clipboard tool.
GNOME offers these interfaces to no app, so nothing changes there.

`audio: allow` covers playing sound and the microphone, which PulseAudio's socket doesn't separate.
`camera: allow` adds the camera devices and PipeWire's own socket, which offers every camera. An app
without it can still get a camera or a screen you pick in a portal dialog. A program that only speaks
PipeWire, and not PulseAudio, needs `camera: allow` to play sound.

An app's Permissions tab says when it is recording, when it last did, and which screen or window a
saved permission covers. `blockerctl probe APP_ID` checks from inside the sandbox what the desktop
offers it.

## Start-up files

With `files.home: allow` the app can write your real home, and other programs take commands from
some files there. `files.startup: read-only` (the default) keeps those from it:

- **what runs by itself**: shell start-up files, `~/.config/autostart`, systemd user units, fish's and
  Plasma's start-up scripts, app launchers, D-Bus services, `~/.local/bin` and `~/bin`
- **settings that hold commands or name code to load**: `kdeglobals`, KWin's and KIO's settings, GNOME's
  (dconf), GTK's modules, `mimeapps.list`, `user-dirs.dirs`, PipeWire's and ALSA's configuration, Vulkan
  layers, audio and video plug-ins, `~/.gitconfig` and KDE's copy of the menu

They hold in two ways. Bubblewrap mounts what is there read-only. It can't do that for a file that
doesn't exist yet or for a symbolic link, so where AppArmor runs, Blocker adds a profile to the sandbox
(`blocker-sandbox`) that denies writing to those paths whatever is there. The app keeps the profile of
its own. Without AppArmor, and on Ubuntu 25.04 and later, which lets no program choose its profile, an
app could still create a `~/.bash_profile` you don't have.
`blockerctl probe APP_ID` tries both.

Use `allow` for an app you edit these files with. Blocker's own folders (`~/.config/blocker` and
`~/.local/share/blocker`) stay read-only either way, since they decide what the sandbox is.
`files.home: sandbox` avoids the question altogether.

## Incoming connections

`inbound:` lists the ports other machines may connect to for this app. Each entry is a port
(`6881`, TCP), a port or range with a protocol (`6881-6889/udp`, `51413/both`), or a mapping
`{port: ..., proto: tcp|udp|both, from: any | <network>}`. With UFW or firewalld running, the plan
opens each listed port the firewall blocks; firewalld ports can't be limited to a network, so an
entry with `from:` there is a note to add a rich rule by hand. With no firewall or the firewall
off, the plan notes the port is reachable already. Ports the policy doesn't list are never closed
by Blocker: removing an entry leaves the rule in place for you to delete on the Firewall page.

The app's **Network** tab lists what the app listens on right now: the address (this
machine only, a single address or every network), the service that port is usually for, whether
that fits the app (an unknown game listening on 22 stands out), and whether the firewall lets
other machines in, with the rule that decides it. **Allow in Policy** adds the port to the app's
user policy. `blockerctl risk APP_ID` prints the same list.

## Risk

Every app gets a low, medium or high rating with the reasons behind it, in the app list, the app's
header, `blockerctl risk` and `blockerctl status`. Points add up from what the app could do
and what holds it back:

| Fact | Points |
| --- | --- |
| Runs as root / has extra privileges (file capabilities, setgid, a Polkit helper) | 4 / 2 |
| Other machines can connect to it (a port the firewall lets in, discovery aside) | 3 |
| Only machines on a trusted network can connect to it | 1 |
| One of those ports is usually another service's | 1 |
| Listens for local network discovery (mDNS, SSDP, LLMNR) beyond your trusted networks | 1 |
| Uses the network | 1 |
| Nothing confines it / a copy runs outside its sandbox | 2 / 3 |
| AppArmor only logs, only SELinux limits confine it, or the sandbox is used only on demand | 1 |
| Sandboxed on every launch, with an enforced AppArmor profile or SELinux limits too | −1 |
| Uses X11 (other apps' input is readable there), has saved sensitive portal permissions, starts with your session | 1 each |

A trusted network is your home or office network, one that doesn't move. Mark it on the firewall
page or with `blockerctl networks --trust current`. A port counts as reaching only a trusted network
when every firewall rule that lets it in (IPv4 and IPv6) is limited to that network's range, or when every network
this machine is on is trusted: bridges to this machine's containers and VMs don't count against
that, but a VPN, a public address or a global IPv6 address you haven't trusted does. Trust is tied
to the network's router (its hardware address), so a laptop on someone else's 192.168.1.0/24 isn't
trusted there.

0–2 is low, 3–5 medium, 6 or more high. Facts every app shares (your user's groups, the firewall's
default policy) are part of the machine's posture, not any one app's rating. The rating is a guide
for where to tighten first, not a verdict on the app.

## Plan, apply and status

Policy files describe how things should be; Blocker's plan lists what it would change to make the
machine match. An empty plan means in sync. The plan covers:

| Layer | Desired state comes from | A change when |
| --- | --- | --- |
| Launcher | `sandbox:` in the app's policy | `every-launch` but the launcher isn't wrapped (or the reverse), a package update changed the launch command, or a launcher wrapped before policy files existed is not in a policy yet |
| Kernel rules | keys with `enforce: [..., kernel]` | the app's AppArmor profile lacks the deny rules, or Blocker's section of its `local/` file was edited by hand |
| AppArmor mode | `/etc/apparmor/flags.d/99-blocker.conf` (written where `aa-install` manages modes) | a profile is in another mode than the one you chose in Blocker |
| Profile copy | the packaged profile a `blocker.<name>` copy was made from | a package update changed the original |
| Firewall | `inbound:` in the app's policy | UFW or firewalld blocks a port the policy lists |

AppArmor rows only appear where AppArmor is available. What the plan cannot do by itself (for example
`sandbox: every-launch` without `bwrap` installed) is listed as a note.

```bash
blockerctl status                      # layers, policy files, plan, coverage and health (exit 2 / 3)
blockerctl plan [--diff] [--json]      # every change with the reason for it (exit 2 if any)
blockerctl plan --out plan.json        # save it to review or apply later
blockerctl apply [plan.json] [--yes]   # apply (a saved plan only if nothing changed since)
```

`apply` makes every change to system files in one transaction (one password prompt, rolled back
whole if any step fails, listed in History), then the launcher changes. Afterwards it checks that
each reloaded profile is loaded in the mode its file says and plans again; anything still different
is reported and the exit status is 4. A saved plan carries a digest of the exact changes and file
contents, so it is refused if a policy file or a system file changed after it was made.

In the app, the box at the bottom of the side bar says **Policy in sync** or how many changes there are,
with a link that lists each one with its reason and diff, and applies the ones you leave ticked.

`status` exits 2 when the plan is not empty and 3 when something needs attention (an instance
outside its sandbox, a stale launcher, a policy error or an enabled profile with missing
includes), so a systemd timer or monitoring check can watch it.

## Checking and debugging

```bash
blockerctl check-policy                # validate every policy and preset (exit 1 on errors)
blockerctl cat-policy org.kde.okular   # the merged result, with the file and line of each value
```

A file that cannot be used never breaks Blocker: it is reported (with file and line) and skipped,
and the other files still apply. If Blocker has to rewrite a user file it cannot read, it keeps
the old one as `<name>.yaml.bak`.

Files are YAML 1.2 style: only `true` and `false` are booleans (so `sandbox: off` means "off"),
aliases are refused, and a file may be at most 256 KiB.

`BLOCKER_NO_POLICY=1` turns the policy layer off and uses the saved Bubblewrap profiles in
`~/.config/blocker/bwrap/` alone. Those JSON profiles are still written alongside the policy so
older Blocker versions keep working.
