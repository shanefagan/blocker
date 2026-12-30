# Guide

One section for each page of the app. `Ctrl+1` to `Ctrl+9` switch between them, and `F5` looks at
everything again.

The box at the bottom of the side bar shows what is running: your policy, AppArmor, the firewall,
sandboxes, Secure Boot and, with the network monitor on, the traffic right now.

## Review

What is worth doing next, the most useful first. A card says what it is, why, and what an app keeps and
loses. There are cards for:

- a **recommended sandbox** for an app you have, or one [made from its package](policy.md#apps-nobody-knows-a-sandbox-for)
- what a new version of an app **wants beyond** the sandbox you accepted
- an app that a limit keeps from **a file of yours**
- an app that ran into **a limit SELinux holds**, or limits that only logged for long enough
- **AppArmor being off** although it worked before, and [the way back](#when-apparmor-goes-off)
- an AppArmor profile that ran quietly long enough to **enforce**
- apps you **don't use**, have twice, or that are past their end of life
- suggestions from an **AI assistant**, if you turned those on
- settings that **drifted** from your policy files

Accept a card, put it off for a week, or never see it again. **Try It Now** starts an app once in the
sandbox a card proposes and saves nothing. The list at the end is applied with one password and can be
undone in one go.

The **protection level** is how much of what your apps could do is held back. It comes from what really
confines each of them, so only that raises it.

### Relaxed and Strict

Recommended sandboxes come in two levels:

- **Relaxed** opens your files wherever they are, on every drive. It shows the app none of the hidden
  folders where other apps keep settings, sign-ins, wallets and games, and keeps your start-up files from
  it.
- **Strict** has only the usual folders, and a home of its own that starts with a copy of the app's
  settings. A file you open from elsewhere is handed over on its own.

They are based on what Flathub grants the same apps, and tighter where Blocker can be.

## Applications

The list shows each app's **risk**, its **protection** and whether it uses the **network**. Point at one
for the reasons.

| Protection | |
| --- | --- |
| Sandbox + kernel | sandboxed on every start, and AppArmor or SELinux holds limits too |
| Kernel | AppArmor enforces a profile, however the app is started |
| Sandboxed | every start from the menu or at login is in its sandbox |
| Kernel limits | SELinux holds the limits you chose |
| On demand | it has a sandbox, but only starts in it through **Run Sandboxed** |
| Logging | its AppArmor profile only logs |
| None | nothing limits it beyond your user account |
| ⚠ Outside | it should be in its sandbox, and is running without it |

**Run Sandboxed** starts the app in its sandbox once. **Cut Network** takes the network away from every
start. **★ Recommended…** opens the card with the sandbox made for this app.

- **Permissions**: what the app can reach and what holds each limit. Changes to the sandbox count from the
  next start; changes to kernel rules show their diff and ask for your password. If the app was updated since you
  set this, it says from which version to which, and whether the new one ran well in its sandbox.
- **Sandbox**: every setting of its sandbox, presets to start from, and the command behind it. **Test This
  Sandbox** starts a small program in it that tries to get out.
- **AppArmor**: its profile, or a new one made from that of a similar app.
- **System Access**: what it runs as, what starts at login, what the desktop remembers you allowed, and
  what your groups give it.
- **Network**: what it does online, what it listens on, and whether the firewall lets others in.

The menu entry of a sandboxed app has a right-click action to start it without the sandbox once. Apps that
D-Bus starts, for example when you click a notification, start in their sandbox too.

### Risk

Low, medium or high, from what the app could do and what holds it back.
[How it adds up](policy.md#risk).

## Unused Apps

Packages, Flatpaks and AppImages you haven't opened in 30 days or more, with their size, risk and the
command that removes them. Blocker never runs it. **Part of the System** has what you'd better keep, and
**Old or Double** has Flatpak runtimes past their end of life, apps installed twice and old Snap revisions.

Blocker knows when an app was last open from its own record, KDE's activity history, systemd and Flatpak. It
can't know about the time before it was installed.

### When you remove an app

Remove it as you always do. What you set in Blocker stays, and mostly that is good: if the app comes back, it starts in
its sandbox at once. A sandbox only takes away, so something else that comes under the same name can't do more because
of it.

- **Its menu entry** disappears with the app, and comes back with it. That doesn't work for a program in your home
  folder or with a version in its name; if you start one that is gone, Blocker says so.
- **A port you opened for it** stays open, for whatever listens there next. **Review** asks about it. firewalld can't
  keep a note of what a port was opened for, so there you have to look yourself.
- **An AppArmor profile that Blocker wrote for it** would hold another program in the same place. Review asks about
  that, too.
- **Its separate home** still has its files. Blocker never deletes them, and says where they are.

`blockerctl gone` lists what is left of apps you removed, and `blockerctl gone --yes` takes it away. You can undo that.

## Network

Every app that is online now, was seen online, or is built for it. Select one to see its connections. The
**map** draws the same.

With the **network monitor** on, Blocker counts how much each app sends and receives, also while it is
closed. It never sees what is sent, or to whom. [More about it](service.md#the-network-monitor).

## AppArmor

Only shown where AppArmor runs. Every profile, where it came from and its mode. Below the mode are Blocker's
own rules for it, which go in `/etc/apparmor.d/local/`, so package updates keep them.

- **What It Logged** turns recent denials into rules: allow it, or keep it blocked without logging it again.
- **Switch to Enforce** appears once a profile has logged nothing for 7 days of use.
- **AppArmor Log…** says where AppArmor reports, whether Blocker can read it, and how much is kept.

Blocker doesn't edit packaged profiles. It links or copies them, and says when the original changed.

### When AppArmor goes off

![AppArmor is off](screenshots/apparmor-off.png)

An update can write the boot entry again without the options that turn AppArmor on. Everything then starts as
usual, only without it. While AppArmor works, Blocker keeps a note of the kernel, its boot options and the apps
AppArmor holds. If it doesn't work any more, Blocker says so once in a notification, and until you put it away on
the **Review** page and in the side bar:

- which apps have less protection, and which of them still have their sandbox
- what turned it off: missing boot options, one that turns it off, another kernel, or profiles nobody loaded
- what to do, with the options or the command to copy

Blocker doesn't change boot options itself. If you turned AppArmor off yourself, choose **Never**, or run
`blockerctl apparmor --off-is-fine`. Where AppArmor never ran, none of this appears. The notification comes at login
with Blocker in the background, and otherwise when you next start a sandboxed app.

## Firewall

UFW's rules and presets, or firewalld's zones. Mark your home network as **trusted**, and a port only it can
reach counts much less towards an app's risk. Trust follows the network's router, so another network with the
same addresses isn't trusted.

## History

Every change, with its diff. A change is marked as a problem when an app closes right after it, when
AppArmor denies something it didn't before, or when a profile no longer loads.
[**What Can I Do?**](#an-app-doesnt-start-in-its-sandbox) helps with it. Once the app starts and keeps running,
the mark goes away by itself. Undo one change, all problems, or **Put Everything Back**.

## System Security

Secure Boot, the TPM, kernel lockdown, disk encryption and other protections of the system, read without
root, and what to do about the ones that are off.

## Settings

- **Keep Blocker running in the background**: it starts at login, and closing the window leaves it in the
  system tray. GNOME has none without the AppIndicator extension; Blocker then opens from the menu or a
  notification.
- **Tell me when an app can't open my files**: a notification with the fix.
  [What is looked at for this](service.md#files-a-sandboxed-app-cant-find).
- **Count network traffic per app, all the time**: the network monitor.
- **Keep a daily summary of AppArmor's log**, so nothing is lost when the system clears it.
- **Accept suggestions from AI assistants (MCP)**: lets an assistant you set up yourself read what confines
  your apps and suggest changes. Each one waits on the Review page with its diff. Nothing is applied without
  you, and no assistant can turn this on. Needs the `mcp` Python package.

`blockerctl settings` changes all but the last.

**Report a Problem** at the bottom makes the text for [a bug report](#when-something-doesnt-work).

## When something doesn't work

1. Look at the **Review** page. If a sandbox kept a file from the app, or the app closed right after it
   started, there is a card that puts it right.
2. Start the app once without its sandbox: right-click its menu entry. If it works then, the sandbox is the
   reason, and a looser one or a single permission may do.
3. Report it: **Settings → Report a Problem**, or `blockerctl report APP`.

### An app doesn't start in its sandbox

![What Can I Do?](screenshots/what-can-i-do.png)

**What Can I Do?** is on the app's page, in History and on its card in Review. If the app was updated after it last
worked, it says so: a new version may need something that the one before didn't. It shows the last thing the app
said, and offers what fits:

- **Try It Again** starts it in its sandbox for a few seconds. If it stays open, the problem is over.
- **Find the Reason** starts it several times, each time with one limit fewer: the screen, the graphics card,
  the network, the D-Bus filter, system calls, folders and so on. It then names the limit it can't do without, or
  says that the sandbox probably isn't the reason. Nothing is saved while it looks.
- **Allow That** lifts that one limit and keeps the others.
- **Undo the Change**, or **It's Fine** to only take the mark away.

For a change of an AppArmor profile, **Show the Profile** leads to what it denied.

### The report

The report says which versions and protections you have, and for the app: its policy, what AppArmor or SELinux
denied it, which files it looked for in vain, a test of its sandbox and its latest changes. The names of
people, files, folders, networks and other apps are left out: `~/Documents/*.pdf` is all it says about a file.
What the app itself printed isn't in it. Read it before you share it. Blocker sends nothing by itself.

## Files Blocker keeps

| What | Where |
| --- | --- |
| Your policies and presets | `~/.config/blocker/policy.d/`, `~/.config/blocker/presets/` |
| Saved sandboxes, for older versions | `~/.config/blocker/bwrap/` |
| Menu and login entries it made, and D-Bus services | `~/.local/share/applications/`, `~/.config/autostart/`, `~/.local/share/dbus-1/services/` |
| Settings of sandboxed GNOME apps | `~/.local/share/blocker/gsettings/` |
| Homes of sandboxed apps | `~/.local/share/blocker/homes/` |
| History | `~/.local/share/blocker/history.db` |
| Versions of your apps, and when each last ran well in its sandbox | `~/.local/share/blocker/app_versions.json`, `~/.local/share/blocker/worked/` |
| How it was while AppArmor worked | `~/.local/share/blocker/apparmor_on.json` |
| Logs of sandboxed apps | `~/.local/state/blocker/logs/` |
| AppArmor rules and copies | `/etc/apparmor.d/local/`, `/etc/apparmor.d/blocker.*` |
| AppArmor modes, where `aa-install` runs | `/etc/apparmor/flags.d/99-blocker.conf` |
| What it replaced on the system | `/var/lib/blocker/transactions/` |

`blockerctl export DIR` writes your rules to a folder for Git or another computer, and `blockerctl import DIR`
shows what they would change there.
