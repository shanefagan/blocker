# Changelog

All notable changes to **Blocker** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- [What happens when you remove an app](docs/guide.md#when-you-remove-an-app) that has rules in Blocker:
  - Its menu entry disappears with it. Before, it stayed in the menu and did nothing, and one that starts at login failed every time. If the app comes back, so does the entry, and with it the sandbox.
  - A port that you opened for it stays open for whatever listens there next, and an AppArmor profile that Blocker wrote would hold another program in the same place. **Review** asks about both.
  - `blockerctl gone` lists all that is left of removed apps, and `blockerctl gone --yes` takes it away. Files in an app's separate home stay.

### Changed
- Suggested AppArmor rules are far fewer, and go on working. Many named something that never comes back, so allowing them did nothing. On a PC with a busy log, 1,662 suggestions became 265, and those for `git` went from 400 to 4.
  - Temporary files and folders with a new name each time, such as `/tmp/tmp.1bihKOUapz`, are one rule for all of them.
  - The same goes for files named by their checksum, for what is numbered (`cpu5`, a thread), and for libraries and Python, whose version is another one after the next update.
  - Everything in a program's own temporary folder is one rule, and so is reading a whole folder tree.
  - Reading and writing the same file is one rule. If a program may also run it, they stay apart.
- **Keep Blocked** still blocks only what was in the log, and nothing else in the same folder.

### Fixed
- Starting an app that isn't installed any more looked like a problem with its sandbox, and your last change to it got the blame.

## [0.44.0] - 2026-12-30

The first release whose packages are signed, and suggested AppArmor rules that no longer miss half of a rename.

### Added
- Each release has `SHA256SUMS.asc`, the checksums of its packages, signed by the maintainer's key ([how to check a package](SECURITY.md#checking-a-download)). The key isn't in GitHub: the list is signed on the maintainer's computer, after checking that every file was built from the signed tag.

### Fixed
- Suggested AppArmor rules could lack a part. Some actions write several messages to AppArmor's log at once, such as renaming a file, which needs the old name and the new one. Blocker took them for the same message and kept only the first. On a PC with a busy log, that lost one message in four.
- Summarising AppArmor's log took far too long once a program had touched more than 200 different places in a day, as containers, compilers and `git` do. On the same PC, it's 8 times faster now.

## [0.43.0] - 2026-12-26

A sandbox for apps nobody knows one for, made from what their package contains, and no update that widens it by itself.

### Added
- **★ Make a Sandbox…** on an app's page works out what the app needs from its package: the libraries, functions and Rust crates of a program, the modules a Python program imports, and its menu entry. Nothing is started, what nothing points to stays blocked, and each permission says what points to it. `blockerctl recommend APP_ID` does the same.
- Where the files can't tell, or a sandbox would be in the way, Blocker says so and offers none.
- For apps you install with [tagalong](https://github.com/shanefagan/tagalong), the **Review** page offers it by itself.
- Maintainers can put a sandbox for their app into its package. `blockerctl recommend APP_ID --draft` writes one to start from ([how](docs/policy.md#for-maintainers)).
- A sandbox that came from a package stays as you accepted it. If a new version wants more, Review shows what, and you tick what it may have.
- `blockerctl recommend` has `--json`.

### Changed
- Exported rules bring along the recommendations they build on, if those came from a package.

## [0.42.0] - 2026-12-25

Blocker costs next to nothing while you don't look at it, and says when an update may be why an app stopped working.

### Added
- **Permissions** says when an app was updated since you set them: from which version to which, and whether the new one ran well in its sandbox. `blockerctl permissions` has it too, as `updated` with `--json`. There is no card and no notification for it, since most updates change nothing here.
- When an app doesn't start in its sandbox, Blocker says if it worked until it was updated. Before, only your last change was named, however old.
- `just idle` measures what Blocker uses while nothing happens. CI does the same on Debian, Ubuntu, Fedora, GNOME and Sway, and fails above a limit.

### Changed
- With the network monitor on, Blocker looked through all apps once a second, whichever page was open and whether or not you could see it. On a PC with 97 apps, that took 20 % of a processor core for as long as the window was there, even minimised.
  - A minimised or covered window now does nothing, and the network monitor slows down with it.
  - An open window that you don't touch uses 2 to 3 % on **Applications** and **Network**, and next to nothing on the other pages.
- Closing the window with Blocker in the background gives its memory back.

### Fixed
- **While the network monitor was on, a permission you picked but hadn't applied yet was reset within a second.** So was anything unsaved on the **Sandbox** tab.
- The **Network** tab of an app showed nothing under "Incoming Connections" since 0.36.0, even for an app that others could connect to. Its risk was right.

## [0.41.0] - 2026-12-25

Blocker notices when AppArmor has gone off, says which apps have less protection, and how to get it back.

### Added
- An update can write the boot entry again without the options that turn AppArmor on, and nothing says so. Blocker now does: once in a notification, and on the **Review** page and in the side bar until you put it away.
  - It names the apps that AppArmor held, and which of them still have their sandbox.
  - It says what is different from before: missing boot options, an option that turns it off, another kernel, a service that didn't load the profiles, or tools that were removed.
  - It says what to do. For Limine, GRUB and CachyOS's systemd-boot, it names the file and the command, and knows when the file is right and only the boot entries are old. For others, it gives the options to add.
  - If you turned AppArmor off yourself, choose **Never**. It only comes up again if AppArmor returns and goes off again. Where AppArmor never ran, nothing is said.
- `blockerctl apparmor` shows the same, `blockerctl status` mentions it and exits with 3, and `status --json` has it as `health.apparmor_lost`.

### Fixed
- When AppArmor ran but had loaded no profiles, apps were still shown as protected by it.

## [0.40.1] - 2026-12-25

### Fixed
- The Permissions tab showed `Blocker&#x27;s` instead of "Blocker's" for an app without a sandbox. The same happened to errors at the end of a review and to warnings about policy files.
- A name with a tag in it, such as `<b>`, was taken for markup and lost a part of it.

## [0.40.0] - 2026-12-25

Where SELinux runs: Blocker says what it denied an app, and what you can do about it.

### Added
- **Permissions** notes at each limit how often the app ran into it: "the app tried 3 times, last today at 13:10".
- **Review** has a card for an app that tried what SELinux keeps from it. You tick what it may do after all; the other limits stay. That changes its sandbox and its policy too, so nothing brings the limit back.
- Limits that only log are offered for real after a week in which you used the app, except for those it would have needed.
- If SELinux denies an app more than you chose, Blocker's own rules for it miss something. It now recognises that, by asking the kernel what other apps may do, and offers to only log until it is corrected.
- `blockerctl selinux APP` lists all of this, with the command for it.

## [0.39.0] - 2026-12-24

When an app doesn't start in its sandbox, Blocker now says what to do about it.

### Added
- **What Can I Do?**, on the app's page, in History and as a card in Review. Before, undoing the whole change was all there was.
  - **Try It Again** starts the app in its sandbox for a few seconds. If it stays open, the problem is over.
  - **Find the Reason** starts it several times, each time with one limit fewer, and names the one it can't do without. **Allow That** lifts only that one. If the app doesn't start without limits either, it says so.
  - It shows the last thing the app said before it closed.
  - For an AppArmor profile, it leads to what was denied.

### Changed
- Problems are said in words: "KTorrent closed right after it started. In its sandbox, today at 13:10: it crashed." Before, it was "Sandboxed launch exited in 0.17s with status 134". `blockerctl history` says it the same way.
- Turning an app's sandbox on or off is called that in `blockerctl plan` and in History, also for changes from before.

### Fixed
- **A problem stayed marked for good**, even when the app had been working for days. The mark now goes away once the app has run for ten seconds, and once a broken AppArmor profile loads again.
- An app that somebody ends within two seconds of its start, or that has no screen to start on, isn't marked as a problem.

## [0.38.1] - 2026-12-24

### Fixed
- **`just install` and other builds of the Arch package stopped in the tests** on a desktop with a dark style, and where apparmor.d confines makepkg. The tests no longer see the desktop of whoever runs them, and skip what an AppArmor profile keeps them from looking at.
- An app that may only use the internet says why it has no network when AppArmor limits the program it was started from. Before, it blamed pasta.

## [0.38.0] - 2026-12-23

A report for when something doesn't work.

### Added
- **`blockerctl report APP`**, and **Report a Problem** on the Settings page: one text with what it takes to find out why something doesn't work. Versions, protections, the app's policy, what was denied, which files it looked for in vain, a test of its sandbox, its latest changes.
- **Nothing private is in it.** The names of people, files, folders, networks and other apps are left out, addresses too: `~/Documents/*.pdf` is all it says about a file. You read it and can change it before you share it, and Blocker sends nothing by itself.
- For an app that SELinux limits, the report has what SELinux denied it.

## [0.37.1] - 2026-12-23

The app is the same as 0.37.0.

### Fixed
- A release only carries the packages and their checksums. The one of 0.37.0 also had pictures and logs from the tests, and was taken down.

## [0.37.0] - 2026-12-23

GNOME, Sway, and what stays the same from 1.0 on.

### Added
- **Blocker is tried on GNOME and on Sway**, in CI, on the newest version of both, with sandboxed apps doing what they should.
- **Sandboxed GNOME apps can save their settings.** They keep them in a database for the whole desktop, which a sandbox can't write. Each app gets a file of its own instead, which starts with the settings it has now. It no longer sees the other apps' settings either.
- **Screen readers work with sandboxed apps**, on every desktop. An app only gets what it needs to be read, and can't look at other windows that way.
- **Apps that D-Bus starts are sandboxed too**, for example when you click a notification of an app that isn't running. Before, that went past the sandbox.
- **[What stays the same](docs/stable.md)** in every 1.x: policy files, commands, their JSON and exit status, the D-Bus interface and your history. Tests hold it, with files that versions since 0.3 wrote.
- Blocker works on half a screen: its side bar shrinks to icons, and the lists keep what matters.

### Changed
- **Exit status 2 now only means that changes are waiting.** A mistyped command ends with 64. `probe` and `lint` end with 3 when a limit doesn't hold, and `cat-policy` with 3 for a warning.
- `traffic --json` names its numbers (`sent`, `received`), under `days`. `permissions --json` has a `key` for each permission that stays the same when its label changes.
- The System Security page is rewritten in plain words as well.
- Keep Blocker in the system tray is now Keep Blocker running in the background. GNOME has no tray without an extension, and the setting says so.
- Blocker no longer lists itself among your apps.

### Fixed
- **Image Viewer showed no pictures in its sandbox** on Debian 13 and Ubuntu 24.04.
- Blocker stayed light when you chose GNOME's dark style, and had no icons on Sway.
- Blocker's tray icon was missing when the panel started after Blocker, as it can at login.
- A folder in `XDG_DATA_DIRS` that can't be read left Blocker at "Looking at your apps" for good. When it can't look at the system, it now says why.

## [0.36.0] - 2026-12-23

A pass over the whole app: what it says, what it promises and what it holds.

### Security
- **An app allowed to write your home folder could still leave something there that ran outside its sandbox.** Your start-up files were read-only for it, but it could create one you don't have (`~/.bash_profile`), replace one that is a symbolic link, or put a command into settings that other programs run: KDE's, GTK's, PipeWire's, Vulkan's and others. Those settings are read-only now as well. Where AppArmor runs, a new profile, `blocker-sandbox`, holds files that don't exist yet and links too, on top of the profile an app has already. Without AppArmor, and on Ubuntu 25.04 and later, that part stays open, and `blockerctl probe` says so. If an app needs to change one of these files, choose Allowed next to Start-up files and settings with commands in its permissions.
- **Cut Network only worked for starts from Blocker** unless the app was set to always start in its sandbox. It now sets that as well, after asking.
- **Apps counted as protected, cut off or without your groups when their sandbox was only used on demand.** They no longer do, in the list, the counts, the risk and the network page. The Permissions tab says when an app starts without its sandbox, with a button to change that.
- Names of apps, files and profiles are shown as they are: one with markup in it could change how a text looked.
- Release packages come with a signed record of where they were built. `gh attestation verify FILE -R shanefagan/blocker` checks it. Every GitHub action the build uses is pinned to a commit.

### Changed
- **Every text in the app is rewritten in plain words**, and shorter. Technical names are still there, in small print.
- **Simpler names**: Network (was Network Radar), History, System Security (was System Posture), and for an app the tabs Permissions, Sandbox, AppArmor, System Access and Network. **Run Sandboxed** starts it in its sandbox, and **★ Recommended…** opens the card with the sandbox made for it. That card replaces Harden Access.
- **The window fits smaller screens**: it can be 970 pixels wide, from 1290. Columns that don't fit are left out rather than cut off, and the settings of a sandbox go from two columns to one.
- The side bar has a box that shows what is running, with colours, and the pages have shortcuts: Ctrl+1 to Ctrl+9, and F5 to look at everything again.
- What worked is said in a short note at the bottom instead of a dialog to click away.
- **The README is a third as long.** A new [guide](docs/guide.md) goes through the app page by page, and [what Blocker can't do](docs/limits.md) is in one place.

### Fixed
- Checkboxes that weren't ticked had no box in some styles.
- An app started in a sandbox with a very long argument, such as a whole script, didn't start.
- An app with a home of its own was shown as allowed to see other apps' hidden folders, though it has none of them.

## [0.35.0] - 2026-12-23

### Added
- **Blocker notices when a limit gets in an app's way, and offers the fix.** If a sandbox or an AppArmor profile keeps an app from a file of yours, the app gets a card on the Review page that names the folder it needs. Accept it, and the app gets that folder and nothing else. Keys, browser profiles and the like are never offered.
- **Tell me when an app can't open my files**, a new setting. A notification comes up when it happens and opens that card. A hidden file leaves no trace anywhere, so for this the monitor service also notes which files sandboxed apps fail to open: only for a sandbox whose launcher asks, only told to that launcher, never written to disk. It is off until you turn it on. See [docs/service.md](docs/service.md).
- **Keep Blocker in the system tray**, another setting. It starts at login, closing the window leaves it there, and it also watches for files that AppArmor denies.
- **A Settings page** for these, the network monitor, the AppArmor log summary and suggestions from AI assistants, which had their switches in different places. `blockerctl settings` lists and changes them. AI suggestions can only be turned on in the app.

### Changed
- One Blocker at a time: starting it again brings up the one that is open.

### Security
- **An app set to Internet only could still reach services on this computer** through 127.0.0.1, such as the printing system, although Blocker said it couldn't: pasta passes such connections on unless told not to. It is told now. `blockerctl probe` checks it from inside the sandbox.
- What runs as root has been gone through once more. A change that fails in a way nobody thought of is also put back completely, plans with nonsense in any field are refused before anything happens, and one user can't keep the monitor service busy by connecting over and over.

### Fixed
- **Apps set to Internet only didn't start** with versions of pasta since 2025, nor where AppArmor confines pasta, as on Debian and Ubuntu. The sandbox now starts first and pasta connects it from outside.
- **Apps set to Internet only that look names up themselves, like Chromium, found nothing** where DNS goes through this computer, as with systemd-resolved. pasta passes their questions on now.
- Blocker's own AppArmor profile lets it see which drives there are, for the drives in a sandbox card.

## [0.34.1] - 2026-12-23

### Fixed
- The Firewall page has an icon in the side bar, and the other pages have theirs on GNOME as well.

## [0.34.0] - 2026-12-23

### Added
- **Recommended sandboxes come in two levels, Relaxed and Strict.** Relaxed is the default: an app that works with files opens them wherever you keep them, other drives included, and sees none of the hidden folders where other apps keep their settings, sign-ins, chats, wallets and games. Strict has only the usual folders and a home of its own. A Review card lets you switch between the two and shows what changes. `blockerctl recommend APP_ID --use --strict` does the same.
- `files.private: own` hides every hidden folder that isn't the app's own, and `files.drives` gives an app other drives and network folders. Both are in the Permissions tab and in [docs/policy.md](docs/policy.md).
- An app that gets a home of its own from a Review card starts with a copy of its current settings.
- Bring Back What I Put Away shows on the Review page whenever something is put away, not only when nothing else is left.

### Changed
- Apps that already use a recommendation get the Relaxed level the next time they start. Their settings stay where they are.
- **No Start and Stop button for the network monitor while it is always on.** The side bar then only shows its rates. Turning it off for good is on the Network Radar page, which also no longer says that it stops when Blocker closes.
- Recommended players and download managers with a home of their own (Elisa, Rhythmbox, KGet and others) can use other drives as well.

### Fixed
- **Blocker suggested removing a Flatpak runtime that your own apps need.** With a runtime installed for the system and for you, Flatpak keeps each copy that an app of the same installation uses. Blocker now works out who needs which copy, and only offers one that nothing needs.
- **A Review card listed files an app may read under "Kept from it"**, and didn't mention other drives at all, so a sandbox looked tighter than it was. Reading counts as access now, and the card says which drives.
- A file from a folder the sandbox hides is handed over one at a time when you open it, also when the app sees the rest of your home.

## [0.33.0] - 2026-12-22

### Added
- **Review**: what is worth doing next, one card at a time. A card says what it is, why, and what an app keeps and loses: sandboxes other people already tuned for apps you have, AppArmor profiles ready to enforce, apps you don't use, leftovers, AI suggestions and settings that drifted. Accept it, put it off for a week or never see it again. Nothing happens until the list at the end, which is applied with one password and can be undone in one go. AI suggestions still come one by one with their diff.
- The **protection level** says how much of what your apps could do is held back. It comes from what really confines each app, so only that raises it.
- **Try It Now** on a card starts the app once in the proposed sandbox and saves nothing.
- Blocker opens on Review the first time and says what it found.
- `blockerctl undo-all`, and **Put Everything Back** on the history page: take back all that Blocker has in effect, for example before removing it. It lists everything and asks first.
- Sandboxes work on Ubuntu 24.04, which stops Bubblewrap until an AppArmor profile allows it. Blocker says so, and adds the profile when you accept a sandbox or run `blockerctl apply`.
- CI installs, uses and removes Blocker on real Fedora, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 machines.

### Fixed
- **Removing Blocker no longer breaks apps.** Menu and login entries that start in a sandbox start the app directly once Blocker is gone. Entries from older versions are updated the first time you open Blocker or start one of the apps. Removing the package also takes its SELinux limits away.
- **An app's extra menu actions, such as New Window, started it outside its sandbox.** They go through it now.
- Sandboxing an app that has only a menu entry of your own deleted that entry when you took the sandbox away. It is put back now, and your changes to an entry are kept.
- **Links and files didn't work in a sandboxed app that was the first of the session**, for example one that starts at login: the document portal wasn't running yet, so the desktop didn't recognise the sandbox. Blocker starts it first.
- The background summary of AppArmor's log stopped until the next login when auditd rotated its log several times in a few seconds.
- A sandbox that can't start says why on the desktop, also when it is started from the menu.

## [0.32.0] - 2026-12-22

### Added
- **SELinux as a kernel layer.** Where SELinux runs (Fedora, RHEL 9.4 and newer, openSUSE), an app can be kept from the network, cameras, USB devices and your SSH and GPG keys by the kernel, however it is started. Choose it in the Permissions tab, in a policy file (`enforce: kernel`) or with `blockerctl selinux`. A log-only mode tries limits out first. Blocker shows what the kernel really denies, and nothing about SELinux where it isn't running.
- CI tests this on a real Fedora with SELinux enforcing, with a browser and programs started every way we know.

### Fixed
- The network monitor no longer runs `ldconfig` when it starts, which SELinux refused and logged.

## [0.31.0] - 2026-12-22

### Security
- **Apps in a sandbox can no longer capture the screen or fake input without asking.** KDE since Plasma 6.8, Sway and other wlroots desktops offer screen capture, fake mouse and keyboard input, window lists and clipboard history to every app they don't know to be in a sandbox, and Blocker didn't tell them. Now it does, the way Flatpak does. Restart sandboxed apps that are open. `display.control: allow` brings it back for an app that needs it, such as a screenshot tool.
- **A sandbox without the camera permission can't reach cameras through PipeWire.** The camera devices were hidden, but PipeWire's socket came with the sound permission. Sound now goes through PulseAudio's socket only.
- `blockerctl probe` checks both from inside the sandbox.

### Added
- An app's Permissions tab says when it is recording with the microphone, a camera or the screen, and when it last did. The app list has a filter for apps that record.
- The new **Screen, other windows and fake input** permission shows whether an app has to ask, and which screen or window a saved permission covers (on KDE and GNOME).
- System Security says whether your desktop makes apps ask, and lists who doesn't have to, including programs the desktop couldn't name.

## [0.30.1] - 2026-12-22

### Changed
- **Blocker starts much faster**: on a desktop with 98 apps and 825 AppArmor profiles, the first refresh went from 12 seconds to under 2. AppArmor profiles you changed were compiled again at every refresh to see if they are still valid. Now that happens only when a profile, a file it includes, AppArmor or the kernel changed.
- What Blocker asks the package manager is kept between starts, and asked again after a package was installed, updated or removed. An update of Blocker starts fresh. The answers are in `~/.cache/blocker`, which is always safe to delete.

## [0.30.0] - 2026-12-22

### Added
- **The network monitor can stay on.** A small system service counts traffic per program from boot and keeps daily totals for 90 days. It is off until you choose **Keep It On**, or run `blockerctl monitor on`. Each user sees only their own programs and the system's.
- `blockerctl traffic` prints what each program sent and received, and the app shows it for the last 30 days.
- Network use counts as use on the Unused Apps page, also from when Blocker wasn't open.

### Fixed
- **The eBPF monitor showed no traffic.** It read the kernel's counters from the wrong addresses, and its programs counted failed calls instead of real ones. The tests now run the programs.

## [0.29.0] - 2026-12-22

Root changes go through a system service of Blocker's own.

### Added
- **A D-Bus system service**, `com.performativenonsense.Blocker1`, in blocker-core. systemd starts it for a change and it exits when idle. It is the base for a web interface and for managing other machines.
- **A Polkit action for each kind of change**: profile modes, local rules, whole profiles, firewall, audit log, services and rollback. Administrators can allow or forbid each. See docs/service.md.
- **Changes that only make things stricter have their own action**, `tighten`: more `deny` rules, Complain to Enforce, closing a port. After one password they don't ask again for a few minutes, and a rule can drop the password for them. The service works out itself whether a change is stricter.
- The password prompt says what will change, in the service's words.

### Changed
- `pkexec` and the old helper are the fallback where the service can't run, and still install packages and start the network monitor.

## [0.28.0] - 2026-12-22

Sandboxed apps work better together, from using them every day.

### Added
- **Copy your settings on first run.** When an app is about to get a home of its own, Blocker offers to copy its current settings in. Also `blockerctl copy-settings APP_ID`.

### Fixed
- **Links and files opened from a sandboxed app now open in your real apps.** A link in Kate started a browser inside Kate's sandbox, and Ark couldn't open a file in another sandboxed app at all. "Show in file manager" opens the desktop's own in recommended sandboxes.
- GTK 4 apps use the desktop's file chooser in a sandbox, as GTK 3 and KDE apps do.
- Portals recognise a sandbox when the session bus isn't in the usual folder.

### Changed
- Blocker no longer recommends a sandbox for an app whose AppArmor profile would stop it starting there (GIMP with `apparmor.d`). It keeps its AppArmor profile.
- Recommendations describe only what the app can reach. The Flathub page each is based on is a comment at the top of its file, in place of the `source:` key.

## [0.27.0] - 2026-12-22

### Added
- **Outdated & Duplicates** on the Unused Apps page, and in `blockerctl unused`:
  - Flatpak runtimes and SDKs that no longer get security fixes, with the apps that still use them. Flatpak never cleans up one you installed yourself, because that pins it.
  - Apps installed twice, as a package or AppImage and as a Flatpak or Snap. Blocker suggests removing the one you use less.
  - Runtimes installed for the system and again for you, and old Snap revisions.
  Each comes with the command to remove it. Blocker runs none of them, and Ignore hides what you want to keep.

## [0.26.0] - 2026-12-22

Common GNOME and KDE apps get a sandbox that fits them, and sandboxed apps can open the files you pick.

### Added
- **Recommended sandboxes for 65 apps**, learned from what Flathub grants the same apps, for the packages your distribution installs. Flatpaks are never touched. Choose **★ Recommended** on the Bubblewrap tab, or `blockerctl recommend APP_ID --use`. Your policy extends the recommendation, so later improvements reach the app and your own changes win. Nothing applies by itself.
- **Files you pick work in a sandbox.** Apps use the desktop's file chooser, and a file you double-click is handed over through the document portal: the app gets that file, not its folder. `blockerctl probe` checks that an app sees only its own files.
- Admins and distributions can ship recommendations in `/etc/blocker/apps` and `/usr/share/blocker/apps`.

### Changed
- Portals now know a sandboxed app as a sandboxed app with its own ID, so they ask before giving it the camera, the screen or the background. It could pass for an unconfined one before.
- GNOME apps with a separate sandbox home save their settings in it. They were lost at exit before.

### Fixed
- **Run in bwrap and Verify Sandbox failed in the app** where Blocker's own AppArmor profile and Landlock are both active ("Operation not permitted: 'bwrap'"). Wrapped launchers and `blockerctl` weren't affected.
- **X11 apps didn't start in a sandbox that shares the network** on Linux 6.12 and later, even with X11 allowed (Audacity).
- **KDE apps that open a process per window quit at start-up** in a sandbox (Kdenlive). Several windows at once work too.

## [0.25.0] - 2026-12-22

A review of the code, design and docs. The first four let through more than Blocker said they did.

### Security
- **A sandbox with your real home writable could be left.** The app could rewrite its own policy, launchers, autostart entries or shell start-up files. Blocker's own folders are now read-only in every sandbox, and the start-up files are too unless the policy says `files.startup: allow`. `blockerctl probe` checks it. Limits: a start-up file that doesn't exist yet can be created, and a symlinked one replaced.
- **Internet only gave the whole network when `pasta` was missing.** The app now starts without any network, and a notification says why.

### Fixed
- **Ratings and port lists stopped at UFW's first matching rule.** A rule for your LAN hid a later one for everyone, IPv6 rules were skipped, and a rule for one interface (such as Waydroid's bridge) counted for all. Every way in is now considered, and the list names the rule that lets in the most.
- **Trusted Networks found no networks in the app**, because Blocker's own AppArmor profile refused `ip`. It worked only in `blockerctl`.
- **Blocker's own AppArmor profile didn't load on Ubuntu 24.04** (AppArmor 4.0): it needed an include that version doesn't have, so the app ran unconfined there.
- A second network card with nothing to say lost the network its trust.
- A rollback that failed halfway was marked done and couldn't be tried again. The root helper also runs one transaction at a time now.
- The Enforce check counted days of use only while the app was open; the background summary counts them too.
- Signal was given SignalRGB's autostart entry (app names now match whole words).

### Added
- **Apps set to sandbox every launch are sandboxed at login too.** Blocker wraps their autostart entry, keeping its arguments, and puts it back when you unwrap the app. A plan item covers apps wrapped before this version.
- `just confined`, also in CI: the core runs under Blocker's own AppArmor profile.

## [0.24.0] - 2026-12-22

### Added
- **Trusted networks.** Mark your home or office network as trusted, on the firewall page or with `blockerctl networks --trust current`, and a port only it can reach counts 1 point in an app's risk instead of 3; the reason says "machines on your trusted network … can connect to it", and the app's incoming-connections list says which network. A port counts as home-only when the firewall rule letting it in is limited to the trusted range, or when every network the machine is on is trusted: bridges to local containers and VMs don't count against that, a VPN, a public address or an untrusted global IPv6 address does. Trust is tied to the network's router (its hardware address), so a laptop on someone else's 192.168.1.0/24 isn't trusted there. Kept in Blocker's settings; no root needed. `blockerctl networks` lists the networks here and which are trusted.

## [0.23.1] - 2026-12-22

### Fixed
- **Keep Blocked never reaches further than what was logged.** On a folded suggestion (`folder/*`) it now adds one deny per logged file instead of denying the whole folder: a deny overrides every allow in the profile, so a wide one could block something the app is meant to use.
- Udev's per-device files for one subsystem (`+hid:0003:046D:C54D.000B` and the like) fold into `@{run}/udev/data/+hid:*`, rather than all of udev's device data.
- A profile only root can read was reported as having missing include files; `status`, the AppArmor list and the profile page now say it's root-only, which Blocker can't check or edit.

## [0.23.0] - 2026-12-22

### Added
- **Suggested AppArmor rules worth keeping.** A rule made from one log line named that exact path: your USB hub's place on the PCI bus, a Flatpak build's hash, one icon of thousands. Suggestions now use apparmor.d's variables for those parts (`@{pci}`, `@{int}`, `@{hex64}`; plain globs for reads where they aren't defined), swap in a stock abstraction where one covers the reads (USB device details become `include <abstractions/devices-usb-read>`), and fold five or more files in one folder into `folder/*`, never for a shallow folder such as your home, `~/.local/share`, `/etc` or the runtime folder, nor a sensitive one. On this machine, 104 rules for System Settings became one include. Blocker's summary folds a full day's rules instead of dropping new ones.
- **Keep Blocked, Stop Logging.** Beside "Allow", each observed denial can get an explicit `deny` rule in `local/`: AppArmor blocks it without logging it, so the log keeps only what still needs a decision (Discord looking at your Steam library, curl reading `~/.ssh/known_hosts`).
- **What fills the log.** `blockerctl status`, the AppArmor Log dialog and the lost-log banner name a profile that wrote at least a quarter of AppArmor's messages lately (and 5,000 a day), with a way to its page. A terminal in Complain mode logs everything you run in it: here Ghostty wrote 147,000 messages in two days and pushed 16 hours of everyone else's log out of auditd.

### Changed
- A recorded mode for a profile that isn't installed any more (removed, or renamed by an update) is now a plan item that forgets it, instead of a note on every `status`.

## [0.22.1] - 2026-12-21

### Fixed
- **Blocker lost AppArmor's log again after a reboot.** The audit package's tmpfiles rule makes `/var/log/audit` root-only at boot (and whenever `systemd-tmpfiles` runs), undoing the group access Blocker gave it, so Blocker read nothing while saying so only on the AppArmor page. Letting a group read the log now also writes `/etc/tmpfiles.d/zz-blocker-audit-log.conf`, whose line runs after the package's and keeps the folder readable; it goes away when the log is made root-only again, and with a rollback. If the folder was reset, the AppArmor page, `blockerctl status` and `blockerctl digest` say so and the same button fixes it.

## [0.22.0] - 2026-12-20

### Added
- **Unused Apps workbench (`blocker --page unused` / `blocker unused [DAYS]`):** combines Blocker's `app_seen.json` ledger, read-only KDE Activity Manager SQLite history, `systemd --user` units and journal logs (`Started` and `Consumed` lines), `/proc` script/comm/cmdline scans, AppImage FUSE mounts (`/proc/mounts`), and `flatpak ps` to spot idle software without relying on `atime`.
- **Native, Flatpak, and AppImage support:** resolves distro package owners (`pacman`, `dpkg`, `rpm`), system/`--user`/multi-branch Flatpaks (`flatpak uninstall ...`), and desktop-integrated or standalone AppImages (real disk sizes and quoted `rm -f` cleanup commands), with read-only Flatpak rules added to `packaging/apparmor/blocker`.
- **Distro-default, dependency & bootloader protection + Ignore list:** separates core session packages (`plasma-desktop`, `gnome-shell`, `ubuntu-desktop`), bootloader/snapshot tools (`limine*`, `grub*`, `snapper*`), reverse dependencies, and OS/DE suites (`cachyos`, `kde-applications`, `Optional For` integrations) into **OS & Desktop Defaults**, disables unsafe uninstall commands on protected items, and adds persistent **Ignore** / **Stop Ignoring** support (`settings.json`).

### Changed
- **Command-based CLI (`blocker` and `blockerctl`):** refactored independent actions (`unused`, `status`, `plan`, `apply`, `risk`, `permissions`, `coverage`, `probe`, `lint`, `cat-policy`, `check-policy`, `history`, `revert`, `export`, `import`, `digest`, `check-install`, `version`) into separate subcommands so e.g. `blocker unused 20` works directly and each command shows only its own flags. Legacy `--flag` switches stay translated internally for existing scripts and timers.

## [0.21.5] - 2026-12-20

### Fixed
- **UI tab bar and path-input clipping:** History's filter tabs now sit on their own row below the search and action bar using `make_filter_tabs()`, preventing Qt from shrinking tabs behind `< >` scroll arrows; disabled tab scroll buttons across Applications, Network Radar, AppArmor, Firewall, History, and System Posture; shortened overly wide tab titles (`Local Overrides`, `Privileges & Portals`, etc.); and moved `Remove Selected` below the custom-path list so `@{HOME}/Projects/**` stays legible.
- **Blocker self-profile (`packaging/apparmor/blocker`):** permitted `/usr/bin/update-desktop-database ix` and `/usr/bin/kbuildsycoca6 ix` so desktop menu refreshes succeed when wrapping or unwrapping launchers from the GUI.
- **MCP UX & correctness:** toggling **Enable MCP** now warns when the optional `mcp` package (`python-mcp` / `blocker[mcp]`) is not installed, `get_app_confinement()` omits `recent_denials` on disabled AppArmor profiles, and `find_desktop_entry()` checks `~/.local/share/applications/` before system directories and populates `categories` / `is_bwrap_overridden`.
- **Midnight boundary test flake:** pinned `test_reads_only_whats_new_and_follows_rotation` to local noon so running `just check` or package builds between `00:33` and `00:50` no longer splits events across two calendar days.

## [0.21.4] - 2026-12-20

### Fixed
- `test_clearenv_preserves_wayland_only_and_dbus_env` now sets `XDG_RUNTIME_DIR` explicitly so the test passes in minimal CI containers without a user runtime session. Same code as `0.21.3` otherwise.

## [0.21.3] - 2026-12-20

### Fixed
- **Admin lock enforcement for `files.private`:** legacy `files.private: block` values normalize to `hidden` on load and in lock strength comparisons, preventing user policies from loosening admin-locked `files.private: block` rules to `allow`.
- **Bubblewrap private-path isolation (`files.private`):** owner checks now match app ID tokens and unwrapped binary basenames instead of substrings (avoiding false exemptions like matching `gh` inside `ghostty`), and symlinked private files and folders resolve to their real targets inside `$HOME` so dotfile symlinks are hidden too.
- **`--clearenv` ordering in Bubblewrap:** `--clearenv` and kept environment variables now run before display and session-bus overrides, preserving `WAYLAND_ONLY_ENV` (`GDK_BACKEND`, `ELECTRON_OZONE_PLATFORM_HINT`, `MOZ_ENABLE_WAYLAND`, `QT_QPA_PLATFORM`) and `DBUS_SESSION_BUS_ADDRESS`.
- **Transactional rollback for overwritten symlinks:** `Transaction.restore()` now unlinks replacement regular files before re-creating snapshotted symlinks, preventing `FileExistsError` on rollback.
- **Reconciliation and history sync:** multi-port `inbound:` items on one app include `change` in `PlanItem.key` so `still_planned()` tracks each port independently; History reverts of JSON-only Bubblewrap changes no longer overwrite `sandbox: every-launch` back to `on-demand`; and stale `ComplaintActivity` records without a continuous watch span are rejected by `assess_promotion()`.

## [0.21.2] - 2026-12-19

### Fixed
- The Fedora package check removed firewalld along with blocker-core, and firewalld's ipset can't be removed in a container. The packages are the same as 0.21.1's, which never got release files.

## [0.21.1] - 2026-12-19

### Fixed
- 0.21.0's Debian and Fedora packages didn't build: pybuild installed into a `python3-blocker` folder instead of the shared one the two packages are split from, and the blocker-core summary was too long for rpmlint. Same code otherwise.

## [0.21.0] - 2026-12-19

### Added
- **`files.private: hidden` now works in the sandbox, not only in AppArmor.** With a real home, Bubblewrap hides other apps' private data: browser profiles, mail, chats, wallets and keyrings, token files (`.netrc`, `gh`, Docker, npm, Cargo, Claude and more) and shell history. Folders become an empty tmpfs and files read as empty; an app keeps its own (Brave still sees BraveSoftware). The Permissions tab offers Allowed / Hidden / Hidden, also in kernel. `blockerctl --probe` checks it from inside the sandbox, and `--lint-bwrap` warns about a real home that shows them. `block`, the value older versions wrote, still works and means the same.
- **Two packages: blocker-core and blocker.** blocker-core holds everything that works without Qt: `blockerctl`, the sandbox launcher, the root helper, policies and presets, the background summary units and `blocker-mcp`. blocker is the desktop app on top of it. A server, or a machine you manage from elsewhere, can take blocker-core alone, and a web or fleet front end can build on it later. Arch builds both from one PKGBUILD, Debian from one source package, Fedora as a `blocker-core` subpackage; upgrading the old single package brings in both. `just install core` installs blocker-core alone.
- `blockerctl --check-install` checks every core module imports, and the app's window too when the app is installed.

### Changed
- The eBPF monitor's client moved into the app (`blocker/ui/ebpf_client.py`): it's Qt, and blocker-core has no Qt. A test now imports every core module with PySide6 unavailable.

## [0.20.3] - 2026-12-19

### Fixed
- 0.20.2 failed its lint check (a line too long); same code otherwise.

## [0.20.2] - 2026-12-19

### Fixed
- Making auditd's log smaller was described as "Keep more of auditd's log" in the review and History; the change now reads "Set how much log auditd keeps".

## [0.20.1] - 2026-12-19

### Fixed
- The Debian package build failed: a test looked for the systemd units in `packaging/`, which pybuild's copy of the tests doesn't have.

## [0.20.0] - 2026-12-19

### Added
- **Blocker's own summary of AppArmor's log.** Per profile and day, for 30 days: complaints, denials, a few samples and the rule it would suggest, in `~/.local/share/blocker/apparmor_digest.json` (about 200 KB). It reads only what's new (auditd's files by inode and offset, so rotation never makes it start over; the journal by cursor). Log suggestions and the 7-day Enforce check work from it, so they outlive auditd deleting its oldest file; before, a denial could vanish before you looked at it. Blocker also records when auditd deleted log it hadn't read yet, and the Enforce check counts only from after that.
- **Background summary (off by default).** `blockerctl --digest`, run by systemd user units shipped in the packages: `blocker-log-digest.path` when auditd rotates its log, and `blocker-log-digest.timer` hourly. It runs as you, without root. Turn it on from the AppArmor page.
- **AppArmor Log settings.** A dialog on the AppArmor page: where AppArmor reports, what Blocker's summary covers, the background summary, and how much log auditd keeps. Sizes run from auditd's default (5 × 8 MB) to 10 × 128 MB, each with how long it lasts at your log's growth rate; sizes above a tenth of the free disk space are greyed out. The banner now appears only when auditd deleted log before Blocker read it (or Blocker can't read the log at all), offers the background summary first, and has Not Now. It no longer pushes a bigger log.

### Fixed
- Suggested rules for files in your home that you don't own (such as a root-made build folder) were `owner` rules that could never match.
- More of Blocker's own profile: glibc's user lookups through systemd-userdb are allowed, pacman's GPGME start-up is refused quietly, and the apparmor.d repository check runs at most hourly, since pacman's network probe is (rightly) refused and logged.

## [0.19.0] - 2026-12-19

### Added
- **Keep more of AppArmor's log.** auditd's default 5 × 8 MB can hold less than an hour around a system update when hundreds of profiles are in Complain mode, and older log is deleted before Blocker reads it. When auditd has started deleting log that Blocker's 7-day Enforce check still needs, the AppArmor page offers one reviewed root change: 10 files of 64 MB (`max_log_file`, `num_logs` in `/etc/audit/auditd.conf`). auditd uses the new sizes from its next start; Blocker doesn't restart it. The change is undoable from History.

### Changed
- Rotated audit log files are parsed once and remembered by inode, since rotation only renames them, so a larger log doesn't slow every refresh.
- When more AppArmor messages than Blocker keeps in memory fall inside the window, the log counts as covering only what was kept, so the Enforce check never claims a span it didn't read.

## [0.18.5] - 2026-12-19

### Fixed
- **Don't use 0.18.4's audit log change: it could leave auditd stopped.** 0.18.4 restarted auditd so that rotated log files would get the new group. On some systems a restarted auditd can't set the kernel's audit-enabled flag and exits. On CachyOS with AppArmor stacked beside other security modules, the kernel refused the request (`op=set audit_enabled=1 res=0`). Blocker no longer signals or restarts auditd. Setting `log_group` fixes the current files now; auditd applies the group to files it rotates from its next start, normally the next boot, and the AppArmor page says so. If 0.18.4 left auditd failed, start it with `-s nochange` until you reboot (a runtime drop-in for `auditd.service`), or reboot.

## [0.18.4] - 2026-12-19

### Fixed
- **Letting your admin group read AppArmor's log lasted only until auditd rotated it.** Blocker set `log_group`, fixed the existing files and sent auditd `SIGHUP`, but auditd reads `log_group` only when it starts, so the files it created at the next rotation were root-only again. The change now restarts auditd: it stops the daemon and starts it through systemd, like `service auditd restart`, because the unit refuses `systemctl restart`. The review says so before you apply it.

## [0.18.3] - 2026-12-19

### Fixed
- **The Enforce soak now counts only time AppArmor was watching.** An app counted as "observed" whenever its binary ran, even with AppArmor off, and the 7 days ran from the profile file's date. On a machine where AppArmor was off for most of the week, that made a few hours of real Complain-mode use look like a quiet week. Blocker now records the days it sees the kernel applying a profile to the app's processes. The 7 days start at the first of those days (or the profile's last change, if later), and the app must have been used under the profile on at least 3 separate days. Existing records don't have these days, so every profile starts counting from now.

## [0.18.2] - 2026-12-19

Found by reading the audit log on a real desktop for the first time.

### Fixed
- **Blocker's own AppArmor profile blocked it from reading `/etc/pacman.conf`**, so `pacman -Q` failed inside the app (policy `package:` conditions, the apparmor.d check). It also denied `/etc/nsswitch.conf` and listing `/dev/`, and logged a `sys_ptrace` denial on every refresh for looking at root's processes, which Blocker can never read anyway. All allowed, or silenced in the `sys_ptrace` case.
- **"Quiet for 7 days" now means Blocker saw 7 days.** auditd rotates its log by size (5 × 8 MB, about a day of messages on a desktop with hundreds of profiles in Complain mode), so a single read can't show a week. Blocker keeps a small record of which stretches of the log it has read and each profile's last complaint (`~/.local/share/blocker/complaint_ledger.json`). It suggests Enforce only after watching the whole window without a gap, and remembers complaints auditd has since rotated away. `blockerctl --status` says how much of the window has been watched, and running it daily (or opening Blocker) keeps the record unbroken.

## [0.18.1] - 2026-12-19

### Fixed
- auditd went unnoticed on systems with audit 4, which keeps its pid file in `/run/audit/` rather than `/run/`: Blocker treated the journal as AppArmor's only log there. It now checks both places, and otherwise looks for the auditd process itself.

## [0.18.0] - 2026-12-19

### Fixed
- **Blocker called profiles ready to enforce without seeing their log.** While auditd runs, AppArmor's messages go to `/var/log/audit/audit.log` (root-only by default), not the journal, and Blocker read only the journal: no complaints looked like a quiet profile. Enforcing Ghostty on that advice broke `ghostty -e` launchers such as CachyOS's arch-update, which its profile doesn't allow. Blocker now reads auditd's log (including rotated files) as well as the journal. While it can't, the AppArmor page and `blockerctl --status` say so, and no profile counts as ready to enforce.
- The app list was too narrow on smaller windows: names shrank to two letters and the new Risk column fell off the edge. Risk and Protection now sit next to the name, Priv and Net are single glyphs (explained in their header tooltips), and the list gets more room by default.

### Added
- **Let your admin group read AppArmor's log.** One reviewed root change on the AppArmor page sets auditd's `log_group` to wheel, sudo or adm (whichever you're in), gives that group read access to `/var/log/audit`, and asks auditd to reload. It warns that the group can then read the whole audit log, and rolls back like every other change.

## [0.17.0] - 2026-12-19

Incoming connections per app, and a risk rating for every app.

### Added
- **Incoming connections in each app's Network & Firewall tab.** Every port the app listens on, where (this machine only, one address, every network), the service that port is usually assigned to (about 50 common ones: SSH, CUPS, KDE Connect, Syncthing, BitTorrent, Steam, LocalSend and more), a flag when that doesn't fit the app, and whether UFW or firewalld lets other machines in, with the rule that decides it. Local-network discovery (mDNS, SSDP, LLMNR) is told apart from real services.
- **`inbound:` in policies.** List the ports an app needs (`6881/both`, `{port: 1714-1764, proto: both, from: 192.168.1.0/24}`); the plan gains a Firewall layer that opens each listed port UFW or firewalld blocks, in the same transaction as the other system changes. **Allow in Policy** next to a listening port adds it to the app's policy. Changing an app's other permissions keeps its inbound list.
- **Risk: low, medium or high for every app, with the reasons.** Points for root or extra privileges, ports other machines can reach, a port that is usually another service's, network use, X11, sensitive portal permissions and autostart; points off for a sandbox and an enforced AppArmor profile. Shown as a column in the app list (sortable), a badge in the app header, two new filters (Medium or High Risk, Accepts Incoming Connections), `blockerctl --risk [APP_ID] [--json]`, a line in `--status`, and in `--permissions --json`. The scoring is documented in docs/policy.md.

### Fixed
- The app list's Protection column used the first AppArmor profile an app matched rather than the one confining it (the 0.16.2 fix had missed this column).

## [0.16.5] - 2026-12-19

### Fixed
- **Modes chosen for some apparmor.d profiles were reset by the next package update.** apparmor.d installs a profile as `<name>.apparmor.d` when another package already owns `/etc/apparmor.d/<name>` (Brave, Signal, Thunderbird), but aa-install reads `<name>` in `flags.d`. Blocker wrote the file name, so aa-install ignored the entry. Blocker now writes aa-install's name, and the plan renames entries an older version wrote and sets those profiles back to the mode you chose.

## [0.16.4] - 2026-12-19

### Fixed
- **Sandboxed KTorrent refused to start downloads** ("One or more storage volumes are not mounted"). KTorrent remembers the mount point each download lives on and checks it through KIO; where `/home` is its own filesystem (most installs), the sandbox only had `/home/<you>` mounted, so `/home` looked unplugged. When `/home` is a mount point on the host, the sandbox now mounts an empty `/home` holding only your folder.

## [0.16.3] - 2026-12-19

More from dogfooding: wrapping KTorrent's launcher and enforcing four apparmor.d profiles on a real desktop.

### Changed
- After a plan wraps the launcher of an app that is running, `--apply` and the plan dialog say to quit and restart it: the running copy stays outside the sandbox until then.
- `blockerctl --cat-policy` also lists the keys no policy file sets, with Blocker's built-in value, so it shows the whole policy the app gets rather than only the overrides.

## [0.16.2] - 2026-12-19

Found by running Blocker on a real CachyOS desktop with apparmor.d.

### Fixed
- **The right AppArmor profile for apps that match several.** Brave matched its own profile and the one for its sandbox helper, and Blocker picked the helper's: the app list, the Permissions tab, kernel rules and the Enforce check all looked at a profile that wasn't confining Brave. While an app runs, Blocker now goes by the profile the kernel applied to its processes, and otherwise prefers one named after the app's binary.
- The Complain → Enforce check counts a profile as seen running when the kernel applied it to a running process, not only when a binary name matches its attachment. Profiles that attach through variables (common in apparmor.d) were never counted as running.
- Tests can no longer write to your home folder: they created an empty sandbox home under `~/.local/share/blocker/homes`.

## [0.16.1] - 2026-12-19

### Fixed
- rpmlint read "firewalld" and "blockerctl" in the new package description as spelling errors, so the 0.16.0 packages were never built. 0.16.1 is the first release with the 0.16.0 changes below.

## [0.16.0] - 2026-12-19

### Changed
- **`just install` replaces `install.sh`.** It builds the package for your distribution (makepkg, dpkg-buildpackage or rpmbuild) and installs it with pacman, apt or dnf; `just uninstall` removes it. The packages now load Blocker's own AppArmor profile on install and upgrade where AppArmor runs (an Arch `.install` file, `dh_apparmor`, and RPM scriptlets), which `install.sh` used to do by hand. `run-blocker` is gone too: use `just run`.
- The rail checkbox is now **Enable MCP**, short enough not to be cut off; the tooltip still explains what it does.
- Plainer, consistent wording across the app: "change(s)" style counts are proper plurals (translatable), dialogs no longer mention Polkit or `pkexec` by name or old backup folders, the review dialog says what applying does, and the app tab is **Network & Firewall**. Remaining untranslated labels in the History, Posture and Network Radar pages are translatable now.
- README rewritten around what Blocker does today (policy files, plan and status, copies of packaged profiles, firewalld), with a table of the files it keeps. AGENTS.md describes the current layout and adds the plan as an invariant; man pages, package descriptions and the desktop entry say the same thing in the same words.
- Debian: AppArmor is suggested rather than recommended, and the firewall recommendation accepts UFW or firewalld.

### Security
- The live network monitor's Polkit action no longer caches the password (`auth_admin`), like the apply action: a cached grant would let any process of yours start a root eBPF program for five minutes.
- Wrapped launchers quote their Exec line the way the Desktop Entry spec says (double quotes, escaped `"`, `$`, backquote and backslash, `%%`), instead of shell single quotes, so app IDs with spaces or quotes reach the sandbox runner intact.

## [0.15.0] - 2026-12-19

### Added
- **Plan, apply, status.** Policy files and Blocker's own records now describe how the machine should be, and Blocker works out what differs. `blockerctl --plan` lists each change with the reason for it: a launcher to wrap or unwrap because of an app's `sandbox:` setting, a launcher a package update made stale, deny rules a policy asks the kernel to hold, Blocker's section of a `local/` file edited by hand, an AppArmor mode that differs from the one you chose (where `aa-install` manages modes), or a profile copy behind its packaged original. An empty plan means in sync. `--diff` shows the file changes, `--json` the data, and `--out FILE` saves the plan.
- `blockerctl --apply [FILE]` applies the plan: system file changes as one transaction (one password prompt, rolled back whole on failure, listed in History), then launcher changes. A saved plan carries a digest of the exact changes and file contents and is refused if anything changed after it was made.
- **Verify after applying.** The root helper now reports which mode the kernel loaded each touched profile in. After a plan is applied Blocker checks those modes against the files and plans again, and reports anything that still differs (exit status 4).
- `blockerctl --status` sums up layers, policy files, the plan, sandbox coverage, profile health and the last change in a few lines (`--json` too). It exits 2 when the plan is not empty and 3 when something needs attention, for timers and monitoring.
- In the app, the rail shows **Policy: in sync** or the number of changes with a **Review** link. The plan dialog lists every change and its reason, previews the diff, and applies the ones you leave ticked.

### Changed
- Where a policy file sets `sandbox:`, the reported origin now includes the line number.

## [0.14.1] - 2026-12-19

### Fixed
- A new test assumed AppArmor's include files are installed, so the 0.14.0 packages were never built. 0.14.1 is the first release that ships the 0.14.0 changes below.

## [0.14.0] - 2026-12-19

### Changed
- **Packaged profiles stay untouched in every mode.** On systems without apparmor.d's `aa-install`, enforcing a profile that a package ships in Complain mode used to edit the package's file. Blocker now writes its own copy (`/etc/apparmor.d/blocker.<name>`), marks the packaged file disabled without unloading it (the copy takes over the same profile name, so running apps stay confined throughout), and loads the copy. The copy records the packaged file's checksum: when a package update changes the original, the editor says so and offers **Refresh Copy**, which rebuilds it in the same mode. Choosing the packaged file's own mode goes back to it and removes the copy. In the AppArmor list the copy is marked "copy" or "stale copy" and the packaged file shows "↪ blocker.<name>"; the packaged file can't be re-enabled while the copy exists.
- **Colour scheme switches restyle everything.** Switching KDE colour scheme or accent while Blocker runs now recolours every panel, badge and banner, not just the window frame.
- The last four very complex functions (AppArmor profile parsing, privilege analysis, profile cloning and the editor's staging) are split up. Parsing, cloning and staging were checked against the old code: identical results on every profile in a real `/etc/apparmor.d` (836 files) and on 1,536 editor states.

### Fixed
- An app whose launcher starts it as root and whose binary is setuid to another user was shown as Elevated instead of Root.

### Documentation
- SECURITY.md says what Blocker's own AppArmor profile cannot stop (Bubblewrap and `pkexec` run outside it, and a compromised Blocker can change how apps launch but cannot approve root changes) and what would make it a boundary.

## [0.13.0] - 2026-12-19

### Added
- **firewalld support.** When firewalld manages the machine, the Firewall page shows its default and active zones, which interfaces use them, and the services (with their ports), ports and rich rules each zone accepts. You can open a port, allow a service or remove one; changes go through the usual review and password prompt, apply to the running firewall and the saved zone together (without a `--reload` that would drop other runtime-only changes), and roll back as one transaction, zone file included. Reading needs no root. Removing `ssh` or `cockpit` warns that remote sessions can be cut off.
- **Translatable interface.** Blocker uses gettext (domain `blocker`); every visible string is marked, `po/blocker.pot` holds the template, and Qt's own dialog buttons follow your language too. No translations ship yet: see CONTRIBUTING for how to add one (`just pot`, `just mo`). Machine-readable output (`--json`, the MCP server) stays in English.

### Changed
- **Plain words in the app list.** The Posture column is now **Protection**: None, Logging, On demand, Sandboxed, Kernel, Sandbox + kernel, or ⚠ Outside, each with a one-sentence tooltip. The app header says "Sandboxed at launch", "Sandbox on demand", "AppArmor: enforced" or "AppArmor: logging only" instead of "bwrap Menu Active" or "AA: Stub". Network Radar and the flow map use the same words, and "Unconfined" became "Unprotected".
- **Your colour scheme and accent colour.** Borders, panel tints, secondary text and the selected page now come from the desktop's palette, so Blocker follows KDE colour schemes (high-contrast ones included) and your accent colour, and restyles when you switch scheme. Status colours (green, amber, red) stay fixed because they carry meaning. Every remaining colour lives in one theme module.
- The UFW page is now the **Firewall** page.
- Saved portal permissions are read and revoked over D-Bus directly (with jeepney) instead of spawning a `busctl` process per call, so a refresh makes one connection instead of hundreds of processes. jeepney is a new dependency (`python-jeepney`, `python3-jeepney`).
- Large functions split into smaller ones with unchanged behaviour (checked byte for byte against the old code on generated inputs): the root helper's actions are now one handler each, and AppArmor override rendering, network analysis, app discovery, rule-bundle import and the app list's filtering are broken up.

### Security
- Blocker's own AppArmor profile no longer runs `busctl`; it may make only the specific D-Bus calls it needs (the portal permission store and firewalld's read-only methods).

## [0.12.0] - 2026-12-19

### Added
- **Policy files.** Each app's sandbox is now a small YAML file that says what the app may reach (network, display, audio, camera, GPU, USB, folders, session bus, isolation) rather than which flags a tool uses. Blocker renders it for Bubblewrap and, for keys you mark `enforce: [launcher, kernel]`, as AppArmor deny rules: one description, several enforcers, like PipeWire over ALSA. Everything you change in Blocker (Permissions and Bubblewrap tabs, presets, accepted AI suggestions, History reverts, imports) is saved there, and hand edits take effect at the app's next launch. See [docs/policy.md](docs/policy.md).
- **Layers, like the rest of Linux.** Built-in and `/usr/share/blocker` presets, then admin files in `/etc/blocker/policy.d`, then yours in `~/.config/blocker/policy.d`. Your file records only what differs from the layers beneath it, so later changes to defaults and presets still reach apps you have customised. Admin files can **lock** keys so user files cannot loosen them; locked rows show in the Permissions tab without a choice, and the tab says when a policy file keeps one of your choices from applying.
- **Presets and conditions instead of scripts.** Policies can `extend` presets (four built in: `offline-app`, `network-app`, `media-viewer`, `strict-ephemeral`, which are also the Quick-Harden presets; admin presets in `/etc/blocker/presets` appear there too). `when:` blocks apply settings only where a condition holds: `kernel`, `session`, `distro`, `host`, `group`, `exists` (for example an add-on folder), `package`, combined with `all`, `any` and `not`.
- **Kernel rules from policy.** When an app's policy asks AppArmor to hold limits its profile doesn't have yet, the Permissions tab offers **Review Kernel Rules**, which goes through the usual diff review and password prompt. Policies only ever add deny rules.
- `blockerctl --cat-policy APP_ID` prints an app's merged policy with the file and line behind every value, and `blockerctl --check-policy` validates every policy and preset. `blocker-mcp`'s `get_app_confinement` lists the app's policy files and admin-locked keys.
- Sync bundles and exported folders carry your policy files (`policy.d/`), so `when:` blocks and comments survive a restore; imported policies are linted like Bubblewrap profiles.

### Changed
- PyYAML is now required (`python-yaml`, `python3-yaml`, `python3-pyyaml`). Existing Bubblewrap profiles in `~/.config/blocker/bwrap/` are migrated into policies the first time each app is loaded, and are still written so older versions keep working. `BLOCKER_NO_POLICY=1` turns the policy layer off.
- Blocker's AppArmor profile may read `/etc/blocker` and run `dpkg-query` and `rpm` for `package:` conditions.

## [0.11.0] - 2026-12-19

### Added
- **The Permissions tab is editable.** Every row has the choices it supports, such as Allowed, Internet only or Blocked for the network, Hidden, Read-only or Allowed for each user folder. Where an AppArmor profile confines the app, rows that the kernel can enforce also offer a **…, also in kernel** choice. **Apply Changes** saves launcher changes to the app's sandbox (recorded in History) and stages kernel changes for the usual diff review and password prompt. Picking a launcher-only choice also removes Blocker's matching deny rule, so the list keeps meaning what it says. Changes that weaken the sandbox ask for confirmation first, and settings made some other way (such as an unfiltered session bus) are kept until you pick a choice.

### Fixed
- The Permissions list said AppArmor rules in Complain mode only log. Blocker's rules are explicit deny rules, which the kernel enforces in Complain mode too, so they now count as kernel-enforced there; only stub (unconfined) and disabled profiles enforce nothing.

## [0.10.0] - 2026-12-19

### Added
- **Permissions tab: one list per app.** What an app can reach, grouped like Flatseal (Network, Display, Audio and video, Devices, Files, Session bus, Isolation). Each limit says which layer enforces it: the launcher (Bubblewrap), the kernel (AppArmor, Enforce mode only), both, or nothing. A line above the list says when launcher limits apply (every launch from a wrapped launcher, or only through **Run in bwrap**), and Complain-mode rules are marked as logged only. Read-only for now; settings are still changed on the Bubblewrap and AppArmor tabs. Also `blockerctl --permissions APP_ID [--json]`, and in `blocker-mcp`'s `get_app_confinement`.
- **Stale sandboxed launchers.** When a package update changes an app's system launch command, Blocker flags a wrapped launcher or saved sandbox that still starts the old one, with **Refresh Sandboxed Launcher**. `blockerctl --coverage` reports them too.

### Fixed
- The left rail sizes itself to its widest control, so labels such as **AI suggestions (MCP)** no longer clip at larger fonts or display scaling.

## [0.9.1] - 2026-12-19

### Fixed
- Building the package under apparmor.d's `makepkg` profile failed `check()`: that profile denies `ptrace read` (explicit denies apply even in Complain mode), so the live sandbox-coverage test could not inspect its own child process. The test now skips there instead of failing. Blocker itself is unaffected: its own profile allows read-only process inspection.

## [0.9.0] - 2026-12-19

### Added
- **Sandbox coverage.** Wrapping an app's launcher only covers launches through that launcher. Blocker now spots a wrapped app running outside its sandbox and says how it was started: a terminal, autostart, D-Bus activation, its system launcher, another app or a login session. It shows **⚠ Outside** in the Posture column, a red banner with the instances, a **⚠ Running Outside Its Sandbox** filter, and `blockerctl --coverage [--json]` (exit 3 when anything is outside).

### Changed
- **Package-owned AppArmor profiles are no longer edited to change mode.** Complain and Enforce switch through `/etc/apparmor.d/force-complain/` links, so package updates no longer leave `.pacnew`/`.rpmnew` files or raise dpkg prompts, and upstream fixes keep arriving. Blocker's helper loads linked profiles with `-C`, like the boot-time loader. Hosts with apparmor.d's `aa-install` keep using `flags.d`.

### Security
- **Blocker's own AppArmor profile writes much less in your home.** It may write only to its own folders, toolkit caches, the launchers and autostart entries it manages, and exports you save (top-level files and Documents, Downloads, Desktop). Previously it could write anywhere except a short deny list.

### Fixed
- With AppArmor off in the kernel, the process scan dropped every process because it could not read an AppArmor label, so "Running Now" and per-app network attribution came up empty.

## [0.8.0] - 2026-12-19

### Changed
- **AppArmor is optional and only shown when it works.** Blocker checks once whether AppArmor is enabled in the running kernel and its tools are installed. If not, it reads no AppArmor data and hides the AppArmor Policies page, the per-app AppArmor tab, the "No AppArmor" badge, the AppArmor filters in Applications and History, and the rail status line. Bubblewrap and UFW work exactly as before. The same check is where SELinux support will plug in.
- `blocker-mcp` follows the same rule: without a usable AppArmor its instructions, `list_apps`, `get_app_confinement` and `list_pending_suggestions` never mention AppArmor, and `suggest_confinement` refuses AppArmor settings. AppArmor-only suggestions queued earlier are not offered for review.
- System Posture no longer marks a kernel without a MAC layer as a problem or tells you which `lsm=` to boot with; Landlock (used by Bubblewrap launches) is what it grades.

## [0.7.1] - 2026-12-18

### Fixed
- **Booted without AppArmor** (a kernel whose `lsm=` leaves it out, or one built without it): AppArmor changes are now saved instead of failing on the load step, and Blocker says plainly that they take effect the next time you boot with AppArmor enabled. The AI suggestion review warns about this before you accept. Previously the load failed, the change was rolled back, and the rollback's own load failed too.
- **Readable helper errors**: a failed privileged change is reported as one sentence (for example "Reload AppArmor profile libreoffice failed. AppArmor isn't running in this kernel, so the profile could not be loaded."), followed by whether anything changed. The raw `apparmor_parser`/`ufw` output moved behind **Show Details…**, and transactions record it as `failure` in their manifest.

## [0.7.0] - 2026-12-18

### Security
- **Bubblewrap session bus is filtered** through `xdg-dbus-proxy` (talk to portals, notifications, tray and screensaver; own only the app's own names). The raw bus, which let a sandboxed app start unsandboxed processes through `systemd --user`, is now an explicit, linted opt-in (`dbus_unfiltered`). `xdg-dbus-proxy` is a new package dependency.
- **Abstract Unix sockets are scoped with Landlock ABI 6** (Linux 6.12+) for every sandboxed launch, so Xwayland's `@/tmp/.X11-unix/X0` and host abstract sockets are unreachable even when the network is shared. AppArmor "Deny X11" now also denies the abstract address.
- **`pipewire-0-manager` is never bound** into sandboxes (it grants unrestricted PipeWire access, including cameras and screencasts). The audio toggle now says plainly that it includes recording.
- **Seccomp filter for sandboxes** (dependency-free classic BPF): blocks `TIOCSTI`/`TIOCLINUX`, nested user namespaces, keyring, `perf_event_open`, `bpf`, `userfaultfd`, kexec, module loading, the mount API and `syslog`. `--disable-userns` is added on bwrap ≥ 0.8, `--new-session` is on for non-terminal apps, and secrets (`*TOKEN*`, `SSH_AUTH_SOCK`, cloud credentials…) are scrubbed from the environment.
- **Root helper is transactional**: plans are validated and compiled with `apparmor_parser -Q -K` before anything changes, pre-images go to root-owned `/var/lib/blocker/transactions/<txid>/`, a failing action restores everything, and each transaction is logged to the journal with the caller's UID. Rollback is requested by transaction ID only, so the user-writable history database can no longer feed content to root.
- **Polkit `apply` action uses `auth_admin`** instead of `auth_admin_keep`.
- **The source-tree helper is never run as root** unless `BLOCKER_DEV_HELPER=1` is set.
- **Log-tuner rules escape AppArmor metacharacters** (`* ? [ ] { } ^ @ # , "`), so a confined app cannot turn its own denial into a wildcard allow. Hex-encoded audit names are decoded.
- **Imports are a dry run by default** (`--import-rules` shows the diff and lint findings; `--yes` applies), Bubblewrap profiles that weaken the sandbox are skipped unless `--allow-dangerous`, and JSON bundles can be signed and verified with `ssh-keygen -Y` (`--sign-key`, `--allowed-signers`).
- Blocker's own AppArmor profile now denies writes to shell and login start-up files and documents that it is defence in depth, not a boundary.

### Fixed
- DNS inside sandboxes on systemd-resolved / NetworkManager hosts (`/etc/resolv.conf` symlinks into `/run` are bound read-only).
- "Run in bwrap" no longer hangs chatty apps on an undrained stderr pipe or kills them when Blocker closes: apps start in their own `app-blocker-<id>-<rand>.scope` with output in `~/.local/state/blocker/logs/`.
- A batch that failed midway was left half-applied and missing from history; it is now rolled back by the helper.
- Blocker's own `audit deny` hits no longer mark the user's change as Problematic; they are recorded as "blocked as intended" evidence.
- SQLite connections are closed after each use; the database, WAL and SHM files are created `0600`; schema migrations use `PRAGMA user_version`; history is pruned to the newest 2,000 changes; change listing no longer runs two queries per row.
- Saving from the Bubblewrap tab kept only the fields with widgets, silently dropping custom arguments and other settings.
- The GUI thread no longer walks `/proc` every second while the eBPF monitor runs, runs `pacman -Si` at start-up, or blocks on `apparmor_parser` and `busctl`.
- Tests skip (rather than fail) on hosts without AppArmor 4; generated templates use the host's newest policy ABI.
- `build_bwrap_argv` split into focused helpers (complexity F → A), verified byte-identical across 16,384 profile combinations.
- Man pages for `blockerctl` and `blocker-mcp`.
- Sandbox launches with no reachable session bus (CI containers, chroots, SSH or TTY logins) now run without D-Bus and say so, instead of failing while creating the proxy socket under `$XDG_RUNTIME_DIR`. A proxy that fails to start also fails closed.
- AI suggestions edit the AppArmor profile that actually confines an app (enforce, then complain) rather than the first match, which for Discord, Brave, Signal or Thunderbird is often a disabled vendor profile.
- Long app names and the **✦ AI suggestion** marker no longer get cut off in the Applications list, and the left-rail toggle is now labelled **AI suggestions (MCP)** so it fits.

### Added
- **Optional AI confinement suggestions over MCP** (`blocker-mcp`, optional `blocker[mcp]` extra). Off by default: until **AI suggestions (MCP)** is switched on in the GUI, every MCP tool refuses. Suggestions use a restricted vocabulary (no raw rules, custom args or weaker hardening), appear as **✦ AI suggestion** in the Applications list, and are accepted individually after reviewing the exact diff, never in bulk.
- **Sandbox escape probe**: **✓ Verify Sandbox** and `blockerctl --probe APP_ID` run a probe inside the sandbox and check each promised restriction.
- Editable list of session D-Bus names a sandboxed app may talk to.
- `blockerctl`: a Qt-free CLI (argparse) for headless use; `--lint-bwrap APP_ID` reports settings that weaken a sandbox.
- Optional per-app private network namespace through `pasta` (passt).
- Localized XDG folders (`~/.config/user-dirs.dirs`) for Bubblewrap; AppArmor rules use the stock `@{XDG_*_DIR}` tunables.
- eBPF monitor records `comm` and cgroup ID (with automatic fallback on older kernels), so short-lived processes and wrapper-launched apps are attributed to their systemd app scope.
- Firewall backend detection: the UFW page warns when firewalld or nftables manages the host.
- Packaged stubs upgraded to a Blocker profile are no longer overwritten: Blocker installs `blocker.<name>` and disables the stub. Editing other vendor-owned profiles shows a warning. Debian/Ubuntu package ownership is detected via `dpkg-query`.
- Desktop entries are discovered through `$XDG_DATA_DIRS`; the minimal `/etc` sandbox mode includes name-service and CA files; accessible names for navigation, check items and badges.

## [0.6.0] - 2026-12-03

### Added
- **Similar-App Confinement Recommender & Profile Cloner**:
  - Automatically scores and suggests healthy confined AppArmor profiles from similar apps (e.g. suggesting `konsole` for `ghostty`/`alacritty`, `signal-desktop.apparmor.d` for `discord`, `mpv` for `obs`) using `.desktop` `Categories=`, MIME/URI handlers, Electron runtime detection, and built-in profile archetypes while filtering out `flags=(unconfined)` stubs.
  - Adapts `@{name}`, `@{exec_path}`, `@{att}`, `@{lib_dirs}`, `@{config_dirs}`, `@{cache_dirs}`, attachment globs, target `~/.config`/`~/.cache`/`~/.local/share` rules, and `<local/...>` in safe **Complain** mode while preserving upstream copyright/`GPL-2.0-only` headers verbatim, with a live editable preview and `apparmor_parser -S -K` validation before staging.
  - Added **`⇄ Clone / Adapt from Similar App…`** on matched profiles (so existing stubs or generic templates can be upgraded too) and **`★ Copy from <App>`** entries in Bubblewrap's Quick-Harden Preset dropdown.

### Changed
- Refreshed documentation screenshots with strictly IANA RFC 5737 / RFC 7042 sanitized addresses and refined two-row application header badge sizing.

## [0.5.0] - 2026-12-01

### Added
- **Optional Visual Flow Map (`✦ Visual Flow Map`) in Network Radar**: Interactive native Qt `QPainter` topology canvas visualizing active desktop app connections in a zero-crossing **centered Host split-wing** layout (`LAN Peers & Listening Ports` ← `HOST · Apps` → `External WAN & DNS`), featuring:
  - Offline `/proc/net/arp` LAN interface & MAC enrichment, LAN service detection (`:8009` Google Cast, `:5353` mDNS, `:53317` LocalSend, `:1716` KDE Connect, `:8096` Jellyfin), known DNS resolvers, and automatic `+N More Endpoints` pooling.
  - Bandwidth-scaled glowing packet dots, arrival pulse rings, amber highlights on unconfined WAN flows, barycenter wire sorting, pan/zoom, `Pause FX`, click-to-focus, and zero background CPU cost when hidden.

## [0.4.3] - 2026-12-01

### Fixed
- **Symlink-Resolved `/proc/<pid>/net` AppArmor Access**: Because `/proc/net` is a symlink to `self/net` (`/proc/<pid>/net`), AppArmor mediated `/proc/net/{tcp,tcp6,udp,udp6,unix}` against `@{PROC}/[0-9]*/net/*`. Added `@{PROC}/[0-9]*/net/{tcp,tcp6,udp,udp6,unix,raw,snmp,sockstat} r,` (plus `@{PROC}/[0-9]*/mounts r,`, `/etc/iproute2/`, and `/sys/devices/**/dm/uuid r,`) to `/etc/apparmor.d/blocker` so live remote endpoints render under Enforce mode.

## [0.4.2] - 2026-12-01

### Fixed
- **Blocker Self-Confinement AppArmor Profile (`/etc/apparmor.d/blocker`)**: Added `ptrace (read),` (strictly read-only `PTRACE_MODE_READ` for `/proc/<pid>/{exe,fd}`), `@{PROC}/[0-9]*/attr/{,apparmor/}current r,`, and replaced `audit deny network raw,` with `audit deny network packet,` + `network netlink raw,` so live `/proc/net` endpoints, running PIDs, and `ss -x` Wayland/XWayland detection work while Blocker itself is confined in Enforce mode.

## [0.4.1] - 2026-12-01

### Fixed
- **Wrapper-Script Process & Socket Resolution**: Resolved shell launcher scripts (e.g. `/usr/bin/brave` → `/opt/brave-bin/brave`, `/usr/bin/discord`, `/usr/bin/steam`, `/usr/bin/signal-desktop`, `/usr/bin/antigravity`) and non-generic basenames so live `/proc/net` endpoints, running PIDs, eBPF traffic, and Wayland/XWayland detection match accurately.

## [0.4.0] - 2026-12-01

### Added
- **Actionable Network Radar — Live Connections & Endpoints**: Decodes IPv4/IPv6 `/proc/net/{tcp,tcp6,udp,udp6}` sockets into structured live endpoints (`Proto`, `State`, `Local`, `Remote Endpoint`, well-known `Service` hint, and `PID`) in a resizable bottom detail drawer in **Network Radar**.
- **Bubblewrap Quick-Harden Presets**: Added 4 one-click starting profiles (**Offline Local App**, **Browser / Electron**, **GPU / Media Viewer**, **Strict Ephemeral (tmpfs)**) in the Bubblewrap tab, plus automatic Wayland-native environment flags (`QT_QPA_PLATFORM=wayland`, `GDK_BACKEND=wayland`, `ELECTRON_OZONE_PLATFORM_HINT=wayland`, `MOZ_ENABLE_WAYLAND=1`) whenever `wayland=True` and `x11=False`.
- **Wayland vs. XWayland Exposure Detection**: Unprivileged `ss -x -H` + `/proc/<pid>/fd` peer-inode detector classifying running apps as **Wayland Native** or **⚠ XWayland (X11)**, with a **Running under XWayland** filter and a one-click **Force Wayland & Deny X11 (bwrap)** action.

### Changed
- Split GitHub Actions `release` workflow into `.github/workflows/release.yml` (triggered only on `v*` tags) so branch pushes in `ci.yml` never display a `Skipped` release job.

## [0.3.0] - 2026-12-01

### Added
- **Interactive AppArmor Denial & Complaint Log Tuner**: Parses `journalctl` `apparmor="DENIED"` / `"ALLOWED"` events into deduplicated AppArmor rules (normalized with `@{HOME}`, `@{run}/user/@{uid}`, `@{PROC}/@{pid}`, capabilities, and network sockets) with sensitive-path warnings (`~/.ssh`, `~/.gnupg`, keyrings, KWallet) and one-click **+ Allow Selected Rule in `local/`** directly inside the AppArmor editor, plus a **Has Recent Denials / Complaints** filter.
- **Login Autostart & `systemd --user` Background Helper Inspector**: Scans `~/.config/autostart/`, `/etc/xdg/autostart/`, and enabled `systemd --user` units, flags background helpers that bypass Bubblewrap `.desktop` launcher overrides, lets you toggle user login autostart directly, and adds a **Has Autostart / Background Helper** filter in Applications.
- **XDG Desktop Portal Permission Store**: Inspects and revokes persisted Wayland/freedesktop portal permissions (`ScreenCast`, `Camera`, `Microphone`, `Remote Desktop`, `Background`, `Global Shortcuts`, etc.) over session D-Bus in **Privilege, Groups & Portals**.
- **Headless CLI Ruleset Export & Import**: Added `blocker --export-rules <file-or-dir>` and `blocker --import-rules <file-or-dir>` for backing up or syncing Bubblewrap profiles, `/etc/apparmor/flags.d/99-blocker.conf`, `/etc/apparmor.d/local/*`, custom AppArmor profiles, and UFW rules via Git or cloud folders.
- **Kernel Security & Rejected Module Audit**: Added a `journalctl -k -b` audit check to **System Security Posture** surfacing Kernel Lockdown denials and unsigned/DKMS module rejections (e.g. `evdi`) with per-kernel `module_blacklist=<mod>` guidance, while gracefully handling `dmesg_restrict=1`.

### Fixed
- **Complain → Enforce 7-Day Soak & Observed-Run Guard**: `enforce_advisor.py` now requires a Complain-mode profile to have soaked for at least 7 days (file `mtime`) AND to have been observed running within the last 7 days (`~/.local/share/blocker/profile_seen.json`) with 0 `ALLOWED` complaints before recommending promotion to Enforce.
- **Orphaned & KDE-Hidden `.desktop` Entries**: Skips stale `.desktop` launchers whose `TryExec=`/`Exec=` binary no longer exists on disk and honors KDE Menu Editor (`~/.config/menus/applications-kmenuedit.menu`) `.hidden` exclusions.
- **Security Hardening Pass**: Closed `ufw --force reset` allowlist bypass in `privileged_apply.py`, protected `/etc/apparmor.d/{abstractions,tunables,abi,cache,.blocker-backups}` from overwrites, added symlink-safe `O_CREAT|O_EXCL|O_NOFOLLOW` atomic writes, `bwrap` `app_id` traversal validation + `0700` dirs, `CustomAppArmorPath` sanitization, shell heredoc delimiter rotation, and KWallet/keyring/PKI `audit deny` rules in Blocker's own AppArmor profile.
- **AppArmor LSM Detection & Clean Shutdown**: Fixed `AppArmor: Off` false negative under Blocker's own Enforce profile by reading `/sys/module/apparmor/parameters/enabled` and `/sys/kernel/security/lsm` first, and cancelled startup `QTimer` on close to prevent late `_StateRefreshWorker` thread races.

## [0.2.0] - 2026-11-30

### Added
- **System Security Posture View**: Unprivileged read-only dashboard inspecting UEFI Secure Boot (`efivarfs` SecureBoot + SetupMode), TPM 2.0 (`/sys/class/tpm/tpm0` + `/dev/tpmrm0`), Kernel Lockdown LSM (`none` / `integrity` / `confidentiality`), IOMMU/DMA protection, LUKS `dm-crypt` volumes, active LSM stack, Yama `ptrace_scope`, unprivileged eBPF/userns, ASLR, `kptr_restrict`/`dmesg_restrict`, and CPU speculative mitigations, with `[EAC/Platform]` tags, Arch/CachyOS guidance, left-rail summary, and one-click Markdown report copy.
- Updated Blocker's own AppArmor Enforce profile (`/etc/apparmor.d/blocker`) with read-only permissions for platform/kernel posture telemetry paths.

### Changed
- Replaced custom bold-on-checked filter buttons with native Qt/Breeze `QTabBar` tabs across **System Posture**, **Network Radar**, and **History & Rollback**, and refined AppArmor Enforcement State buttons to prevent text clipping.

## [0.1.2] - 2026-11-30

### Added
- Contextual **Impact & Risk Notice** banner in `ReviewChangesDialog` for high-impact changes (noisy AppArmor `Complain → Enforce`, `unconfined` stub → `Enforce`, enforcing core system/desktop components, UFW `default deny/reject outgoing`, disabling UFW, deleting SSH rules, or stopping security services).
- Live Bubblewrap implication hints explaining Persistent Sandbox Home, Ephemeral `tmpfs` Home, Real Home (RO), `--unshare-user` capability drops, and `.desktop` launcher override scope.

## [0.1.1] - 2026-11-30

### Added
- GitHub Issue Forms (`bug_report.yml`, `feature_request.yml`, `config.yml`) and Pull Request verification template.

### Changed
- Updated dev dependency floors in `pyproject.toml` to latest stable releases (`ruff>=0.17.6`, `bandit>=1.9.4`, `pytest>=9.2.0`).

## [0.1.0] - 2026-11-30

### Added
- **Applications Workbench**: Native PySide6/Qt6 interface uniting Bubblewrap sandboxing, AppArmor policy editing, privilege/group inspection, and UFW port presets, with clickable semantic column sorting (`Application`, `Priv`, `Net`, `Posture`).
- **Network Radar & Ephemeral eBPF Monitor**: Flags network-capable and live-socket applications across `/proc/net`, historical socket ledger, ELF `DT_NEEDED` libraries, desktop metadata, AppArmor/UFW rules, and an optional zero-dependency `SYS_bpf` live monitor that detaches on close.
- **Root vs. User-Level & Group Permissions Inspector**: Detects `pkexec`/`sudo`/setuid-root apps, Linux `security.capability` file capabilities, Polkit root helpers, and inherited host supplementary groups, with one-click Bubblewrap `--unshare-user` hardening.
- **AppArmor 4.x Policy Editor**:
  - Provenance tracking (`apparmor` core, `apparmor.d` community suite, Blocker template, local/custom).
  - Verbatim upstream copyright & `GPL-2.0-only` license header preservation.
  - Persistent mode overrides via `/etc/apparmor/flags.d/99-blocker.conf` so `aa-install` pacman hooks preserve Enforce/Complain choices across updates and reboots.
  - Quiet Complain → Enforce ("Block + Audit Log") promotion advisor with `audit deny` enabled by default.
  - Unprivileged `apparmor_parser -S -K` pre-validation and unified diff review.
- **Blocker Self-Confinement**: Ships `/etc/apparmor.d/blocker` Enforce profile blocking IP/raw networking and protecting user credentials.
- **UFW Host Firewall Workbench**: Unprivileged rule & preset inspection and queued rule management.
- **SQLite WAL History & Rollback**: Persistent change ledger (`~/.local/share/blocker/history.db`), automatic incident correlation (crashes, AppArmor denials, syntax errors), and GUI + CLI rollback (`--history`, `--revert-last`, `--revert-problematic`, `--revert <ID>`).
- **Packaging & CI**: Arch `PKGBUILD`, Debian `.deb`, Fedora `.rpm`, man pages, `install.sh`, `justfile`, and GitHub Actions CI.
