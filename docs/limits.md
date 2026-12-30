# What Blocker can't do

A limit you believe in and that doesn't hold is worse than none. This page collects what Blocker's
limits don't cover, in one place.

## Sandboxes

- **A sandbox holds the starts that go through it**: the menu, login, links and files opened from other
  apps. A program started from a terminal, by a script or by another app starts without it. Blocker says
  when that happened (**⚠ Outside**). AppArmor and SELinux limits hold however an app is started.
- **A saved sandbox isn't a used one.** Until **Always start it in this sandbox** is on, it only counts for
  **Run Sandboxed**. Blocker then shows the app as **On demand**, not as protected.
- **An app that may write your files can change what you run later.** Your start-up files and the
  settings that hold commands are kept from it ([start-up files](policy.md#start-up-files)), but not a script in
  `~/Projects`, a Makefile, or a document with a macro. Give an app its own home (**Strict**) if that matters.
- **Start-up files that don't exist yet are open where AppArmor can't help.** With your real home folder
  writable, an app can then create a `~/.bash_profile` you don't have, or replace one that is a symbolic
  link. That is the case on Fedora and other systems without AppArmor, and on Ubuntu 25.04 and later,
  which lets no program choose its AppArmor profile. `blockerctl probe` shows it as a warning.
- **X11 has no walls.** An app allowed to use X11 can read what other X11 apps show, and what you type in them.
- **Sound includes the microphone.** PulseAudio's socket doesn't separate playing from recording.
- **Programs that become root can't be sandboxed.** That is what `pkexec` and setuid programs do. AppArmor
  can hold them.
- **An app can't have sandboxes inside its sandbox.** Parts that an app would put in one of their own, such
  as GNOME's image loaders, run with the app's limits instead. Browsers and apps built on them need theirs,
  so Blocker recommends no sandbox for them.
- **Opening a file outside its folders needs the desktop's portal**, the service behind the file dialog. New
  versions of it only run in a session that starts systemd's `graphical-session.target`. GNOME and
  KDE do. If no file dialog comes up in a sandboxed app on another desktop, look there first.
- **Flatpaks are left alone.** They have a sandbox of their own; Flatseal or your desktop's settings
  change it.
- **The kernel is shared.** A sandbox makes a hole in it harder to reach, not impossible.

## AppArmor and SELinux

- **In Complain mode a profile only logs.** Blocker's own deny rules still hold.
- **A profile goes by where the program is, in a container too.** With an enforced profile for `curl`, `curl` in a
  Podman or Docker container is held by it as well, and fails there with "Permission denied".
- **Blocker suggests Enforce after 7 quiet days** of use. What the app does once a year isn't in that log.
- **SELinux holds four limits**: network, cameras, USB devices, and SSH and GPG keys. Everything else is up
  to the sandbox. The app could still ask another program to act for it, unless its sandbox prevents that.
- **Limits held by the kernel need the program to have a profile or domain of its own**: not a shell,
  Python or another program that runs other programs.

## Screen capture

- **It is only held back from sandboxes.** Sway, other wlroots desktops and KDE from Plasma 6.8 let every
  app outside one capture the screen and fake input without asking. System Security says whether yours does.

## Network

- **A cut-off app keeps the connections it had** until you close it.
- **Only the internet** (`network: internet-only`) needs `pasta`. Without it the app gets no network, not
  all of it.
- **Whether an app uses the network is a guess for one that was never seen online**: from the libraries it
  is built with, its menu category and the links it opens.
- **firewalld can't limit a port to one network** through Blocker. The plan says so, for you to add a rich rule.

## Administrators

- **Locks bind what goes through Blocker**, not a program someone starts directly. AppArmor in Enforce
  mode covers every start.

## Blocker itself

- **It runs as you.** Another program of yours can edit the same policy files Blocker does. Sandboxed
  apps can't.
- **Its own AppArmor profile is defence in depth**, not a boundary: Blocker talks to the session bus and
  starts sandboxes, which run outside it. `blockerctl` and `blocker-mcp` have no profile.
- **Changes to the system still need your password.** The root side checks each plan by itself, so a
  Blocker that was taken over could ask for one, but not approve it.
