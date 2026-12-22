# SELinux

Where SELinux runs, desktop apps normally share one domain, `unconfined_t`, which may do nearly
anything you may. Blocker can give an app a domain of its own that may do the same, minus the limits
you choose. It holds however the app is started: from its menu entry, a terminal, another app, in its
sandbox or outside it. Bubblewrap stays the main layer; this backs up a few of its limits in the
kernel.

| Limit | Policy key | What the app can no longer do |
|---|---|---|
| `network` | `network: block` | open any internet socket |
| `camera` | `camera: block` | open a camera device |
| `usb` | `usb: block` | open a USB device directly |
| `keys` | `files.keys: hidden` | read `~/.ssh` and `~/.gnupg` |

Everything else (Wayland, sound, folders, private files) stays with the sandbox: SELinux can't tell
those apart, because the sockets and files involved have labels many things share.

## Use it

In an app's **Permissions** tab, choose **Blocked, also in kernel**. You review the policy module and
enter your password. Or:

```fish
blockerctl selinux                                   # what SELinux holds, for which apps
blockerctl selinux org.mozilla.firefox log camera keys    # only log what would be blocked
blockerctl selinux org.mozilla.firefox enforce       # hold the same limits
blockerctl selinux org.mozilla.firefox off
```

Or in a policy file, applied with `blockerctl apply`:

```yaml
blocker: 1
app: org.mozilla.firefox
permissions: {camera: block, files: {keys: hidden}}
enforce: [launcher, kernel]
```

Restart the app afterwards: a running program keeps the domain it started in.

In log-only mode, `journalctl -b -g 'avc:.*blocker_'` shows what would be blocked. The distribution's
policy keeps quiet about SSH keys, so `keys` logs nothing.

## What it does to your system

For each app, one policy module named `blocker_<program>_<hash>` and one label on its program file.
Blocker's record is `/var/lib/blocker/selinux/`; the module is written from that by the root helper.
Turning the limits off removes the module and puts the label back, and so does undoing the change in
History. Loading a module recompiles the policy, which takes some seconds. Package updates keep the
label, because the policy now says what it should be.

## When it isn't offered

- SELinux isn't running, or your login isn't `unconfined_t` (a confined SELinux user has stricter
  rules already).
- The program isn't in `/usr` or `/opt`, or others than root can change it, such as an AppImage in
  your home folder.
- The program runs other programs, such as a terminal's shell or Python: a limit would hit everything
  started through it.
- SELinux's tools are older than 3.6 (RHEL 9.3 and before): Blocker says so when you apply.

With AppArmor running too, Blocker uses AppArmor, which can hold more.
