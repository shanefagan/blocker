# The system service

Blocker's changes to AppArmor, the firewall and the audit log settings run as root. They go through
a small D-Bus system service, `com.performativenonsense.Blocker1`. systemd starts it when the app or
`blockerctl` has something to apply, and it exits a minute after the last change. There is nothing
to enable.

Every plan is checked again on the root side, applied as one transaction, and rolled back as a whole
if any part fails. Where the service can't run (no systemd, a container), Blocker uses `pkexec` and
its helper as before, with the same checks. Set `BLOCKER_NO_SERVICE=1` to do that on purpose.
Installing the `apparmor.d` package and the live network monitor always go through `pkexec`.

## Who may change what

Polkit decides, with one action for each kind of change. All of them ask for an administrator's
password. They start with `com.performativenonsense.blocker.`:

| Action          | Changes                                                                          |
|-----------------|----------------------------------------------------------------------------------|
| `tighten`       | Only makes the machine stricter: see below                                       |
| `profile-modes` | Turn an AppArmor profile off, or let it only log                                 |
| `profile-rules` | What a profile allows (its file in `/etc/apparmor.d/local/`)                     |
| `profiles`      | Whole profile files                                                              |
| `firewall`      | UFW and firewalld rules                                                          |
| `audit-log`     | Who can read the audit log, and how much of it is kept                           |
| `services`      | Start and stop the firewall and AppArmor                                         |
| `rollback`      | Undo an earlier change                                                           |
| `monitor`       | Turn the always-on network monitor on or off, or run it while Blocker is open    |
| `apply`         | One question for a plan with several of these; also the `pkexec` helper          |

`tighten` covers adding `deny` rules to a local file, a profile moving towards Enforce, turning a
profile back on, `ufw deny`, `ufw reject` and `ufw enable`, and closing a port in firewalld. The
service compares the change with what is on disk, twice: before it asks and before it applies.
Anything it doesn't recognise as stricter needs the action for its kind.

After a password for `tighten`, more changes of that kind don't ask again for a few minutes. That
belongs to the running app, not to your user: another program asking the service gets its own prompt.

## Fewer passwords

A Polkit rule can allow some changes without a password. This one lets members of `wheel` tighten
things freely while they are at the machine, and still asks for everything that loosens. Save it as
`/etc/polkit-1/rules.d/49-blocker.rules`:

```js
polkit.addRule(function (action, subject) {
    if (action.id == "com.performativenonsense.blocker.tighten" &&
        subject.local && subject.active && subject.isInGroup("wheel")) {
        return polkit.Result.YES;
    }
});
```

Any program you run can then tighten things too, which could stop an app from working but not open
anything up. Think twice before allowing the others this way: a program that can loosen your
AppArmor rules without asking can undo what they protect.

Return `polkit.Result.NO` to forbid a kind of change to some users.

## The network monitor

`blocker-netmon.service` is a second, separate service. It is off until you turn it on in the app or
with `blockerctl monitor on`, and then runs from boot. It counts the bytes and packets each program
sends and receives with two small eBPF programs, and never sees the contents or the addresses.

- Daily totals are kept for 90 days in `/var/lib/blocker-netmon/`, which only root can read.
- Programs ask through `/run/blocker-netmon/socket`. The kernel says who is asking, and each user
  gets their own programs' traffic and the system services', never another user's.
- Loopback traffic over IPv4 isn't counted.
- The service has three capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`), no network, and a
  read-only system.

`blockerctl traffic --days 7` prints the totals, and `--json` gives them per day. Blocker also uses
them to say when an app last used the network, on the Unused Apps page among others.

### Files a sandboxed app can't find

The same service can tell the launcher of a sandbox which files its app looked for in vain, so
Blocker can offer to let it have them. This is a setting of yours, **Tell me when an app can't open my
files**, and off until you turn it on (`blockerctl settings missing-files on`).

- The launcher names a process in the sandbox it started, on `/run/blocker-netmon/files`. The service
  makes sure it is that user's own process and in a mount namespace apart from the system's.
- Two more eBPF programs then run where the kernel opens and looks up files, after it is done. They
  note a path only when that failed because the file isn't there, isn't allowed or is read-only,
  only for that sandbox, and never for the system's own folders. Nothing is hooked while nobody asks: 30 seconds after the last
  such sandbox closed, the programs are gone.
- Only that launcher hears about it. It drops every path that doesn't exist outside the sandbox either,
  and never offers keys, browser profiles or anything else on the private list.
- What is left is kept in `$XDG_RUNTIME_DIR/blocker/missing/`, in memory, until you log out.

It needs a kernel with BTF and function tracing, which Arch, Debian, Fedora and Ubuntu have. Turning it
on tries it on a sandbox first and says so if it can't work.

## Using it from other programs

```bash
busctl introspect com.performativenonsense.Blocker1 /com/performativenonsense/Blocker1
busctl call com.performativenonsense.Blocker1 /com/performativenonsense/Blocker1 \
    com.performativenonsense.Blocker1 ListTransactions u 5
```

| Method                             |                                                               |
|------------------------------------|---------------------------------------------------------------|
| `Apply(plan: s) -> s`              | Apply a plan (JSON: `{"actions": [...]}`) as one transaction  |
| `Rollback(txid: s, force: b) -> s` | Undo a transaction; `force` also when its files changed since |
| `ListTransactions(limit: u) -> s`  | The latest transactions, newest first (0 for all kept)        |

Results are JSON with `ok`, `txid` and, on failure, `error` and `rolled_back`. The `Changed(txid,
ok, uid)` signal says when a transaction ended. Callers that can wait for a password must set the
message's "allow interactive authorization" flag, as `busctl` does; otherwise a change that needs
one fails with `InteractiveAuthorizationRequired`.

Changes are in the journal: `journalctl -t blocker-apply`, and `journalctl -u blockerd` for the
service itself.
