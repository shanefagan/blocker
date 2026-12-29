# Security policy

## Reporting a vulnerability

Please don't open a public issue. Report it through
[GitHub's security advisories](https://github.com/shanefagan/blocker/security/advisories/new) or by email to
`shane@performativenonsense.com`, with:

- the version (`blocker --version`) and your distribution
- how to reproduce it
- a fix, if you have one in mind

You can expect a first answer within 72 hours. The parts that matter most are everything in
`blocker/helper/` (it runs as root), the Polkit policy, how the sandbox is put together
(`bwrap.py`, `sandbox_launch.py`, `startup_guard.py`, `seccomp_filter.py`, `landlock.py`) and
`blocker/mcp_server.py`.

The latest release gets fixes. [docs/limits.md](docs/limits.md) lists what Blocker doesn't stop; a report that
only repeats one of those isn't a vulnerability, but a way to close one is very welcome.

## How it is built

- **Most of it needs no root.** Blocker reads the system's state and starts sandboxes as you.
- **Sandboxes have several layers**: Bubblewrap's namespaces, a filtered session bus, a seccomp filter,
  Landlock scoping of abstract sockets and signals (Linux 6.12 and later), a Wayland security context, an
  AppArmor profile for your start-up files, and an environment without tokens. When a part that enforces a
  limit is missing, the app gets less access, not more.
- **The root side is small and decides for itself.** Changes to the system go through a D-Bus service
  ([docs/service.md](docs/service.md)), or `pkexec` where that can't run. Either way it accepts a short list of
  typed actions, checks and compiles the whole plan before it touches anything, applies it as one
  transaction and rolls it back if a part fails. Polkit asks for an administrator's password, with a
  separate permission for each kind of change. The service works out the kind from the change itself, never
  from what the caller says.
- **Undo never trusts your history.** Root restores its own copies from `/var/lib/blocker/transactions/`. The
  history file in your home folder is only an index to them.
- **SELinux limits are typed too.** A caller names a program, limits from a fixed list and a mode; root writes
  the policy. It refuses links, setuid programs, programs that others than root can change, and those that
  run other programs.
- **The network monitor is off by default** and counts bytes and packets per program. It never sees
  contents or addresses, and shows each user only their own programs and the system's.
- **AI suggestions are off by default** and can only be turned on in the app. An assistant can read what
  confines your apps and queue suggestions from a fixed vocabulary. It can't apply one, ask for weaker
  hardening or write raw rules. You accept each by itself, after seeing its diff. What it reads (app names, their
  limits, recent denials with your home folder's name removed) goes to the AI provider you chose.

## Blocker's own AppArmor profile

The desktop app runs in a profile that keeps it from the internet, your credentials and your start-up files.
It limits what a bug in Blocker can reach. It isn't a boundary, by design:

- `bwrap`, `pasta` and `pkexec` run outside it. A sandboxed app must not inherit rules written for Blocker, and
  the root helper has checks of its own.
- Blocker writes your policy files and menu entries, and the next start of an app follows them. Any program
  of yours that isn't sandboxed can edit those files too.
- `blockerctl` and `blocker-mcp` have no profile.

## Checking a download

Packages are built by GitHub Actions from the tagged commit, with every action pinned to a commit.
`gh attestation verify FILE -R shanefagan/blocker` checks that a file came from there. Tags and commits are
signed.

From 0.44.0 on, there is also `SHA256SUMS.asc`: the checksums of all files, signed by the maintainer on their own
computer, after checking that each was built from the signed tag. Put it next to the package:

```bash
curl https://github.com/shanefagan.gpg | gpg --import
gpg --verify SHA256SUMS.asc
sha256sum -c --ignore-missing SHA256SUMS.asc
```

The first has to say "Good signature", and the key `351BB1F42821DB17E8150A8F4E29164D00A85202`. It also says that
nothing vouches for the key, as with every key you haven't signed yourself. The second has to say OK for the package.
