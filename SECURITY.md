# Security Policy

## Security Model

Blocker is designed around least privilege and auditability:

- **Unprivileged by default**: Reading `/etc/apparmor.d/`, `/etc/ufw/`, `/proc/net`, ELF headers, file capabilities, and running Bubblewrap containers requires no root privileges.
- **Self-confined**: Blocker ships its own AppArmor 4.x Enforce profile (`/etc/apparmor.d/blocker`) that blocks and audits all IP/raw networking (`audit deny network inet/inet6/raw`) and denies access to `~/.ssh`, `~/.gnupg`, `~/.aws`, and `~/.kube`.
- **Minimal Polkit surface**: Privileged writes go through `/usr/lib/blocker/blocker-apply` via `pkexec` with strict allowlists (only `/etc/apparmor.d/*`, `/etc/apparmor/flags.d/99-blocker.conf`, `apparmor_parser`, `ufw`, `systemctl` for `apparmor`/`ufw`, and `pacman -S` for `apparmor.d`/`apparmor.d-git`).
- **Ephemeral eBPF monitor**: Opt-in only, runs solely while Blocker is open, and detaches kernel tracepoints on stop or exit.
- **Reversible history**: Pre-change snapshots and inverse actions are stored locally in `~/.local/share/blocker/history.db` (`0600`) alongside `/etc/apparmor.d/.blocker-backups/`.

## Reporting a Vulnerability

If you discover a security vulnerability (especially in `blocker/helper/privileged_apply.py`, `blocker/helper/ebpf_monitor.py`, the Polkit policy, or Bubblewrap command generation):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories or email `mail@shanefagan.com` with:
   - Affected component and version (`blocker --version`)
   - Steps to reproduce or proof of concept
   - Suggested mitigation, if any

You can expect an initial response within 72 hours.
