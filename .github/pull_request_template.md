## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification Checklist

- [ ] `just fmt && just check` passes (`ruff`, `bandit`, `pytest`, `blocker --check-install`)
- [ ] No blocking subprocess calls (`pkexec`, `pacman`, `journalctl`, full scans) on the Qt GUI thread
- [ ] If modifying AppArmor profiles: upstream copyright & `GPL-2.0-only` headers are preserved
- [ ] If modifying `blocker/helper/privileged_apply.py`: strict path/command allowlists and unit tests updated
- [ ] If bumping version: used `just bump <version> "<summary>"`
