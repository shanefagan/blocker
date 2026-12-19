"""Every test gets private policy layers, so nothing reads or writes the real /etc or ~/.config."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_policy_layers(tmp_path, monkeypatch):
    from blocker import policy, policy_render

    root = tmp_path / "policy-layers"
    monkeypatch.setattr(
        policy,
        "layer_dirs",
        lambda: [("vendor", [policy.DATA_DIR]), ("admin", [root / "etc"]), ("user", [root / "user"])],
    )
    monkeypatch.setattr(policy, "user_policy_dir", lambda: root / "user" / "policy.d")
    policy_render._cache.update(sig=None, store=None)
    policy.host_facts.cache_clear()
    yield root
    policy_render._cache.update(sig=None, store=None)
