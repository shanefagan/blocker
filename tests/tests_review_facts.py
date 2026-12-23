"""An app and the facts the Review page works from, for tests outside test_review.py."""

from __future__ import annotations

import time

from blocker import review
from blocker.backends.risk import assess
from blocker.backends.unused_apps import UnusedReport
from blocker.models import DesktopApp


def app_and_facts(app_id: str, tmp_path) -> tuple[DesktopApp, review.Facts]:
    name = app_id.rsplit(".", 1)[-1]
    path = tmp_path / "system" / f"{app_id}.desktop"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"[Desktop Entry]\nType=Application\nName={name.title()}\nExec={name} %U\n")
    app = DesktopApp(app_id, path.name, str(path), name.title(), binary_name=name, exec_line=f"{name} %U")
    report = UnusedReport(groups=[], watched_since=time.time())
    return app, review.Facts([app], {}, {app_id: "Sandboxed"}, {app_id: assess(app, "Sandboxed")}, report)
