"""Translations: extraction, .po to .mo compilation, loading, and placeholder consistency."""

from __future__ import annotations

import ast
import gettext
import importlib
import string
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packaging"))
i18n_tool = pytest.importorskip("i18n")


def test_extraction_finds_marked_strings_and_plurals():
    msgs = i18n_tool.extract(sorted((ROOT / "blocker").rglob("*.py")))
    ids = {k[0] for k in msgs}
    assert "Network access" in ids  # N_() in permissions.py
    assert "Apply Changes" in ids  # tr() in the UI
    plural = next(k for k in msgs if k[1] is not None)
    assert plural[0].startswith("{n} running instance")


def test_po_compiles_to_a_catalogue_gettext_reads(tmp_path):
    po = tmp_path / "po" / "ga.po"
    po.parent.mkdir()
    po.write_text(
        'msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
        'msgid "Apply Changes"\nmsgstr "Cuir na hathruithe i bhfeidhm"\n\n'
        '#, fuzzy\nmsgid "Revert"\nmsgstr "Fill"\n\n'
        'msgid "Multi"\n"line"\nmsgstr ""\n"Il"\n"line"\n\n'
        'msgid "{n} app"\nmsgid_plural "{n} apps"\nmsgstr[0] "{n} feidhmchlár"\nmsgstr[1] "{n} feidhmchláir"\n',
        encoding="utf-8",
    )
    [mo] = i18n_tool.compile_all(po.parent, tmp_path / "locale")
    with mo.open("rb") as fh:
        cat = gettext.GNUTranslations(fh)
    assert cat.gettext("Apply Changes") == "Cuir na hathruithe i bhfeidhm"
    assert cat.gettext("Revert") == "Revert"  # fuzzy entries are not used
    assert cat.gettext("Multiline") == "Illine"
    assert cat.ngettext("{n} app", "{n} apps", 3) == "{n} feidhmchláir"


def test_blocker_loads_its_own_catalogue(tmp_path, monkeypatch):
    po = tmp_path / "po" / "ga.po"
    po.parent.mkdir()
    po.write_text(
        'msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\nmsgid "Revert"\nmsgstr "Fill ar ais"\n'
    )
    i18n_tool.compile_all(po.parent, tmp_path / "locale")
    monkeypatch.setenv("LANGUAGE", "ga")
    import blocker.i18n as mod

    monkeypatch.setattr(mod, "PACKAGE_LOCALE", tmp_path / "locale")
    monkeypatch.setattr(mod, "_catalogue", mod._load())
    assert mod.tr("Revert") == "Fill ar ais"
    assert mod.tr("Not translated") == "Not translated"
    monkeypatch.setenv("LANGUAGE", "en")
    importlib.reload(mod)


def test_every_formatted_message_names_its_placeholders():
    """tr("...{x}...").format(x=...) must pass exactly the names the message uses, or it raises at runtime."""
    problems = []
    for path in sorted((ROOT / "blocker").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
                continue
            inner = node.func.value
            if not (
                isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id in ("tr", "trn")
            ):
                continue
            if not (inner.args and isinstance(inner.args[0], ast.Constant)):
                continue
            used = {f for _, f, _, _ in string.Formatter().parse(inner.args[0].value) if f}
            given = {kw.arg for kw in node.keywords}
            if used != given or node.args:
                problems.append(f"{path.relative_to(ROOT)}:{node.lineno}: uses {sorted(used)}, given {sorted(given)}")
    assert problems == []
