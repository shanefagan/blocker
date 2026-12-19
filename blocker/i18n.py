"""Translations with gettext, the standard on Linux desktops. Message domain: "blocker".

User-visible strings are wrapped in tr("...") (named tr, not _, because _ is a throwaway
variable all over the code). Placeholders use str.format names so translators can reorder
them: tr("Revoked {table} for {app_id}").format(table=..., app_id=...).

Catalogues are looked up in the package's own locale/ folder (development and wheel installs),
then the system's (/usr/share/locale/<lang>/LC_MESSAGES/blocker.mo, where distribution packages
put them). Without a catalogue for the user's language, text stays in English.
"""

from __future__ import annotations

import gettext
from pathlib import Path

DOMAIN = "blocker"
PACKAGE_LOCALE = Path(__file__).resolve().parent / "locale"


def _load() -> gettext.NullTranslations:
    if gettext.find(DOMAIN, str(PACKAGE_LOCALE)):
        return gettext.translation(DOMAIN, str(PACKAGE_LOCALE))
    return gettext.translation(DOMAIN, fallback=True)


_catalogue = _load()


def tr(message: str) -> str:
    """The message in the user's language (from LANGUAGE, LC_ALL, LC_MESSAGES or LANG)."""
    return _catalogue.gettext(message)


def trn(singular: str, plural: str, n: int) -> str:
    """Singular or plural form for n, as the user's language counts."""
    return _catalogue.ngettext(singular, plural, n)


def N_(message: str) -> str:
    """Mark a string for translation without translating it here (data that is translated when shown)."""
    return message


def count(n: int, word: str, words: str = "") -> str:
    """'1 change', '3 changes' for text that stays English (CLI reports, JSON-adjacent messages)."""
    return f"{n} {word if n == 1 else (words or word + 's')}"
