"""Backend internationalisation. German is the source language; other languages come from
dictionaries (i18n_en.py) keyed by the German text. A missing translation falls back to German.

The language applies to the whole installation (setting `language`) so that the UI, API errors,
check messages and notifications match. Background threads (checks, delivery) read the same
global value.

    from .i18n import _
    _("Zone {zone} ist nicht signiert", zone=zone)
"""
from __future__ import annotations

import logging

log = logging.getLogger("proxavium.i18n")
LANGUAGES = {"de": "Deutsch", "en": "English"}
current = "de"
_dicts: dict[str, dict[str, str]] = {}


def set_language(lang: str) -> None:
    global current
    current = lang if lang in LANGUAGES else "de"


def _(text: str, **kw) -> str:
    out = text
    if current != "de":
        if current not in _dicts:
            _dicts[current] = _load(current)
        out = _dicts[current].get(text, text)
    if kw:
        try:
            return out.format(**kw)
        except (KeyError, IndexError, ValueError):   # translation with a broken placeholder: prefer German
            return text.format(**kw)
    return out


def _load(lang: str) -> dict[str, str]:
    try:
        mod = __import__(f"app.i18n_{lang}", fromlist=["STRINGS"])
        return dict(mod.STRINGS)
    except Exception:  # noqa: BLE001
        log.exception("Dictionary %s could not be loaded", lang)
        return {}


def translations(lang: str) -> dict[str, str]:
    """For tests and the completeness check."""
    return _load(lang)
