"""UI translation at delivery time. German is the source language of index.html and app.js; for
other languages the server substitutes the texts using static/i18n/<lang>.json before the files
go to the browser – no build step and no translation logic in the browser.

In index.html the following are replaced: text nodes, the attributes placeholder/title/aria-label/alt
and string literals ('…') in Alpine expressions; in app.js all string literals ('…'). Texts with
placeholders go through t() in app.js at runtime; the browser receives the dictionary as
/i18n.<lang>.js."""
from __future__ import annotations

import html as htmllib
import json
import re
from functools import lru_cache
from pathlib import Path

STATIC = Path(__file__).parent / "static"
ATTRS = ("placeholder", "title", "aria-label", "alt")
_TEXT = re.compile(r">([^<>]+)<")
_ATTR = re.compile(r'\s(placeholder|title|aria-label|alt)="([^"]*)"')
_XATTR = re.compile(r'\s((?:x-[\w:.-]+|:[\w.-]+|@[\w.:-]+))="([^"]*)"')
_LIT = re.compile(r"'((?:[^'\\]|\\.)*)'")


@lru_cache
def dictionary(lang: str) -> dict[str, str]:
    path = STATIC / "i18n" / f"{lang}.json"
    if lang == "de" or not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _attr(value: str) -> str:
    """Escape an attribute value for double quotes – single quotes stay readable."""
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _js_literal(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"


def _translate_literals(expr: str, d: dict[str, str]) -> str:
    """Translate '…' literals in a JS expression (key = literal without quotes)."""
    def rep(m):
        raw = m.group(1)
        key = raw.replace("\\'", "'")
        if key in d:
            return _js_literal(d[key])
        return m.group(0)
    return _LIT.sub(rep, expr)


def localize_html(html: str, lang: str) -> str:
    d = dictionary(lang)
    if not d:
        return html

    def text(m):
        raw = m.group(1)
        stripped = raw.strip()
        key = " ".join(htmllib.unescape(stripped).split())
        if key in d:
            lead = raw[:len(raw) - len(raw.lstrip())]
            trail = raw[len(raw.rstrip()):]
            return ">" + lead + htmllib.escape(d[key], quote=False) + trail + "<"
        return m.group(0)

    def attr(m):
        key = htmllib.unescape(m.group(2)).strip()
        if key in d:
            return f' {m.group(1)}="{_attr(d[key])}"'
        return m.group(0)

    def xattr(m):
        value = htmllib.unescape(m.group(2))
        new = _translate_literals(value, d)
        if new == value:
            return m.group(0)
        return f' {m.group(1)}="{_attr(new)}"'

    # Leave scripts/styles alone (index.html has no inline scripts, but better safe than sorry)
    out = []
    pos = 0
    for m in re.finditer(r"<(script|style)\b.*?</\1>", html, re.S):
        out.append(_localize_chunk(html[pos:m.start()], text, attr, xattr))
        out.append(m.group(0))
        pos = m.end()
    out.append(_localize_chunk(html[pos:], text, attr, xattr))
    page = "".join(out)
    return page.replace('<html lang="de">', f'<html lang="{lang}">', 1)


def _localize_chunk(chunk: str, text, attr, xattr) -> str:
    chunk = _XATTR.sub(xattr, chunk)
    chunk = _ATTR.sub(attr, chunk)
    return _TEXT.sub(text, chunk)


def localize_js(js: str, lang: str) -> str:
    d = dictionary(lang)
    if not d:
        return js
    return _translate_literals(js, d)


def dictionary_js(lang: str) -> str:
    """Dictionary and language for t() in the browser."""
    return f"window.LANG = {json.dumps(lang)};\nwindow.I18N = {json.dumps(dictionary(lang), ensure_ascii=False)};\n"
