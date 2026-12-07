"""Internationalisation: every _() key used in the backend has an English translation,
placeholders match, and the language applies to API errors, check texts and messages."""
import os
import re
import subprocess
import sys

import pytest

from app import i18n
from app.i18n_en import STRINGS

ROOT = os.path.dirname(os.path.dirname(__file__))


def backend_keys() -> list[str]:
    import json
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "i18n_extract.py")], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def test_every_backend_string_is_translated():
    keys = backend_keys()
    assert len(keys) > 200
    missing = [k for k in keys if k not in STRINGS]
    assert missing == [], f"Ohne englische Übersetzung: {missing}"
    unused = [k for k in STRINGS if k not in keys]
    assert unused == [], f"Im Wörterbuch, aber nirgends benutzt: {unused}"


def test_placeholders_match():
    ph = lambda s: sorted(set(re.findall(r"\{([a-z_]+)\}", s)))  # noqa: E731
    bad = [(k, v) for k, v in STRINGS.items() if ph(k) != ph(v)]
    assert bad == [], bad


@pytest.fixture(autouse=True)
def _reset_language():
    yield
    i18n.set_language("de")


@pytest.fixture
def english():
    i18n.set_language("en")
    yield
    i18n.set_language("de")


def test_translation_and_fallback(english):
    from app.i18n import _
    assert _("Nicht angemeldet") == "Not signed in"
    assert _("Port {port} ist für HTTP/HTTPS/GUI reserviert", port=81) == "Port 81 is reserved for HTTP/HTTPS/GUI"
    assert _("Gibt es nicht im Wörterbuch") == "Gibt es nicht im Wörterbuch"
    i18n.set_language("de")
    assert _("Nicht angemeldet") == "Nicht angemeldet"
    i18n.set_language("xx")      # unknown -> German
    assert i18n.current == "de"


def test_language_applies_everywhere(db, english):
    from fastapi.testclient import TestClient

    from app import checks, notify
    from app.db import User
    from app.main import app
    from app.security import hash_password
    r = checks.check_tls("x.test", None, [], "public")
    assert r["message"] == "No certificate assigned (HTTP only)"
    subject, text = notify.render({"id": 1, "ts": "2026-12-07T10:00:00+00:00", "kind": "tls", "subject": "a.test",
                                   "status": "mismatch", "previous": "ok", "message": "m", "problem": True})
    assert subject == "[Proxavium] Problem: TLS certificate a.test – mismatch" and "(before: OK)" in text
    from app.db import Setting
    db.add(User(username="anna", password_hash=hash_password("passwort123")))
    db.add(Setting(key="language", value="en"))   # startup reads the language from the database
    db.commit()
    with TestClient(app) as c:
        c.headers["X-Proxavium"] = "1"
        assert c.get("/api/auth/state").json()["language"] == "en"
        assert c.get("/api/hosts").json()["detail"] == "Not signed in"
        c.post("/api/auth/login", json={"username": "anna", "password": "passwort123"})
        assert c.post("/api/streams", json={"listen_port": 80, "protocol": "tcp", "servers": [{"address": "127.0.0.1:9", "weight": 1}]}).json()["detail"] == "Port 80 is reserved for HTTP/HTTPS/GUI"
        assert c.get("/api/notify/channels").json()["kinds"]["tls"] == "TLS certificate"
        assert c.put("/api/settings/language", json={"language": "de"}).json() == {"language": "de"}
        assert c.get("/api/hosts").status_code == 200
        c.cookies.clear()
        assert c.get("/api/hosts").json()["detail"] == "Nicht angemeldet"
        assert c.put("/api/settings/language", json={"language": "fr"}).status_code in (401, 422)


# ------------------------------------------------------------------ user interface
def ui_keys() -> list[str]:
    import json
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "i18n_ui_extract.py")], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def test_every_ui_string_is_translated():
    from app.ui_i18n import dictionary
    keys, d = ui_keys(), dictionary("en")
    assert len(keys) > 500
    missing = [k for k in keys if k not in d]
    assert missing == [], f"Ohne englische Übersetzung: {missing}"
    unused = [k for k in d if k not in keys]
    assert unused == [], f"Im Wörterbuch, aber nirgends benutzt: {unused}"
    ph = lambda s: sorted(set(re.findall(r"\{([a-z_]+)\}", s)))  # noqa: E731
    assert [(k, v) for k, v in d.items() if ph(k) != ph(v)] == []


def test_localized_assets():
    from app import ui_i18n
    html = (os.path.join(ROOT, "app", "static", "index.html"))
    src = open(html, encoding="utf-8").read()
    en = ui_i18n.localize_html(src, "en")
    assert '<html lang="en">' in en and "Anmelden" not in en
    assert "'Sign in'" in en and ">Settings<" in en and ">Overview<" in en            # literals and text nodes
    assert 'placeholder="e.g. DOCKERSRV22"' in en                                      # attributes
    assert "'Checking …'" in en and "'Prüfe …'" not in en                               # Alpine literals
    assert "x-text" in en and "@click" in en                                             # structure unchanged
    assert ui_i18n.localize_html(src, "de") == src
    js = open(os.path.join(ROOT, "app", "static", "app.js"), encoding="utf-8").read()
    en_js = ui_i18n.localize_js(js, "en")
    assert "'Host saved and active'" in en_js and "'Host gespeichert und aktiv'" not in en_js
    assert "'proxavium.hostSort'" in en_js                                             # code keys stay
    assert "window.LANG = \"en\"" in ui_i18n.dictionary_js("en") and "Really delete host {name}?" in ui_i18n.dictionary_js("en")


def test_assets_served_in_language(db):
    from fastapi.testclient import TestClient

    from app.db import Setting
    from app.main import app
    db.add(Setting(key="language", value="en"))
    db.commit()
    with TestClient(app) as c:
        page = c.get("/").text
        assert ">Settings<" in page and '/app.en.js?v=' in page and '/i18n.en.js?v=' in page
        assert "'Host saved and active'" in c.get("/app.en.js").text
        assert c.get("/i18n.en.js").text.startswith('window.LANG = "en"')
        assert c.get("/app.fr.js").status_code == 404
        assert "'Host gespeichert und aktiv'" in c.get("/app.de.js").text
