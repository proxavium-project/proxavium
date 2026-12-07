import os
import subprocess
import threading
import time

import pytest

from app import nginx
from app.config import settings
from app.db import ProxyHost


def _host(db, domain):
    h = ProxyHost(domains=[domain], health={}, servers=[
        {"address": "127.0.0.1:9", "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}])
    db.add(h)
    db.flush()
    return h


def test_unconfirmed_reload_is_an_error():
    me = os.getpid()
    msg = nginx._wait_reload(me, nginx._workers(me), offset=10**9, timeout=0.3)
    assert "nicht innerhalb" in msg
    child = subprocess.Popen(["sleep", "2"])            # "new worker" -> reload confirmed
    try:
        assert nginx._wait_reload(me, set(), offset=10**9, timeout=2) == ""
    finally:
        child.kill()


def test_failed_commit_restores_previous_nginx_config(db, monkeypatch, clean_pending):
    with nginx.config_change(db):
        a = _host(db, "a.test")
    assert (settings.live_dir / f"http.d/host-{a.id}.conf").exists()

    def broken_commit():
        raise RuntimeError("Verbindung zur Datenbank verloren")
    monkeypatch.setattr(db, "commit", broken_commit)
    with pytest.raises(RuntimeError):
        with nginx.config_change(db):
            _host(db, "b.test")
    monkeypatch.undo()
    names = sorted(p.name for p in (settings.live_dir / "http.d").glob("host-*.conf"))
    assert names == [f"host-{a.id}.conf"]                 # b.test did not stay active
    assert [h.domains for h in db.query(ProxyHost)] == [["a.test"]]
    assert nginx.last_apply["ok"] is False


def test_pending_change_is_retried_until_it_works(db, monkeypatch, clean_pending):
    db.commit()
    calls = {"n": 0}
    real_apply = nginx.apply

    def flaky(session):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise nginx.ConfigError('host not found in upstream "kaputt.test"')
        real_apply(session)
    monkeypatch.setattr(nginx, "apply", flaky)
    assert nginx.request_apply("Health-Check: x ausgefallen") is False
    assert nginx.pending["needed"] and nginx.pending["attempts"] == 1
    first_wait = nginx.pending["next_try"]
    nginx.retry_pending()                                 # not due yet -> no attempt
    assert calls["n"] == 1
    nginx.pending["next_try"] = 0
    nginx.retry_pending()                                 # 2nd attempt fails, interval grows
    assert calls["n"] == 2 and nginx.pending["attempts"] == 2 and nginx.pending["next_try"] > first_wait
    nginx.pending["next_try"] = 0
    nginx.retry_pending()                                 # 3rd attempt succeeds
    assert calls["n"] == 3 and not nginx.pending["needed"] and nginx.pending_info()["reasons"] == []


def _fail_reload():
    raise nginx.ConfigError("nginx hat die neue Konfiguration nicht innerhalb von 15 s übernommen")


@pytest.fixture()
def clean_pending():
    nginx.clear_pending()
    yield
    nginx.clear_pending()


def test_failed_restore_is_reported_honestly_and_retried(db, monkeypatch, clean_pending):
    with nginx.config_change(db):
        a = _host(db, "a.test")
    monkeypatch.setattr(nginx, "_reload", _fail_reload)     # reload AND restore fail
    with pytest.raises(nginx.ConfigError):
        with nginx.config_change(db):
            _host(db, "b.test")
    assert "nicht bestätigt" in nginx.last_apply["message"]  # no false success message
    assert "wiederhergestellt:" not in nginx.last_apply["message"]
    assert nginx.pending["needed"]                           # reconciliation is repeated
    assert [h.domains for h in db.query(ProxyHost)] == [["a.test"]]
    assert sorted(p.name for p in (settings.live_dir / "http.d").glob("host-*.conf")) == [f"host-{a.id}.conf"]


def test_concurrent_retries_run_only_once(db, monkeypatch, clean_pending):
    db.commit()
    calls = []
    real_apply = nginx.apply

    def slow_apply(session):
        calls.append(1)
        time.sleep(0.3)
        real_apply(session)
    monkeypatch.setattr(nginx, "apply", slow_apply)
    nginx.mark_pending("Health-Check: x ausgefallen", "Test")
    nginx.pending["next_try"] = 0
    threads = [threading.Thread(target=nginx.retry_pending) for _ in range(6)]  # health + maintenance threads ...
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(calls) == 1 and not nginx.pending["needed"]


def test_pending_survives_failed_commit_and_is_cleared_after_success(db, monkeypatch, clean_pending):
    nginx.mark_pending("Health-Check: x ausgefallen", "DNS kurz weg")
    monkeypatch.setattr(db, "commit", lambda: (_ for _ in ()).throw(RuntimeError("DB weg")))
    with pytest.raises(RuntimeError):
        with nginx.config_change(db):
            _host(db, "c.test")
    assert nginx.pending["needed"]                           # not "done" by the failed attempt
    monkeypatch.undo()
    with nginx.config_change(db):
        _host(db, "d.test")
    assert not nginx.pending["needed"]                       # done only after a successful commit


def test_health_change_applies_even_if_audit_fails(monkeypatch, clean_pending):
    from app import db as dbm
    from app import health

    def broken_session():
        raise RuntimeError("Datenbank nicht erreichbar")
    monkeypatch.setattr(dbm, "session_scope", broken_session)
    applied = []
    monkeypatch.setattr(nginx, "request_apply", lambda reason: applied.append(reason) or True)
    health.Monitor().handle_change()
    assert applied == ["Health-Check: alle Server erreichbar"]


def test_failed_bootstrap_schedules_retry(db, clean_pending):
    db.add(ProxyHost(domains=["x.test"], health={}, servers=[
        {"address": "gibt-es-nicht.invalid:80", "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}]))
    db.commit()
    nginx.bootstrap(db)
    assert nginx.pending["needed"] and nginx.pending["reasons"] == ["Start von Proxavium"]
    assert "host not found" in nginx.pending["error"]


@pytest.mark.parametrize("attempts,expected", [(1, 2), (2, 4), (5, 32), (6, 60), (1023, 60), (1024, 60), (10**9, 60)])
def test_retry_delay_never_overflows(attempts, expected):
    assert nginx.retry_delay(attempts) == expected


def test_mark_pending_after_very_long_outage(clean_pending):
    nginx.pending["attempts"] = 5000                      # outage lasting days
    nginx.mark_pending("Health-Check: x ausgefallen", "DNS weg")
    assert nginx.pending["attempts"] == 5001
    assert 55 <= nginx.pending["next_try"] - time.time() <= 60   # still at most once per minute


def test_manual_apply_does_not_swallow_concurrent_pending_change(db, monkeypatch, clean_pending):
    """"Re-apply" in the GUI must not clear a pending flag that a background thread sets
    in the meantime."""

    from app import main
    from app.db import User
    from app.security import hash_password
    user = User(username="admin", password_hash=hash_password("x" * 10))
    db.add(user)
    db.commit()
    real_apply, bg = nginx.apply, []

    def apply_then_background_change(session):
        real_apply(session)
        # health thread: status change, reload fails -> pending flag (right now)
        t = threading.Thread(target=nginx.mark_pending, args=("Health-Check: y ausgefallen", "DNS weg"))
        t.start()
        bg.append(t)
        time.sleep(0.2)
    monkeypatch.setattr(nginx, "apply", apply_then_background_change)
    main.config_apply(me=user, db=db)
    bg[0].join()
    assert nginx.pending["needed"], "Vormerkung des Hintergrund-Threads wurde gelöscht"


def test_certbot_runs_are_serialized(db, tmp_path, monkeypatch):
    """Two certificates requested at once: only one certbot may run at a time, otherwise
    "Another instance of Certbot is already running"."""

    from app import certs, nginx
    from app.db import Certificate
    fake = tmp_path / "certbot"
    fake.write_text('''#!/bin/sh
LOCK="$(dirname "$0")/running"
if [ -e "$LOCK" ]; then echo "Another instance of Certbot is already running."; exit 1; fi
touch "$LOCK"; sleep 0.4; rm -f "$LOCK"
echo "dummy-ok"; exit 0
''')
    fake.chmod(0o755)
    monkeypatch.setattr(certs, "_refresh_from_disk", lambda cert: setattr(cert, "status", "valid"))
    monkeypatch.setattr(nginx, "request_apply", lambda *a, **k: None)
    monkeypatch.setattr(certs, "record_events", lambda db, c: None)
    monkeypatch.setattr(certs, "build_command", lambda db, cert, force: ([str(fake), "certonly"], None, 30))
    a = Certificate(name="a", provider="letsencrypt", domains=["a.test"], status="pending")
    b = Certificate(name="b", provider="letsencrypt", domains=["b.test"], status="pending")
    db.add_all([a, b])
    db.commit()
    assert certs.request_async(a.id) and certs.request_async(b.id)
    for _ in range(60):
        if not certs._running:
            break
        time.sleep(0.1)
    db.expire_all()
    assert (a.status, b.status) == ("valid", "valid"), (a.last_error, b.last_error)


def test_certbot_summary_drops_deprecation_noise():
    from app.certs import _summarize_certbot
    out = """/opt/venv/lib/python3.13/site-packages/acme/crypto_util.py:80: CryptographyDeprecationWarning: DSA is deprecated and support will be removed in a future release. Use a more modern signature algorithm.
  dsa.DSAPrivateKey,
Saving debug log to /tmp/x/log
Another instance of Certbot is already running.
Ask for help or search for solutions at https://community.letsencrypt.org. See the logfile."""
    assert _summarize_certbot(out) == "Another instance of Certbot is already running."


def test_failed_reload_waits_for_late_bind_errors(tmp_path, monkeypatch):
    """nginx logs a failed bind() five times over ~2.5 s. _wait_reload must return only after the
    last line, otherwise the rollback that follows reads these lines as its own failure."""
    log = tmp_path / "error.log"
    log.write_text("")
    monkeypatch.setattr(nginx, "_error_log", lambda: log)
    line = '2026/01/01 [emerg] 1#1: bind() to 0.0.0.0:1883 failed (98: Address already in use)\n'

    def writer():
        for i in range(4):
            with open(log, "a") as f:
                f.write(line)
            time.sleep(0.3)
        with open(log, "a") as f:
            f.write("2026/01/01 [emerg] 1#1: still could not bind()\n")

    t = threading.Thread(target=writer)
    t.start()
    err = nginx._wait_reload(os.getpid(), set(), 0, timeout=5)
    t.join()
    assert "1883" in err and err.count("1883") == 1               # de-duplicated
    assert nginx._log_size() == log.stat().st_size                 # nothing written after returning
    assert "still could not bind()" in err
