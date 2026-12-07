"""Host checks (A/AAAA, CAA, DANE, TLS), history and notifications - all local:
DoH mock, a TLS test server, an HTTP receiver for webhooks and a small SMTP stub."""
import datetime as dt
import hashlib
import json
import os
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(__file__))
import doh_mock  # noqa: E402

from app import checks, dnssec, events, notify  # noqa: E402
from app.schemas import ChannelIn, DnssecSettingsIn  # noqa: E402


# ------------------------------------------------------------------ helpers
def make_cert(cn: str, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False).sign(key, hashes.SHA256()))
    cp, kp = tmp_path / f"{cn}.crt", tmp_path / f"{cn}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return cert, cp, kp


def tls_server(certfile, keyfile, host="127.0.0.1", port=0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = socket.socket()
    srv.bind((host, port))
    srv.listen(5)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


@pytest.fixture(scope="module")
def doh():
    srv, url = doh_mock.start()
    yield url
    srv.shutdown()


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("pki")
    good, cp, kp = make_cert("tls.secure.test", tmp)
    other, cp2, kp2 = make_cert("other.example", tmp)
    srv, port = tls_server(cp, kp)
    srv2, port2 = tls_server(cp2, kp2, host="127.0.0.2", port=port)   # different "address", same port
    yield {"good": good, "other": other, "port": port, "port_other": port2}
    srv.close()
    srv2.close()


def res(doh):
    return {"cloudflare": ("Cloudflare", doh + "/dns-query")}


# ------------------------------------------------------------------ A / AAAA
def test_addresses_against_expected(doh):
    s = dnssec._session()
    exp, err = checks.expected_addresses(doh + "/dns-query", ["192.0.2.10", "home.dyn.test", "nix.example.invalid"], s)
    assert exp == {"192.0.2.10", "203.0.113.9"} and err and "nix.example.invalid" in err[0]
    ok = checks.check_address(doh + "/dns-query", "cname.secure.test", exp, [], s)       # CNAME -> DynDNS address
    assert ok["status"] == "ok" and ok["addresses"] == ["203.0.113.9"]
    bad = checks.check_address(doh + "/dns-query", "wrong.secure.test", exp, [], s)
    assert bad["status"] == "mismatch" and "198.51.100.7" in bad["message"]
    v6 = checks.check_address(doh + "/dns-query", "www.secure.test", {"192.0.2.10"}, [], s)
    assert v6["status"] == "mismatch" and "2001:db8::10" in v6["message"]       # AAAA not among the expected addresses
    none = checks.check_address(doh + "/dns-query", "noaddr.secure.test", exp, [], s)
    assert none["status"] == "missing" and "zeigt nirgendwohin" in none["message"]
    gone = checks.check_address(doh + "/dns-query", "nix.example.invalid", exp, [], s)
    assert gone["status"] == "none" and gone["exists"] is False and "existiert" in gone["message"]
    info = checks.check_address(doh + "/dns-query", "wrong.secure.test", set(), [], s)   # nothing expected
    assert info["status"] == "ok" and "nur Anzeige" in info["message"]
    wild = checks.check_address(doh + "/dns-query", "*.secure.test", {"192.0.2.10", "2001:db8::10"}, [], s)
    assert wild["status"] == "ok"


# ------------------------------------------------------------------ CAA
def test_caa(doh):
    s = dnssec._session()
    ok = checks.check_caa(doh + "/dns-query", "www.secure.test", needs_le=True, session=s)   # record at the zone
    assert ok["status"] == "ok" and ok["at"] == "secure.test" and "letsencrypt.org" in ok["message"]
    blocked = checks.check_caa(doh + "/dns-query", "www.unsigned.test", needs_le=True, session=s)
    assert blocked["status"] == "blocked" and "digicert.com" in blocked["message"] and "issue" in blocked["message"]
    other_ca = checks.check_caa(doh + "/dns-query", "www.unsigned.test", needs_le=False, session=s)
    assert other_ca["status"] == "ok"                                              # own certificate: irrelevant
    none = checks.check_caa(doh + "/dns-query", "home.dyn.test", needs_le=True, session=s)   # no CAA at all
    assert none["status"] == "none"
    wild = checks.check_caa(doh + "/dns-query", "*.secure.test", needs_le=True, session=s)   # issuewild ";"
    assert wild["status"] == "blocked" and "issuewild" in wild["message"]
    # issuewild without issue: ordinary names unrestricted (RFC 8659 §4.3), wildcards restricted
    only_wild = checks.check_caa(doh + "/dns-query", "www.expiring.test", needs_le=True, session=s)
    assert only_wild["status"] == "ok" and "gewöhnliche Zertifikate" in only_wild["message"]
    assert checks.check_caa(doh + "/dns-query", "*.expiring.test", needs_le=True, session=s)["status"] == "blocked"
    iodef = checks.check_caa(doh + "/dns-query", "www.mixed.test", needs_le=True, session=s)  # iodef only
    assert iodef["status"] == "ok" and "iodef" in iodef["message"] and "jede" in iodef["message"]
    crit = checks.check_caa(doh + "/dns-query", "bogus.test", needs_le=True, session=s)       # unknown + critical
    assert crit["status"] == "blocked" and "futuretag" in crit["message"]
    assert checks.check_caa(doh + "/dns-query", "bogus.test", needs_le=False, session=s)["status"] == "ok"


# ------------------------------------------------------------------ DANE
def test_dane(doh, pki):
    s = dnssec._session()
    spki = pki["good"].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    doh_mock.TLSA["_443._tcp.dane.secure.test"] = ["3 1 1 " + hashlib.sha256(spki).hexdigest()]
    doh_mock.TLSA["_443._tcp.stale.secure.test"] = ["3 1 1 " + "00" * 32, "3 0 2 " + "11" * 64]
    ok = checks.check_dane(doh + "/dns-query", "dane.secure.test", [pki["good"]], True, s)
    assert ok["status"] == "ok"
    weak = checks.check_dane(doh + "/dns-query", "dane.secure.test", [pki["good"]], False, s)
    assert weak["status"] == "ok" and "ohne DNSSEC" in weak["message"]
    stale = checks.check_dane(doh + "/dns-query", "stale.secure.test", [pki["good"]], True, s)
    assert stale["status"] == "mismatch" and len(stale["records"]) == 2
    none = checks.check_dane(doh + "/dns-query", "www.secure.test", [pki["good"]], True, s)
    assert none["status"] == "none"
    nocert = checks.check_dane(doh + "/dns-query", "dane.secure.test", [], True, s)
    assert nocert["status"] == "mismatch" and "kein Zertifikat" in nocert["message"]


# ------------------------------------------------------------------ TLS
def test_tls_served_certificate(pki, monkeypatch):
    monkeypatch.setattr(checks, "TLS_PORT", pki["port"])
    ok = checks.check_tls("tls.secure.test", pki["good"], ["127.0.0.1"], "public")
    assert ok["status"] == "ok" and ok["via"] == "127.0.0.1"
    wrong = checks.check_tls("tls.secure.test", pki["other"], ["127.0.0.1"], "public")
    assert wrong["status"] == "mismatch" and "tls.secure.test" in wrong["message"] and wrong["served"]["sans"] == ["tls.secure.test"]
    local = checks.check_tls("tls.secure.test", pki["good"], ["192.0.2.10"], "local")   # 127.0.0.1 instead of the address
    assert local["status"] == "ok"
    # ALL addresses count: v4 correct, "v6" (127.0.0.2 here) serves a different certificate -> mismatch
    split = checks.check_tls("tls.secure.test", pki["good"], ["127.0.0.1", "127.0.0.2"], "public")
    assert split["status"] == "mismatch" and split["via"] == "127.0.0.2"
    assert split["per_address"]["127.0.0.1"]["status"] == "ok" and "verschiedene Server" in split["message"]
    partly = checks.check_tls("tls.secure.test", pki["good"], ["127.0.0.1", "127.0.0.9"], "public")
    assert partly["status"] == "partial" and "127.0.0.9 ist von hier nicht erreichbar" in partly["message"]
    assert partly["per_address"]["127.0.0.9"]["status"] == "unreachable"
    monkeypatch.setattr(checks, "TLS_PORT", 9)
    down = checks.check_tls("tls.secure.test", pki["good"], ["127.0.0.1"], "public")
    assert down["status"] == "unreachable" and "NAT-Reflection" in down["message"]
    assert checks.check_tls("x.test", None, ["127.0.0.1"], "public")["status"] == "none"
    assert checks.check_tls("x.test", pki["good"], [], "public")["status"] == "unreachable"


# ------------------------------------------------------------------ full run + history
def test_host_checker_run_records_events(db, doh, pki, monkeypatch):
    monkeypatch.setattr(checks, "TLS_PORT", pki["port"])
    monkeypatch.setattr(checks, "TLS_TIMEOUT", 0.5)   # 192.0.2.20 never answers
    sent = []
    monkeypatch.setattr(notify, "enqueue", lambda db, ev: sent.append(ev) or 0)
    cfg = {"checks_expected": ["192.0.2.10", "2001:db8::10", "127.0.0.1", "192.0.2.20"], "checks_dane": True, "checks_tls": "public"}
    hosts = {"tls.secure.test": {"host_ids": [1], "chain": [pki["good"]], "needs_le": True, "zone": "secure.test"},
             "wrong.secure.test": {"host_ids": [2], "chain": [], "needs_le": False, "zone": "secure.test"},
             "www.unsigned.test": {"host_ids": [3], "chain": [pki["other"]], "needs_le": True, "zone": "unsigned.test"}}
    c = checks.HostChecker()
    c.run(hosts, res(doh), cfg, {"secure.test": "secure", "unsigned.test": "insecure"})
    r = c.results
    assert r["tls.secure.test"]["address"]["status"] == "ok" and r["tls.secure.test"]["tls"]["status"] == "ok"
    assert r["tls.secure.test"]["caa"]["status"] == "ok" and r["tls.secure.test"]["dane"]["status"] == "none"
    assert r["wrong.secure.test"]["address"]["status"] == "mismatch" and r["wrong.secure.test"]["tls"]["status"] == "none"
    assert r["www.unsigned.test"]["caa"]["status"] == "blocked"
    assert r["www.unsigned.test"]["tls"]["status"] == "unreachable"      # 192.0.2.20 is unreachable
    probs = {(p["kind"], p["domain"]) for p in c.problems()}
    assert probs == {("address", "wrong.secure.test"), ("caa", "www.unsigned.test"), ("tls", "www.unsigned.test")}
    # history: one entry per (kind, hostname), only problem states trigger messages; second run: nothing new
    hist = events.history(db)
    assert len(hist) == 12 and {h["kind"] for h in hist} == {"address", "caa", "dane", "tls"}
    assert {(e["kind"], e["subject"]) for e in sent if e["problem"]} == probs
    sent.clear()
    c.run(hosts, res(doh), cfg, {"secure.test": "secure"})
    assert sent == [] and len(events.history(db)) == 12
    # problem fixed -> all-clear exactly once
    cfg["checks_expected"].append("198.51.100.7")
    c.run(hosts, res(doh), cfg, {})
    assert [(e["kind"], e["subject"], e["status"], e["previous"]) for e in sent] == [("address", "wrong.secure.test", "ok", "mismatch")]
    assert events.history(db, kind="address", subject="wrong.secure.test")[0]["status"] == "ok"
    assert events.cleanup(db, 7) == 0


def test_settings_validation():
    s = DnssecSettingsIn(resolvers=["google"], expected=[" 192.0.2.1 ", "Home.DynDNS.org", "192.0.2.1"], dane=True,
                         tls_mode="local", keep_days=30)
    assert s.expected == ["192.0.2.1", "home.dyndns.org"] and s.dane and s.tls_mode == "local"
    with pytest.raises(Exception):
        DnssecSettingsIn(resolvers=["google"], expected=["not a host"])
    with pytest.raises(Exception):
        DnssecSettingsIn(resolvers=["google"], keep_days=1)


# ------------------------------------------------------------------ notifications
class Receiver(BaseHTTPRequestHandler):
    got: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Receiver.got.append((self.path, dict(self.headers), body))
        status = 500 if self.path.endswith("/fail") else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"{}")


class SmtpStub:
    """Minimal SMTP server: accepts everything, remembers the mail."""
    def __init__(self):
        self.mails = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(2)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                f = conn.makefile("rwb")
                f.write(b"220 stub ESMTP\r\n"); f.flush()
                data, in_data = [], False
                for raw in f:
                    line = raw.upper()
                    if in_data:
                        if raw == b".\r\n":
                            in_data = False
                            self.mails.append(b"".join(data).decode())
                            f.write(b"250 OK\r\n")
                        else:
                            data.append(raw)
                    elif line.startswith(b"EHLO") or line.startswith(b"HELO"):
                        f.write(b"250-stub\r\n250 AUTH PLAIN LOGIN\r\n")
                    elif line.startswith(b"AUTH"):
                        f.write(b"235 ok\r\n")
                    elif line.startswith(b"DATA"):
                        f.write(b"354 go\r\n"); in_data = True
                    elif line.startswith(b"QUIT"):
                        f.write(b"221 bye\r\n"); f.flush(); break
                    else:
                        f.write(b"250 OK\r\n")
                    f.flush()


@pytest.fixture(scope="module")
def receiver():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_channel_validation():
    assert ChannelIn(type="email", name=" Mail ", config={"host": "mail", "recipients": "a@b.de, c@d.org"},
                     secrets={"password": "x"}).config["recipients"] == ["a@b.de", "c@d.org"]
    with pytest.raises(Exception):
        ChannelIn(type="email", name="m", config={"host": "mail", "recipients": "kaputt"})
    with pytest.raises(Exception):
        ChannelIn(type="ntfy", name="n", config={"url": "ftp://x", "topic": "t"})
    with pytest.raises(Exception):
        ChannelIn(type="telegram", name="t", config={})


def test_send_all_channel_types(db, receiver, monkeypatch):
    from app import crypto
    Receiver.got.clear()
    smtp = SmtpStub()
    monkeypatch.setattr(notify, "TELEGRAM_API", receiver)
    ev = {"id": 1, "ts": "2026-12-06T20:00:00+00:00", "kind": "tls", "subject": "cs1.example.org", "status": "mismatch",
          "previous": "ok", "message": "Falsches Zertifikat", "problem": True}
    chans = [
        {"id": "a", "type": "webhook", "name": "Hook", "config": {"url": receiver + "/hook"}, "secret": crypto.encrypt_json({"token": "T1"})},
        {"id": "b", "type": "ntfy", "name": "ntfy", "config": {"url": receiver, "topic": "proxavium"}, "secret": ""},
        {"id": "c", "type": "gotify", "name": "Gotify", "config": {"url": receiver}, "secret": crypto.encrypt_json({"token": "G"})},
        {"id": "d", "type": "discord", "name": "Discord", "config": {}, "secret": crypto.encrypt_json({"url": receiver + "/discord"})},
        {"id": "e", "type": "telegram", "name": "TG", "config": {"chat_id": "42"}, "secret": crypto.encrypt_json({"bot_token": "BT"})},
        {"id": "f", "type": "email", "name": "Mail", "config": {"host": "127.0.0.1", "port": smtp.port, "security": "none",
                                                              "username": "u", "recipients": ["admin@example.org"]},
         "secret": crypto.encrypt_json({"password": "p"})},
    ]
    for ch in chans:
        notify.send(ch, ev)
    paths = [g[0] for g in Receiver.got]
    assert paths == ["/hook", "/proxavium", "/message?token=G", "/discord", "/botBT/sendMessage"]
    hook = json.loads(Receiver.got[0][2])
    assert hook["event"] == "tls" and hook["problem"] is True and hook["previous"] == "ok"
    assert Receiver.got[0][1]["Authorization"] == "Bearer T1"
    assert Receiver.got[1][1]["Priority"] == "high" and "TLS-Zertifikat: cs1.example.org" in Receiver.got[1][2].decode()
    assert json.loads(Receiver.got[2][2])["priority"] == 8
    assert "Problem" in json.loads(Receiver.got[3][2])["content"]
    assert json.loads(Receiver.got[4][2])["chat_id"] == "42"
    for _ in range(50):
        if smtp.mails:
            break
        time.sleep(0.05)
    assert smtp.mails and "Subject: [Proxavium] Problem: TLS-Zertifikat cs1.example.org" in smtp.mails[0]
    assert "To: admin@example.org" in smtp.mails[0]
    # errors are reported, not swallowed
    with pytest.raises(RuntimeError):
        notify.send({"id": "x", "type": "webhook", "name": "F", "config": {"url": receiver + "/fail"}, "secret": ""}, ev)


def test_channels_api_and_dispatch(db, receiver):
    from fastapi.testclient import TestClient

    from app.db import User
    from app.main import app
    from app.security import hash_password
    Receiver.got.clear()
    db.add(User(username="anna", password_hash=hash_password("passwort123")))
    db.commit()
    with TestClient(app) as client:
        client.headers["X-Proxavium"] = "1"
        client.post("/api/auth/login", json={"username": "anna", "password": "passwort123"})
        r = client.post("/api/notify/channels", json={"type": "webhook", "name": "Hook", "kinds": ["tls", "nginx"],
                                                      "config": {"url": receiver + "/api"}, "secrets": {"token": "geheim"}})
        assert r.status_code == 200, r.text
        cid = r.json()["id"]
        listed = client.get("/api/notify/channels").json()["channels"]
        assert listed[0]["secret_set"] == {"token": True} and "secret" not in listed[0] and "geheim" not in r.text
        # update without secret -> secret is kept
        r = client.put(f"/api/notify/channels/{cid}", json={"type": "webhook", "name": "Hook 2", "kinds": ["tls"],
                                                             "config": {"url": receiver + "/api"}})
        assert r.json()["channels"][0]["name"] == "Hook 2" and r.json()["channels"][0]["secret_set"]["token"]
        assert client.post(f"/api/notify/channels/{cid}/test").json() == {"ok": True}
        assert Receiver.got[-1][1]["Authorization"] == "Bearer geheim"
        assert client.get("/api/notify/channels").json()["channels"][0]["last_sent"]
        # missing secret on creation
        assert client.post("/api/notify/channels", json={"type": "telegram", "name": "T", "config": {"chat_id": "1"}}).status_code == 422
        # event delivery: subscribed kinds only
        Receiver.got.clear()
        events.record_many([("tls", "a.test", "mismatch", "x"), ("health", "b.test → 1.2.3.4:80", "down", "y")])
        for _ in range(50):
            if Receiver.got:
                break
            time.sleep(0.05)
        time.sleep(0.2)
        assert [json.loads(g[2])["event"] for g in Receiver.got] == ["tls"]
        hist = client.get("/api/checks/history", params={"kind": "health"}).json()["events"]
        assert hist[0]["subject"] == "b.test → 1.2.3.4:80" and hist[0]["problem"] is True
        assert client.delete(f"/api/notify/channels/{cid}").json()["channels"] == []
        assert client.delete(f"/api/notify/channels/{cid}").status_code == 404


def test_cert_and_nginx_events(db, monkeypatch):
    from app import certs, nginx
    from app.db import Certificate
    sent = []
    monkeypatch.setattr(notify, "enqueue", lambda db, ev: sent.append(ev) or 0)
    now = dt.datetime.now(dt.timezone.utc)
    certs_ = [Certificate(name="ok", provider="custom", domains=["a.test"], status="valid", expires_at=now + dt.timedelta(days=40)),
              Certificate(name="bald", provider="letsencrypt", domains=["b.test"], status="valid", expires_at=now + dt.timedelta(days=5)),
              Certificate(name="tot", provider="letsencrypt", domains=["c.test"], status="error", last_error="DNS kaputt")]
    db.add_all(certs_)
    db.commit()
    certs.record_events(db, certs_)
    assert {(e["subject"], e["status"]) for e in sent} == {("ok", "valid"), ("bald", "expiring"), ("tot", "failed")}
    sent.clear()
    nginx.last_apply.update(ok=True)
    nginx._record(False, "Neu laden fehlgeschlagen")
    nginx._record(True, "Konfiguration aktiv")
    assert [(e["status"], e["previous"]) for e in sent] == [("failed", None), ("ok", "failed")]


def test_status_survives_history_cleanup(db, monkeypatch):
    """After old events are cleaned up, an unchanged state must not be reported again."""
    from sqlalchemy import update

    from app.db import CheckEvent, CheckStatus
    sent = []
    monkeypatch.setattr(notify, "enqueue", lambda db, ev: sent.append(ev) or 0)
    events.record_many([("dnssec", "alt.test", "bogus", "kaputt")])
    assert len(sent) == 1
    db.execute(update(CheckEvent).values(ts=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)))
    db.commit()
    assert events.cleanup(db, 365) == 1 and events.history(db) == []
    db.commit()
    events.record_many([("dnssec", "alt.test", "bogus", "kaputt")])   # unchanged -> no new message
    assert len(sent) == 1
    events.record_many([("dnssec", "alt.test", "secure", "")])
    assert len(sent) == 2 and sent[-1]["previous"] == "bogus"
    # a subject not seen for a long time is dropped together with its status
    db.execute(update(CheckStatus).values(last_seen=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)))
    db.commit()
    events.cleanup(db, 365)
    db.commit()
    assert db.get(CheckStatus, ("dnssec", "alt.test")) is None


def test_migrate_status_from_history(db):
    from app.db import CheckEvent, CheckStatus
    db.add_all([CheckEvent(kind="tls", subject="a.test", status="ok", previous=None),
                CheckEvent(kind="tls", subject="a.test", status="mismatch", previous="ok")])
    db.commit()
    assert events.migrate_status(db) == 1
    db.commit()
    assert db.get(CheckStatus, ("tls", "a.test")).status == "mismatch"
    assert events.migrate_status(db) == 0


def test_queue_persists_and_retries(db, receiver, monkeypatch):
    """Delivery fails -> entry stays with a growing interval; later it succeeds -> entry gone."""
    from sqlalchemy import select, update

    from app import crypto
    from app.db import NotifyQueue, Setting
    Receiver.got.clear()
    db.add(Setting(key="notify_channels", value=[
        {"id": "q1", "type": "webhook", "name": "Q", "enabled": True, "kinds": ["tls"],
         "config": {"url": receiver + "/fail"}, "secret": ""}]))
    db.commit()
    ev = {"id": 5, "ts": "2026-12-06T20:00:00+00:00", "kind": "tls", "subject": "q.test", "status": "mismatch",
          "previous": "ok", "message": "", "problem": True}
    assert notify.dispatch(ev) == 1
    assert notify.dispatch(ev | {"kind": "health"}) == 0        # not subscribed
    assert notify.process_queue() == 1
    row = db.scalar(select(NotifyQueue))
    assert row.attempts == 1 and "HTTP 500" in row.last_error and row.next_try > dt.datetime.now(dt.timezone.utc)
    assert notify.process_queue() == 0                            # not due yet
    assert notify.retry_delay(1) == dt.timedelta(minutes=1) and notify.retry_delay(99) == dt.timedelta(hours=6)
    # "restart": entry is still in the database; the receiver is repaired and the entry made due
    db.execute(update(Setting).where(Setting.key == "notify_channels").values(
        value=[{"id": "q1", "type": "webhook", "name": "Q", "enabled": True, "kinds": ["tls"],
                "config": {"url": receiver + "/ok"}, "secret": ""}]))
    db.execute(update(NotifyQueue).values(next_try=dt.datetime.now(dt.timezone.utc)))
    db.commit()
    assert notify.process_queue() == 1
    db.expire_all()
    assert db.scalar(select(NotifyQueue)) is None and Receiver.got[-1][0] == "/ok"
    assert notify.state["q1"]["last_error"] == ""
    assert notify.queue_info(db) == {"pending": 0, "failing": 0}


def test_outbox_is_one_transaction(db, receiver, monkeypatch):
    """Event, status and queue entry are created in the same transaction: if enqueuing fails,
    the event is not stored either (and is created again on the next run)."""
    from sqlalchemy import func, select

    from app.db import CheckEvent, CheckStatus, NotifyQueue, Setting
    db.add(Setting(key="notify_channels", value=[{"id": "o1", "type": "webhook", "name": "O", "enabled": True,
                                                  "kinds": ["tls"], "config": {"url": receiver + "/ok"}, "secret": ""}]))
    db.commit()
    monkeypatch.setattr(notify, "wake", lambda: None)   # do not wake the worker, we look at the table

    def boom(db_, ev):
        raise RuntimeError("Queue kaputt")
    monkeypatch.setattr(notify, "enqueue", boom)
    assert events.record_many([("tls", "o.test", "mismatch", "x")]) == []
    assert db.scalar(select(func.count(CheckEvent.id))) == 0 and db.get(CheckStatus, ("tls", "o.test")) is None
    monkeypatch.undo()
    monkeypatch.setattr(notify, "wake", lambda: None)
    new = events.record_many([("tls", "o.test", "mismatch", "x"), ("health", "h.test → 1.2.3.4:80", "down", "")])
    assert [e["subject"] for e in new] == ["o.test", "h.test → 1.2.3.4:80"]
    rows = list(db.scalars(select(NotifyQueue)))
    assert len(rows) == 1 and rows[0].event["subject"] == "o.test"        # health not subscribed
    assert db.scalar(select(func.count(CheckEvent.id))) == 2


def test_partial_is_a_hint_unless_configured(db, receiver):
    from sqlalchemy import func, select

    from app.db import NotifyQueue, Setting
    db.add(Setting(key="notify_channels", value=[{"id": "p1", "type": "webhook", "name": "P", "enabled": True,
                                                  "kinds": ["tls"], "config": {"url": receiver + "/ok"}, "secret": ""}]))
    db.commit()
    ev = {"id": 1, "ts": "2026-12-06T20:00:00+00:00", "kind": "tls", "subject": "p.test", "status": "partial",
          "previous": "ok", "message": "", "problem": False}
    assert notify.enqueue(db, ev) == 0                                       # default: hint only, no message
    db.add(Setting(key="checks_partial_problem", value=True))
    db.commit()
    assert notify.enqueue(db, ev) == 1
    db.commit()
    assert db.scalar(select(func.count(NotifyQueue.id))) == 1
    assert notify.render(ev)[0].startswith("[Proxavium] Hinweis: TLS-Zertifikat p.test")
    c = checks.HostChecker()
    c.results = {"p.test": {"domain": "p.test", "address": {"status": "ok"}, "caa": {"status": "ok"}, "dane": {"status": "off"},
                            "tls": {"status": "partial", "message": "m"}}}
    assert c.problems() == [] and [p["kind"] for p in c.problems(True)] == ["tls"]
