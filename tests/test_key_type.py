"""Selectable key type for Let's Encrypt certificates. New requests default to ECDSA P-384
(Let's Encrypt recommendation from December 2026); everything issued earlier stays P-256
until someone changes it, and unknown values from imported files fall back to P-256."""
import pytest
from pydantic import ValidationError

from app import certs, transfer
from app.db import Certificate, User
from app.schemas import LetsEncryptIn
from app.security import hash_password


def test_key_type_args_mapping():
    assert certs.key_type_args("ec384") == ["--key-type", "ecdsa", "--elliptic-curve", "secp384r1"]
    assert certs.key_type_args("ec256") == ["--key-type", "ecdsa", "--elliptic-curve", "secp256r1"]
    assert certs.key_type_args("rsa3072") == ["--key-type", "rsa", "--rsa-key-size", "3072"]
    assert certs.key_type_args("rsa4096") == ["--key-type", "rsa", "--rsa-key-size", "4096"]
    # legacy rows (pre-column) and anything unknown keep the old behaviour: P-256
    assert certs.key_type_args(None) == certs.key_type_args("ec256")
    assert certs.key_type_args("") == certs.key_type_args("ec256")
    assert certs.key_type_args("dsa1024") == certs.key_type_args("ec256")


def test_schema_default_is_p384():
    assert LetsEncryptIn(domains=["a.example.com"]).key_type == "ec384"
    with pytest.raises(ValidationError):
        LetsEncryptIn(domains=["a.example.com"], key_type="dsa1024")


def test_build_command_uses_stored_key_type(db):
    c = Certificate(name="x", provider="letsencrypt", domains=["x.example.com"])
    db.add(c)
    db.flush()
    assert c.key_type == "ec384"                       # ORM default for new rows
    cmd, _cred, _timeout = certs.build_command(db, c, force=False)
    assert cmd[cmd.index("--elliptic-curve") + 1] == "secp384r1"
    c.key_type = "rsa4096"
    cmd, _cred, _timeout = certs.build_command(db, c, force=True)
    assert cmd[cmd.index("--rsa-key-size") + 1] == "4096" and "--elliptic-curve" not in cmd


def test_import_sanitizes_key_type():
    assert transfer._cert_key_type({"key_type": "rsa3072"}) == "rsa3072"
    assert transfer._cert_key_type({"key_type": "secp256k1; rm -rf /"}) == "ec256"
    assert transfer._cert_key_type({"key_type": 42}) == "ec256"
    assert transfer._cert_key_type({}) == "ec256"      # 1.1.0 files have no key_type


def test_api_request_change_and_limits(db, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app
    db.add(User(username="admin", password_hash=hash_password("adminpasswort"), recovery_codes=[]))
    custom = Certificate(name="eigenes", provider="custom", domains=["nas.home.arpa"])
    db.add(custom)
    db.commit()
    custom_id = custom.id
    monkeypatch.setattr(certs, "request_async", lambda cert_id, force=False: True)
    with TestClient(app) as c:
        c.headers["X-Proxavium"] = "1"
        assert c.post("/api/auth/login", json={"username": "admin", "password": "adminpasswort"}).status_code == 200
        r = c.post("/api/certificates/letsencrypt", json={"domains": ["neu.example.com"]})
        assert r.status_code == 200 and r.json()["key_type"] == "ec384"
        cert_id = r.json()["id"]
        r = c.post("/api/certificates/letsencrypt",
                   json={"domains": ["alt.example.com"], "key_type": "ec256"})
        assert r.status_code == 200 and r.json()["key_type"] == "ec256"
        r = c.post(f"/api/certificates/{cert_id}/key-type", json={"key_type": "rsa3072"})
        assert r.status_code == 200 and r.json()["key_type"] == "rsa3072"
        assert c.post(f"/api/certificates/{cert_id}/key-type", json={"key_type": "x25519"}).status_code == 422
        assert c.post(f"/api/certificates/{custom_id}/key-type", json={"key_type": "ec384"}).status_code == 400
        rows = c.get("/api/audit").json()
    assert any(r["action"] == "cert.update" and "RSA 3072" in (r.get("detail") or "") for r in rows)
    assert any(r["action"] == "cert.request" and "ECDSA P-384" in (r.get("detail") or "") for r in rows)
