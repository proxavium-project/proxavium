import datetime as dt

import pyotp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from app import certs, crypto, nginx
from app.db import Certificate, ProxyHost


def _make_chain():
    now = dt.datetime.now(dt.timezone.utc)
    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.test")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2).not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test"), x509.DNSName("*.a.test")]), False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    key = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    return pem(leaf) + pem(ca), key


@pytest.fixture()
def cert(db):
    chain, key = _make_chain()
    c = Certificate(name="a", provider="custom", status="pending")
    db.add(c)
    db.flush()
    certs.save_custom(c, chain, key)
    return c


def test_details_chain_ok(cert):
    d = certs.details(cert)
    assert d["chain_ok"] and len(d["chain"]) == 2
    assert d["chain"][0]["san_dns"] == ["a.test", "*.a.test"] and d["chain"][1]["is_ca"]


def test_export_formats(cert):
    full, name, _ = certs.export(cert, "fullchain")
    assert name == "a.test-fullchain.pem" and full.count(b"BEGIN CERTIFICATE") == 2
    assert certs.export(cert, "cert")[0].count(b"BEGIN CERTIFICATE") == 1
    bundle = certs.export(cert, "bundle")[0]
    assert bundle.startswith(b"-----BEGIN PRIVATE KEY") and bundle.count(b"BEGIN CERTIFICATE") == 2
    for legacy in (False, True):
        data, fname, _ = certs.export(cert, "pfx", "geheim", legacy)
        key, leaf, cas = pkcs12.load_key_and_certificates(data, b"geheim")
        assert fname == "a.test.pfx" and leaf.subject.rfc4514_string() == "CN=a.test" and len(cas) == 1
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(certs.export(cert, "pfx", "geheim")[0], b"falsch")


def _host(db, cert, http3, domain):
    h = ProxyHost(domains=[domain], certificate_id=cert.id, http3=http3, health={},
                  servers=[{"address": "127.0.0.1:9", "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}])
    db.add(h)
    db.flush()
    return h


def test_http3_config(db, cert, monkeypatch):
    monkeypatch.setattr(nginx, "has_http3", lambda: True)
    monkeypatch.setattr(nginx, "nginx_version", lambda: (1, 30, 0))
    monkeypatch.setattr(nginx, "ipv6_available", lambda: False)
    a, b, c = _host(db, cert, True, "a.test"), _host(db, cert, True, "b.a.test"), _host(db, cert, False, "c.a.test")
    files = nginx.render(db)
    allconf = "".join(files.values())
    listens = [line.strip() for line in allconf.splitlines() if line.strip().startswith("listen")]
    assert sum("reuseport" in line for line in listens) == 1   # nginx allows reuseport only once per port
    assert "listen 443 quic reuseport default_server;" in files["http.d/00-default.conf"]
    for h in (a, b):
        conf = files[f"http.d/host-{h.id}.conf"]
        assert "listen 443 quic;" in conf and "http3 on;" in conf and "Alt-Svc 'h3=\":443\"; ma=86400'" in conf
    assert "quic" not in files[f"http.d/host-{c.id}.conf"] and "Alt-Svc" not in files[f"http.d/host-{c.id}.conf"]


def test_http3_off_without_module_or_cert(db, cert, monkeypatch):
    monkeypatch.setattr(nginx, "has_http3", lambda: False)
    _host(db, cert, True, "a.test")
    assert "quic" not in "".join(nginx.render(db).values())
    monkeypatch.setattr(nginx, "has_http3", lambda: True)
    db.query(ProxyHost).update({"certificate_id": None})
    assert "quic" not in "".join(nginx.render(db).values())     # no HTTP/3 without a certificate


def test_export_requires_reauth_and_2fa(db, cert):
    from fastapi.testclient import TestClient

    from app.db import User
    from app.main import app
    from app.security import hash_password
    secret = pyotp.random_base32()
    db.add(User(username="anna", password_hash=hash_password("passwort123"), totp_secret=crypto.encrypt(secret),
                totp_enabled=True, recovery_codes=[]))
    db.commit()
    with TestClient(app) as client:
        client.headers["X-Proxavium"] = "1"
        code = pyotp.TOTP(secret).now()
        assert client.post("/api/auth/login", json={"username": "anna", "password": "passwort123",
                                                    "totp": code}).status_code == 200
        url = f"/api/certificates/{cert.id}/export"
        assert client.post(url, json={"format": "fullchain"}).status_code == 200          # public: no confirmation needed
        assert client.post(url, json={"format": "key", "password": "passwort123"}).status_code == 400  # 2FA missing
        nxt = pyotp.TOTP(secret).at(dt.datetime.now().timestamp() + 30)
        r = client.post(url, json={"format": "key", "password": "passwort123", "totp": nxt})
        assert r.status_code == 200 and r.content.startswith(b"-----BEGIN PRIVATE KEY")
        # the same code a second time -> rejected
        assert client.post(url, json={"format": "key", "password": "passwort123", "totp": nxt}).status_code == 400
