"""Export and import of the configuration: round trips, encryption, merge conflicts, dry run,
rollback when nginx refuses, snapshots and the API with re-confirmation."""
import datetime as dt
import json
import os
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import func, select

from app import certs, crypto, nginx, transfer
from app import db as dbm
from app.config import settings
from app.db import AccessList, Certificate, DnsCredential, ProxyHost, Setting, Stream, User
from app.schemas import ProxyHostIn, StreamIn
from app.security import hash_password, htpasswd_hash

PASS = "correct horse battery staple"


def _pem(domains):
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def _le_lineage(c):
    """Lays out a certbot lineage for certificate c, like certbot does."""
    chain, key = _pem(c.domains)
    le, name = settings.letsencrypt_dir, certs._le_name(c.id)
    (le / "archive" / name).mkdir(parents=True, exist_ok=True)
    (le / "live" / name).mkdir(parents=True, exist_ok=True)
    (le / "renewal").mkdir(parents=True, exist_ok=True)
    for f, data in {"fullchain1.pem": chain, "cert1.pem": chain, "chain1.pem": chain, "privkey1.pem": key}.items():
        (le / "archive" / name / f).write_bytes(data)
        link = le / "live" / name / f.replace("1.pem", ".pem")
        if not link.exists():
            os.symlink(f"../../archive/{name}/{f}", link)
    (le / "renewal" / f"{name}.conf").write_text(
        f"archive_dir = {le}/archive/{name}\ncert = {le}/live/{name}/cert.pem\nprivkey = {le}/live/{name}/privkey.pem\n"
        f"[renewalparams]\naccount = abc123\n")
    acc = le / "accounts" / "acme-v02.api.letsencrypt.org" / "directory" / "abc123"
    acc.mkdir(parents=True, exist_ok=True)
    (acc / "private_key.json").write_text('{"k": "account"}')
    c.status, c.expires_at = "valid", dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60)


@pytest.fixture()
def setup(db):
    """A small but complete configuration."""
    shutil.rmtree(settings.letsencrypt_dir, ignore_errors=True)
    shutil.rmtree(settings.custom_cert_dir, ignore_errors=True)
    settings.ensure_dirs()
    dns = DnsCredential(name="ionos", provider="ionos", data=crypto.encrypt_json({"prefix": "p", "secret": "s3cret"}))
    db.add(dns)
    db.flush()
    le = Certificate(name="example.com", provider="letsencrypt", challenge="dns", dns_credential_id=dns.id,
                     domains=["example.com", "*.example.com"], key_type="rsa3072")
    custom = Certificate(name="intranet", provider="custom", domains=["nas.home.arpa"])
    db.add_all([le, custom])
    db.flush()
    _le_lineage(le)
    chain, key = _pem(["nas.home.arpa"])
    certs.save_custom(custom, chain, key)
    acl = AccessList(name="LAN only", rules=[{"action": "allow", "address": "10.0.0.0/8"}],
                     users=[{"username": "alice", "hash": htpasswd_hash("alicepw")}])
    db.add(acl)
    db.flush()
    host = lambda **kw: ProxyHost(**ProxyHostIn(**kw).model_dump())  # noqa: E731 - same normalisation as the API
    db.add_all([
        host(domains=["cloud.example.com"], servers=[{"address": "10.0.10.11:8080"}], certificate_id=le.id,
             comment="Nextcloud", target_label="DOCKER01"),
        host(domains=["nas.home.arpa"], servers=[{"address": "10.0.10.14:5000"}], certificate_id=custom.id,
             access_list_id=acl.id),
        host(kind="redirect", domains=["old.example.com"], redirect_target="https://cloud.example.com"),
        Stream(**StreamIn(listen_port=1883, protocol="tcp", servers=[{"address": "10.0.10.13:1883"}],
                          access_list_id=acl.id).model_dump()),
        Setting(key="checks_expected", value=["203.0.113.10"]),
        Setting(key="crowdsec_password", value=crypto.encrypt("lapi-pw")),
        Setting(key="notify_channels", value=[{"id": "abc", "type": "ntfy", "name": "Handy", "enabled": True, "kinds": [],
                                                "config": {"url": "https://ntfy.sh", "topic": "x"},
                                                "secret": crypto.encrypt_json({"token": "tk"})}]),
        User(username="admin", password_hash=hash_password("adminpasswort"), recovery_codes=[]),
    ])
    db.commit()
    return {"le": le, "custom": custom}


def _wipe(db):
    """Fresh instance: empty database and no certificate files (the secret key stays)."""
    db.close()
    dbm.Base.metadata.drop_all(dbm.engine)
    dbm.init_db()
    shutil.rmtree(settings.letsencrypt_dir, ignore_errors=True)
    shutil.rmtree(settings.custom_cert_dir, ignore_errors=True)
    settings.ensure_dirs()


def _count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def _strip(doc):
    """Comparable view of an export (without time stamps and volatile certificate state)."""
    doc = json.loads(json.dumps(doc))
    doc.pop("created_at", None)
    doc.pop("encrypted", None)
    for c in doc["certificates"]:
        c.pop("status"), c.pop("expires_at"), c.pop("issuer")
    return doc


def test_round_trip_with_secrets(db, setup):
    doc = transfer.build(db, include_secrets=True, include_users=True, passphrase=PASS)
    raw = transfer.dumps(doc)
    assert b"s3cret" not in raw and b"PRIVATE KEY" not in raw and b"lapi-pw" not in raw     # secrets only encrypted
    _wipe(db)
    s = dbm.SessionLocal()
    bundle = transfer.parse(raw, PASS)
    res = transfer.execute(s, bundle, transfer.Options(mode="replace", include_settings=True), dry_run=False)
    assert res["nginx"]["ok"] and res["counts"]["proxy_hosts"]["add"] == 3 and res["counts"]["users"]["add"] == 1
    s.close()
    s = dbm.SessionLocal()
    again = transfer.build(s, include_secrets=True, include_users=True, passphrase=PASS)
    assert _strip(again) == _strip(doc)
    a = transfer.unseal(doc["encrypted"], PASS, transfer.public_digest(doc))
    b = transfer.unseal(again["encrypted"], PASS, transfer.public_digest(again))
    assert a["dns_credentials"] == b["dns_credentials"] and a["notify_channels"] == b["notify_channels"]
    assert a["access_list_users"] == b["access_list_users"] and a["users"] == b["users"]
    assert a["settings"]["crowdsec_password"] == "lapi-pw" == b["settings"]["crowdsec_password"]
    for c in s.scalars(select(Certificate)):
        assert c.status == "valid" and certs.cert_files(c)          # material restored, also the LE lineage
    le = s.scalars(select(Certificate).where(Certificate.provider == "letsencrypt")).one()
    assert le.key_type == "rsa3072"                       # requested key type survives the round trip
    conf = (settings.letsencrypt_dir / "renewal" / f"{certs._le_name(le.id)}.conf").read_text()
    assert f"/live/{certs._le_name(le.id)}/cert.pem" in conf
    assert (settings.letsencrypt_dir / "accounts" / "acme-v02.api.letsencrypt.org" / "directory" / "abc123"
            / "private_key.json").exists()
    s.close()


def test_without_secrets_keeps_local_credentials(db, setup):
    raw = transfer.dumps(transfer.build(db, include_secrets=False))
    assert b"s3cret" not in raw and b"tk" not in raw and b'"encrypted"' not in raw
    res = transfer.execute(db, transfer.parse(raw), transfer.Options(mode="replace", include_settings=True), dry_run=False)
    assert not res["conflicts"]
    assert all(c["add"] == c["replace"] == c["remove"] == 0 for c in res["counts"].values())   # nothing to do
    assert crypto.decrypt_json(db.scalars(select(DnsCredential)).one().data)["secret"] == "s3cret"
    assert db.scalars(select(AccessList)).one().users[0]["username"] == "alice"


def test_passphrase(db, setup):
    raw = transfer.dumps(transfer.build(db, include_secrets=True, passphrase=PASS))
    with pytest.raises(transfer.PassphraseNeeded):
        transfer.parse(raw)
    with pytest.raises(transfer.TransferError, match="Passphrase"):
        transfer.parse(raw, "wrong passphrase!!")
    with pytest.raises(transfer.TransferError):
        transfer.build(db, include_secrets=True)                    # no passphrase


def test_invalid_files(db, setup):
    doc = transfer.build(db, include_secrets=False)
    for broken in (b"no json", json.dumps({"format": "other"}).encode(),
                   transfer.dumps({**doc, "format_version": 99}),
                   transfer.dumps({**doc, "proxy_hosts": doc["proxy_hosts"] + [dict(doc["proxy_hosts"][0])]}),
                   transfer.dumps({**doc, "proxy_hosts": [{**doc["proxy_hosts"][0], "certificate": "cert-99"}]}),
                   transfer.dumps({**doc, "proxy_hosts": [{**doc["proxy_hosts"][0], "client_max_body_size": "1g; evil"}]})):
        with pytest.raises(transfer.TransferError):
            transfer.parse(broken)


def test_merge_conflicts_and_decisions(db, setup):
    doc = transfer.build(db, include_secrets=False)
    host = next(h for h in doc["proxy_hosts"] if h["domains"] == ["cloud.example.com"])
    host["servers"] = [{"address": "10.0.99.1:8080"}]
    doc["proxy_hosts"].append({**host, "ref": "host-new", "domains": ["new.example.com"], "certificate": None})
    raw = transfer.dumps(doc)
    db.query(ProxyHost).filter(ProxyHost.kind == "redirect").delete()      # local only: stays in merge mode
    db.add(ProxyHost(**ProxyHostIn(domains=["local.example.com"], servers=[{"address": "10.0.0.5:80"}]).model_dump()))
    db.commit()

    plan = transfer.execute(db, transfer.parse(raw), transfer.Options(), dry_run=True)
    assert [c["id"] for c in plan["conflicts"]] == [f"host:{host['ref']}"]
    assert plan["conflicts"][0]["decision"] == "keep" and "10.0.99.1" in plan["conflicts"][0]["imported"]
    assert plan["conflicts"][0]["fields"] == ["servers"]
    assert plan["counts"]["proxy_hosts"]["add"] == 2 and plan["nginx"]["ok"]       # new + old redirect
    assert _count(db, ProxyHost) == 3                                              # dry run left no trace

    opts = transfer.Options(decisions={f"host:{host['ref']}": "import"})
    transfer.execute(db, transfer.parse(raw), opts, dry_run=False)
    hosts = {h.domains[0]: h for h in db.scalars(select(ProxyHost))}
    assert hosts["cloud.example.com"].servers[0]["address"] == "10.0.99.1:8080"
    assert hosts["cloud.example.com"].certificate_id is not None                  # still points at the local cert
    assert {"new.example.com", "local.example.com", "old.example.com"} <= set(hosts)

    transfer.execute(db, transfer.parse(raw), transfer.Options(mode="replace"), dry_run=False)
    assert "local.example.com" not in {h.domains[0] for h in db.scalars(select(ProxyHost))}   # replace removes


def test_nginx_refusal_rolls_back(db, setup):
    doc = transfer.build(db, include_secrets=True, passphrase=PASS)
    # editing the plain part invalidates the binding (SEC-025): re-seal like an editor with the passphrase
    secret = transfer.unseal(doc["encrypted"], PASS, transfer.public_digest(doc))
    doc["proxy_hosts"].append({**doc["proxy_hosts"][0], "ref": "host-bad", "domains": ["bad.example.com"],
                               "custom_config": "this_is_no_directive on;"})
    doc["encrypted"] = transfer.seal(secret, PASS, transfer.public_digest(doc))
    raw = transfer.dumps(doc)
    _wipe(db)
    s = dbm.SessionLocal()
    plan = transfer.execute(s, transfer.parse(raw, PASS), transfer.Options(mode="replace"), dry_run=True)
    assert not plan["nginx"]["ok"] and "this_is_no_directive" in plan["nginx"]["error"]
    with pytest.raises(nginx.ConfigError):
        transfer.execute(s, transfer.parse(raw, PASS), transfer.Options(mode="replace"), dry_run=False)
    s.close()
    s = dbm.SessionLocal()
    assert _count(s, ProxyHost) == 0 and _count(s, Certificate) == 0
    assert not list((settings.letsencrypt_dir / "archive").glob("*")) and not list(settings.custom_cert_dir.glob("*"))
    s.close()


def test_snapshot_and_undo(db, setup):
    doc = transfer.build(db, include_secrets=False)
    doc["proxy_hosts"] = doc["proxy_hosts"][:1]
    res = transfer.execute(db, transfer.parse(transfer.dumps(doc)), transfer.Options(mode="replace"), dry_run=False)
    assert res["snapshot"] and _count(db, ProxyHost) == 1
    snap = transfer.snapshot_dir() / res["snapshot"]
    assert oct(snap.stat().st_mode)[-3:] == "600" and b"s3cret" not in snap.read_bytes()
    assert [s["name"] for s in transfer.list_snapshots()][0] == res["snapshot"]
    bundle = transfer.parse(transfer.read_snapshot(res["snapshot"]))         # instance key, no passphrase
    transfer.execute(db, bundle, transfer.Options(mode="replace", include_settings=True, prefer_import=True), dry_run=False)
    assert _count(db, ProxyHost) == 3 and _count(db, Stream) == 1
    with pytest.raises(transfer.TransferError):
        transfer.read_snapshot("../../etc/passwd")


def test_api_flow_with_reconfirmation(db, setup):
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as client:
        client.headers["X-Proxavium"] = "1"
        assert client.post("/api/auth/login", json={"username": "admin", "password": "adminpasswort"}).status_code == 200
        assert client.post("/api/transfer/export", json={}).status_code == 200                 # no secrets: no confirmation
        body = {"include_secrets": True, "passphrase": PASS, "password": "wrong"}
        assert client.post("/api/transfer/export", json=body).status_code == 400
        assert client.post("/api/transfer/export", json={**body, "passphrase": "short", "password": "adminpasswort"}).status_code == 422
        r = client.post("/api/transfer/export", json={**body, "password": "adminpasswort"})
        assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
        raw = r.content
        r = client.post("/api/transfer/upload", files={"file": ("x.json", raw)})
        assert r.status_code == 400 and r.json()["passphrase_needed"]
        r = client.post("/api/transfer/upload", files={"file": ("x.json", raw)}, data={"passphrase": PASS})
        assert r.status_code == 200 and r.json()["plan"]["nginx"]["ok"]
        token = r.json()["token"]
        assert client.post("/api/transfer/plan", json={"token": token, "mode": "replace"}).status_code == 200
        assert client.post("/api/transfer/apply", json={"token": token, "password": "wrong"}).status_code == 400
        r = client.post("/api/transfer/apply", json={"token": token, "mode": "replace", "password": "adminpasswort"})
        assert r.status_code == 200 and r.json()["snapshot"] and any("ok" in line for line in r.json()["selfcheck"])
        assert client.post("/api/transfer/plan", json={"token": token}).status_code == 400   # used up
        assert client.get("/api/transfer/snapshots").json()
