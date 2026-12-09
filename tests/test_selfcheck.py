"""Restore safety: the consistency check and the refusal to generate a new secret key while
encrypted data exists (database restored without /data/secret.key)."""
import pytest

from app import crypto, main, selfcheck
from app.certs import cert_dir
from app.config import settings
from app.db import Certificate, DnsCredential


@pytest.fixture(autouse=True)
def english():
    """The assertions below use the English messages."""
    from app import i18n
    i18n.set_language("en")
    yield
    i18n.set_language("de")


@pytest.fixture()
def key_aside():
    """Temporarily remove secret.key (as after restoring an empty /data)."""
    path = settings.data_dir / "secret.key"
    crypto._fernet()                       # make sure a key exists first
    saved = path.read_bytes()
    path.unlink()
    crypto.reload_key()
    yield path
    path.write_bytes(saved)
    crypto.forbid_new_key(False)
    crypto.reload_key()
    main.secret_key_missing = 0


def _lines(fn):
    out = []
    rc = fn(out.append)
    return rc, "\n".join(out)


def test_selfcheck_ok(db):
    db.add(DnsCredential(name="ionos", provider="ionos", data=crypto.encrypt_json({"prefix": "p", "secret": "s"})))
    db.commit()
    rc, text = _lines(selfcheck.run)
    assert rc == 0, text
    assert "1 stored secret(s) decrypted" in text


def test_selfcheck_detects_missing_key_and_never_creates_one(db, key_aside):
    db.add(DnsCredential(name="ionos", provider="ionos", data=crypto.encrypt_json({"prefix": "p", "secret": "s"})))
    db.commit()
    key_aside.unlink()
    rc, text = _lines(selfcheck.run)
    assert rc == 1 and "cannot be decrypted" in text
    assert not key_aside.exists()


def test_selfcheck_detects_wrong_key(db, key_aside):
    db.add(DnsCredential(name="ionos", provider="ionos", data=crypto.encrypt_json({"prefix": "p", "secret": "s"})))
    db.commit()
    key_aside.unlink()
    crypto.reload_key()
    from cryptography.fernet import Fernet
    key_aside.write_text(Fernet.generate_key().decode())
    rc, text = _lines(selfcheck.run)
    assert rc == 1 and "cannot decrypt DNS credentials 'ionos'" in text


def test_selfcheck_detects_missing_certificate_files(db):
    c = Certificate(name="a.example.org", provider="letsencrypt", domains=["a.example.org"], status="valid")
    db.add(c)
    db.commit()
    rc, text = _lines(selfcheck.run)
    assert rc == 1 and "fullchain.pem/privkey.pem missing" in text
    d = cert_dir(c)
    d.mkdir(parents=True, exist_ok=True)
    (d / "fullchain.pem").write_text("x")
    (d / "privkey.pem").write_text("x")
    rc, text = _lines(selfcheck.run)
    assert rc == 1 and "renewal configuration missing" in text


def test_startup_refuses_new_key_while_secrets_exist(db, key_aside):
    db.add(DnsCredential(name="ionos", provider="ionos", data=crypto.encrypt_json({"prefix": "p", "secret": "s"})))
    db.commit()
    key_aside.unlink()
    main._check_secret_key()
    assert main.secret_key_missing == 1
    assert not key_aside.exists()                         # no fresh key that would orphan the secrets
    with pytest.raises(crypto.SecretError):
        crypto.encrypt("new secret")
    assert not key_aside.exists()


def test_startup_creates_key_on_fresh_installation(db, key_aside):
    key_aside.unlink(missing_ok=True)
    main._check_secret_key()
    assert main.secret_key_missing == 0 and key_aside.exists()
