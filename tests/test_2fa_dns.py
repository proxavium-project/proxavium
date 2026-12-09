import time

import pyotp
import pytest
from pydantic import ValidationError
from sqlalchemy import text

from app import certs, crypto, db as dbm
from app.db import Certificate, DnsCredential, User
from app.dns_providers import PROVIDERS
from app.schemas import LetsEncryptIn
from app.security import hash_password, new_recovery_codes, verify_second_factor


def make_user(db, secret):
    codes, hashes = new_recovery_codes()
    u = User(username="anna", password_hash=hash_password("x" * 10), totp_secret=crypto.encrypt(secret),
             totp_enabled=True, totp_last_step=0, recovery_codes=hashes)
    db.add(u)
    db.flush()
    return u, codes


def test_totp_accepts_current_and_rejects_replay(db):
    secret = pyotp.random_base32()
    u, _ = make_user(db, secret)
    code = pyotp.TOTP(secret).now()
    assert verify_second_factor(u, code) == "totp"
    db.commit()   # the row lock in verify_second_factor re-reads committed state, like the API does per request
    assert verify_second_factor(u, code) is None          # same code again -> rejected
    db.commit()
    assert verify_second_factor(u, pyotp.TOTP(secret).at(time.time() + 30)) == "totp"  # next window ok
    db.commit()
    assert verify_second_factor(u, "000000") is None


def test_recovery_code_single_use_and_tolerant_format(db):
    u, codes = make_user(db, pyotp.random_base32())
    assert verify_second_factor(u, " " + codes[3].upper().replace("-", "") + " ") == "recovery"
    db.commit()
    assert verify_second_factor(u, codes[3]) is None
    assert len(u.recovery_codes) == 9


def test_secrets_encrypted_at_rest():
    token = crypto.encrypt("geheim")
    assert "geheim" not in token and crypto.decrypt(token) == "geheim"


def test_le_wildcard_needs_dns():
    with pytest.raises(ValidationError):
        LetsEncryptIn(domains=["*.example.org"])
    with pytest.raises(ValidationError):
        LetsEncryptIn(domains=["example.org"], challenge="dns")      # without DNS credentials
    LetsEncryptIn(domains=["*.example.org"], challenge="dns", dns_credential_id=1)


def test_dns_command_and_credentials_file(db):
    cred = DnsCredential(name="ionos", provider="ionos", propagation_seconds=45,
                         data=crypto.encrypt_json({"prefix": "pub", "secret": "s#cret"}))
    db.add(cred)
    db.flush()
    c = Certificate(name="x", provider="letsencrypt", challenge="dns", dns_credential_id=cred.id,
                    domains=["*.example.org", "example.org"])
    db.add(c)
    db.flush()
    cmd, f, timeout = certs.build_command(db, c, force=False)
    assert cmd[cmd.index("--authenticator") + 1] == "dns-ionos"
    assert cmd[cmd.index("--dns-ionos-propagation-seconds") + 1] == "45"
    assert "--webroot" not in cmd and timeout == 645
    assert oct(f.stat().st_mode)[-3:] == "600"
    from certbot.plugins.dns_common import CredentialsConfiguration  # this is how certbot reads the file
    conf = CredentialsConfiguration(str(f), lambda v: "dns_ionos_" + v)
    assert (conf.conf("prefix"), conf.conf("secret"), conf.conf("endpoint")) == \
        ("pub", "s#cret", "https://api.hosting.ionos.com")


@pytest.mark.parametrize("pid", list(PROVIDERS))
def test_every_provider_plugin_is_installed(pid):
    from importlib.metadata import entry_points
    names = {e.name for e in entry_points(group="certbot.plugins")}
    assert PROVIDERS[pid].plugin in names


def test_schema_upgrade_from_first_version():
    """A database from the first version (without 2FA/DNS columns) is upgraded at startup."""
    dbm.Base.metadata.drop_all(dbm.engine)
    with dbm.engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (id SERIAL PRIMARY KEY, username VARCHAR(64) UNIQUE NOT NULL, "
                          "password_hash VARCHAR(255) NOT NULL, created_at TIMESTAMPTZ)"))
        conn.execute(text("CREATE TABLE certificates (id SERIAL PRIMARY KEY, name VARCHAR(128) NOT NULL, "
                          "provider VARCHAR(16) NOT NULL, domains JSONB, status VARCHAR(16), expires_at TIMESTAMPTZ, "
                          "issuer VARCHAR(255), last_error TEXT, created_at TIMESTAMPTZ, updated_at TIMESTAMPTZ)"))
        conn.execute(text("INSERT INTO users (username, password_hash) VALUES ('alt', 'x')"))
    dbm.init_db()
    dbm.init_db()  # twice: must be idempotent
    s = dbm.SessionLocal()
    u = s.query(User).one()
    assert u.username == "alt" and u.totp_enabled is False and u.recovery_codes == []
    cols = {c["name"] for c in __import__("sqlalchemy").inspect(dbm.engine).get_columns("proxy_hosts")}
    assert {"target_label", "http3"} <= cols
    s.close()
