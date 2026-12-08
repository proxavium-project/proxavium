"""Consistency check of an installation, mainly after restoring a backup:

    docker compose exec proxavium python -m app.selfcheck

Checks that the database schema is there, that every stored secret can be decrypted with the
current key and that every certificate has its files (and certbot its renewal configuration).
Never creates a key. Exit code 0 when everything is fine, 1 otherwise."""
from __future__ import annotations

import sys

from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from . import crypto
from .certs import _le_name, cert_files
from .config import settings
from .db import AccessList, Certificate, DnsCredential, ProxyHost, Stream, User, engine, get_settings, session_scope


def stored_secrets(db: Session) -> list[tuple[str, str, bool]]:
    """All encrypted values in the database as (label, token, is_json)."""
    out: list[tuple[str, str, bool]] = []
    for u in db.scalars(select(User).where(User.totp_secret.is_not(None))):
        if u.totp_secret:
            out.append((f"2FA secret of user {u.username}", u.totp_secret, False))
    for c in db.scalars(select(DnsCredential)):
        out.append((f"DNS credentials {c.name!r}", c.data, True))
    s = get_settings(db)
    for ch in s.get("notify_channels") or []:
        if ch.get("secret"):
            out.append((f"notification channel {ch.get('name') or ch.get('id')!r}", ch["secret"], True))
    if s.get("crowdsec_password"):
        out.append(("CrowdSec password", s["crowdsec_password"], False))
    return out


def certificate_problems(db: Session) -> list[str]:
    problems = []
    for c in db.scalars(select(Certificate).order_by(Certificate.id)):
        if c.status != "valid":
            continue
        if not cert_files(c):
            problems.append(f"certificate #{c.id} {c.name!r}: fullchain.pem/privkey.pem missing")
        elif c.provider == "letsencrypt" and not (settings.letsencrypt_dir / "renewal" / f"{_le_name(c.id)}.conf").exists():
            problems.append(f"certificate #{c.id} {c.name!r}: certbot renewal configuration missing, renewal will fail")
    return problems


def run(out=print) -> int:
    previous = crypto.forbid_new_key()          # a check must never create a key
    crypto.reload_key()                          # check the key as it is on disk now
    try:
        return _run(out)
    finally:
        crypto.forbid_new_key(previous)


def _run(out) -> int:
    failed = 0

    def report(ok: bool, text: str) -> None:
        nonlocal failed
        failed += not ok
        out(f"{'ok   ' if ok else 'FAIL '} {text}")

    tables = set(inspect(engine).get_table_names())
    missing = {"users", "proxy_hosts", "certificates", "settings"} - tables
    report(not missing, "database schema" + (f": tables missing: {', '.join(sorted(missing))}" if missing else ""))
    if missing:
        return 1

    with session_scope() as db:
        count = lambda model: db.scalar(select(func.count()).select_from(model))  # noqa: E731
        out(f"      {count(User)} users, {count(ProxyHost)} hosts, {count(Stream)} streams, "
            f"{count(Certificate)} certificates, {count(AccessList)} access lists")

        secrets = stored_secrets(db)
        source = crypto.key_source()
        if not source:
            report(not secrets, f"secret key: neither PROXAVIUM_SECRET_KEY nor {settings.data_dir / 'secret.key'}"
                   + (f" - {len(secrets)} stored secret(s) cannot be decrypted" if secrets else " (nothing encrypted yet)"))
        else:
            bad = []
            for label, token, is_json in secrets:
                try:
                    crypto.decrypt_json(token) if is_json else crypto.decrypt(token)
                except crypto.SecretError:
                    bad.append(label)
            report(not bad, f"secret key from {'PROXAVIUM_SECRET_KEY' if source == 'env' else 'secret.key'}: "
                   + (f"{len(secrets)} stored secret(s) decrypted" if not bad else "cannot decrypt " + ", ".join(bad)))

        problems = certificate_problems(db)
        for p in problems:
            report(False, p)
        if not problems:
            report(True, "certificate files")

    out("" if not failed else f"{failed} problem(s) found")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run())
