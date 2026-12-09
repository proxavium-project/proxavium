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
from .i18n import _


def stored_secrets(db: Session) -> list[tuple[str, str, bool]]:
    """All encrypted values in the database as (label, token, is_json)."""
    out: list[tuple[str, str, bool]] = []
    for u in db.scalars(select(User).where(User.totp_secret.is_not(None))):
        if u.totp_secret:
            out.append((_("2FA-Secret von {user}", user=u.username), u.totp_secret, False))
    for c in db.scalars(select(DnsCredential)):
        out.append((_("DNS-Zugang „{name}“", name=c.name), c.data, True))
    s = get_settings(db)
    for ch in s.get("notify_channels") or []:
        if ch.get("secret"):
            out.append((_("Benachrichtigungskanal „{name}“", name=ch.get("name") or ch.get("id")), ch["secret"], True))
    if s.get("crowdsec_password"):
        out.append((_("CrowdSec-Passwort"), s["crowdsec_password"], False))
    return out


def certificate_problems(db: Session) -> list[str]:
    problems = []
    for c in db.scalars(select(Certificate).order_by(Certificate.id)):
        if c.status != "valid":
            continue
        if not cert_files(c):
            problems.append(_("Zertifikat #{id} „{name}“: fullchain.pem/privkey.pem fehlen", id=c.id, name=c.name))
        elif c.provider == "letsencrypt" and not (settings.letsencrypt_dir / "renewal" / f"{_le_name(c.id)}.conf").exists():
            problems.append(_("Zertifikat #{id} „{name}“: certbot-Erneuerungskonfiguration fehlt, die Erneuerung wird scheitern", id=c.id, name=c.name))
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
    report(not missing, _("Datenbankschema: Tabellen fehlen: {tables}", tables=", ".join(sorted(missing))) if missing
           else _("Datenbankschema"))
    if missing:
        return 1

    with session_scope() as db:
        count = lambda model: db.scalar(select(func.count()).select_from(model))  # noqa: E731
        out("      " + _("{users} Benutzer, {hosts} Hosts, {streams} Streams, {certs} Zertifikate, {acls} Zugriffslisten",
                          users=count(User), hosts=count(ProxyHost), streams=count(Stream), certs=count(Certificate),
                          acls=count(AccessList)))

        secrets = stored_secrets(db)
        source = crypto.key_source()
        if not source:
            path = settings.data_dir / "secret.key"
            report(not secrets, _("Schlüssel: weder PROXAVIUM_SECRET_KEY noch {path} – {n} gespeicherte Geheimnisse lassen sich nicht entschlüsseln",
                                  path=path, n=len(secrets)) if secrets
                   else _("Schlüssel: weder PROXAVIUM_SECRET_KEY noch {path} (noch nichts verschlüsselt)", path=path))
        else:
            bad = []
            for label, token, is_json in secrets:
                try:
                    crypto.decrypt_json(token) if is_json else crypto.decrypt(token)
                except crypto.SecretError:
                    bad.append(label)
            origin = "PROXAVIUM_SECRET_KEY" if source == "env" else "secret.key"
            report(not bad, _("Schlüssel aus {origin}: {n} gespeicherte Geheimnisse entschlüsselt", origin=origin, n=len(secrets))
                   if not bad else _("Schlüssel aus {origin}: nicht entschlüsselbar: {labels}", origin=origin, labels=", ".join(bad)))

        problems = certificate_problems(db)
        for p in problems:
            report(False, p)
        if not problems:
            report(True, _("Zertifikatsdateien"))

    out("" if not failed else _("{n} Problem(e) gefunden", n=failed))
    return 1 if failed else 0


if __name__ == "__main__":
    from . import i18n
    with session_scope() as _db:
        i18n.set_language(get_settings(_db).get("language", "de"))   # same language as the installation
    sys.exit(run())
