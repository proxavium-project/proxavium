"""Export and import of the complete configuration (Settings → Export & import).

File format: one JSON document, ``format_version`` 1.

* Header: format, version, Proxavium version, time, instance and what the file contains.
* Plain configuration: DNS credentials (without values), certificates (metadata), access lists
  (without password hashes), proxy hosts, streams, notification channels (without secrets) and
  settings. Entries refer to each other by export-local ``ref`` strings, never by database IDs.
* Optional ``encrypted`` block: DNS credential values, channel secrets, access list password hashes,
  the CrowdSec password, certificate material (complete certbot lineages incl. the ACME account)
  and optionally users. Encrypted with a passphrase (scrypt + AES-256-GCM) so that another instance
  can read it; snapshots taken before an import use the instance key instead.

Import: ``parse()`` → ``execute(dry_run=True)`` for the preview (the complete import incl. certificate
files and ``nginx -t``, then everything is rolled back) → ``execute(dry_run=False)``.
"Replace" is "merge with every conflict resolved in favour of the import" plus removing local entries
that are not in the import. Local users are never removed.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import secrets as pysecrets
import shutil
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from pydantic import ValidationError
from sqlalchemy import delete as sa_delete
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import certs, crypto, nginx, notify
from .config import settings
from .db import (DEFAULT_SETTINGS, AccessList, Certificate, DnsCredential, ProxyHost, Setting, Stream, User,
                 UserSession, audit, get_settings)
from .dns_providers import PROVIDERS
from .i18n import _
from .schemas import (USERNAME_RE, AccessRule, ChannelIn, CrowdsecConfigIn, DnssecSettingsIn, ProxyHostIn, SettingsIn,
                      StreamIn)

log = logging.getLogger("proxavium.transfer")

FORMAT = "proxavium-export"
FORMAT_VERSION = 2   # 2: the encrypted block is bound to the plain part (AAD)
MAX_SIZE = 50 * 1024 * 1024
AAD = b"proxavium-export-v1"
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
SNAPSHOT_KEEP = 5

ENTITIES = ["dns_credentials", "certificates", "access_lists", "notify_channels", "proxy_hosts", "streams",
            "users", "settings"]
SETTINGS_KEYS = [k for k in DEFAULT_SETTINGS if k != "notify_channels"] + \
    ["crowdsec_url", "crowdsec_machine", "crowdsec_verify_tls"]
SETTINGS_TYPES = {"crowdsec_url": str, "crowdsec_machine": str, "crowdsec_verify_tls": bool,
                  **{k: type(v) for k, v in DEFAULT_SETTINGS.items()}}
HOST_FIELDS = [f for f in ProxyHostIn.model_fields if f not in ("certificate_id", "access_list_id")]
STREAM_FIELDS = [f for f in StreamIn.model_fields if f != "access_list_id"]


class TransferError(Exception):
    """Problem with the file or the import, shown to the user as is."""


class PassphraseNeeded(TransferError):
    pass


# --------------------------------------------------------------------------- Encryption
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())


def public_digest(doc: dict) -> bytes:
    """Canonical hash of the plain part of the file. Since format version 2 it goes into the
    authenticated data (AAD), so the encrypted block only decrypts together with an unmodified
    plain part - silently editing ACLs or upstreams around the encryption is then detected."""
    import hashlib
    plain = {k: v for k, v in doc.items() if k != "encrypted"}
    return hashlib.sha256(json.dumps(plain, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).digest()


def seal(payload: dict, passphrase: str | None, bind: bytes = b"") -> dict:
    """Encrypts the secret part. Without passphrase: instance key (only for local snapshots).
    ``bind`` ties the block to the plain part of the file: AES-GCM carries it as AAD, the
    instance key (Fernet, no AAD) stores it inside the encrypted payload instead."""
    if passphrase is None:
        return {"kdf": "instance", "data": crypto.encrypt_json({"payload": payload, "bound": bind.hex()})}
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(passphrase, salt, **SCRYPT)
    data = AESGCM(key).encrypt(nonce, json.dumps(payload, separators=(",", ":")).encode(), AAD + bind)
    return {"kdf": "scrypt", **SCRYPT, "salt": _b64(salt), "cipher": "AES-256-GCM", "nonce": _b64(nonce),
            "data": _b64(data)}


def unseal(block: dict, passphrase: str | None, bind: bytes = b"", *, require_bound: bool = False) -> dict:
    kdf = block.get("kdf")
    if kdf == "instance":
        try:
            obj = crypto.decrypt_json(block["data"])
        except (crypto.SecretError, KeyError) as e:
            raise TransferError(_("Die Sicherung wurde mit einem anderen Schlüssel dieser Installation verschlüsselt")) from e
        if isinstance(obj, dict) and set(obj) == {"payload", "bound"}:
            if obj["bound"] != bind.hex():
                raise TransferError(_("Passphrase falsch, oder die Datei wurde verändert oder beschädigt"))
            return obj["payload"]
        if require_bound:
            raise TransferError(_("Snapshot ohne Integritätsbindung – bitte einen neueren Snapshot verwenden"))
        return obj   # snapshot from before the binding
    if kdf != "scrypt" or block.get("cipher") != "AES-256-GCM":
        raise TransferError(_("Unbekanntes Verschlüsselungsverfahren in der Datei"))
    if not passphrase:
        raise PassphraseNeeded(_("Die Datei enthält verschlüsselte Geheimnisse – bitte die Passphrase angeben"))
    try:
        n, r, p = int(block["n"]), int(block["r"]), int(block["p"])
        # bounded: no memory exhaustion (128*n*r bytes; own exports use 32 MiB)
        if not (2 ** 10 <= n <= 2 ** 18 and 1 <= r <= 16 and 1 <= p <= 4) or 128 * n * r > 64 * 1024 * 1024:
            raise ValueError
        key = _derive(passphrase, _unb64(block["salt"]), n, r, p)
        plain = AESGCM(key).decrypt(_unb64(block["nonce"]), _unb64(block["data"]), AAD + bind)
        return json.loads(plain)
    except InvalidTag as e:
        raise TransferError(_("Passphrase falsch, oder die Datei wurde verändert oder beschädigt")) from e
    except (KeyError, ValueError, TypeError) as e:
        raise TransferError(_("Der verschlüsselte Teil der Datei ist beschädigt")) from e


# --------------------------------------------------------------------------- Keys used for matching
def cert_key(provider: str, domains: list[str]) -> str:
    return f"{provider}:{','.join(sorted(d.lower() for d in domains))}"


def _cert_key_type(item: dict) -> str:
    """Requested key type from an imported certificate entry. Values go straight into the
    certbot argument whitelist, so anything unknown (hand-edited files, future formats)
    falls back to P-256 - the type every certificate had before it became selectable."""
    kt = item.get("key_type")
    return kt if isinstance(kt, str) and kt in certs.KEY_TYPES else "ec256"


def _protos(p: str) -> set[str]:
    return {"tcp", "udp"} if p == "both" else {p}


# --------------------------------------------------------------------------- Certificate material
def _lineage_paths(name: str) -> list[Path]:
    le = settings.letsencrypt_dir
    return [le / "archive" / name, le / "live" / name, le / "renewal" / f"{name}.conf"]


def _remove_paths(paths: list[Path]) -> None:
    for p in paths:
        try:
            if p.is_symlink() or p.is_file():
                p.unlink()
            elif p.is_dir():
                shutil.rmtree(p)
        except OSError as e:
            log.warning("Could not remove %s: %s", p, e)


def _cert_paths(c: Certificate) -> list[Path]:
    return _lineage_paths(certs._le_name(c.id)) if c.provider == "letsencrypt" else [certs.cert_dir(c)]


def _read_material(c: Certificate) -> dict | None:
    if c.provider == "custom":
        d = certs.cert_dir(c)
        files = {n: _b64((d / n).read_bytes()) for n in ("fullchain.pem", "privkey.pem") if (d / n).is_file()}
        return {"type": "custom", "files": files} if len(files) == 2 else None
    le, name = settings.letsencrypt_dir, certs._le_name(c.id)
    archive, live = le / "archive" / name, le / "live" / name
    if not archive.is_dir():
        return None
    return {"type": "letsencrypt", "lineage": name,
            "archive": {p.name: _b64(p.read_bytes()) for p in sorted(archive.iterdir()) if p.is_file()},
            "live": {p.name: os.readlink(p) for p in sorted(live.iterdir()) if p.is_symlink()} if live.is_dir() else {},
            "renewal": (le / "renewal" / f"{name}.conf").read_text() if (le / "renewal" / f"{name}.conf").is_file() else ""}


def _read_accounts() -> dict[str, str]:
    acc = settings.letsencrypt_dir / "accounts"
    if not acc.is_dir():
        return {}
    return {str(p.relative_to(acc)): _b64(p.read_bytes()) for p in sorted(acc.rglob("*")) if p.is_file()}


def _write_file(path: Path, data: bytes, mode: int, written: list[Path]) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)
    written.append(path)


# certbot executes these as shell commands during renewal. They never belong in an export file,
# so an imported renewal configuration must not bring any along.
_RENEWAL_HOOKS = ("pre_hook", "post_hook", "renew_hook", "deploy_hook", "manual_auth_hook", "manual_cleanup_hook")


def _clean_renewal(text: str, warn: list[str], name: str) -> str:
    kept, dropped = [], []
    for line in text.splitlines():
        key = line.split("=", 1)[0].strip().lower()
        if key in _RENEWAL_HOOKS:
            dropped.append(key)
            continue
        kept.append(line)
    if dropped:
        warn.append(_("Zertifikat „{name}“: Befehle aus der Erneuerungskonfiguration entfernt ({keys})",
                      name=name, keys=", ".join(sorted(set(dropped)))))
    return "\n".join(kept) + ("\n" if text.endswith("\n") else "")


def _write_material(c: Certificate, mat: dict, source_le_dir: str, written: list[Path], warn: list[str]) -> dict:
    """Writes the material of an imported certificate under the new ID. Returns inspect_pem() info."""
    if mat.get("type") == "custom" and c.provider == "custom":
        d = certs.cert_dir(c)
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        written.append(d)
        chain, key = _unb64(mat["files"]["fullchain.pem"]), _unb64(mat["files"]["privkey.pem"])
        info = certs.inspect_pem(chain, key)
        _write_file(d / "fullchain.pem", chain, 0o644, [])
        _write_file(d / "privkey.pem", key, 0o600, [])
        return info
    if mat.get("type") != "letsencrypt" or c.provider != "letsencrypt":
        raise TransferError(_("Zertifikatsmaterial passt nicht zum Zertifikatstyp: {name}", name=c.name))
    old, new = mat["lineage"], certs._le_name(c.id)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", old) or any("/" in n or n.startswith(".") for n in mat["archive"]):
        raise TransferError(_("Ungültige Dateinamen im Zertifikatsmaterial: {name}", name=c.name))
    le = settings.letsencrypt_dir
    archive, live = le / "archive" / new, le / "live" / new
    for d in (archive, live):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        written.append(d)
    for fname, content in mat["archive"].items():
        _write_file(archive / fname, _unb64(content), 0o600 if fname.startswith("privkey") else 0o644, [])
    for fname, target in mat["live"].items():
        if "/" in fname:
            raise TransferError(_("Ungültige Dateinamen im Zertifikatsmaterial: {name}", name=c.name))
        fixed = re.sub(rf"(^|/){re.escape(old)}(?=/)", rf"\g<1>{new}", target)
        prefix = f"../../archive/{new}/"
        # the rest must not climb out of the archive folder again (e.g. "../../archive/x/../../..")
        if not fixed.startswith(prefix) or ".." in fixed[len(prefix):].split("/"):
            raise TransferError(_("Ungültige Verweise im Zertifikatsmaterial: {name}", name=c.name))
        (live / fname).symlink_to(fixed)
    if mat.get("renewal"):
        text = _clean_renewal(mat["renewal"], warn, c.name).replace(source_le_dir.rstrip("/"), str(le))
        text = re.sub(rf"/{re.escape(old)}(?=/|\.conf|\s|$)", f"/{new}", text, flags=re.M)
        _write_file(le / "renewal" / f"{new}.conf", text.encode(), 0o644, written)
    files = certs.cert_files(c)
    if not files:
        raise TransferError(_("Zertifikatsmaterial unvollständig: {name}", name=c.name))
    return certs.inspect_pem(Path(files[0]).read_bytes(), Path(files[1]).read_bytes())


def _write_accounts(accounts: dict[str, str], written: list[Path]) -> None:
    base = settings.letsencrypt_dir / "accounts"
    for rel, content in accounts.items():
        p = (base / rel).resolve()
        if not str(p).startswith(str(base.resolve()) + os.sep):
            raise TransferError(_("Ungültige Pfade im ACME-Konto"))
        if not p.exists():                  # never overwrite a local account
            _write_file(p, _unb64(content), 0o600, written)


# --------------------------------------------------------------------------- Export
def _secret_or_fail(fn, label: str):
    try:
        return fn()
    except crypto.SecretError as e:
        raise TransferError(_("Gespeichertes Geheimnis lässt sich nicht lesen: {label}", label=label)) from e


def build(db: Session, *, include_secrets: bool, include_users: bool = False, passphrase: str | None = None,
          instance_key: bool = False, version: str = "dev") -> dict:
    """Export document. ``include_secrets`` needs a passphrase unless ``instance_key`` (snapshots)."""
    s = get_settings(db)
    dns = sorted(db.scalars(select(DnsCredential)), key=lambda c: c.name.lower())
    cert_rows = sorted(db.scalars(select(Certificate)), key=lambda c: (cert_key(c.provider, c.domains), c.id))
    acls = sorted(db.scalars(select(AccessList)), key=lambda a: a.name.lower())
    hosts = sorted(db.scalars(select(ProxyHost)), key=lambda h: ((h.domains or [""])[0], h.id))
    streams = sorted(db.scalars(select(Stream)), key=lambda x: (x.listen_port, x.protocol, x.id))
    channels = sorted(s.get("notify_channels") or [], key=lambda c: (c.get("type", ""), c.get("name", "")))
    ref = {("dns", c.id): f"dns-{i}" for i, c in enumerate(dns, 1)}
    ref |= {("cert", c.id): f"cert-{i}" for i, c in enumerate(cert_rows, 1)}
    ref |= {("acl", a.id): f"acl-{i}" for i, a in enumerate(acls, 1)}

    doc: dict[str, Any] = {
        "format": FORMAT, "format_version": FORMAT_VERSION, "proxavium_version": version,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "instance": notify.INSTANCE,
        "contains": {"secrets": include_secrets, "certificates": include_secrets, "users": include_secrets and include_users},
        "settings": {k: s[k] for k in SETTINGS_KEYS if k in s},
        "dns_credentials": [{"ref": ref[("dns", c.id)], "name": c.name, "provider": c.provider,
                             "propagation_seconds": c.propagation_seconds} for c in dns],
        "certificates": [{"ref": ref[("cert", c.id)], "name": c.name, "provider": c.provider, "challenge": c.challenge,
                          "key_type": c.key_type,
                          "dns_credential": ref.get(("dns", c.dns_credential_id)), "domains": c.domains,
                          "status": c.status, "expires_at": c.expires_at.isoformat() if c.expires_at else None,
                          "issuer": c.issuer} for c in cert_rows],
        "access_lists": [{"ref": ref[("acl", a.id)], "name": a.name, "satisfy": a.satisfy,
                          "default_action": a.default_action, "rules": a.rules, "comment": a.comment,
                          "users": [u["username"] for u in a.users or []]} for a in acls],
        "notify_channels": [{"ref": f"ch-{i}", "type": c["type"], "name": c["name"], "enabled": c.get("enabled", True),
                             "kinds": c.get("kinds") or [], "config": c.get("config") or {}}
                            for i, c in enumerate(channels, 1)],
        "proxy_hosts": [{"ref": f"host-{i}", **{f: getattr(h, f) for f in HOST_FIELDS},
                         "certificate": ref.get(("cert", h.certificate_id)),
                         "access_list": ref.get(("acl", h.access_list_id))} for i, h in enumerate(hosts, 1)],
        "streams": [{"ref": f"stream-{i}", **{f: getattr(x, f) for f in STREAM_FIELDS},
                     "access_list": ref.get(("acl", x.access_list_id))} for i, x in enumerate(streams, 1)],
    }
    if not include_secrets:
        return doc
    if not instance_key and not passphrase:
        raise TransferError(_("Für einen Export mit Geheimnissen ist eine Passphrase nötig"))
    payload: dict[str, Any] = {
        "dns_credentials": {ref[("dns", c.id)]: _secret_or_fail(lambda c=c: crypto.decrypt_json(c.data), c.name)
                            for c in dns},
        "notify_channels": {f"ch-{i}": _secret_or_fail(lambda c=c: crypto.decrypt_json(c["secret"]), c["name"])
                            for i, c in enumerate(channels, 1) if c.get("secret")},
        "access_list_users": {ref[("acl", a.id)]: a.users for a in acls if a.users},
        "settings": {},
        "certificates": {},
        "le_dir": str(settings.letsencrypt_dir),
    }
    if s.get("crowdsec_password"):
        payload["settings"]["crowdsec_password"] = _secret_or_fail(lambda: crypto.decrypt(s["crowdsec_password"]), "CrowdSec")
    for c in cert_rows:
        mat = _read_material(c)
        if mat:
            payload["certificates"][ref[("cert", c.id)]] = mat
    if any(m["type"] == "letsencrypt" for m in payload["certificates"].values()):
        payload["le_accounts"] = _read_accounts()
    if include_users:
        payload["users"] = [{"username": u.username, "password_hash": u.password_hash, "totp_enabled": u.totp_enabled,
                             "totp_secret": _secret_or_fail(lambda u=u: crypto.decrypt(u.totp_secret), u.username)
                             if u.totp_secret else None,
                             "recovery_codes": u.recovery_codes or []}
                            for u in sorted(db.scalars(select(User)), key=lambda u: u.username)]
    doc["encrypted"] = seal(payload, None if instance_key else passphrase, public_digest(doc))
    return doc


def dumps(doc: dict) -> bytes:
    return (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode()


# --------------------------------------------------------------------------- Parsing
@dataclass
class Bundle:
    doc: dict
    secret: dict | None
    labels: dict[str, str] = field(default_factory=dict)


def _label_host(h: dict) -> str:
    return ", ".join(h.get("domains") or []) or "?"


def _label_stream(s: dict) -> str:
    return f"{s.get('listen_port')}/{s.get('protocol')}"


def parse(raw: bytes, passphrase: str | None = None, *, strict_snapshot: bool = False) -> Bundle:
    if len(raw) > MAX_SIZE:
        raise TransferError(_("Die Datei ist zu groß"))
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise TransferError(_("Keine gültige Proxavium-Exportdatei")) from e
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise TransferError(_("Keine gültige Proxavium-Exportdatei"))
    version = doc.get("format_version")
    if not isinstance(version, int) or version < 1:
        raise TransferError(_("Keine gültige Proxavium-Exportdatei"))
    if version > FORMAT_VERSION:
        raise TransferError(_("Die Datei stammt aus einer neueren Proxavium-Version (Format {v}) – bitte Proxavium aktualisieren",
                              v=version))
    # Older formats would be converted step by step here (none yet).
    for key in ("dns_credentials", "certificates", "access_lists", "notify_channels", "proxy_hosts", "streams"):
        if not isinstance(doc.get(key, []), list) or not all(isinstance(x, dict) for x in doc.get(key, [])):
            raise TransferError(_("Keine gültige Proxavium-Exportdatei"))
        doc.setdefault(key, [])
    if not isinstance(doc.get("settings", {}), dict):
        raise TransferError(_("Keine gültige Proxavium-Exportdatei"))
    doc.setdefault("settings", {})

    refs: dict[str, set[str]] = {}
    for key in ("dns_credentials", "certificates", "access_lists", "notify_channels", "proxy_hosts", "streams"):
        seen = refs.setdefault(key, set())
        for item in doc[key]:
            r = item.get("ref")
            if not isinstance(r, str) or r in seen:
                raise TransferError(_("Keine gültige Proxavium-Exportdatei"))
            seen.add(r)
    for c in doc["certificates"]:
        if c.get("dns_credential") is not None and c["dns_credential"] not in refs["dns_credentials"]:
            raise TransferError(_("Ungültiger Verweis in der Datei: {what}", what=c.get("name")))
    for h in doc["proxy_hosts"]:
        if h.get("certificate") is not None and h["certificate"] not in refs["certificates"]:
            raise TransferError(_("Ungültiger Verweis in der Datei: {what}", what=_label_host(h)))
        if h.get("access_list") is not None and h["access_list"] not in refs["access_lists"]:
            raise TransferError(_("Ungültiger Verweis in der Datei: {what}", what=_label_host(h)))
    for s in doc["streams"]:
        if s.get("access_list") is not None and s["access_list"] not in refs["access_lists"]:
            raise TransferError(_("Ungültiger Verweis in der Datei: {what}", what=_label_stream(s)))

    # Same validation as in the UI - the file may have been edited by hand
    try:
        for h in doc["proxy_hosts"]:
            ProxyHostIn(**{f: h[f] for f in HOST_FIELDS if f in h})
        for s in doc["streams"]:
            StreamIn(**{f: s[f] for f in STREAM_FIELDS if f in s})
        for a in doc["access_lists"]:
            _check_access_list(a)
        for c in doc["dns_credentials"]:
            _check_dns_credential(c)
        for ch in doc["notify_channels"]:
            ChannelIn(type=ch.get("type"), name=ch.get("name"), enabled=ch.get("enabled", True),
                      kinds=ch.get("kinds") or [], config=ch.get("config") or {})
    except ValidationError as e:
        err = e.errors()[0]
        raise TransferError(_("Ungültiger Eintrag in der Datei: {err}",
                              err=f"{'.'.join(map(str, err.get('loc', ())))}: {err.get('msg')}")) from e
    domains: dict[str, str] = {}
    for h in doc["proxy_hosts"]:
        for d in h["domains"]:
            if d in domains:
                raise TransferError(_("Domain mehrfach in der Datei: {domain}", domain=d))
            domains[d] = h["ref"]
    for c in doc["dns_credentials"]:
        if c.get("provider") not in PROVIDERS:
            raise TransferError(_("Unbekannter DNS-Anbieter in der Datei: {p}", p=c.get("provider")))
    if (doc.get("contains") or {}).get("secrets") and not doc.get("encrypted"):
        raise TransferError(_("Die Datei kündigt Geheimnisse an, aber der verschlüsselte Teil fehlt – "
                              "sie wurde unvollständig gespeichert oder verändert"))
    if strict_snapshot:
        # local restore (SEC-025): only a complete snapshot sealed with the instance key passes -
        # the mode is set by the restore endpoint, never by anything inside the file
        block = doc.get("encrypted")
        if version < 2 or not isinstance(block, dict) or block.get("kdf") != "instance" \
                or (doc.get("contains") or {}).get("secrets") is not True:
            raise TransferError(_("Kein geschützter Snapshot dieser Installation"))
    bind = public_digest(doc) if version >= 2 else b""   # format 1 files predate the binding
    secret = unseal(doc["encrypted"], passphrase, bind,
                    require_bound=strict_snapshot) if doc.get("encrypted") else None
    if secret is not None:
        _check_secret_block(secret)
    return Bundle(doc=doc, secret=secret)


def _bad_file() -> TransferError:
    return TransferError(_("Keine gültige Proxavium-Exportdatei"))


def _check_access_list(a: dict) -> None:
    """Everything here ends up in the nginx configuration or the htpasswd file, so the file gets the
    same strict validation as the UI (parse() already validated the rules via AccessRule)."""
    if not isinstance(a.get("name"), str) or not 1 <= len(a["name"]) <= 128:
        raise _bad_file()
    if a.get("satisfy", "all") not in ("all", "any") or a.get("default_action", "deny") not in ("allow", "deny"):
        raise TransferError(_("Ungültiger Eintrag in der Datei: {err}", err=f"access_lists {a['name']}: satisfy/default_action"))
    if not isinstance(a.get("comment", "") or "", str) or len(a.get("comment") or "") > 2000:
        raise _bad_file()
    for r in a.get("rules") or []:
        AccessRule(**r)
    users = a.get("users") or []
    if not isinstance(users, list) or not all(isinstance(u, str) and USERNAME_RE.fullmatch(u) for u in users):
        raise TransferError(_("Ungültiger Eintrag in der Datei: {err}", err=f"access_lists {a['name']}: users"))
    # an ACL without rules and users is allowed in the file: it is the explicitly locked state
    # (fail closed) that an import without secrets can leave behind - rejecting it here would
    # make snapshots and re-exports of such a state unrestorable (SEC-027)


def _check_dns_credential(c: dict) -> None:
    if not isinstance(c.get("name"), str) or not 1 <= len(c["name"]) <= 128:
        raise _bad_file()
    p = c.get("propagation_seconds")
    if p is not None and (not isinstance(p, int) or isinstance(p, bool) or not 5 <= p <= 3600):
        raise TransferError(_("Ungültiger Eintrag in der Datei: {err}", err=f"dns_credentials {c['name']}: propagation_seconds"))


_BCRYPT_RE = re.compile(r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$")
_SCRYPT_RE = re.compile(r"^scrypt\$\d{1,6}\$\d{1,2}\$\d{1}\$[A-Za-z0-9+/=]{8,64}\$[A-Za-z0-9+/=]{8,128}$")


def _str_dict(v: Any) -> bool:
    return isinstance(v, dict) and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())


def _check_secret_block(sec: dict) -> None:
    """The decrypted block is also part of the file: everything that later reaches a configuration
    file or the password check is validated here, after unseal()."""
    bad = TransferError(_("Der verschlüsselte Teil der Datei ist beschädigt"))
    if not isinstance(sec, dict):
        raise bad
    for ref, values in (sec.get("dns_credentials") or {}).items():
        if not isinstance(ref, str) or not _str_dict(values):
            raise bad
    for ref, cfg in (sec.get("notify_channels") or {}).items():
        if not isinstance(ref, str) or not _str_dict(cfg):
            raise bad
    for ref, users in (sec.get("access_list_users") or {}).items():
        if not isinstance(users, list):
            raise bad
        for u in users:
            if not isinstance(u, dict) or not isinstance(u.get("username"), str) \
                    or not USERNAME_RE.fullmatch(u["username"]) or not isinstance(u.get("hash"), str) \
                    or not _BCRYPT_RE.fullmatch(u["hash"]):
                raise bad
    users = sec.get("users")
    if users is not None:
        if not isinstance(users, list):
            raise bad
        for u in users:
            if not isinstance(u, dict) or not isinstance(u.get("username"), str) \
                    or not USERNAME_RE.fullmatch(u.get("username") or "") \
                    or not isinstance(u.get("password_hash"), str) or not _SCRYPT_RE.fullmatch(u["password_hash"]):
                raise bad
            if u.get("totp_secret") is not None and (not isinstance(u["totp_secret"], str) or len(u["totp_secret"]) > 128):
                raise bad
            codes = u.get("recovery_codes") or []
            if not isinstance(codes, list) or len(codes) > 20 \
                    or not all(isinstance(c, str) and re.fullmatch(r"[0-9a-f]{64}", c) for c in codes):
                raise bad
    for ref, mat in (sec.get("certificates") or {}).items():
        if not isinstance(mat, dict) or not isinstance(mat.get("renewal", "") or "", str) \
                or not isinstance(mat.get("lineage", "") or "", str):
            raise bad
        for key in ("archive", "live", "files"):
            if mat.get(key) is not None and not _str_dict(mat[key]):
                raise bad
    if sec.get("settings") is not None and not _str_dict(sec["settings"]):
        raise bad
    if sec.get("le_accounts") is not None and not _str_dict(sec["le_accounts"]):
        raise bad
    le_dir = sec.get("le_dir")
    if le_dir is not None and (not isinstance(le_dir, str) or not le_dir.startswith("/") or len(le_dir.rstrip("/")) < 2):
        raise bad


# --------------------------------------------------------------------------- Import
@dataclass
class Options:
    mode: str = "merge"                      # merge | replace
    decisions: dict[str, str] = field(default_factory=dict)    # conflict id -> keep | import
    include_settings: bool = False
    include_users: bool = True
    request_certs: bool = False
    prefer_import: bool = False              # restoring a snapshot: every conflict in favour of the file


class _Result:
    def __init__(self, bundle: Bundle, opts: Options):
        self.opts = opts
        self.counts = {e: {"add": 0, "replace": 0, "update": 0, "keep": 0, "same": 0, "remove": 0} for e in ENTITIES}
        self.conflicts: list[dict] = []
        self.warnings: list[str] = []
        self.nginx = {"ok": True, "error": ""}
        self.request_ids: list[int] = []
        self.snapshot = ""
        doc = bundle.doc
        self.header = {k: doc.get(k) for k in ("proxavium_version", "created_at", "instance", "contains", "format_version")}

    def decide(self, cid: str, entity: str, label: str, local: str, imported: str, fields: list[str] | None = None) -> str:
        if (self.opts.mode == "replace" and entity != "users") or self.opts.prefer_import:
            return "import"
        decision = self.opts.decisions.get(cid, "keep")
        decision = decision if decision in ("keep", "import") else "keep"
        self.conflicts.append({"id": cid, "entity": entity, "label": label, "local": local, "imported": imported,
                               "fields": fields or [], "decision": decision})
        return decision

    def out(self) -> dict:
        return {"source": self.header, "mode": self.opts.mode, "counts": self.counts, "conflicts": self.conflicts,
                "warnings": self.warnings, "nginx": self.nginx, "snapshot": self.snapshot}


def _describe_host(h: dict, cert_name: str | None) -> str:
    if h.get("kind") == "redirect":
        target = f"→ {h.get('redirect_target')}"
    else:
        target = "→ " + ", ".join(s.get("address", "?") for s in h.get("servers") or []) or "–"
    return f"{_label_host(h)} {target}" + (f" ({cert_name})" if cert_name else "") + ("" if h.get("enabled", True) else " [off]")


def _host_plain(h: ProxyHost) -> dict:
    return {f: getattr(h, f) for f in HOST_FIELDS}


def _norm(v: Any) -> Any:
    return json.loads(json.dumps(v, sort_keys=True, default=str))


def _diff(a: dict, b: dict, keys: list[str]) -> list[str]:
    """Keys whose values differ."""
    return [k for k in keys if _norm(a.get(k)) != _norm(b.get(k))]


def _same(a: dict, b: dict, keys: list[str]) -> bool:
    return not _diff(a, b, keys)


def execute(db: Session, bundle: Bundle, opts: Options, *, dry_run: bool, username: str = "system",
            version: str = "dev") -> dict:
    """Runs the import. dry_run: everything is applied incl. files and ``nginx -t``, then rolled back."""
    res = _Result(bundle, opts)
    if bundle.secret is None:
        # make the mode unmistakable in the preview: whoever expects a protected backup sees
        # here that this file carries no secrets at all (SEC-025)
        res.warnings.append(_("Die Datei enthält keine Geheimnisse – Zugangsdaten und Zertifikate werden, "
                              "wo möglich, von gleichnamigen lokalen Einträgen übernommen"))
    written: list[Path] = []
    remove_after: list[Path] = []
    with nginx.apply_lock:
        try:
            if dry_run:
                _apply_changes(db, bundle, opts, res, written, remove_after)
                db.flush()
                try:
                    nginx.test_files(nginx.render(db))
                except nginx.ConfigError as e:
                    res.nginx = {"ok": False, "error": str(e)}
                return res.out()
            res.snapshot = _snapshot(db, version).name
            try:
                with nginx.config_change(db):
                    _apply_changes(db, bundle, opts, res, written, remove_after)
                    audit(db, username, "config.import", bundle.doc.get("instance") or "",
                          f"{opts.mode}: " + ", ".join(f"{e} +{c['add']} ~{c['replace'] + c['update']} -{c['remove']}"
                                                         for e, c in res.counts.items() if any(c.values())))
            except nginx.ConfigError as e:
                res.nginx = {"ok": False, "error": str(e)}
                raise
        except Exception:
            db.rollback()
            _remove_paths(list(reversed(written)))
            raise
        finally:
            if dry_run:
                db.rollback()
                _remove_paths(list(reversed(written)))
    _remove_paths(remove_after)          # files of replaced/removed certificates, only after the commit
    if opts.request_certs:
        for cid in res.request_ids:
            c = db.get(Certificate, cid)
            cred = db.get(DnsCredential, c.dns_credential_id) if c and c.dns_credential_id else None
            if cred is not None and not _secret_or_none(lambda: crypto.decrypt_json(cred.data)):
                # the import left this provider without credentials (SEC-028): requesting now
                # would fail against the ACME servers - say so instead of starting it
                res.warnings.append(_("Zertifikat „{name}“ wird nicht angefordert: DNS-Zugang „{cred}“ hat "
                                      "keine Zugangsdaten", name=c.name, cred=cred.name))
                continue
            certs.request_async(cid)
    return res.out()


def _apply_changes(db: Session, bundle: Bundle, opts: Options, res: _Result, written: list[Path],
                   remove_after: list[Path]) -> None:
    doc, sec = bundle.doc, bundle.secret or {}
    replace = opts.mode == "replace"
    contains = doc.get("contains") or {}

    # ---------------------------------------------------------------- DNS credentials
    dns_map: dict[str, int] = {}
    local_dns = {c.name: c for c in db.scalars(select(DnsCredential))}
    used_dns: set[int] = set()
    for item in doc["dns_credentials"]:
        values = (sec.get("dns_credentials") or {}).get(item["ref"])
        local = local_dns.get(item["name"])
        if local is None:
            c = DnsCredential(name=item["name"], provider=item["provider"],
                              propagation_seconds=item.get("propagation_seconds"), data=crypto.encrypt_json(values or {}))
            db.add(c)
            db.flush()
            dns_map[item["ref"]] = c.id
            res.counts["dns_credentials"]["add"] += 1
            if values is None:
                res.warnings.append(_("DNS-Zugang „{name}“ ohne Zugangsdaten importiert – bitte ergänzen", name=item["name"]))
            continue
        used_dns.add(local.id)
        dns_map[item["ref"]] = local.id
        local_values = _secret_or_none(lambda: crypto.decrypt_json(local.data))
        if local.provider == item["provider"] and local.propagation_seconds == item.get("propagation_seconds") \
                and (values is None or values == local_values):
            res.counts["dns_credentials"]["same"] += 1
            continue
        dns_fields = _diff({"provider": item["provider"], "propagation_seconds": item.get("propagation_seconds")},
                           {"provider": local.provider, "propagation_seconds": local.propagation_seconds},
                           ["provider", "propagation_seconds"]) + (["values"] if values is not None and values != local_values else [])
        if res.decide(f"dns:{item['ref']}", "dns_credentials", item["name"], local.provider, item["provider"], dns_fields) == "keep":
            res.counts["dns_credentials"]["keep"] += 1
            continue
        # capture the switch before assigning (SEC-028): stale credentials of the previous
        # provider must never be handed to the new provider's certbot plugin
        provider_changed = local.provider != item["provider"]
        local.provider, local.propagation_seconds = item["provider"], item.get("propagation_seconds")
        if values is not None:
            local.data = crypto.encrypt_json(values)
        elif provider_changed:
            local.data = crypto.encrypt_json({})
            res.warnings.append(_("DNS-Zugang „{name}“ ohne Zugangsdaten importiert – bitte ergänzen", name=item["name"]))
        res.counts["dns_credentials"]["update"] += 1

    # ---------------------------------------------------------------- certificates
    cert_map: dict[str, int] = {}
    cert_names: dict[str, str] = {}
    local_certs = {}
    for c in db.scalars(select(Certificate).order_by(Certificate.id)):
        local_certs.setdefault(cert_key(c.provider, c.domains), c)
    kept_certs: set[int] = set()
    replaced_certs: dict[int, int] = {}            # old local id -> new id
    materials = sec.get("certificates") or {}
    if materials and any(m.get("type") == "letsencrypt" for m in materials.values()):
        _write_accounts(sec.get("le_accounts") or {}, written)
    for item in doc["certificates"]:
        cert_names[item["ref"]] = item["name"]
        key = cert_key(item["provider"], item["domains"])
        mat = materials.get(item["ref"])
        local = local_certs.get(key)
        dns_id = dns_map.get(item.get("dns_credential")) if item.get("dns_credential") else None
        if local is not None:
            kept_certs.add(local.id)
            if mat is None or _same_material(local, mat):
                cert_map[item["ref"]] = local.id
                kt = _cert_key_type(item)
                if local.challenge != item.get("challenge", "http") or local.dns_credential_id != dns_id \
                        or local.key_type != kt:
                    local.challenge, local.dns_credential_id = item.get("challenge", "http"), dns_id
                    local.key_type = kt
                    res.counts["certificates"]["update"] += 1
                else:
                    res.counts["certificates"]["same"] += 1
                continue
            if res.decide(f"cert:{item['ref']}", "certificates", item["name"],
                          _cert_desc(local.status, local.expires_at), _cert_desc(item.get("status"), item.get("expires_at")),
                          ["material"]) == "keep":
                cert_map[item["ref"]] = local.id
                res.counts["certificates"]["keep"] += 1
                continue
        c = Certificate(name=item["name"], provider=item["provider"], challenge=item.get("challenge", "http"),
                        key_type=_cert_key_type(item),
                        dns_credential_id=dns_id, domains=item["domains"], status="pending")
        db.add(c)
        db.flush()
        cert_map[item["ref"]] = c.id
        if mat:
            try:
                info = _write_material(c, mat, sec.get("le_dir") or "/data/letsencrypt", written, res.warnings)
            except (KeyError, ValueError, TypeError, certs.CertError) as e:
                raise TransferError(_("Zertifikatsmaterial von „{name}“ ist unbrauchbar: {err}", name=item["name"], err=e)) from e
            c.expires_at, c.issuer, c.status, c.last_error = info["expires_at"], info["issuer"], "valid", None
        elif c.provider == "custom":
            c.status, c.last_error = "error", _("Zertifikatsmaterial fehlt im Import – bitte neu hochladen")
            res.warnings.append(_("Eigenes Zertifikat „{name}“ ohne Material importiert – bitte neu hochladen", name=item["name"]))
        else:
            res.request_ids.append(c.id)
            res.warnings.append(_("Let's-Encrypt-Zertifikat „{name}“ ohne Material: muss neu ausgestellt werden", name=item["name"]))
        if local is not None:
            replaced_certs[local.id] = c.id
            res.counts["certificates"]["replace"] += 1
        else:
            res.counts["certificates"]["add"] += 1

    # ---------------------------------------------------------------- access lists
    acl_map: dict[str, int] = {}
    local_acls = {a.name: a for a in db.scalars(select(AccessList))}
    kept_acls: set[int] = set()
    acl_hashes = sec.get("access_list_users") or {}
    for item in doc["access_lists"]:
        local = local_acls.get(item["name"])
        local_users = {u["username"]: u for u in (local.users if local else [])}
        users, missing = [], []
        for name in item.get("users") or []:
            hashed = next((u for u in acl_hashes.get(item["ref"], []) if u.get("username") == name), None)
            if hashed is None and name in local_users:
                hashed = local_users[name]
            (users.append({"username": name, "hash": hashed["hash"]}) if hashed else missing.append(name))
        if missing:
            res.warnings.append(_("Zugriffsliste „{name}“: Benutzer ohne Passwort ausgelassen: {users}",
                                  name=item["name"], users=", ".join(missing)))
        if not users and not (item.get("rules") or []):
            # all users were dropped (export without secrets, no matching local users): the hosts
            # behind this list answer 403 for everyone until users or rules are added (fail closed)
            res.warnings.append(_("Zugriffsliste „{name}“ ist nach dem Import leer – geschützte Hosts sind gesperrt, "
                                  "bis Benutzer oder IP-Regeln ergänzt werden", name=item["name"]))
        fields = {"satisfy": item.get("satisfy", "all"), "default_action": item.get("default_action", "deny"),
                  "rules": item.get("rules") or [], "comment": item.get("comment") or "", "users": users}
        if local is None:
            a = AccessList(name=item["name"], **fields)
            db.add(a)
            db.flush()
            acl_map[item["ref"]] = a.id
            res.counts["access_lists"]["add"] += 1
            continue
        kept_acls.add(local.id)
        acl_map[item["ref"]] = local.id
        acl_fields = _diff(fields, {"satisfy": local.satisfy, "default_action": local.default_action, "rules": local.rules,
                                    "comment": local.comment, "users": local.users}, list(fields))
        if not acl_fields:
            res.counts["access_lists"]["same"] += 1
            continue
        if res.decide(f"acl:{item['ref']}", "access_lists", item["name"],
                      _acl_desc(local.rules, [u["username"] for u in local.users or []]),
                      _acl_desc(item.get("rules") or [], item.get("users") or []), acl_fields) == "keep":
            res.counts["access_lists"]["keep"] += 1
            continue
        for k, v in fields.items():
            setattr(local, k, v)
        res.counts["access_lists"]["update"] += 1

    # ---------------------------------------------------------------- notification channels
    row = db.get(Setting, "notify_channels")
    channels: list[dict] = [dict(c) for c in (row.value if row else [])]
    by_key = {(c["type"], c["name"]): c for c in channels}
    keep_channels: set[str] = set()
    chan_secrets = sec.get("notify_channels") or {}
    for item in doc["notify_channels"]:
        secret_values = chan_secrets.get(item["ref"])
        m = ChannelIn(type=item["type"], name=item["name"], enabled=item.get("enabled", True),
                      kinds=item.get("kinds") or [], config=item.get("config") or {})
        if m.secrets:
            # e.g. a webhook URL delivered in the plain config (format 1 files): encrypted values
            # from the file win, but plain-config secrets never stay in the plain config
            secret_values = {**m.secrets, **(secret_values or {})}
        local = by_key.get((item["type"], item["name"]))
        new = {"type": item["type"], "name": item["name"], "enabled": m.enabled,
               "kinds": m.kinds, "config": m.config}
        if local is None:
            new["id"] = pysecrets.token_hex(6)
            new["secret"] = crypto.encrypt_json(secret_values) if secret_values else ""
            if not secret_values and notify.SECRET_FIELDS.get(item["type"]):
                new["enabled"] = False
                res.warnings.append(_("Kanal „{name}“ ohne Zugangsdaten importiert und deaktiviert", name=item["name"]))
            channels.append(new)
            keep_channels.add(new["id"])
            res.counts["notify_channels"]["add"] += 1
            continue
        keep_channels.add(local["id"])
        local_secret = _secret_or_none(lambda: crypto.decrypt_json(local["secret"])) if local.get("secret") else None
        ch_fields = _diff(new, local, ["enabled", "kinds", "config"]) + \
            (["secret"] if secret_values is not None and secret_values != local_secret else [])
        if not ch_fields:
            res.counts["notify_channels"]["same"] += 1
            continue
        if res.decide(f"ch:{item['ref']}", "notify_channels", f"{item['name']} ({item['type']})",
                      "on" if local.get("enabled", True) else "off", "on" if new["enabled"] else "off", ch_fields) == "keep":
            res.counts["notify_channels"]["keep"] += 1
            continue
        local.update(new)
        if secret_values:
            local["secret"] = crypto.encrypt_json(secret_values)
        res.counts["notify_channels"]["update"] += 1
    if replace:
        before = len(channels)
        channels = [c for c in channels if c["id"] in keep_channels]
        res.counts["notify_channels"]["remove"] += before - len(channels)
    if row:
        row.value = channels
    elif channels:
        db.add(Setting(key="notify_channels", value=channels))

    # ---------------------------------------------------------------- proxy hosts
    local_hosts = list(db.scalars(select(ProxyHost).order_by(ProxyHost.id)))
    taken: dict[str, ProxyHost] = {d: h for h in local_hosts for d in h.domains}
    cert_by_id = {c.id: c for c in db.scalars(select(Certificate))}
    removed_hosts: set[int] = set()
    imported_domains: set[str] = set()
    for item in doc["proxy_hosts"]:
        imported_domains |= set(item["domains"])
        data = ProxyHostIn(**{f: item[f] for f in HOST_FIELDS if f in item}).model_dump()
        data["certificate_id"] = cert_map.get(item.get("certificate")) if item.get("certificate") else None
        data["access_list_id"] = acl_map.get(item.get("access_list")) if item.get("access_list") else None
        clashes = {taken[d].id: taken[d] for d in item["domains"] if d in taken and taken[d].id not in removed_hosts}
        if clashes:
            host_fields = ["domains"]
            if len(clashes) == 1:
                local = next(iter(clashes.values()))
                local_cert = replaced_certs.get(local.certificate_id, local.certificate_id)
                host_fields = _diff(data, {**_host_plain(local), "certificate_id": local_cert,
                                           "access_list_id": local.access_list_id},
                                    HOST_FIELDS + ["certificate_id", "access_list_id"])
                if not host_fields:
                    if local_cert != local.certificate_id:
                        local.certificate_id = local_cert
                    res.counts["proxy_hosts"]["same"] += 1
                    continue
            local_desc = "; ".join(_describe_host({**_host_plain(h)}, cert_by_id[h.certificate_id].name
                                                  if h.certificate_id in cert_by_id else None) for h in clashes.values())
            if res.decide(f"host:{item['ref']}", "proxy_hosts", _label_host(item), local_desc,
                          _describe_host(item, cert_names.get(item.get("certificate"))), host_fields) == "keep":
                res.counts["proxy_hosts"]["keep"] += 1
                continue
            for h in clashes.values():
                removed_hosts.add(h.id)
                db.delete(h)
            db.flush()
            res.counts["proxy_hosts"]["replace"] += 1
        else:
            res.counts["proxy_hosts"]["add"] += 1
        db.add(ProxyHost(**data))
        db.flush()
    if replace:
        for h in local_hosts:
            if h.id not in removed_hosts and not (set(h.domains) & imported_domains):
                db.delete(h)
                removed_hosts.add(h.id)
                res.counts["proxy_hosts"]["remove"] += 1
    # hosts that stay keep pointing at certificates that were replaced by imported ones
    for h in db.scalars(select(ProxyHost).where(ProxyHost.certificate_id.in_(list(replaced_certs) or [-1]))):
        h.certificate_id = replaced_certs[h.certificate_id]
    db.flush()

    # ---------------------------------------------------------------- streams
    local_streams = list(db.scalars(select(Stream).order_by(Stream.id)))
    removed_streams: set[int] = set()
    reserved = {settings.http_port, settings.https_port, settings.admin_port}
    imported_ports: list[tuple[int, set[str]]] = []
    if doc["streams"] and not nginx.has_stream_module():
        res.warnings.append(_("Diese nginx-Installation hat kein Stream-Modul – {n} Streams ausgelassen", n=len(doc["streams"])))
    for item in doc["streams"] if nginx.has_stream_module() else []:
        data = StreamIn(**{f: item[f] for f in STREAM_FIELDS if f in item}).model_dump()
        data["access_list_id"] = acl_map.get(item.get("access_list")) if item.get("access_list") else None
        if data["listen_port"] in reserved and data["protocol"] != "udp":
            res.warnings.append(_("Stream {s} ausgelassen: Port ist für HTTP/HTTPS/GUI reserviert", s=_label_stream(item)))
            continue
        imported_ports.append((data["listen_port"], _protos(data["protocol"])))
        clashes = [x for x in local_streams if x.id not in removed_streams and x.listen_port == data["listen_port"]
                   and _protos(x.protocol) & _protos(data["protocol"])]
        if clashes:
            stream_fields = ["listen_port"]
            if len(clashes) == 1:
                stream_fields = _diff(data, {**{f: getattr(clashes[0], f) for f in STREAM_FIELDS},
                                             "access_list_id": clashes[0].access_list_id}, STREAM_FIELDS + ["access_list_id"])
                if not stream_fields:
                    res.counts["streams"]["same"] += 1
                    continue
            local_desc = "; ".join(f"{x.listen_port}/{x.protocol} → " + ", ".join(s.get("address", "?") for s in x.servers)
                                   for x in clashes)
            imp_desc = f"{_label_stream(item)} → " + ", ".join(s.get("address", "?") for s in item.get("servers") or [])
            if res.decide(f"stream:{item['ref']}", "streams", _label_stream(item), local_desc, imp_desc, stream_fields) == "keep":
                res.counts["streams"]["keep"] += 1
                continue
            for x in clashes:
                removed_streams.add(x.id)
                db.delete(x)
            db.flush()
            res.counts["streams"]["replace"] += 1
        else:
            res.counts["streams"]["add"] += 1
        db.add(Stream(**data))
        db.flush()
    if replace:
        for x in local_streams:
            if x.id not in removed_streams and not any(x.listen_port == p and _protos(x.protocol) & pr
                                                       for p, pr in imported_ports):
                db.delete(x)
                res.counts["streams"]["remove"] += 1
    db.flush()

    # ---------------------------------------------------------------- removals (replace) and replaced certificates
    for old_id in replaced_certs:
        old = db.get(Certificate, old_id)
        if old is not None:
            remove_after.extend(_cert_paths(old))
            db.delete(old)
    db.flush()
    if replace:
        used = {h.certificate_id for h in db.scalars(select(ProxyHost))} | set(cert_map.values())
        for c in list(db.scalars(select(Certificate))):
            if c.id not in used and c.id not in kept_certs:
                remove_after.extend(_cert_paths(c))
                db.delete(c)
                res.counts["certificates"]["remove"] += 1
        db.flush()
        used_acl = {h.access_list_id for h in db.scalars(select(ProxyHost))} | \
                   {x.access_list_id for x in db.scalars(select(Stream))} | set(acl_map.values())
        for a in list(db.scalars(select(AccessList))):
            if a.id not in used_acl and a.id not in kept_acls:
                db.delete(a)
                res.counts["access_lists"]["remove"] += 1
        db.flush()
        used_dns_now = {c.dns_credential_id for c in db.scalars(select(Certificate))} | set(dns_map.values())
        for c in list(db.scalars(select(DnsCredential))):
            if c.id not in used_dns_now and c.id not in used_dns:
                db.delete(c)
                res.counts["dns_credentials"]["remove"] += 1
    db.flush()

    # ---------------------------------------------------------------- users (never removed)
    if opts.include_users and contains.get("users") and sec.get("users") is not None:
        local_users = {u.username: u for u in db.scalars(select(User))}
        for item in sec["users"]:
            name = str(item.get("username") or "")[:64]
            if not name or not str(item.get("password_hash") or "").startswith("scrypt$"):
                res.warnings.append(_("Benutzer „{name}“ ausgelassen: ungültige Angaben", name=name or "?"))
                continue
            totp = crypto.encrypt(item["totp_secret"]) if item.get("totp_secret") else None
            fields = {"password_hash": item["password_hash"], "totp_secret": totp,
                      "totp_enabled": bool(item.get("totp_enabled")) and totp is not None,
                      "recovery_codes": item.get("recovery_codes") or [], "totp_last_step": 0}
            local = local_users.get(name)
            if local is None:
                db.add(User(username=name, **fields))
                res.counts["users"]["add"] += 1
                continue
            local_totp = _secret_or_none(lambda: crypto.decrypt(local.totp_secret)) if local.totp_secret else None
            if local.password_hash == item["password_hash"] and local_totp == item.get("totp_secret") \
                    and local.totp_enabled == fields["totp_enabled"]:
                res.counts["users"]["same"] += 1
                continue
            if res.decide(f"user:{name}", "users", name, _("lokales Passwort und 2FA"), _("Passwort und 2FA aus der Datei"),
                          ["password"]) == "keep":
                res.counts["users"]["keep"] += 1
                continue
            for k, v in fields.items():
                setattr(local, k, v)
            # password or 2FA replaced: existing sessions of this user must not stay signed in
            db.execute(sa_delete(UserSession).where(UserSession.user_id == local.id))
            res.counts["users"]["update"] += 1
        db.flush()

    # ---------------------------------------------------------------- settings
    if opts.include_settings:
        changed = 0
        current = get_settings(db)
        imported = {k: v for k, v in (doc.get("settings") or {}).items()
                    if k in SETTINGS_KEYS and isinstance(v, SETTINGS_TYPES[k])
                    and not (SETTINGS_TYPES[k] is int and isinstance(v, bool))}
        skipped = [k for k in (doc.get("settings") or {}) if k in SETTINGS_KEYS and k not in imported]
        imported = _validated_settings(imported, current, skipped)
        for k in skipped:
            res.warnings.append(_("Einstellung „{key}“ hat einen ungültigen Wert und wurde ausgelassen", key=k))
        for k, v in imported.items():
            if current.get(k) == v:
                continue
            if k == "checks_expected" and current.get(k):
                res.warnings.append(_("Erwartete öffentliche Adressen werden auf {value} gesetzt – passt das für diesen Server?",
                                      value=", ".join(v) or "–"))
            _set(db, k, v)
            changed += 1
        pw = (sec.get("settings") or {}).get("crowdsec_password")
        if pw and _secret_or_none(lambda: crypto.decrypt(current.get("crowdsec_password") or "")) != pw:
            _set(db, "crowdsec_password", crypto.encrypt(pw))
            changed += 1
        res.counts["settings"]["update" if changed else "same"] = changed or 1
    db.flush()


# keys of DnssecSettingsIn -> setting keys (the names differ between schema and database)
_CHECK_KEYS = {"enabled": "dnssec_enabled", "resolvers": "dnssec_resolvers", "custom_url": "dnssec_custom_url",
               "exclude": "dnssec_exclude", "expected": "checks_expected", "dane": "checks_dane",
               "tls_mode": "checks_tls", "partial_problem": "checks_partial_problem", "keep_days": "events_keep_days"}


def _validated_settings(imported: dict, current: dict, skipped: list[str]) -> dict:
    """The type check alone is not enough: imported values get the same content validation as the
    API endpoints, because some of them end up in the nginx configuration (default_redirect) or in
    certbot/CrowdSec calls. Invalid groups land in ``skipped`` and are left out."""
    merged = {**{k: current.get(k, DEFAULT_SETTINGS.get(k)) for k in SETTINGS_KEYS}, **imported}
    out = dict(imported)

    def drop(keys: list[str]) -> None:
        for k in keys:
            if out.pop(k, None) is not None or k in imported:
                skipped.append(k)

    base = ["le_email", "le_staging", "default_action", "default_redirect"]
    if any(k in out for k in base):
        try:
            m = SettingsIn(**{k: merged[k] for k in base})
            out.update({k: getattr(m, k) for k in base if k in out})
        except ValidationError:
            drop(base)
    checks = [k for k in _CHECK_KEYS.values() if k in out]
    if checks:
        try:
            m = DnssecSettingsIn(**{sk: merged[k] for sk, k in _CHECK_KEYS.items()})
            out.update({k: getattr(m, sk) for sk, k in _CHECK_KEYS.items() if k in out})
        except ValidationError:
            drop(checks)
    if "language" in out and out["language"] not in ("de", "en"):
        drop(["language"])
    if "health_interval_default" in out and not 2 <= out["health_interval_default"] <= 3600:
        drop(["health_interval_default"])
    cs = ["crowdsec_url", "crowdsec_machine", "crowdsec_verify_tls"]
    if any(k in out for k in cs):
        url, machine = merged.get("crowdsec_url") or "", merged.get("crowdsec_machine") or ""
        if url or machine:
            try:
                m = CrowdsecConfigIn(url=url, machine=machine, verify_tls=bool(merged.get("crowdsec_verify_tls", True)))
                if "crowdsec_url" in out:
                    out["crowdsec_url"] = m.url
            except ValidationError:
                drop(cs)
    return out


def _set(db: Session, key: str, value: Any) -> None:
    row = db.get(Setting, key)
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))


def _secret_or_none(fn):
    try:
        return fn()
    except (crypto.SecretError, KeyError, TypeError, ValueError):
        return None


def _same_material(c: Certificate, mat: dict) -> bool:
    """True if the imported material is the certificate that is already installed."""
    files = certs.cert_files(c)
    if not files:
        return False
    try:
        if mat.get("type") == "custom":
            return _unb64(mat["files"]["fullchain.pem"]) == Path(files[0]).read_bytes()
        live = mat["live"].get("fullchain.pem", "")
        return _unb64(mat["archive"][Path(live).name]) == Path(files[0]).read_bytes()
    except (KeyError, OSError, ValueError):
        return False


def _cert_desc(status: str | None, expires: Any) -> str:
    if isinstance(expires, str):
        try:
            expires = datetime.fromisoformat(expires)
        except ValueError:
            expires = None
    return f"{status or '?'}" + (_(", gültig bis {date}", date=expires.strftime("%Y-%m-%d")) if expires else "")


def _acl_desc(rules: list, users: list) -> str:
    return _("{rules} Regeln, {users} Benutzer", rules=len(rules or []), users=len(users or []))


# --------------------------------------------------------------------------- Snapshots before an import
def snapshot_dir() -> Path:
    return settings.data_dir / "snapshots"


def _snapshot(db: Session, version: str) -> Path:
    d = snapshot_dir()
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    path = d / f"before-import-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{pysecrets.token_hex(3)}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(dumps(build(db, include_secrets=True, include_users=True, instance_key=True, version=version)))
    for old in _snapshots_newest_first()[SNAPSHOT_KEEP:]:
        old.unlink(missing_ok=True)
    return path


def _snapshots_newest_first() -> list[Path]:
    d = snapshot_dir()
    files = list(d.glob("before-import-*.json")) if d.is_dir() else []
    return sorted(files, key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)


def list_snapshots() -> list[dict]:
    out = []
    for p in _snapshots_newest_first():
        try:
            created = json.loads(p.read_text()).get("created_at")
        except (OSError, ValueError):
            created = None
        out.append({"name": p.name, "created_at": created, "size": p.stat().st_size})
    return out


def read_snapshot(name: str) -> bytes:
    if not re.fullmatch(r"before-import-[0-9]{8}-[0-9]{6}-[0-9a-f]{6}\.json", name):
        raise TransferError(_("Unbekannte Sicherung"))
    p = snapshot_dir() / name
    if not p.is_file():
        raise TransferError(_("Unbekannte Sicherung"))
    return p.read_bytes()


# --------------------------------------------------------------------------- Uploaded files between preview and apply
_pending: dict[str, tuple[float, int, Bundle]] = {}
_pending_lock = threading.Lock()
PENDING_TTL = 30 * 60


def remember(user_id: int, bundle: Bundle) -> str:
    token = pysecrets.token_urlsafe(18)
    now = time.time()
    with _pending_lock:
        for k in [k for k, (t, _u, _b) in _pending.items() if now - t > PENDING_TTL]:
            _pending.pop(k, None)
        for k in [k for k, (_t, u, _b) in _pending.items() if u == user_id]:   # one upload per user
            _pending.pop(k, None)
        _pending[token] = (now, user_id, bundle)
    return token


def recall(token: str, user_id: int) -> Bundle:
    with _pending_lock:
        entry = _pending.get(token)
    if not entry or entry[1] != user_id or time.time() - entry[0] > PENDING_TTL:
        raise TransferError(_("Die hochgeladene Datei ist abgelaufen – bitte erneut auswählen"))
    return entry[2]


def forget(token: str) -> None:
    with _pending_lock:
        _pending.pop(token, None)
