"""Certificates: Let's Encrypt (certbot, HTTP-01 via webroot or DNS-01) and custom certificates."""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID, NameOID
from sqlalchemy import select

from .config import settings
from .crypto import SecretError, decrypt_json
from .db import Certificate, DnsCredential, audit, get_settings, session_scope
from .dns_providers import PROVIDERS
from .i18n import _

log = logging.getLogger("proxavium.certs")

RENEW_BEFORE = timedelta(days=30)


class CertError(Exception):
    pass


LINEAGE_PREFIX = "proxavium"
# Prefix used by pre-release builds; existing lineages are renamed once at startup (see migrate_lineages).
# Safe to remove together with migrate_lineages() once no installation from that time is left.
LEGACY_LINEAGE_PREFIX = "nginxz"


def _le_name(cert_id: int) -> str:
    return f"{LINEAGE_PREFIX}-{cert_id}"


def _relink(live_dir: Path, old: str, new: str) -> int:
    """certbot's live/<name>/*.pem are relative symlinks into ../../archive/<name>/; after renaming
    the lineage they still point at the old name. Rewrite them. Returns the number of fixed links."""
    n = 0
    if not live_dir.is_dir():
        return 0
    for link in live_dir.iterdir():
        if not link.is_symlink():
            continue
        target = os.readlink(link)
        fixed = re.sub(rf"(^|/){re.escape(old)}(?=/)", rf"\g<1>{new}", target)
        if fixed != target:
            link.unlink()
            link.symlink_to(fixed)
            n += 1
    return n


def migrate_lineages(le_dir: Path | None = None) -> int:
    """One-time migration of certbot lineages created under LEGACY_LINEAGE_PREFIX: directories under
    live/ and archive/, the symlinks in live/, the renewal config file and the paths inside it are
    renamed. Idempotent; also repairs lineages whose directories were renamed but whose symlinks
    still point at the legacy name. Returns the number of migrated lineages."""
    le = le_dir or settings.letsencrypt_dir
    renewal = le / "renewal"
    if not renewal.is_dir():
        return 0
    n = 0
    for conf in sorted(renewal.glob(f"{LEGACY_LINEAGE_PREFIX}-*.conf")):
        old = conf.stem
        new = f"{LINEAGE_PREFIX}-" + old.split("-", 1)[1]
        if (renewal / f"{new}.conf").exists():
            continue
        for sub in ("live", "archive"):
            src, dst = le / sub / old, le / sub / new
            if src.exists() and not dst.exists():
                src.rename(dst)
        _relink(le / "live" / new, old, new)
        text = re.sub(rf"/{re.escape(old)}(?=/|\.conf|\s|$)", f"/{new}", conf.read_text(encoding="utf-8"), flags=re.M)
        (renewal / f"{new}.conf").write_text(text, encoding="utf-8")
        conf.unlink()
        n += 1
    # repair pass: already renamed lineages with symlinks still pointing at the legacy name
    fixed = 0
    for d in (le / "live").glob(f"{LINEAGE_PREFIX}-*") if (le / "live").is_dir() else []:
        fixed += _relink(d, f"{LEGACY_LINEAGE_PREFIX}-" + d.name.split("-", 1)[1], d.name)
    if n or fixed:
        log.info("Renamed %d certbot lineage(s) to the current naming scheme, fixed %d symlink(s)", n, fixed)
    return n


def cert_dir(cert: Certificate) -> Path:
    if cert.provider == "letsencrypt":
        return settings.letsencrypt_dir / "live" / _le_name(cert.id)
    return settings.custom_cert_dir / str(cert.id)


def cert_files(cert: Certificate) -> tuple[str, str] | None:
    """Paths to fullchain and key – only if both exist."""
    d = cert_dir(cert)
    chain, key = d / "fullchain.pem", d / "privkey.pem"
    if chain.exists() and key.exists():
        return str(chain), str(key)
    return None


def inspect_pem(cert_pem: bytes, key_pem: bytes | None = None) -> dict:
    try:
        chain = x509.load_pem_x509_certificates(cert_pem)
    except ValueError as e:
        raise CertError(_("Zertifikat ist kein gültiges PEM: {err}", err=e)) from e
    leaf = chain[0]
    if key_pem is not None:
        try:
            key = serialization.load_pem_private_key(key_pem, password=None)
        except (ValueError, TypeError) as e:
            raise CertError(_("Privater Schlüssel ist ungültig oder passwortgeschützt")) from e
        pub = lambda k: k.public_bytes(serialization.Encoding.DER,  # noqa: E731
                                       serialization.PublicFormat.SubjectPublicKeyInfo)
        if pub(key.public_key()) != pub(leaf.public_key()):
            raise CertError(_("Schlüssel passt nicht zum Zertifikat"))
    try:
        san = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        domains = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        domains = [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    issuer = ", ".join(a.value for a in leaf.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)) \
        or leaf.issuer.rfc4514_string()
    return {"domains": [str(d) for d in domains], "expires_at": leaf.not_valid_after_utc, "issuer": issuer}


def save_custom(cert: Certificate, cert_pem: bytes, key_pem: bytes) -> None:
    info = inspect_pem(cert_pem, key_pem)
    d = cert_dir(cert)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    (d / "fullchain.pem").write_bytes(cert_pem)
    key_file = d / "privkey.pem"
    key_file.write_bytes(key_pem)
    os.chmod(key_file, 0o600)
    cert.domains = info["domains"]
    cert.expires_at = info["expires_at"]
    cert.issuer = info["issuer"]
    cert.status = "valid"
    cert.last_error = None


def delete_files(cert: Certificate) -> None:
    if cert.provider == "letsencrypt":
        with _certbot_lock:
            subprocess.run(_certbot_base("delete") + ["--cert-name", _le_name(cert.id)],
                           capture_output=True, text=True, timeout=120, env=_CERTBOT_ENV)
    else:
        shutil.rmtree(cert_dir(cert), ignore_errors=True)


# --------------------------------------------------------------------------- Let's Encrypt
# certbot arguments per requested key type. P-384 is the default for new requests, following
# Let's Encrypt's December 2026 recommendation that ACME clients default to 384-bit ECDSA.
# Unknown or legacy values fall back to P-256, which is what all certificates got before the
# key type became selectable.
KEY_TYPES: dict[str, list[str]] = {
    "ec256": ["--key-type", "ecdsa", "--elliptic-curve", "secp256r1"],
    "ec384": ["--key-type", "ecdsa", "--elliptic-curve", "secp384r1"],
    "rsa3072": ["--key-type", "rsa", "--rsa-key-size", "3072"],
    "rsa4096": ["--key-type", "rsa", "--rsa-key-size", "4096"],
}
KEY_TYPE_DEFAULT = "ec384"
KEY_TYPE_LABELS = {"ec256": "ECDSA P-256", "ec384": "ECDSA P-384", "rsa3072": "RSA 3072", "rsa4096": "RSA 4096"}


def key_type_args(key_type: str | None) -> list[str]:
    return KEY_TYPES.get(key_type or "", KEY_TYPES["ec256"])


def _certbot_base(cmd: str) -> list[str]:
    le = settings.letsencrypt_dir
    return [settings.certbot_bin, cmd, "--non-interactive",
            "--config-dir", str(le), "--work-dir", str(le / "work"), "--logs-dir", str(le / "logs")]


_running: set[int] = set()
_running_lock = threading.Lock()
# certbot tolerates only one instance per configuration directory ("Another instance of Certbot is
# already running"). All invocations – issue, renew, delete – therefore run one after another under this lock.
_certbot_lock = threading.Lock()
# The DSA deprecation warnings from certbot/acme are noise and would otherwise bury every real error.
_CERTBOT_ENV = {**os.environ, "PYTHONWARNINGS": "ignore::DeprecationWarning,ignore::UserWarning"}


def _refresh_from_disk(cert: Certificate) -> None:
    files = cert_files(cert)
    if not files:
        raise CertError(_("certbot meldete Erfolg, aber die Zertifikatsdateien fehlen"))
    info = inspect_pem(Path(files[0]).read_bytes())
    cert.expires_at, cert.issuer, cert.domains = info["expires_at"], info["issuer"], info["domains"]
    cert.status, cert.last_error = "valid", None


def build_command(db, cert: Certificate, force: bool) -> tuple[list[str], Path | None, int]:
    """certbot invocation for a certificate. Returns (command, temporary credentials file, timeout)."""
    cfg = get_settings(db)
    email = cfg.get("le_email") or ""
    cmd = _certbot_base("certonly") + [
        "--cert-name", _le_name(cert.id), "--agree-tos", *key_type_args(cert.key_type),
        "--expand", "--keep-until-expiring" if not force else "--force-renewal",
    ]
    cred_file: Path | None = None
    timeout = 600
    if cert.challenge == "dns":
        cred = db.get(DnsCredential, cert.dns_credential_id) if cert.dns_credential_id else None
        if not cred:
            raise CertError(_("Der DNS-Zugang für dieses Zertifikat existiert nicht mehr"))
        provider = PROVIDERS.get(cred.provider)
        if not provider:
            raise CertError(_("Unbekannter DNS-Anbieter: {provider}", provider=cred.provider))
        try:
            values = decrypt_json(cred.data)
        except SecretError as e:
            raise CertError(str(e)) from e
        cred_dir = settings.letsencrypt_dir / "dns-credentials"
        cred_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(cred_dir, 0o700)
        cred_file = cred_dir / f"cert-{cert.id}.ini"
        provider.write_ini(cred_file, values)
        wait = cred.propagation_seconds or provider.propagation
        timeout += wait
        cmd += ["--authenticator", provider.plugin,
                f"--{provider.plugin}-credentials", str(cred_file),
                f"--{provider.plugin}-propagation-seconds", str(wait)]
    else:
        cmd += ["--webroot", "-w", str(settings.acme_webroot)]
    cmd += ["--email", email] if email else ["--register-unsafely-without-email"]
    if cfg.get("le_staging"):
        cmd.append("--staging")
    for d in cert.domains:
        cmd += ["-d", d]
    return cmd, cred_file, timeout


def _run_certbot(cert_id: int, force: bool) -> None:
    with _certbot_lock:
        _run_certbot_locked(cert_id, force)


def _run_certbot_locked(cert_id: int, force: bool) -> None:
    from . import nginx  # avoid a circular import

    cred_file: Path | None = None
    with session_scope() as db:
        cert = db.get(Certificate, cert_id)
        if not cert:
            return
        cert.status, cert.last_error = "pending", None
        try:
            cmd, cred_file, timeout = build_command(db, cert, force)
        except CertError as e:
            cert.status, cert.last_error = "error", str(e)
            audit(db, "system", "cert.failed", cert.name, str(e))
            return

    log.info("certbot: %s", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=_CERTBOT_ENV)
        ok, output = proc.returncode == 0, (proc.stdout + proc.stderr)
    except (OSError, subprocess.TimeoutExpired) as e:
        ok, output = False, str(e)
    finally:
        if cred_file:
            cred_file.unlink(missing_ok=True)  # credentials only on disk while certbot runs

    with session_scope() as db:
        cert = db.get(Certificate, cert_id)
        if not cert:
            return
        if ok:
            try:
                _refresh_from_disk(cert)
                audit(db, "system", "cert.issued", cert.name, ", ".join(cert.domains))
            except CertError as e:
                ok, output = False, str(e)
        if not ok:
            cert.status = "error"
            cert.last_error = _summarize_certbot(output)
            audit(db, "system", "cert.failed", cert.name, cert.last_error)
    if ok:
        nginx.request_apply(_("Zertifikat {id} ausgestellt", id=cert_id))
    with session_scope() as db:
        record_events(db, [db.get(Certificate, cert_id)])


def cert_event(cert: Certificate, now: datetime | None = None) -> tuple[str, str, str, str]:
    """(kind, subject, status, message) for the history: failed, expired, expiring, valid."""
    now = now or datetime.now(timezone.utc)
    if cert.status == "error":
        return ("cert", cert.name, "failed", cert.last_error or _("Anforderung fehlgeschlagen"))
    if cert.expires_at:
        days = (cert.expires_at - now).days
        when = f"{cert.expires_at:%d.%m.%Y}"
        if days < 0:
            return ("cert", cert.name, "expired", _("Abgelaufen am {when}", when=when))
        if days <= 14:
            return ("cert", cert.name, "expiring",
                    _("Läuft in {days} Tagen ab ({when}) – die Erneuerung sollte längst gelaufen sein", days=days, when=when))
        return ("cert", cert.name, "valid", _("Gültig bis {when}", when=when))
    return ("cert", cert.name, "pending", _("Noch nicht ausgestellt"))


def record_events(db, certificates) -> None:
    from . import events
    items = [cert_event(c) for c in certificates if c is not None and c.status != "pending"]
    db.commit()
    events.record_many(items)


def _summarize_certbot(output: str) -> str:
    noise = ("Saving debug log", "CryptographyDeprecationWarning", "dsa.DSAPrivateKey", "DSAPublicKey",
             "from cryptography.hazmat", "Ask for help or search for solutions")
    keep = [l for l in output.splitlines()
            if l.strip() and not any(n in l for n in noise) and "- - - -" not in l]
    return "\n".join(keep[-15:])[:4000] or _("Unbekannter Fehler")


def request_async(cert_id: int, force: bool = False) -> bool:
    with _running_lock:
        if cert_id in _running:
            return False
        _running.add(cert_id)

    def runner() -> None:
        try:
            _run_certbot(cert_id, force)
        except Exception:  # pragma: no cover
            log.exception("certbot run failed")
        finally:
            with _running_lock:
                _running.discard(cert_id)

    threading.Thread(target=runner, name=f"certbot-{cert_id}", daemon=True).start()
    return True


def renew_due() -> None:
    """Called daily: renews Let's Encrypt certificates expiring in < 30 days and retries failed ones."""
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        ids = [c.id for c in db.scalars(select(Certificate).where(Certificate.provider == "letsencrypt"))
               if c.status == "error" or (c.expires_at and c.expires_at - now < RENEW_BEFORE)]
    for cid in ids:
        log.info("Renewing certificate %s", cid)
        request_async(cid, force=True)


# --------------------------------------------------------------------------- Details & export
def load_material(cert: Certificate) -> tuple[list[x509.Certificate], bytes]:
    """(chain starting at the server certificate, private key as PEM)"""
    files = cert_files(cert)
    if not files:
        raise CertError(_("Für dieses Zertifikat gibt es noch keine Dateien"))
    chain = x509.load_pem_x509_certificates(Path(files[0]).read_bytes())
    return chain, Path(files[1]).read_bytes()


def _name(n: x509.Name) -> dict:
    get = lambda oid: ", ".join(a.value for a in n.get_attributes_for_oid(oid))  # noqa: E731
    return {"cn": get(NameOID.COMMON_NAME), "o": get(NameOID.ORGANIZATION_NAME),
            "c": get(NameOID.COUNTRY_NAME), "dn": n.rfc4514_string()}


def _key_desc(pub) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size} Bit"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA {pub.curve.name} ({pub.key_size} Bit)"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(pub).__name__


def _fp(c: x509.Certificate, algo) -> str:
    from cryptography.hazmat.primitives import hashes
    return c.fingerprint(getattr(hashes, algo)()).hex(":").upper()


def _ext(c: x509.Certificate, cls):
    try:
        return c.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def _cert_info(c: x509.Certificate) -> dict:
    now = datetime.now(timezone.utc)
    san = _ext(c, x509.SubjectAlternativeName)
    aia = _ext(c, x509.AuthorityInformationAccess)
    bc = _ext(c, x509.BasicConstraints)
    eku = _ext(c, x509.ExtendedKeyUsage)
    from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID
    eku_names = {ExtendedKeyUsageOID.SERVER_AUTH: "Server-Authentifizierung",
                 ExtendedKeyUsageOID.CLIENT_AUTH: "Client-Authentifizierung"}
    return {
        "subject": _name(c.subject), "issuer": _name(c.issuer),
        "san_dns": san.get_values_for_type(x509.DNSName) if san else [],
        "san_ip": [str(i) for i in san.get_values_for_type(x509.IPAddress)] if san else [],
        "not_before": c.not_valid_before_utc.isoformat(), "not_after": c.not_valid_after_utc.isoformat(),
        "days_left": (c.not_valid_after_utc - now).days,
        "valid_now": c.not_valid_before_utc <= now <= c.not_valid_after_utc,
        "serial": format(c.serial_number, "X"),
        "key": _key_desc(c.public_key()),
        "signature": c.signature_hash_algorithm.name.upper() if c.signature_hash_algorithm else "–",
        "sha256": _fp(c, "SHA256"), "sha1": _fp(c, "SHA1"),
        "is_ca": bool(bc and bc.ca), "self_signed": c.issuer == c.subject,
        "usages": [eku_names.get(u, u.dotted_string) for u in eku] if eku else [],
        "ocsp": [d.access_location.value for d in aia if d.access_method == AuthorityInformationAccessOID.OCSP] if aia else [],
        "ca_issuers": [d.access_location.value for d in aia
                       if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS] if aia else [],
    }


def details(cert: Certificate) -> dict:
    chain, key_pem = load_material(cert)
    infos = [_cert_info(c) for c in chain]
    # Chain check: each certificate must be signed by the next one
    problems = []
    for i, (child, parent) in enumerate(zip(chain, chain[1:])):
        try:
            child.verify_directly_issued_by(parent)
        except Exception:  # noqa: BLE001
            problems.append(_("Zertifikat {a} ist nicht von Zertifikat {b} ausgestellt", a=i + 1, b=i + 2))
    if len(chain) == 1 and not infos[0]["self_signed"]:
        problems.append(_("Zwischenzertifikate fehlen – manche Clients vertrauen dem Zertifikat dann nicht"))
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
        pub = lambda k: k.public_bytes(serialization.Encoding.DER,  # noqa: E731
                                       serialization.PublicFormat.SubjectPublicKeyInfo)
        if pub(key.public_key()) != pub(chain[0].public_key()):
            problems.append(_("Privater Schlüssel passt nicht zum Zertifikat"))
    except (ValueError, TypeError):
        problems.append(_("Privater Schlüssel ist nicht lesbar"))
    return {"chain": infos, "chain_ok": not problems, "problems": problems,
            "pem": chain[0].public_bytes(serialization.Encoding.PEM).decode()}


EXPORT_FORMATS = {
    # id: (description, contains the private key, file extension)
    "fullchain": ("Zertifikat + Zwischenzertifikate (fullchain.pem)", False, "fullchain.pem"),
    "cert": ("Nur Server-Zertifikat (cert.pem)", False, "cert.pem"),
    "chain": ("Nur Zwischenzertifikate (chain.pem)", False, "chain.pem"),
    "key": ("Privater Schlüssel (privkey.pem)", True, "privkey.pem"),
    "bundle": ("Schlüssel + Zertifikat + Kette in einer Datei (z. B. für HAProxy)", True, "bundle.pem"),
    "pfx": ("PFX / PKCS#12 mit Passwort (Windows, IIS, Exchange, Java …)", True, "pfx"),
}


def _safe_name(cert: Certificate) -> str:
    import re
    base = (cert.domains[0] if cert.domains else cert.name).replace("*.", "wildcard.")
    return re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._") or f"certificate-{cert.id}"


def export(cert: Certificate, fmt: str, pfx_password: str = "", legacy: bool = False) -> tuple[bytes, str, str]:
    """Returns (content, file name, MIME type)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import pkcs12
    if fmt not in EXPORT_FORMATS:
        raise CertError(_("Unbekanntes Format"))
    chain, key_pem = load_material(cert)
    pem = lambda certs: b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)  # noqa: E731
    name = _safe_name(cert)
    if fmt == "fullchain":
        return pem(chain), f"{name}-fullchain.pem", "application/x-pem-file"
    if fmt == "cert":
        return pem(chain[:1]), f"{name}-cert.pem", "application/x-pem-file"
    if fmt == "chain":
        if len(chain) < 2:
            raise CertError(_("Dieses Zertifikat enthält keine Zwischenzertifikate"))
        return pem(chain[1:]), f"{name}-chain.pem", "application/x-pem-file"
    key = serialization.load_pem_private_key(key_pem, password=None)
    key_out = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    if fmt == "key":
        return key_out, f"{name}-privkey.pem", "application/x-pem-file"
    if fmt == "bundle":
        return key_out + pem(chain), f"{name}-bundle.pem", "application/x-pem-file"
    # PFX
    if not pfx_password:
        raise CertError(_("Für PFX ein Passwort angeben"))
    if legacy:
        # 3DES/SHA1 – for Windows Server 2016 and older, which cannot import AES-encrypted PFX files
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(50000)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
               .hmac_hash(hashes.SHA1()).build(pfx_password.encode()))
    else:
        enc = serialization.BestAvailableEncryption(pfx_password.encode())
    data = pkcs12.serialize_key_and_certificates(
        name=name.encode(), key=key, cert=chain[0], cas=chain[1:] or None, encryption_algorithm=enc)
    return data, f"{name}.pfx", "application/x-pkcs12"
