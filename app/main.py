"""Proxavium – web UI for nginx as a reverse proxy."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, func, select
from sqlalchemy import text as sa_text
from sqlalchemy.orm import Session

from . import certs, checks, crowdsec, dnssec, events, health, nginx, notify
from . import crypto, selfcheck, transfer
from .crypto import decrypt, decrypt_json, encrypt, encrypt_json
from .dns_providers import PROVIDERS, public_list
from .config import env, settings
from .db import (AccessList, ApiKey, AuditLog, Certificate, DnsCredential, ProxyHost, Setting, Stream, User, UserSession, audit,
                 current_api_key, get_db, get_settings, init_db, session_scope)
from .schemas import (AccessListIn, ApiKeyIn, ChannelIn, LanguageIn, DnsCredentialIn, LetsEncryptIn, LoginIn, PasswordChangeIn, ProxyHostIn,
                      SettingsIn, StreamIn, TotpCodeIn, CertExportIn, CertKeyTypeIn, CrowdsecConfigIn, CrowdsecDecisionIn, DnssecSettingsIn, TotpDisableIn, TotpSetupIn, UserIn,
                      ConfirmIn, TransferApplyIn, TransferExportIn, TransferPlanIn)
from .security import (COOKIE, check_login, create_session, current_user, destroy_session, hash_password, new_api_key, session_user,
                       htpasswd_hash, new_recovery_codes, throttle, token_hash, totp_match_step, totp_new_secret,
                       totp_qr_data_uri, totp_uri, verify_password, verify_second_factor)
from . import i18n, ui_i18n
from .i18n import _

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("proxavium")
logging.getLogger("httpx").setLevel(logging.WARNING)
STATIC = Path(__file__).parent / "static"


# --------------------------------------------------------------------------- Background
def _maintenance(stop: threading.Event) -> None:
    last_renew = 0.0
    last_rotate = 0.0
    while not stop.wait(15):
        try:
            if settings.manage_nginx and not nginx.nginx_pid():
                log.warning("nginx is not running – starting it")
                nginx.start_nginx()
            nginx.retry_pending()  # runs here in case health checks are disabled
            _checks_maintenance()
            if time.time() - last_renew > 12 * 3600:
                last_renew = time.time()
                certs.renew_due()
            if time.time() - last_rotate > 600:
                last_rotate = time.time()
                _rotate_logs()
        except Exception:  # noqa: BLE001
            log.exception("Maintenance")


DNSSEC_INTERVAL_H = float(env("PROXAVIUM_DNSSEC_INTERVAL", "6"))
_checks_new_check = 0.0
_checks_thread: threading.Thread | None = None
_last_cert_events = 0.0
_last_cleanup = 0.0


def _check_targets(db: Session, with_chains: bool = False) -> tuple[dict[str, dict], dict[str, tuple[str, str]], dict[str, list[int]]]:
    """Hostnames to check {name: {host_ids, chain, needs_le}}, active resolvers and the excluded
    (internal) hostnames. As a side effect, results of deleted, disabled or meanwhile excluded
    hostnames are dropped."""
    cfg = get_settings(db)
    exclude = cfg.get("dnssec_exclude") or []
    hosts: dict[str, dict] = {}
    internal: dict[str, list[int]] = {}
    chains: dict[int, list] = {}
    for h in db.scalars(select(ProxyHost).where(ProxyHost.enabled.is_(True)).order_by(ProxyHost.id)):
        cert = db.get(Certificate, h.certificate_id) if h.certificate_id else None
        if cert and cert.id not in chains:
            try:   # read certificate files only when a run is actually due
                chains[cert.id] = certs.load_material(cert)[0] if (with_chains and cert.status == "valid") else []
            except Exception:  # noqa: BLE001
                chains[cert.id] = []
        for d in h.domains:
            if dnssec.excluded(d, exclude):
                internal.setdefault(d, []).append(h.id)
                continue
            meta = hosts.setdefault(d, {"host_ids": [], "chain": [], "needs_le": False, "has_cert": False})
            meta["host_ids"].append(h.id)
            if cert:
                meta["has_cert"] = True
                meta["chain"] = meta["chain"] or chains.get(cert.id, [])
                meta["needs_le"] = meta["needs_le"] or cert.provider == "letsencrypt"
    dnssec.checker.prune(set(hosts))
    checks.checker.prune(set(hosts))
    resolvers = {rid: dnssec.RESOLVERS[rid] for rid in cfg.get("dnssec_resolvers") or [] if rid in dnssec.RESOLVERS}
    if cfg.get("dnssec_custom_url"):
        resolvers["custom"] = (_("Eigener Resolver"), cfg["dnssec_custom_url"])
    return hosts, resolvers, internal


def _run_checks(hosts: dict[str, dict], resolvers: dict[str, tuple[str, str]], cfg: dict) -> None:
    """First the zones (DNSSEC), then the hostnames – one after another in the same thread."""
    domains = {d: m["host_ids"] for d, m in hosts.items()}
    dnssec.checker.run(domains, resolvers)
    zone_of = {d: row["zone"] for row in dnssec.checker.results.values() for d in row["domains"] if row["zone"]}
    zone_status = {row["zone"]: row["overall"] for row in dnssec.checker.results.values() if row["zone"]}
    events.record_many([("dnssec", row["zone"], "expiring" if row["expiring"] else row["overall"], row["message"])
                        for row in dnssec.checker.results.values() if row["zone"]])
    for d, meta in hosts.items():
        meta["zone"] = zone_of.get(d)
    checks.checker.run(hosts, resolvers, cfg, zone_status)


def _start_checks(db: Session) -> bool:
    global _checks_thread
    if _checks_thread is not None and _checks_thread.is_alive():
        return False
    hosts, resolvers, _internal = _check_targets(db, with_chains=True)
    if not hosts or not resolvers:
        return False
    cfg = get_settings(db)
    _checks_thread = threading.Thread(target=_run_checks, args=(hosts, resolvers, cfg), daemon=True, name="checks")
    _checks_thread.start()
    return True


def _checks_maintenance() -> None:
    """Check everything on a schedule; check new hostnames promptly (at most every 5 minutes).
    Also certificate events and the history cleanup."""
    global _checks_new_check, _last_cert_events, _last_cleanup
    with session_scope() as db:
        cfg = get_settings(db)
        if time.time() - _last_cert_events > 600:
            _last_cert_events = time.time()
            certs.record_events(db, list(db.scalars(select(Certificate))))
        if time.time() - _last_cleanup > 24 * 3600:
            _last_cleanup = time.time()
            events.cleanup(db, cfg.get("events_keep_days", 365))
        if not cfg.get("dnssec_enabled", True):
            return
        hosts, resolvers, _internal = _check_targets(db)
        missing = set(hosts) - dnssec.checker.checked
        if hosts and resolvers and (checks.due(DNSSEC_INTERVAL_H) or (missing and time.time() - _checks_new_check > 300)):
            _checks_new_check = time.time()
            _start_checks(db)


def _rotate_logs(max_bytes: int = 20 * 1024 * 1024) -> None:
    rotated = False
    for p in settings.log_dir.glob("*.log"):
        if p.stat().st_size > max_bytes:
            p.replace(p.with_suffix(".log.1"))
            rotated = True
    if rotated:
        nginx.reopen_logs()


def _ensure_admin() -> None:
    with session_scope() as db:
        if db.scalar(select(func.count(User.id))) == 0 and settings.initial_admin_user and settings.initial_admin_password:
            db.add(User(username=settings.initial_admin_user, password_hash=hash_password(settings.initial_admin_password)))
            audit(db, "system", "user.create", settings.initial_admin_user, _("aus Umgebungsvariablen"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    for attempt in range(30):  # Postgres in the compose stack takes a moment on first start
        try:
            init_db()
            break
        except Exception as e:  # noqa: BLE001
            log.warning("Database not reachable (%s), retrying …", e.__class__.__name__)
            time.sleep(2)
    else:
        raise RuntimeError(_("Datenbank nicht erreichbar"))
    _ensure_admin()
    settings.ensure_dirs()
    _check_secret_key()
    with session_scope() as db:
        i18n.set_language(get_settings(db).get("language", "de"))
        certs.migrate_lineages()
        notify.migrate_webhook_urls(db)
        nginx.bootstrap(db)
        events.migrate_status(db)
    notify.start_worker()
    if settings.health_enabled:
        health.monitor.start()
    stop = threading.Event()
    threading.Thread(target=_maintenance, args=(stop,), daemon=True, name="maintenance").start()
    yield
    stop.set()
    health.monitor.stop()
    if settings.manage_nginx and env("PROXAVIUM_STOP_NGINX_ON_EXIT", "true").lower() == "true":
        nginx.stop_nginx()


VERSION = env("PROXAVIUM_VERSION", "dev")
# Number of stored secrets that cannot be read because secret.key is missing (shown in the overview)
secret_key_missing = 0


def _check_secret_key() -> None:
    """Create or verify the key for stored secrets - but never create a new key while encrypted
    data exists, which happens after restoring the database without /data/secret.key."""
    global secret_key_missing
    crypto.reload_key()
    if not crypto.key_source():
        with session_scope() as db:
            n = len(selfcheck.stored_secrets(db))
        if n:
            secret_key_missing = n
            crypto.forbid_new_key()
            log.error("secret.key is missing but %d stored secret(s) need it. Restore /data/secret.key from the "
                      "backup or set PROXAVIUM_SECRET_KEY, then restart. No new key is generated.", n)
            return
    crypto._fernet()
# 64 MiB covers the largest legitimate request (a 50 MiB import file plus multipart overhead);
# everything beyond that is rejected before it sits in memory.
app = FastAPI(title="Proxavium", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url="/api/openapi.json", max_body_size=64 * 1024 * 1024)
_openapi_cache: dict[str, dict] = {}


def _openapi():
    """OpenAPI schema in the current language, with the API key as security scheme so that
    Swagger UI shows an "Authorize" button. Cached per language."""
    lang = i18n.current
    if lang in _openapi_cache:
        return _openapi_cache[lang]
    from fastapi.openapi.utils import get_openapi
    description = _("Anmeldung per Sitzung (POST /api/auth/login, danach Cookie + Header `X-Proxavium: 1` bei "
                    "schreibenden Aufrufen) oder per API-Schlüssel (`Authorization: Bearer pxv_…`, kein CSRF-Header nötig).")
    schema = get_openapi(title=app.title, version=app.version, description=description, routes=app.routes)
    schema.setdefault("components", {})["securitySchemes"] = {
        "apiKey": {"type": "http", "scheme": "bearer", "description": _("API-Schlüssel aus Einstellungen → API (pxv_…)")}}
    schema["security"] = [{"apiKey": []}]
    _openapi_cache[lang] = schema
    return schema


app.openapi = _openapi


@app.get("/api/docs", include_in_schema=False)
def api_docs():
    # Swagger UI is served locally: the Content-Security-Policy allows no scripts from CDNs, and
    # Proxavium should work without internet access in the browser.
    return FileResponse(STATIC / "docs.html", media_type="text/html")


@app.exception_handler(transfer.TransferError)
async def _transfer_error(_req: Request, exc: transfer.TransferError):
    return JSONResponse({"detail": str(exc), "passphrase_needed": isinstance(exc, transfer.PassphraseNeeded)},
                        status_code=400)


@app.exception_handler(crowdsec.LapiError)
async def _lapi_error(_req: Request, exc: crowdsec.LapiError):
    return JSONResponse({"detail": str(exc), **exc.extra}, status_code=exc.status)


@app.exception_handler(nginx.ConfigError)
async def _config_error(_req: Request, exc: nginx.ConfigError):
    return JSONResponse({"detail": _("nginx hat die Konfiguration abgelehnt – es wurde nichts geändert."),
                         "nginx_error": str(exc)}, status_code=400)


def _api_key_name(auth: str) -> str | None:
    """Name of the API key behind the Authorization header – for the audit log. The actual validation
    (valid, expired, permission) happens in security.current_user."""
    from .security import _token_hash
    try:
        with session_scope() as db:
            return db.scalar(select(ApiKey.name).where(ApiKey.key_hash == _token_hash(auth[7:].strip())))
    except Exception:  # noqa: BLE001
        return None


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    # The key name must be set here (in the request context): sync dependencies and endpoints run
    # in threads with a copy of the context, changes made there would not reach the audit log.
    from starlette.concurrency import run_in_threadpool
    auth = request.headers.get("authorization", "")
    name = await run_in_threadpool(_api_key_name, auth) if auth.lower().startswith("bearer ") else None
    token = current_api_key.set(name)
    try:
        resp: Response = await call_next(request)
    finally:
        current_api_key.reset(token)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
                            "img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; "
                            "form-action 'self'")
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    elif request.url.path.startswith("/static/"):
        # versioned with ?v=…: cache for a long time; without a version: always revalidate
        resp.headers["Cache-Control"] = ("public, max-age=31536000, immutable" if request.query_params.get("v")
                                         else "no-cache")
    return resp


# --------------------------------------------------------------------------- Helpers
def _row(obj: Any, exclude: tuple[str, ...] = ()) -> dict:
    out = {}
    for col in obj.__table__.columns:
        if col.name in exclude:
            continue
        v = getattr(obj, col.name)
        out[col.name] = v.isoformat() if isinstance(v, datetime) else v
    return out


def _get(db: Session, model: Any, obj_id: int):
    obj = db.get(model, obj_id)
    if not obj:
        raise HTTPException(404, _("Nicht gefunden"))
    return obj


def _tail(path: Path, lines: int) -> str:
    if not path.exists():
        return ""
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - 512 * 1024))
        data = f.read().decode(errors="replace")
    return "\n".join(data.splitlines()[-lines:])


# --------------------------------------------------------------------------- Auth
@app.get("/api/auth/state")
def auth_state(request: Request, db: Session = Depends(get_db)):
    setup = db.scalar(select(func.count(User.id))) == 0
    user = None
    if not setup and request.cookies.get(COOKIE):
        try:
            user = current_user(request, db).username
        except HTTPException:
            pass
    return {"language": i18n.current, "setup_required": setup, "user": user}


_transport_warned = False


def _warn_insecure_transport(request: Request) -> None:
    """One warning per start when the GUI is plainly used over the network without HTTPS:
    the session cookie then travels unprotected (see "Securing the GUI" in the README)."""
    global _transport_warned
    if _transport_warned or settings.secure_cookies or request.url.scheme == "https":
        return
    host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
    try:
        local = host in ("localhost",) or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if not local:
        _transport_warned = True
        log.warning("Sign-in over plain HTTP from the network (Host: %s). Serve the GUI via HTTPS and set "
                    "PROXAVIUM_SECURE_COOKIES=true - see 'Securing the GUI' in the README.", host or "?")


def _set_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=settings.secure_cookies,
                    max_age=settings.session_hours * 3600, path="/")


@app.post("/api/auth/setup")
def auth_setup(data: UserIn, response: Response, db: Session = Depends(get_db)):
    # serialises parallel bootstrap requests – otherwise two first admins could be created
    db.execute(sa_text("SELECT pg_advisory_xact_lock(2751481)"))
    if db.scalar(select(func.count(User.id))) > 0:
        raise HTTPException(409, _("Einrichtung bereits abgeschlossen"))
    user = User(username=data.username, password_hash=hash_password(data.password))
    db.add(user)
    db.flush()
    audit(db, user.username, "user.create", user.username, _("Ersteinrichtung"))
    _set_cookie(response, create_session(db, user))
    db.commit()
    return {"user": user.username}


@app.post("/api/auth/login")
def login(data: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "?"
    if not throttle.hit(ip):      # books the attempt before the check – atomic against parallel requests
        raise HTTPException(429, _("Zu viele Fehlversuche – bitte einige Minuten warten"))
    user = db.scalar(select(User).where(User.username == data.username))
    if not check_login(db, user, data.password):
        audit(db, data.username[:64], "login.failed", ip)
        db.commit()
        raise HTTPException(401, _("Benutzername oder Passwort falsch"))
    if user.totp_enabled:
        if not data.totp.strip():
            # password is correct – now ask for the second factor (does not count as a failed attempt)
            throttle.undo(ip)
            return JSONResponse({"detail": _("Bitte den Code aus deiner Authenticator-App eingeben"),
                                 "totp_required": True}, status_code=401)
        kind = verify_second_factor(user, data.totp)
        if not kind:
            audit(db, user.username, "login.2fa_failed", ip)
            db.commit()
            return JSONResponse({"detail": _("Code ungültig oder bereits verwendet"), "totp_required": True},
                                status_code=401)
        if kind == "recovery":
            audit(db, user.username, "2fa.recovery_used", ip, _("noch {n} Codes übrig", n=len(user.recovery_codes)))
    throttle.reset(ip)
    _warn_insecure_transport(request)
    _set_cookie(response, create_session(db, user))
    audit(db, user.username, "login", ip)
    db.commit()
    return {"user": user.username}


# --------------------------------------------------------------------------- Two-factor (TOTP)
@app.get("/api/auth/2fa")
def totp_state(user: User = Depends(current_user)):
    return {"enabled": user.totp_enabled, "recovery_codes_left": len(user.recovery_codes or [])}


@app.post("/api/auth/2fa/setup")
def totp_setup(data: TotpSetupIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _reauth_blocked(request)
    user = db.merge(user)
    if user.totp_enabled:
        raise HTTPException(409, _("Zwei-Faktor-Anmeldung ist bereits aktiv"))
    if not verify_password(data.password, user.password_hash):
        _reauth_throttle(request, False)
        raise HTTPException(400, _("Passwort ist falsch"))
    _reauth_throttle(request, True)
    secret = totp_new_secret()
    user.totp_secret = encrypt(secret)
    db.commit()
    uri = totp_uri(secret, user.username)
    return {"secret": secret, "uri": uri, "qr": totp_qr_data_uri(uri)}


@app.post("/api/auth/2fa/enable")
def totp_enable(data: TotpCodeIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    user = db.merge(user)
    if user.totp_enabled:
        raise HTTPException(409, _("Zwei-Faktor-Anmeldung ist bereits aktiv"))
    if not user.totp_secret:
        raise HTTPException(400, _("Bitte zuerst die Einrichtung starten"))
    step = totp_match_step(decrypt(user.totp_secret), data.code)
    if step is None:
        raise HTTPException(400, _("Code stimmt nicht – Uhrzeit von Server und Handy prüfen"))
    codes, hashes = new_recovery_codes()
    user.totp_enabled, user.totp_last_step, user.recovery_codes = True, step, hashes
    audit(db, user.username, "2fa.enable", user.username)
    db.commit()
    return {"recovery_codes": codes}


@app.post("/api/auth/2fa/recovery-codes")
def totp_new_codes(data: TotpCodeIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _reauth_blocked(request)
    user = db.merge(user)
    if verify_second_factor(user, data.code) != "totp":
        db.rollback()
        _reauth_throttle(request, False)
        raise HTTPException(400, _("Code aus der Authenticator-App ungültig"))
    _reauth_throttle(request, True)
    codes, hashes = new_recovery_codes()
    user.recovery_codes = hashes
    audit(db, user.username, "2fa.recovery_new", user.username)
    db.commit()
    return {"recovery_codes": codes}


@app.post("/api/auth/2fa/disable")
def totp_disable(data: TotpDisableIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _reauth_blocked(request)
    user = db.merge(user)
    if not user.totp_enabled:
        raise HTTPException(400, _("Zwei-Faktor-Anmeldung ist nicht aktiv"))
    if not verify_password(data.password, user.password_hash) or not verify_second_factor(user, data.code):
        db.rollback()
        _reauth_throttle(request, False)
        raise HTTPException(400, _("Passwort oder Code falsch"))
    _reauth_throttle(request, True)
    user.totp_enabled, user.totp_secret, user.recovery_codes, user.totp_last_step = False, None, [], 0
    audit(db, user.username, "2fa.disable", user.username)
    db.commit()
    return {"ok": True}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    destroy_session(db, request.cookies.get(COOKIE))
    db.commit()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


def _reauth_blocked(request: Request) -> None:
    """The login throttle also applies to every password re-entry while signed in, so that a stolen
    session cannot brute-force the password or the 2FA code. The attempt is booked atomically here;
    _reauth_throttle(request, True) releases it again after a correct entry."""
    ip = request.client.host if request.client else "?"
    if not throttle.hit(ip):
        raise HTTPException(429, _("Zu viele Fehlversuche – bitte einige Minuten warten"))


def _reauth_throttle(request: Request, ok: bool) -> None:
    if ok:
        throttle.undo(request.client.host if request.client else "?")


@app.post("/api/auth/password")
def change_password(data: PasswordChangeIn, request: Request, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    _reauth_blocked(request)
    user = db.merge(user)
    if not verify_password(data.current_password, user.password_hash):
        _reauth_throttle(request, False)
        raise HTTPException(400, _("Aktuelles Passwort ist falsch"))
    _reauth_throttle(request, True)
    user.password_hash = hash_password(data.new_password)
    # every other session of this user ends – only the one that changed the password stays signed in
    current = token_hash(request.cookies.get(COOKIE) or "")
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.token_hash != current))
    audit(db, user.username, "user.password", user.username)
    db.commit()
    return {"ok": True}


@app.put("/api/settings/language")
def set_language(data: LanguageIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    """Language of the installation – applies to the UI, API messages and notifications."""
    row = db.get(Setting, "language")
    if row:
        row.value = data.language
    else:
        db.add(Setting(key="language", value=data.language))
    i18n.set_language(data.language)
    audit(db, me.username, "settings.language", data.language)
    db.commit()
    return {"language": i18n.current}


# --------------------------------------------------------------------------- API keys
def _key_row(k: ApiKey) -> dict:
    return {"id": k.id, "name": k.name, "prefix": k.prefix, "scope": k.scope, "enabled": k.enabled,
            "created_at": k.created_at.isoformat() if k.created_at else None,
            "expires_at": k.expires_at.isoformat() if k.expires_at else None,
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
            "expired": bool(k.expires_at and k.expires_at < datetime.now(timezone.utc))}


@app.get("/api/keys")
def list_keys(me: User = Depends(session_user), db: Session = Depends(get_db)):
    return [_key_row(k) for k in db.scalars(select(ApiKey).where(ApiKey.user_id == me.id).order_by(ApiKey.id))]


@app.post("/api/keys")
def create_key(data: ApiKeyIn, me: User = Depends(session_user), db: Session = Depends(get_db)):
    key, key_hash, prefix = new_api_key()
    expires = datetime.now(timezone.utc) + timedelta(days=data.expires_days) if data.expires_days else None
    ak = ApiKey(name=data.name, key_hash=key_hash, prefix=prefix, scope=data.scope, user_id=me.id, expires_at=expires)
    db.add(ak)
    audit(db, me.username, "apikey.create", data.name,
          _("{scope}, läuft ab {date}", scope=data.scope, date=expires.strftime(_("%d.%m.%Y"))) if expires
          else _("{scope}, unbegrenzt", scope=data.scope))
    db.commit()
    return {"key": key, **_key_row(ak)}   # the plain-text key: this one time only


@app.post("/api/keys/{key_id}/toggle")
def toggle_key(key_id: int, me: User = Depends(session_user), db: Session = Depends(get_db)):
    ak = db.get(ApiKey, key_id)
    if not ak or ak.user_id != me.id:
        raise HTTPException(404, _("Schlüssel nicht gefunden"))
    ak.enabled = not ak.enabled
    audit(db, me.username, "apikey.toggle", ak.name, _("aktiviert") if ak.enabled else _("deaktiviert"))
    db.commit()
    return _key_row(ak)


@app.delete("/api/keys/{key_id}")
def delete_key(key_id: int, me: User = Depends(session_user), db: Session = Depends(get_db)):
    ak = db.get(ApiKey, key_id)
    if not ak or ak.user_id != me.id:
        raise HTTPException(404, _("Schlüssel nicht gefunden"))
    db.delete(ak)
    audit(db, me.username, "apikey.delete", ak.name)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- Users
@app.get("/api/users")
def list_users(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_row(u, exclude=("password_hash", "totp_secret", "recovery_codes", "totp_last_step"))
            for u in db.scalars(select(User).order_by(User.username))]


@app.post("/api/users")
def create_user(data: UserIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.username == data.username)):
        raise HTTPException(409, _("Benutzer existiert bereits"))
    db.add(User(username=data.username, password_hash=hash_password(data.password)))
    audit(db, me.username, "user.create", data.username)
    db.commit()
    return {"ok": True}


@app.delete("/api/users/{user_id}/2fa")
def reset_user_2fa(user_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    """For lost phones: another admin resets the 2FA."""
    u = _get(db, User, user_id)
    if u.id == me.id:
        raise HTTPException(400, _("Die eigene 2FA bitte unter „Zwei-Faktor-Anmeldung“ deaktivieren"))
    u.totp_enabled, u.totp_secret, u.recovery_codes, u.totp_last_step = False, None, [], 0
    db.execute(delete(UserSession).where(UserSession.user_id == u.id))   # the phone is gone: sign the user out everywhere
    audit(db, me.username, "2fa.reset", u.username)
    db.commit()
    return {"ok": True}


@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    u = _get(db, User, user_id)
    if u.id == me.id:
        raise HTTPException(400, _("Du kannst dich nicht selbst löschen"))
    db.delete(u)
    audit(db, me.username, "user.delete", u.username)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- Status
@app.get("/api/status")
def status(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    cert_rows = list(db.scalars(select(Certificate)))
    snap = health.monitor.snapshot()
    down = sum(1 for objs in snap.values() for srv in objs.values() for s in srv.values() if not s["healthy"])
    total = sum(len(srv) for objs in snap.values() for srv in objs.values())
    return {
        "version": VERSION,
        "secret_key_missing": secret_key_missing,
        "nginx": {"running": nginx.nginx_pid() is not None, "pid": nginx.nginx_pid(),
                  "version": ".".join(map(str, nginx.nginx_version())), "stream_module": nginx.has_stream_module(),
                  "http3": nginx.has_http3(),
                  "ipv6": nginx.ipv6_available()},
        "last_apply": nginx.last_apply,
        "pending": nginx.pending_info(),
        "check_problems": _check_problems(db),
        "counts": {
            "hosts": db.scalar(select(func.count(ProxyHost.id))),
            "hosts_enabled": db.scalar(select(func.count(ProxyHost.id)).where(ProxyHost.enabled.is_(True))),
            "streams": db.scalar(select(func.count(Stream.id))),
            "certificates": len(cert_rows),
            "access_lists": db.scalar(select(func.count(AccessList.id))),
        },
        "health": {"checked": total, "down": down},
        "cert_warnings": [
            {"id": c.id, "name": c.name, "status": c.status,
             "days_left": (c.expires_at - now).days if c.expires_at else None}
            for c in cert_rows
            if c.status == "error" or (c.expires_at and (c.expires_at - now).days < 21)
        ],
        "ports": {"http": settings.http_port, "https": settings.https_port, "admin": settings.admin_port},
    }


@app.get("/api/config", response_class=PlainTextResponse)
def config_text(_u: User = Depends(current_user)):
    return nginx.current_config_text()


@app.post("/api/config/apply")
def config_apply(me: User = Depends(current_user), db: Session = Depends(get_db)):
    # Apply, audit entry, commit and clearing pending changes under one lock – otherwise a pending
    # mark from the health thread could slip in between and get deleted.
    with nginx.config_change(db):
        audit(db, me.username, "config.apply")
    return {"ok": True, "last_apply": nginx.last_apply}


@app.get("/api/audit")
def audit_log(limit: int = 200, _u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 1000)))
    return [_row(r) for r in rows]


@app.get("/api/logs")
def logs(file: str = "error", lines: int = 200, _u: User = Depends(current_user)):
    allowed = {"error": "error.log", "access": "access.log", "stream": "stream.log"}
    if file.startswith("host-") and file[5:].isdigit():
        name = f"{file}.access.log"
    elif file.startswith("hosterr-") and file[8:].isdigit():
        name = f"host-{file[8:]}.error.log"
    elif file in allowed:
        name = allowed[file]
    else:
        raise HTTPException(400, _("Unbekannte Logdatei"))
    return {"file": name, "content": _tail(settings.log_dir / name, max(1, min(lines, 2000)))}


# --------------------------------------------------------------------------- Settings
# Only what the settings page needs. get_settings() also holds encrypted secrets
# (notification channels, CrowdSec password) – those never leave the server through this endpoint.
_SETTINGS_PUBLIC = ("le_email", "le_staging", "default_action", "default_redirect")


@app.get("/api/settings")
def read_settings(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = get_settings(db)
    return {k: s[k] for k in _SETTINGS_PUBLIC}


@app.put("/api/settings")
def write_settings(data: SettingsIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    with nginx.config_change(db):
        for k, v in data.model_dump().items():
            row = db.get(Setting, k)
            if row:
                row.value = v
            else:
                db.add(Setting(key=k, value=v))
        audit(db, me.username, "settings.update", "", str(data.model_dump()))
    s = get_settings(db)
    return {k: s[k] for k in _SETTINGS_PUBLIC}


# --------------------------------------------------------------------------- Proxy hosts
def _host_out(h: ProxyHost, snap: dict, cert_map: dict) -> dict:
    d = _row(h)
    states = snap["host"].get(h.id, {})
    for s in d["servers"]:
        s["state"] = states.get(s["address"])
    c = cert_map.get(h.certificate_id)
    d["certificate"] = {"id": c.id, "name": c.name, "status": c.status,
                        "active": certs.cert_files(c) is not None} if c else None
    return d


def _check_host(db: Session, data: ProxyHostIn, host_id: int | None) -> None:
    if data.certificate_id is not None:
        _get(db, Certificate, data.certificate_id)
    if data.access_list_id is not None:
        _get(db, AccessList, data.access_list_id)
    for other in db.scalars(select(ProxyHost).where(ProxyHost.id != (host_id or 0))):
        clash = set(other.domains) & set(data.domains)
        if clash:
            raise HTTPException(409, _("Domain bereits vergeben (Host #{id}): {domains}", id=other.id, domains=", ".join(sorted(clash))))


@app.get("/api/hosts")
def list_hosts(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    snap = health.monitor.snapshot()
    cert_map = {c.id: c for c in db.scalars(select(Certificate))}
    return [_host_out(h, snap, cert_map) for h in db.scalars(select(ProxyHost).order_by(ProxyHost.id))]


@app.post("/api/hosts")
def create_host(data: ProxyHostIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    _check_host(db, data, None)
    with nginx.config_change(db):
        h = ProxyHost(**data.model_dump())
        db.add(h)
        db.flush()
        audit(db, me.username, "host.create", ", ".join(h.domains))
    return _row(h)


@app.put("/api/hosts/{host_id}")
def update_host(host_id: int, data: ProxyHostIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    h = _get(db, ProxyHost, host_id)
    _check_host(db, data, host_id)
    with nginx.config_change(db):
        for k, v in data.model_dump().items():
            setattr(h, k, v)
        audit(db, me.username, "host.update", ", ".join(h.domains))
    return _row(h)


@app.post("/api/hosts/{host_id}/toggle")
def toggle_host(host_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    h = _get(db, ProxyHost, host_id)
    with nginx.config_change(db):
        h.enabled = not h.enabled
        audit(db, me.username, "host.enable" if h.enabled else "host.disable", ", ".join(h.domains))
    return _row(h)


@app.delete("/api/hosts/{host_id}")
def delete_host(host_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    h = _get(db, ProxyHost, host_id)
    with nginx.config_change(db):
        audit(db, me.username, "host.delete", ", ".join(h.domains))
        db.delete(h)
    return {"ok": True}


@app.get("/api/hosts/{host_id}/preview", response_class=PlainTextResponse)
def preview_host(host_id: int, _u: User = Depends(current_user), db: Session = Depends(get_db)):
    _get(db, ProxyHost, host_id)
    return nginx.render(db).get(f"http.d/host-{host_id}.conf", "# Host ist deaktiviert – keine Konfiguration aktiv")


# --------------------------------------------------------------------------- Streams
def _check_stream(db: Session, data: StreamIn, stream_id: int | None) -> None:
    if not nginx.has_stream_module():
        raise HTTPException(400, _("Diese nginx-Installation hat kein Stream-Modul"))
    reserved = {settings.http_port, settings.https_port, settings.admin_port}
    if data.listen_port in reserved and data.protocol != "udp":
        raise HTTPException(409, _("Port {port} ist für HTTP/HTTPS/GUI reserviert", port=data.listen_port))
    if data.listen_port == settings.https_port and data.protocol != "tcp" and nginx.has_http3():
        raise HTTPException(409, _("UDP-Port {port} ist für HTTP/3 (QUIC) reserviert", port=data.listen_port))
    if data.access_list_id is not None:
        acl = _get(db, AccessList, data.access_list_id)
        if not acl.rules:
            raise HTTPException(400, _("Bei Streams wirken nur IP-Regeln – diese Zugriffsliste hat keine"))
    protos = lambda p: {"tcp", "udp"} if p == "both" else {p}  # noqa: E731
    for other in db.scalars(select(Stream).where(Stream.id != (stream_id or 0))):
        if other.listen_port == data.listen_port and protos(other.protocol) & protos(data.protocol):
            raise HTTPException(409, _("Port {port} wird schon von Stream #{id} benutzt", port=data.listen_port, id=other.id))


def _stream_out(s: Stream, snap: dict) -> dict:
    d = _row(s)
    states = snap["stream"].get(s.id, {})
    for srv in d["servers"]:
        srv["state"] = states.get(srv["address"])
    return d


@app.get("/api/streams")
def list_streams(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    snap = health.monitor.snapshot()
    return [_stream_out(s, snap) for s in db.scalars(select(Stream).order_by(Stream.listen_port))]


@app.post("/api/streams")
def create_stream(data: StreamIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    _check_stream(db, data, None)
    with nginx.config_change(db):
        s = Stream(**data.model_dump())
        db.add(s)
        audit(db, me.username, "stream.create", f"{data.listen_port}/{data.protocol}")
    return _row(s)


@app.put("/api/streams/{stream_id}")
def update_stream(stream_id: int, data: StreamIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, Stream, stream_id)
    _check_stream(db, data, stream_id)
    with nginx.config_change(db):
        for k, v in data.model_dump().items():
            setattr(s, k, v)
        audit(db, me.username, "stream.update", f"{s.listen_port}/{s.protocol}")
    return _row(s)


@app.post("/api/streams/{stream_id}/toggle")
def toggle_stream(stream_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, Stream, stream_id)
    with nginx.config_change(db):
        s.enabled = not s.enabled
        audit(db, me.username, "stream.enable" if s.enabled else "stream.disable", f"{s.listen_port}/{s.protocol}")
    return _row(s)


@app.delete("/api/streams/{stream_id}")
def delete_stream(stream_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, Stream, stream_id)
    with nginx.config_change(db):
        audit(db, me.username, "stream.delete", f"{s.listen_port}/{s.protocol}")
        db.delete(s)
    return {"ok": True}


# --------------------------------------------------------------------------- Access lists
def _acl_out(a: AccessList, db: Session) -> dict:
    d = _row(a)
    d["users"] = [{"username": u["username"]} for u in a.users]
    d["used_by_hosts"] = db.scalar(select(func.count(ProxyHost.id)).where(ProxyHost.access_list_id == a.id))
    d["used_by_streams"] = db.scalar(select(func.count(Stream.id)).where(Stream.access_list_id == a.id))
    return d


def _acl_users(data: AccessListIn, existing: list[dict]) -> list[dict]:
    old = {u["username"]: u["hash"] for u in existing}
    out = []
    for u in data.users:
        if u.password:
            out.append({"username": u.username, "hash": htpasswd_hash(u.password)})
        elif u.username in old:
            out.append({"username": u.username, "hash": old[u.username]})
        else:
            raise HTTPException(422, _("Passwort für neuen Benutzer {user} fehlt", user=u.username))
    return out


@app.get("/api/access-lists")
def list_acls(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_acl_out(a, db) for a in db.scalars(select(AccessList).order_by(AccessList.name))]


@app.post("/api/access-lists")
def create_acl(data: AccessListIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.scalar(select(AccessList).where(AccessList.name == data.name)):
        raise HTTPException(409, _("Name bereits vergeben"))
    with nginx.config_change(db):
        a = AccessList(name=data.name, satisfy=data.satisfy, default_action=data.default_action,
                       rules=[r.model_dump() for r in data.rules], users=_acl_users(data, []), comment=data.comment)
        db.add(a)
        audit(db, me.username, "acl.create", data.name)
    return _acl_out(a, db)


@app.put("/api/access-lists/{acl_id}")
def update_acl(acl_id: int, data: AccessListIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _get(db, AccessList, acl_id)
    if db.scalar(select(AccessList).where(AccessList.name == data.name, AccessList.id != acl_id)):
        raise HTTPException(409, _("Name bereits vergeben"))
    if not data.rules and db.scalar(select(func.count(Stream.id)).where(Stream.access_list_id == acl_id)):
        # users do not protect TCP/UDP; without IP rules the streams would be sealed off (fail closed)
        raise HTTPException(409, _("Diese Liste wird von Streams genutzt – ohne IP-Regeln würden sie komplett gesperrt. "
                                   "Erst die Liste bei den Streams entfernen oder IP-Regeln behalten."))
    with nginx.config_change(db):
        a.users = _acl_users(data, a.users)
        a.name, a.satisfy, a.default_action, a.comment = data.name, data.satisfy, data.default_action, data.comment
        a.rules = [r.model_dump() for r in data.rules]
        audit(db, me.username, "acl.update", data.name)
    return _acl_out(a, db)


@app.delete("/api/access-lists/{acl_id}")
def delete_acl(acl_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _get(db, AccessList, acl_id)
    info = _acl_out(a, db)
    if info["used_by_hosts"] or info["used_by_streams"]:
        raise HTTPException(409, _("Zugriffsliste wird noch verwendet"))
    db.delete(a)
    audit(db, me.username, "acl.delete", a.name)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- Certificates
def _cert_out(c: Certificate, db: Session) -> dict:
    d = _row(c)
    cred = db.get(DnsCredential, c.dns_credential_id) if c.dns_credential_id else None
    d["dns_credential"] = {"id": cred.id, "name": cred.name,
                           "provider": _(PROVIDERS[cred.provider].label) if cred.provider in PROVIDERS else cred.provider
                           } if cred else None
    d["active"] = certs.cert_files(c) is not None
    d["used_by"] = [{"id": h.id, "domains": h.domains}
                    for h in db.scalars(select(ProxyHost).where(ProxyHost.certificate_id == c.id))]
    if c.expires_at:
        d["days_left"] = (c.expires_at - datetime.now(timezone.utc)).days
    return d


@app.get("/api/certificates")
def list_certs(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_cert_out(c, db) for c in db.scalars(select(Certificate).order_by(Certificate.id))]


@app.post("/api/certificates/letsencrypt")
def create_le(data: LetsEncryptIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if data.challenge == "dns":
        _get(db, DnsCredential, data.dns_credential_id)
    if data.email:
        row = db.get(Setting, "le_email")
        if row:
            row.value = data.email
        else:
            db.add(Setting(key="le_email", value=data.email))
    c = Certificate(name=data.domains[0], provider="letsencrypt", domains=data.domains, status="pending",
                    challenge=data.challenge, key_type=data.key_type,
                    dns_credential_id=data.dns_credential_id if data.challenge == "dns" else None)
    db.add(c)
    db.flush()
    audit(db, me.username, "cert.request", c.name,
          ", ".join(data.domains) + (_(" (DNS-Challenge)") if data.challenge == "dns" else "")
          + f" – {certs.KEY_TYPE_LABELS[data.key_type]}")
    db.commit()
    certs.request_async(c.id)
    return _cert_out(c, db)


@app.post("/api/certificates/upload")
async def upload_cert(name: str = Form(...), certificate: UploadFile = File(...), key: UploadFile = File(...),
                      me: User = Depends(current_user), db: Session = Depends(get_db)):
    # bounded read: the size check happens before the whole body would sit in memory
    cert_pem, key_pem = await certificate.read(1_000_001), await key.read(100_001)
    if len(cert_pem) > 1_000_000 or len(key_pem) > 100_000:
        raise HTTPException(413, _("Datei zu groß"))
    try:
        certs.inspect_pem(cert_pem, key_pem)
    except certs.CertError as e:
        raise HTTPException(400, str(e)) from e
    c = Certificate(name=name.strip()[:128] or "Eigenes Zertifikat", provider="custom", status="pending")
    db.add(c)
    db.flush()
    certs.save_custom(c, cert_pem, key_pem)
    audit(db, me.username, "cert.upload", c.name, ", ".join(c.domains))
    db.commit()
    return _cert_out(c, db)


@app.get("/api/certificates/export-formats")
def cert_export_formats(_u: User = Depends(current_user)):
    return [{"id": k, "label": _(v[0]), "has_key": v[1]} for k, v in certs.EXPORT_FORMATS.items()]


@app.get("/api/certificates/{cert_id}/details")
def cert_details(cert_id: int, _u: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, Certificate, cert_id)
    try:
        return {"certificate": _cert_out(c, db), **certs.details(c)}
    except certs.CertError as e:
        raise HTTPException(404, str(e)) from e


def _confirm_identity(request: Request, me: User, db: Session, password: str, totp: str,
                      denied_action: str, target: str) -> User:
    """Ask for the password (and the 2FA code, if enabled) again before sensitive actions."""
    ip = request.client.host if request.client else "?"
    if not throttle.hit(ip):      # books the attempt before the check – atomic against parallel requests
        raise HTTPException(429, _("Zu viele Fehlversuche – bitte einige Minuten warten"))
    me = db.merge(me)
    ok = verify_password(password, me.password_hash)
    if ok and me.totp_enabled:
        ok = verify_second_factor(me, totp) is not None
    if not ok:
        audit(db, me.username, denied_action, target)
        db.commit()
        raise HTTPException(400, _("Passwort oder 2FA-Code falsch") if me.totp_enabled else _("Passwort falsch"))
    throttle.undo(ip)
    return me


@app.post("/api/certificates/{cert_id}/export")
def cert_export(cert_id: int, data: CertExportIn, request: Request, me: User = Depends(current_user),
                db: Session = Depends(get_db)):
    c = _get(db, Certificate, cert_id)
    if certs.EXPORT_FORMATS[data.format][1]:
        # Private key: ask for the password (and 2FA if enabled) again – an open session alone is not enough
        me = _confirm_identity(request, me, db, data.password, data.totp, "cert.export_denied", c.name)
        if data.format == "pfx" and len(data.pfx_password) < 4:
            raise HTTPException(422, _("Das PFX-Passwort muss mindestens 4 Zeichen haben"))
    try:
        content, filename, mime = certs.export(c, data.format, data.pfx_password, data.legacy)
    except certs.CertError as e:
        raise HTTPException(400, str(e)) from e
    audit(db, me.username, "cert.export", c.name, _(certs.EXPORT_FORMATS[data.format][0]))
    db.commit()
    return Response(content, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})


@app.post("/api/certificates/{cert_id}/key-type")
def set_cert_key_type(cert_id: int, data: CertKeyTypeIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, Certificate, cert_id)
    if c.provider != "letsencrypt":
        raise HTTPException(400, _("Der Schlüsseltyp lässt sich nur bei Let's-Encrypt-Zertifikaten ändern"))
    if c.key_type != data.key_type:
        c.key_type = data.key_type
        audit(db, me.username, "cert.update", c.name, _("Schlüsseltyp: {label}", label=certs.KEY_TYPE_LABELS[data.key_type]))
        db.commit()
    return _cert_out(c, db)


@app.post("/api/certificates/{cert_id}/renew")
def renew_cert(cert_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, Certificate, cert_id)
    if c.provider != "letsencrypt":
        raise HTTPException(400, _("Nur Let's-Encrypt-Zertifikate können erneuert werden"))
    c.status = "pending"
    audit(db, me.username, "cert.renew", c.name)
    db.commit()
    if not certs.request_async(c.id, force=True):
        raise HTTPException(409, _("Für dieses Zertifikat läuft bereits eine Anfrage"))
    return _cert_out(c, db)


@app.delete("/api/certificates/{cert_id}")
def delete_cert(cert_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, Certificate, cert_id)
    if db.scalar(select(func.count(ProxyHost.id)).where(ProxyHost.certificate_id == c.id)):
        raise HTTPException(409, _("Zertifikat wird noch von Hosts verwendet"))
    certs.delete_files(c)
    db.delete(c)
    audit(db, me.username, "cert.delete", c.name)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- DNS credentials
def _dns_out(c: DnsCredential, db: Session) -> dict:
    p = PROVIDERS.get(c.provider)
    try:
        values = decrypt_json(c.data)
        readable = True
    except Exception:  # noqa: BLE001
        values, readable = {}, False
    fields = {}
    for f in (p.fields if p else ()):
        # Secrets never leave the server – only whether they are set
        fields[f.key] = {"set": bool(values.get(f.key))} if f.secret else {"value": values.get(f.key, "")}
    return {"id": c.id, "name": c.name, "provider": c.provider, "provider_label": p.label if p else c.provider,
            "propagation_seconds": c.propagation_seconds, "fields": fields, "readable": readable,
            "used_by": [{"id": x.id, "name": x.name} for x in
                        db.scalars(select(Certificate).where(Certificate.dns_credential_id == c.id))],
            "updated_at": c.updated_at.isoformat() if c.updated_at else None}


def _dns_values(data: DnsCredentialIn, old: dict) -> dict:
    p = PROVIDERS[data.provider]
    out, missing = {}, []
    for f in p.fields:
        v = data.values.get(f.key, "")
        if not v and f.secret:
            v = old.get(f.key, "")  # left empty = keep the previous value
        if v:
            out[f.key] = v
        elif f.required and not f.default:
            missing.append(f.label)
    if missing:
        raise HTTPException(422, _("Bitte ausfüllen: ") + ", ".join(missing))
    return out


@app.get("/api/dns-providers")
def dns_providers(_u: User = Depends(current_user)):
    return public_list()


@app.get("/api/dns-credentials")
def list_dns(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_dns_out(c, db) for c in db.scalars(select(DnsCredential).order_by(DnsCredential.name))]


@app.post("/api/dns-credentials")
def create_dns(data: DnsCredentialIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.scalar(select(DnsCredential).where(DnsCredential.name == data.name)):
        raise HTTPException(409, _("Name bereits vergeben"))
    c = DnsCredential(name=data.name, provider=data.provider, data=encrypt_json(_dns_values(data, {})),
                      propagation_seconds=data.propagation_seconds)
    db.add(c)
    db.flush()
    audit(db, me.username, "dns.create", data.name, _(PROVIDERS[data.provider].label))
    db.commit()
    return _dns_out(c, db)


@app.put("/api/dns-credentials/{cred_id}")
def update_dns(cred_id: int, data: DnsCredentialIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, DnsCredential, cred_id)
    if db.scalar(select(DnsCredential).where(DnsCredential.name == data.name, DnsCredential.id != cred_id)):
        raise HTTPException(409, _("Name bereits vergeben"))
    try:
        old = decrypt_json(c.data) if data.provider == c.provider else {}
    except Exception:  # noqa: BLE001
        old = {}
    c.data = encrypt_json(_dns_values(data, old))
    c.name, c.provider, c.propagation_seconds = data.name, data.provider, data.propagation_seconds
    audit(db, me.username, "dns.update", data.name, _(PROVIDERS[data.provider].label))
    db.commit()
    return _dns_out(c, db)


@app.delete("/api/dns-credentials/{cred_id}")
def delete_dns(cred_id: int, me: User = Depends(current_user), db: Session = Depends(get_db)):
    c = _get(db, DnsCredential, cred_id)
    if db.scalar(select(func.count(Certificate.id)).where(Certificate.dns_credential_id == c.id)):
        raise HTTPException(409, _("DNS-Zugang wird noch von Zertifikaten verwendet"))
    db.delete(c)
    audit(db, me.username, "dns.delete", c.name)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- Checks (DNS & TLS)
def _check_problems(db: Session) -> list[dict]:
    """For the overview: nothing stale and nothing if checks are disabled."""
    if not get_settings(db).get("dnssec_enabled", True):
        return []
    _check_targets(db)   # drops results of deleted/disabled hosts
    out = [{"kind": "dnssec", "domain": p["domain"], "status": p["overall"], "message": p["message"]}
           for p in dnssec.checker.problems()]
    return out + checks.checker.problems(bool(get_settings(db).get("checks_partial_problem")))


def _checks_state(db: Session) -> dict:
    cfg = get_settings(db)
    hosts, resolvers, internal = _check_targets(db)
    zones = [dict(r) for r in dnssec.checker.results.values()]
    for d, host_ids in internal.items():
        zones.append({"zone": None, "domains": [d], "host_ids": host_ids, "overall": "excluded", "per_resolver": {},
                      "message": _("Interner Name laut Ausschlussliste – wird nicht an öffentliche Resolver gesendet"),
                      "expiring": False})
    for d, meta in hosts.items():   # hostnames added since the last run
        if d not in dnssec.checker.checked:
            zones.append({"zone": None, "domains": [d], "host_ids": meta["host_ids"], "overall": None,
                          "per_resolver": {}, "message": _("Noch nicht geprüft"), "expiring": False})
    zones.sort(key=lambda x: (-(dnssec.SEVERITY.get(x["overall"] or "", -1) + (2 if x.get("expiring") else 0)),
                              (x["zone"] or x["domains"][0]).lstrip("*.")))
    zone_row = {d: row for row in dnssec.checker.results.values() for d in row["domains"]}
    host_rows = []
    for d, meta in hosts.items():
        r = checks.checker.results.get(d)
        zr = zone_row.get(d)
        row = {"domain": d, "host_ids": meta["host_ids"], "zone": zr["zone"] if zr else None, "has_cert": meta["has_cert"],
               "zone_status": ("expiring" if zr["expiring"] else zr["overall"]) if zr else None}
        for kind in ("address", "caa", "dane", "tls"):
            row[kind] = r[kind] if r else {"status": None, "message": _("Noch nicht geprüft")}
        host_rows.append(row)
    sev = lambda st: 2 if st in events.PROBLEM else 0  # noqa: E731
    host_rows.sort(key=lambda x: (-sum(sev(x[k]["status"]) for k in ("address", "caa", "dane", "tls")) - sev(x["zone_status"]),
                                  x["domain"].lstrip("*.")))
    running = (_checks_thread is not None and _checks_thread.is_alive()) or dnssec.checker.running or checks.checker.running
    return {"enabled": cfg.get("dnssec_enabled", True), "custom_url": cfg.get("dnssec_custom_url", ""),
            "exclude": cfg.get("dnssec_exclude") or [], "expected": cfg.get("checks_expected") or [],
            "dane": bool(cfg.get("checks_dane")), "tls_mode": cfg.get("checks_tls", "public"),
            "partial_problem": bool(cfg.get("checks_partial_problem")),
            "keep_days": cfg.get("events_keep_days", 365),
            "resolvers": [{"id": rid, "label": lab, "url": url, "enabled": rid in (cfg.get("dnssec_resolvers") or [])}
                          for rid, (lab, url) in dnssec.RESOLVERS.items()],
            "active": {rid: lab for rid, (lab, _) in resolvers.items()},
            "running": running, "last_run": checks.checker.last_run or dnssec.checker.last_run,
            "interval_hours": DNSSEC_INTERVAL_H, "zones": zones, "hosts": host_rows}


@app.get("/api/checks")
def checks_state(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return _checks_state(db)


@app.post("/api/checks/run")
def checks_run(me: User = Depends(current_user), db: Session = Depends(get_db)):
    hosts, resolvers, internal = _check_targets(db)
    if not hosts:
        raise HTTPException(400, _("Nur interne Hostnamen vorhanden") if internal else "Es gibt noch keine aktiven Proxy-Hosts")
    if not resolvers:
        raise HTTPException(400, _("Kein Resolver ausgewählt"))
    return {"started": _start_checks(db), "running": True}


@app.put("/api/checks/settings")
def checks_settings(data: DnssecSettingsIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    for k, v in {"dnssec_enabled": data.enabled, "dnssec_resolvers": data.resolvers,
                 "dnssec_custom_url": data.custom_url, "dnssec_exclude": data.exclude,
                 "checks_expected": data.expected, "checks_dane": data.dane, "checks_tls": data.tls_mode,
                 "checks_partial_problem": data.partial_problem, "events_keep_days": data.keep_days}.items():
        row = db.get(Setting, k)
        if row:
            row.value = v
        else:
            db.add(Setting(key=k, value=v))
    audit(db, me.username, "checks.settings", "",
          _("Resolver {resolvers} {custom}; ausgeschlossen {exclude}; erwartet {expected}; DANE {dane}; TLS {tls}",
            resolvers=data.resolvers, custom=data.custom_url, exclude=data.exclude, expected=data.expected,
            dane=data.dane, tls=data.tls_mode))
    db.commit()
    return _checks_state(db)


@app.get("/api/checks/history")
def checks_history(kind: str | None = None, subject: str | None = None, limit: int = 200,
                   _u: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"events": events.history(db, kind, subject, limit), "kinds": {k: _(v) for k, v in events.KIND_DE.items()}}


# --------------------------------------------------------------------------- Notifications
@app.get("/api/notify/channels")
def notify_list(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"channels": notify.public_channels(db), "types": {k: _(v) for k, v in notify.TYPES.items()},
            "kinds": {k: _(v) for k, v in events.KIND_DE.items()},
            "queue": notify.queue_info(db)}


@app.post("/api/notify/channels")
def notify_create(data: ChannelIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        ch = notify.save_channel(db, data.model_dump())
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    audit(db, me.username, "notify.channel", ch["name"], _("{type} angelegt", type=ch["type"]))
    db.commit()
    return {"id": ch["id"], "channels": notify.public_channels(db)}


@app.put("/api/notify/channels/{channel_id}")
def notify_update(channel_id: str, data: ChannelIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        ch = notify.save_channel(db, data.model_dump(), channel_id)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    audit(db, me.username, "notify.channel", ch["name"], _("{type} geändert", type=ch["type"]))
    db.commit()
    return {"id": ch["id"], "channels": notify.public_channels(db)}


@app.delete("/api/notify/channels/{channel_id}")
def notify_delete(channel_id: str, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if not notify.delete_channel(db, channel_id):
        raise HTTPException(404, _("Kanal nicht gefunden"))
    audit(db, me.username, "notify.channel", channel_id, _("gelöscht"))
    db.commit()
    return {"channels": notify.public_channels(db)}


@app.post("/api/notify/channels/{channel_id}/test")
def notify_test(channel_id: str, me: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = next((c for c in get_settings(db).get("notify_channels") or [] if c["id"] == channel_id), None)
    if not ch:
        raise HTTPException(404, _("Kanal nicht gefunden"))
    try:
        notify.send(ch, notify.test_event())
    except Exception as e:  # noqa: BLE001
        err = notify.safe_error(e) or f"Error ({e.__class__.__name__})"
        notify.state[channel_id] = {"last_sent": notify.state.get(channel_id, {}).get("last_sent"), "last_error": err}
        return {"ok": False, "error": err}
    notify.state[channel_id] = {"last_sent": datetime.now(timezone.utc).isoformat(), "last_error": ""}
    return {"ok": True}


# --------------------------------------------------------------------------- CrowdSec
@app.get("/api/crowdsec/config")
def crowdsec_config(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return crowdsec.public_config(db)


@app.put("/api/crowdsec/config")
def crowdsec_save(data: CrowdsecConfigIn, me: User = Depends(current_user), db: Session = Depends(get_db)):
    if not data.password and not crowdsec.public_config(db)["password_set"]:
        raise HTTPException(422, _("Passwort der Machine angeben"))
    crowdsec.save_config(db, data.url, data.machine, data.password, data.verify_tls)
    audit(db, me.username, "crowdsec.config", data.url, data.machine)
    db.commit()
    try:
        result = crowdsec.test_connection(db)
    except crowdsec.LapiError as e:
        result = {"ok": False, "error": str(e)}
    return {**crowdsec.public_config(db), "test": result}


@app.post("/api/crowdsec/test")
def crowdsec_test(_u: User = Depends(current_user), db: Session = Depends(get_db)):
    return crowdsec.test_connection(db)


@app.get("/api/crowdsec/alerts")
def crowdsec_alerts(since: str = "24h", active: bool = False, ip: str = "", limit: int = 100,
                    _u: User = Depends(current_user), db: Session = Depends(get_db)):
    if since and not crowdsec.DURATION_RE.fullmatch(since):
        raise HTTPException(422, _("Zeitraum wie 24h oder 168h angeben"))
    return crowdsec.list_alerts(db, since=since, active_only=active, limit=limit, ip=ip.strip())


@app.post("/api/crowdsec/decisions")
def crowdsec_ban(data: CrowdsecDecisionIn, request: Request, me: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    scope, value = crowdsec.normalize_target(data.value)
    client_ip = request.client.host if request.client else ""
    if client_ip and not data.confirm_self:
        import ipaddress
        try:
            if ipaddress.ip_address(client_ip) in ipaddress.ip_network(value, strict=False):
                return JSONResponse({"detail": _("Achtung: Deine eigene Adresse {ip} liegt in {value}. "
                                                 "Damit sperrst du dich womöglich selbst aus.", ip=client_ip, value=value),
                                     "self_block": True},
                                    status_code=409)
        except ValueError:
            pass
    result = crowdsec.add_decision(db, value, data.duration, data.reason, data.type, me.username,
                                   data.bypass_allowlist)
    audit(db, me.username, "crowdsec.ban", value, _("{type} für {duration}: {reason}", type=data.type, duration=data.duration, reason=result["reason"]))
    db.commit()
    return result


@app.delete("/api/crowdsec/decisions/{decision_id}")
def crowdsec_unban(decision_id: int, value: str = "", me: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    n = crowdsec.delete_decision(db, decision_id)
    audit(db, me.username, "crowdsec.unban", value[:255], _("Entscheidung #{id}", id=decision_id))
    db.commit()
    return {"deleted": n}


# --------------------------------------------------------------------------- UI
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@lru_cache
def _asset(lang: str) -> dict[str, str]:
    """index.html and app.js per language: texts translated (ui_i18n) and CSS/JS references carrying a
    version parameter (content hash). After an update the browser is guaranteed to load the new files
    instead of a stale copy from its cache."""
    js = ui_i18n.localize_js((STATIC / "app.js").read_text(encoding="utf-8"), lang)
    dict_js = ui_i18n.dictionary_js(lang)
    html = ui_i18n.localize_html((STATIC / "index.html").read_text(encoding="utf-8"), lang)
    for rel in ("style.css", "theme.js", "vendor/alpine.min.js"):
        digest = hashlib.sha256((STATIC / rel).read_bytes()).hexdigest()[:12]
        html = html.replace(f'"/static/{rel}"', f'"/static/{rel}?v={digest}"')
    js_v = hashlib.sha256(js.encode()).hexdigest()[:12]
    dict_v = hashlib.sha256(dict_js.encode()).hexdigest()[:12]
    html = html.replace('<script defer src="/static/app.js"></script>',
                        f'<script src="/i18n.{lang}.js?v={dict_v}"></script>\n<script defer src="/app.{lang}.js?v={js_v}"></script>')
    return {"html": html, "js": js, "dict": dict_js}


# --------------------------------------------------------------------------- Export & import of the configuration
def _transfer_opts(data: TransferPlanIn) -> transfer.Options:
    return transfer.Options(mode=data.mode, decisions=dict(data.decisions), include_settings=data.include_settings,
                            include_users=data.include_users, request_certs=data.request_certs)


@app.post("/api/transfer/export")
def transfer_export(data: TransferExportIn, request: Request, me: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    """Download the configuration. With secrets only from a browser session, after re-confirmation."""
    if data.include_secrets:
        if current_api_key.get():
            raise HTTPException(403, _("Exporte mit Geheimnissen sind nur in der Oberfläche möglich, nicht per API-Schlüssel"))
        if len(data.passphrase) < 12:
            raise HTTPException(422, _("Die Passphrase muss mindestens 12 Zeichen haben"))
        me = _confirm_identity(request, me, db, data.password, data.totp, "config.export_denied", "")
    doc = transfer.build(db, include_secrets=data.include_secrets, include_users=data.include_users and data.include_secrets,
                         passphrase=data.passphrase or None, version=VERSION)
    what = _("mit Geheimnissen und Zertifikaten") if data.include_secrets else _("ohne Geheimnisse")
    if data.include_secrets and data.include_users:
        what += _(", mit Benutzern")
    audit(db, me.username, "config.export", "", what)
    db.commit()
    name = f"proxavium-config-{re.sub(r'[^A-Za-z0-9._-]', '_', transfer.notify.INSTANCE)}-{datetime.now():%Y%m%d-%H%M}.json"
    return Response(transfer.dumps(doc), media_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@app.post("/api/transfer/upload")
async def transfer_upload(file: UploadFile = File(...), passphrase: str = Form(""), me: User = Depends(session_user),
                          db: Session = Depends(get_db)):
    """Read an export file and return the preview for the default choices (merge, keep local on conflicts)."""
    raw = await file.read(transfer.MAX_SIZE + 1)
    bundle = transfer.parse(raw, passphrase or None)
    token = transfer.remember(me.id, bundle)
    return {"token": token, "plan": transfer.execute(db, bundle, transfer.Options(), dry_run=True)}


@app.post("/api/transfer/plan")
def transfer_plan(data: TransferPlanIn, me: User = Depends(session_user), db: Session = Depends(get_db)):
    """Preview again with the chosen mode and decisions (complete dry run incl. nginx -t)."""
    return transfer.execute(db, transfer.recall(data.token, me.id), _transfer_opts(data), dry_run=True)


@app.post("/api/transfer/apply")
def transfer_apply(data: TransferApplyIn, request: Request, me: User = Depends(session_user),
                   db: Session = Depends(get_db)):
    me = _confirm_identity(request, me, db, data.password, data.totp, "config.import_denied", "")
    bundle = transfer.recall(data.token, me.id)
    result = transfer.execute(db, bundle, _transfer_opts(data), dry_run=False, username=me.username, version=VERSION)
    transfer.forget(data.token)
    result["selfcheck"] = _selfcheck_lines()
    return result


@app.get("/api/transfer/snapshots")
def transfer_snapshots(_u: User = Depends(session_user)):
    return transfer.list_snapshots()


@app.post("/api/transfer/snapshots/{name}/restore")
def transfer_restore(name: str, data: ConfirmIn, request: Request, me: User = Depends(session_user),
                     db: Session = Depends(get_db)):
    """Undo an import: the state before it replaces the current configuration."""
    me = _confirm_identity(request, me, db, data.password, data.totp, "config.restore_denied", name)
    bundle = transfer.parse(transfer.read_snapshot(name), strict_snapshot=True)
    opts = transfer.Options(mode="replace", include_settings=True, include_users=True, prefer_import=True)
    result = transfer.execute(db, bundle, opts, dry_run=False, username=me.username, version=VERSION)
    result["selfcheck"] = _selfcheck_lines()
    return result


def _selfcheck_lines() -> list[str]:
    lines: list[str] = []
    try:
        selfcheck.run(lines.append)
    except Exception as e:  # noqa: BLE001 - the import itself succeeded, the check is informational
        lines.append(f"FAIL  {e}")
    return [line for line in lines if line.strip()]


@app.get("/app.{lang}.js", include_in_schema=False)
def app_js(lang: str, v: str | None = None):
    if lang not in i18n.LANGUAGES:
        raise HTTPException(404)
    return Response(_asset(lang)["js"], media_type="application/javascript",
                    headers={"Cache-Control": "public, max-age=31536000, immutable" if v else "no-cache"})


@app.get("/i18n.{lang}.js", include_in_schema=False)
def i18n_js(lang: str, v: str | None = None):
    if lang not in i18n.LANGUAGES:
        raise HTTPException(404)
    return Response(_asset(lang)["dict"], media_type="application/javascript",
                    headers={"Cache-Control": "public, max-age=31536000, immutable" if v else "no-cache"})


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    return HTMLResponse(_asset(i18n.current)["html"], headers={"Cache-Control": "no-cache"})
