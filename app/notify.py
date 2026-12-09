"""Notifications on status changes: email (SMTP), generic webhook, ntfy, Gotify, Discord and
Telegram. Channels live in the setting `notify_channels`; passwords, tokens and webhook URLs
containing a secret are encrypted (crypto.py), the rest is plain text.

Delivery runs in its own thread so that neither checks nor health checks wait for a slow mail
server. Errors go to the audit log and to the channel (last_error)."""
from __future__ import annotations

import json
import logging
import re
import os
import smtplib
import ssl
import socket
import threading
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import httpx
from sqlalchemy.orm import Session

from . import crypto
from .db import Setting, get_settings
from .config import env
from .events import KIND_DE, PROBLEM, STATUS_DE, WARN
from .i18n import _

log = logging.getLogger("proxavium.notify")
TIMEOUT = 15.0
TELEGRAM_API = env("PROXAVIUM_TELEGRAM_API", "https://api.telegram.org")
INSTANCE = env("PROXAVIUM_INSTANCE_NAME", socket.gethostname())

TYPES = {
    "email": "E-Mail (SMTP)", "webhook": "Webhook (JSON)", "ntfy": "ntfy", "gotify": "Gotify",
    "discord": "Discord", "telegram": "Telegram",
}
# Which fields are secrets (encrypted, never returned)?
SECRET_FIELDS = {"email": ["password"], "webhook": ["url", "token"], "ntfy": ["token"], "gotify": ["token"],
                 "discord": ["url"], "telegram": ["bot_token"]}
# Which of them are required? Webhook URLs often carry the access token in the path
# (Slack, Teams, n8n), so the URL itself is stored encrypted like the Discord one.
REQUIRED_SECRETS = {"email": ["password"], "webhook": ["url"], "ntfy": [], "gotify": ["token"],
                    "discord": ["url"], "telegram": ["bot_token"]}
ALL_KINDS = ["dnssec", "address", "caa", "dane", "tls", "cert", "health", "nginx"]

# Runtime state per channel (last delivery / last error)
state: dict[str, dict] = {}
MAX_ATTEMPTS = 12                 # the message is dropped afterwards (audit entry)
POLL_SECONDS = 5.0
_worker: threading.Thread | None = None
_wake = threading.Event()

# --------------------------------------------------------------------------- Channel management
def public_channels(db: Session) -> list[dict]:
    out = []
    for ch in get_settings(db).get("notify_channels") or []:
        secrets = _secrets(ch)
        out.append({"id": ch["id"], "type": ch["type"], "name": ch["name"], "enabled": ch.get("enabled", True),
                    "kinds": ch.get("kinds") or ALL_KINDS, "config": ch.get("config") or {},
                    "secret_set": {k: bool(secrets.get(k)) for k in SECRET_FIELDS[ch["type"]]},
                    **state.get(ch["id"], {})})
    return out


def scrub_error(err: str, ch: dict) -> str:
    """Error texts from libraries can contain the target address, and with it the token inside a
    webhook URL. Nothing secret may end up in the audit log, the UI or the container log.
    Callers scrub BEFORE truncating, otherwise a cut-off token would no longer be recognised."""
    for v in _secrets(ch).values():
        if not isinstance(v, str) or len(v) < 4:
            continue
        if v in err:
            err = err.replace(v, "…")
        if "://" in v:
            # URL secrets: also the path and query parts on their own (libraries often quote only
            # a fragment of the URL in their error texts)
            for part in re.split(r"[/?&=#]", v.split("://", 1)[1])[1:]:
                if len(part) >= 6 and part in err:
                    err = err.replace(part, "…")
    return err


def _raise_http(r) -> None:
    """Status code only: response bodies AND the HTTP/1.1 reason phrase are chosen freely by the
    target server, so neither is ever stored in logs or the audit trail (SEC-013)."""
    if r.status_code >= 300:
        raise RuntimeError(f"HTTP {r.status_code}")


def safe_error(e: Exception) -> str:
    """A fixed, library-independent error text, or "" when there is no safe mapping - the
    caller then falls back to the exception class name alone. Free text from exceptions can
    quote URLs, headers or server responses - and with them secrets - so none is ever kept.
    scrub_error() remains available as an extra layer wherever free text is unavoidable."""
    import smtplib
    import socket
    import ssl as ssl_mod

    import httpx
    if isinstance(e, RuntimeError) and re.fullmatch(r"HTTP \d+", str(e)):
        return str(e)                               # our own _raise_http() texts
    if isinstance(e, httpx.TimeoutException):
        return "HTTP timeout"
    if isinstance(e, httpx.RequestError):
        return "HTTP transport error"
    if isinstance(e, ssl_mod.SSLError):
        return "TLS error"
    if isinstance(e, smtplib.SMTPResponseException):
        return f"SMTP error {e.smtp_code}"          # code only, never the server's text
    if isinstance(e, smtplib.SMTPException):
        return f"SMTP error ({e.__class__.__name__})"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "Connection timeout"
    if isinstance(e, OSError) and not isinstance(e, socket.timeout):
        return f"Connection error ({e.__class__.__name__})"
    return ""   # no safe mapping: the caller scrubs the generic text


def _secrets(ch: dict) -> dict:
    if not ch.get("secret"):
        return {}
    try:
        return crypto.decrypt_json(ch["secret"])
    except crypto.SecretError as e:
        log.error("Channel %s: %s", ch.get("name"), e)
        return {}


def save_channel(db: Session, data: dict, channel_id: str | None = None) -> dict:
    """Create or change a channel. Empty secrets mean "leave unchanged"."""
    row = db.get(Setting, "notify_channels")
    channels: list[dict] = list(row.value) if row else []
    existing = next((c for c in channels if c["id"] == channel_id), None) if channel_id else None
    secrets = _secrets(existing) if existing else {}
    for k in SECRET_FIELDS[data["type"]]:
        v = (data.get("secrets") or {}).get(k)
        if v:
            secrets[k] = v
    if existing and existing["type"] != data["type"]:
        secrets = {k: v for k, v in secrets.items() if k in SECRET_FIELDS[data["type"]]}
    ch = {"id": existing["id"] if existing else uuid.uuid4().hex[:12], "type": data["type"], "name": data["name"],
          "enabled": data.get("enabled", True), "kinds": data.get("kinds") or ALL_KINDS,
          "config": data.get("config") or {}, "secret": crypto.encrypt_json(secrets) if secrets else ""}
    missing = [k for k in REQUIRED_SECRETS[ch["type"]] if not secrets.get(k)]
    if missing:
        raise ValueError(_("Fehlende Angabe: {fields}", fields=", ".join(_(FIELD_DE[k]) if k in FIELD_DE else k for k in missing)))
    if existing:
        channels[channels.index(existing)] = ch
    else:
        channels.append(ch)
    _store(db, row, channels)
    return ch


def migrate_webhook_urls(db: Session) -> None:
    """One-off: webhook target addresses used to live in the plain config. They often contain
    access tokens (Slack, Teams, n8n), so they move into the encrypted secrets."""
    row = db.get(Setting, "notify_channels")
    changed = False
    channels = list(row.value) if row else []
    for i, ch in enumerate(channels):
        if ch.get("type") != "webhook" or not (ch.get("config") or {}).get("url"):
            continue
        secrets = _secrets(ch)
        if not secrets.get("url"):
            secrets["url"] = ch["config"]["url"]
        cfg = {k: v for k, v in ch["config"].items() if k != "url"}
        channels[i] = {**ch, "config": cfg, "secret": crypto.encrypt_json(secrets)}
        changed = True
    if changed:
        _store(db, row, channels)
        log.info("Webhook addresses moved into the encrypted channel secrets")


def delete_channel(db: Session, channel_id: str) -> bool:
    row = db.get(Setting, "notify_channels")
    channels = [c for c in (row.value if row else []) if c["id"] != channel_id]
    if row and len(channels) == len(row.value):
        return False
    _store(db, row, channels)
    state.pop(channel_id, None)
    return True


def _store(db: Session, row: Setting | None, channels: list[dict]) -> None:
    if row:
        row.value = channels
    else:
        db.add(Setting(key="notify_channels", value=channels))


FIELD_DE = {"password": "SMTP-Passwort", "token": "Token", "url": "Webhook-Adresse", "bot_token": "Bot-Token"}


# --------------------------------------------------------------------------- Delivery
def render(ev: dict) -> tuple[str, str]:
    """Subject and body of a message."""
    problem = ev["status"] in PROBLEM
    kind = _(KIND_DE[ev["kind"]]) if ev["kind"] in KIND_DE else ev["kind"]
    status = _(STATUS_DE[ev["status"]]) if ev["status"] in STATUS_DE else ev["status"]
    prefix = _("Problem") if problem else (_("Hinweis") if ev["status"] in WARN else _("Entwarnung"))
    subject = f"[Proxavium] {prefix}: {kind} {ev['subject']} – {status}"
    lines = [f"{kind}: {ev['subject']}", _("Status: {status}", status=status)]
    if ev.get("previous"):
        prev = ev["previous"]
        lines[-1] += " " + _("(vorher: {status})", status=_(STATUS_DE[prev]) if prev in STATUS_DE else prev)
    if ev.get("message"):
        lines.append(ev["message"])
    lines.append(_("Zeit: {when} · Instanz: {instance}", when=_when(ev.get("ts")), instance=INSTANCE))
    return subject, "\n".join(lines)


def _when(ts: str | None) -> str:
    try:
        return datetime.fromisoformat(ts).astimezone().strftime("%d.%m.%Y %H:%M") if ts else ""
    except ValueError:
        return ts or ""


def enqueue(db: Session, ev: dict) -> int:
    """Queue an event for all matching channels – within the caller's transaction (transactional
    outbox). Returns the number of queued messages."""
    from .db import NotifyQueue
    cfg = get_settings(db)
    if ev["status"] in WARN and not cfg.get("checks_partial_problem"):
        return 0   # notice that should not be reported according to the settings
    n = 0
    for ch in cfg.get("notify_channels") or []:
        if ch.get("enabled", True) and ev["kind"] in (ch.get("kinds") or ALL_KINDS):
            db.add(NotifyQueue(channel_id=ch["id"], event=ev))
            n += 1
    return n


def dispatch(ev: dict) -> int:
    """Like enqueue, but in its own transaction – for callers without an open session."""
    from .db import session_scope
    try:
        with session_scope() as db:
            n = enqueue(db, ev)
    except Exception:  # noqa: BLE001
        log.exception("Notification could not be queued")
        return 0
    if n:
        wake()
    return n


def wake() -> None:
    """Nudge the worker so that freshly queued messages go out immediately."""
    _wake.set()


def start_worker() -> None:
    global _worker
    if _worker is None or not _worker.is_alive():
        _worker = threading.Thread(target=_loop, daemon=True, name="notify")
        _worker.start()


def retry_delay(attempts: int) -> timedelta:
    """1, 2, 4 … minutes, at most 6 hours."""
    return timedelta(minutes=min(6 * 60, 2 ** min(max(attempts - 1, 0), 12)))


def _loop() -> None:
    while True:
        _wake.wait(POLL_SECONDS)
        _wake.clear()
        try:
            while process_queue() > 0:
                pass
        except Exception:  # noqa: BLE001
            log.exception("Notification queue")


def process_queue(limit: int = 20) -> int:
    """Deliver due entries. Returns the number of processed entries (delivered, postponed or dropped)."""
    from sqlalchemy import select

    from .db import NotifyQueue, audit, session_scope
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        rows = list(db.scalars(select(NotifyQueue).where(NotifyQueue.next_try <= now)
                               .order_by(NotifyQueue.id).limit(limit)))
        if not rows:
            return 0
        channels = {c["id"]: c for c in get_settings(db).get("notify_channels") or []}
        for row in rows:
            ch = channels.get(row.channel_id)
            if ch is None or not ch.get("enabled", True):
                db.delete(row)   # channel deleted or disabled: the message lapses
                continue
            try:
                send(ch, row.event)
            except Exception as e:  # noqa: BLE001
                # no free text in the generic path either: exception messages of unknown origin
                # can quote URLs or headers, so only the class name is kept (SEC-013)
                err = safe_error(e) or f"Error ({e.__class__.__name__})"
                row.attempts += 1
                row.last_error = err
                row.next_try = now + retry_delay(row.attempts)
                state[ch["id"]] = {"last_sent": state.get(ch["id"], {}).get("last_sent"), "last_error": err}
                log.warning("Channel %s, attempt %d: %s", ch["name"], row.attempts, err)
                if row.attempts >= MAX_ATTEMPTS:
                    audit(db, "system", "notify.dropped", ch["name"],
                          _("Nach {n} Versuchen verworfen: {subject} – {err}", n=row.attempts, subject=row.event.get("subject"), err=err))
                    db.delete(row)
                elif row.attempts == 1:
                    audit(db, "system", "notify.failed", ch["name"], err)
                continue
            state[ch["id"]] = {"last_sent": datetime.now(timezone.utc).isoformat(), "last_error": ""}
            db.delete(row)
        return len(rows)


def queue_info(db) -> dict:
    from sqlalchemy import func, select

    from .db import NotifyQueue
    pending = db.scalar(select(func.count(NotifyQueue.id))) or 0
    failing = db.scalar(select(func.count(NotifyQueue.id)).where(NotifyQueue.attempts > 0)) or 0
    return {"pending": pending, "failing": failing}


def send(ch: dict, ev: dict) -> None:
    """Send synchronously; raises on errors. Also used by the test button."""
    cfg, sec = ch.get("config") or {}, _secrets(ch)
    subject, text = render(ev)
    problem = ev["status"] in PROBLEM
    t = ch["type"]
    if t == "email":
        _send_email(cfg, sec, subject, text)
        return
    with httpx.Client(timeout=TIMEOUT) as http:
        if t == "webhook":
            headers = {"Authorization": f"Bearer {sec['token']}"} if sec.get("token") else {}
            r = http.post(sec.get("url") or cfg.get("url", ""), headers=headers, json={
                "source": "proxavium", "instance": INSTANCE, "event": ev["kind"], "subject": ev["subject"],
                "status": ev["status"], "previous": ev.get("previous"), "problem": problem,
                "message": ev.get("message", ""), "title": subject, "time": ev.get("ts")})
        elif t == "ntfy":
            headers = {"Title": subject.encode("ascii", "replace").decode(), "Priority": "high" if problem else "default",
                       "Tags": "warning" if problem else "white_check_mark"}
            if sec.get("token"):
                headers["Authorization"] = f"Bearer {sec['token']}"
            r = http.post(cfg["url"].rstrip("/") + "/" + cfg["topic"].strip("/"), headers=headers,
                          content=text.encode())
        elif t == "gotify":
            r = http.post(cfg["url"].rstrip("/") + "/message", params={"token": sec["token"]},
                          json={"title": subject, "message": text, "priority": 8 if problem else 4})
        elif t == "discord":
            r = http.post(sec["url"], json={"content": f"{'🔴' if problem else '🟢'} **{subject}**\n{text}"[:1900]})
        elif t == "telegram":
            r = http.post(f"{TELEGRAM_API}/bot{sec['bot_token']}/sendMessage",
                          json={"chat_id": cfg["chat_id"], "text": f"{'🔴' if problem else '🟢'} {subject}\n{text}"})
        else:
            raise ValueError(_("Unbekannter Kanaltyp {t}", t=t))
        _raise_http(r)


def _send_email(cfg: dict, sec: dict, subject: str, text: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("sender") or cfg.get("username") or f"proxavium@{INSTANCE}"
    msg["To"] = ", ".join(cfg["recipients"])
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=INSTANCE if "." in INSTANCE else "proxavium.local")
    msg.set_content(text)
    host, port, security = cfg["host"], int(cfg.get("port") or 587), cfg.get("security", "starttls")
    # Validating TLS context: without it the stdlib does not check certificate or hostname and
    # credentials could be read along the way. verify_tls=False keeps internal servers usable.
    ctx = ssl.create_default_context()
    if not cfg.get("verify_tls", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with (smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=ctx) if security == "tls"
          else smtplib.SMTP(host, port, timeout=TIMEOUT)) as smtp:
        smtp.ehlo()
        if security == "starttls":
            smtp.starttls(context=ctx)
            smtp.ehlo()
        if cfg.get("username"):
            smtp.login(cfg["username"], sec.get("password", ""))
        smtp.send_message(msg)


def test_event() -> dict:
    return {"id": 0, "ts": datetime.now(timezone.utc).isoformat(), "kind": "nginx", "subject": _("Testmeldung"),
            "status": "ok", "previous": None, "message": _("Wenn du das liest, funktioniert der Kanal."),
            "problem": False}
