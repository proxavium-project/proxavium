"""Events: status changes of checks and states, stored permanently in PostgreSQL.

record() only creates an entry when the status of a subject (kind + subject) differs from the
last entry – this keeps the history readable and notifications arrive exactly once per change,
even with checks running every few hours."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .db import CheckEvent, CheckStatus, session_scope, utcnow

log = logging.getLogger("proxavium.events")

KIND_DE = {"dnssec": "DNSSEC", "address": "Öffentliche Adresse", "caa": "CAA", "dane": "DANE/TLSA",
           "tls": "TLS-Zertifikat", "health": "Health-Check", "cert": "Zertifikat", "nginx": "nginx-Konfiguration"}
# Statuses that mean a problem (everything else counts as OK or recovery)
PROBLEM = {"bogus", "mixed", "error", "expiring", "mismatch", "missing", "blocked", "down", "failed",
           "pending", "unreachable", "expired"}
WARN = {"partial"}   # notice, not an error – the setting checks_partial_problem decides whether it is reported
STATUS_DE = {
    "secure": "gesichert", "insecure": "nicht signiert", "missing": "nicht vorhanden", "bogus": "ungültig",
    "mixed": "uneinheitlich", "error": "Fehler", "expiring": "läuft ab", "ok": "in Ordnung",
    "mismatch": "Abweichung", "none": "nicht vorhanden", "blocked": "blockiert", "unreachable": "nicht erreichbar",
    "up": "erreichbar", "down": "ausgefallen", "failed": "fehlgeschlagen", "pending": "ausstehend", "partial": "teilweise erreichbar",
    "expired": "abgelaufen", "valid": "gültig", "excluded": "intern",
}


def last_status(db: Session, kind: str, subject: str) -> str | None:
    st = db.get(CheckStatus, (kind, subject[:255]))
    return st.status if st else None


def record(db: Session, kind: str, subject: str, status: str, message: str = "") -> CheckEvent | None:
    """Entry only on a status change. Returns the new event or None.
    The last known status lives in check_status (it survives the history cleanup)."""
    subject = subject[:255]
    now = utcnow()
    st = db.get(CheckStatus, (kind, subject))
    prev = st.status if st else None
    if st:
        st.last_seen = now
    if prev == status:
        return None
    if st:
        st.status, st.message, st.changed_at = status, message[:2000], now
    else:
        db.add(CheckStatus(kind=kind, subject=subject, status=status, message=message[:2000], changed_at=now, last_seen=now))
    ev = CheckEvent(kind=kind, subject=subject, status=status, previous=prev, message=message[:2000])
    db.add(ev)
    db.flush()
    return ev


def migrate_status(db: Session) -> int:
    """One-time: populate check_status from the existing history (installations that predate the table).
    Also renames the former German subject of nginx configuration events to the neutral key."""
    from sqlalchemy import update
    for model in (CheckStatus, CheckEvent):
        db.execute(update(model).where(model.kind == "nginx", model.subject == "Konfiguration")
                   .values(subject="nginx.conf"))
    if db.scalar(select(CheckStatus.kind).limit(1)) is not None:
        return 0
    n = 0
    seen: set[tuple[str, str]] = set()
    for ev in db.scalars(select(CheckEvent).order_by(CheckEvent.id.desc())):
        key = (ev.kind, ev.subject)
        if key in seen:
            continue
        seen.add(key)
        db.add(CheckStatus(kind=ev.kind, subject=ev.subject, status=ev.status, message=ev.message,
                           changed_at=ev.ts, last_seen=ev.ts))
        n += 1
    return n


def record_many(items: list[tuple[str, str, str, str]]) -> list[dict]:
    """Store several (kind, subject, status, message). Event, status and the notification queue
    entries land in ONE transaction (transactional outbox): either everything is there or nothing –
    a restart between "stored" and "queued" can no longer swallow a message. Delivery itself runs in
    the background afterwards. Errors never block the caller."""
    from . import notify
    new: list[dict] = []
    try:
        with session_scope() as db:
            for kind, subject, status, message in items:
                ev = record(db, kind, subject, status, message)
                if ev is not None:
                    d = as_dict(ev)
                    notify.enqueue(db, d)
                    new.append(d)
    except Exception:  # noqa: BLE001
        log.exception("Events could not be stored")
        return []
    if new:
        notify.wake()
    return new


def as_dict(ev: CheckEvent) -> dict:
    return {"id": ev.id, "ts": ev.ts.isoformat() if ev.ts else datetime.now(timezone.utc).isoformat(),
            "kind": ev.kind, "subject": ev.subject, "status": ev.status, "previous": ev.previous,
            "message": ev.message, "problem": ev.status in PROBLEM}


def history(db: Session, kind: str | None = None, subject: str | None = None, limit: int = 200) -> list[dict]:
    q = select(CheckEvent).order_by(CheckEvent.id.desc()).limit(min(limit, 1000))
    if kind:
        q = q.where(CheckEvent.kind == kind)
    if subject:
        q = q.where(CheckEvent.subject == subject)
    return [as_dict(e) for e in db.scalars(q)]


def cleanup(db: Session, keep_days: int) -> int:
    """Delete old events. The last status of a subject is kept as long as the subject is still being
    checked (last_seen); only subjects absent for that long are removed as well."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(int(keep_days), 7))
    n = db.execute(delete(CheckEvent).where(CheckEvent.ts < cutoff)).rowcount
    db.execute(delete(CheckStatus).where(CheckStatus.last_seen < cutoff))
    return n
