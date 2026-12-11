"""PostgreSQL data model (SQLAlchemy 2)."""
from __future__ import annotations

import contextvars

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text,
                        create_engine, select, text)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Two-factor authentication (TOTP). Secret is encrypted (see crypto.py).
    totp_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    totp_last_step: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    recovery_codes: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]")  # SHA-256 hashes
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ApiKey(Base):
    """API keys for scripts and automation: `Authorization: Bearer pxv_…`.
    Only the SHA-256 hash is stored; the key itself is shown exactly once."""
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(12), nullable=False)        # for recognising the key in the list
    scope: Mapped[str] = mapped_column(String(8), default="read")           # read | write
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class DnsCredential(Base):
    __tablename__ = "dns_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    data: Mapped[str] = mapped_column(Text, nullable=False)  # encrypted JSON
    propagation_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Certificate(Base):
    __tablename__ = "certificates"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)  # letsencrypt | custom
    challenge: Mapped[str] = mapped_column(String(8), default="http", server_default="http")  # http | dns
    dns_credential_id: Mapped[int | None] = mapped_column(
        ForeignKey("dns_credentials.id", ondelete="RESTRICT"), nullable=True)
    domains: Mapped[list] = mapped_column(JSONB, default=list)
    key_type: Mapped[str] = mapped_column(String(8), default="ec384", server_default="ec256")  # see certs.KEY_TYPES
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | valid | error
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AccessList(Base):
    __tablename__ = "access_lists"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    satisfy: Mapped[str] = mapped_column(String(8), default="all")  # all | any
    default_action: Mapped[str] = mapped_column(String(8), default="deny")  # only applies when IP rules exist
    rules: Mapped[list] = mapped_column(JSONB, default=list)  # [{action, address}]
    users: Mapped[list] = mapped_column(JSONB, default=list)  # [{username, hash}]
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ProxyHost(Base):
    __tablename__ = "proxy_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), default="proxy")  # proxy | redirect
    domains: Mapped[list] = mapped_column(JSONB, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Proxy
    upstream_scheme: Mapped[str] = mapped_column(String(8), default="http")
    lb_method: Mapped[str] = mapped_column(String(16), default="round_robin")
    servers: Mapped[list] = mapped_column(JSONB, default=list)
    health: Mapped[dict] = mapped_column(JSONB, default=dict)
    websockets: Mapped[bool] = mapped_column(Boolean, default=True)
    upstream_verify: Mapped[bool] = mapped_column(Boolean, default=False)  # verify the TLS certificate of HTTPS backends
    client_max_body_size: Mapped[str] = mapped_column(String(16), default="10m")
    read_timeout: Mapped[int] = mapped_column(Integer, default=60)
    # Redirect
    redirect_target: Mapped[str] = mapped_column(String(512), default="")
    redirect_code: Mapped[int] = mapped_column(Integer, default=301)
    preserve_path: Mapped[bool] = mapped_column(Boolean, default=True)
    # TLS & access
    certificate_id: Mapped[int | None] = mapped_column(ForeignKey("certificates.id", ondelete="RESTRICT"), nullable=True)
    force_https: Mapped[bool] = mapped_column(Boolean, default=True)
    http2: Mapped[bool] = mapped_column(Boolean, default=True)
    http3: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    hsts: Mapped[bool] = mapped_column(Boolean, default=False)
    access_list_id: Mapped[int | None] = mapped_column(ForeignKey("access_lists.id", ondelete="RESTRICT"), nullable=True)
    custom_config: Mapped[str] = mapped_column(Text, default="")
    comment: Mapped[str] = mapped_column(Text, default="")
    # Display only: which internal system the target runs on (e.g. DOCKERSRV22)
    target_label: Mapped[str] = mapped_column(String(64), default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Stream(Base):
    __tablename__ = "streams"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    listen_port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")  # tcp | udp | both
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    lb_method: Mapped[str] = mapped_column(String(16), default="round_robin")
    servers: Mapped[list] = mapped_column(JSONB, default=list)
    health: Mapped[dict] = mapped_column(JSONB, default=dict)
    proxy_timeout: Mapped[int] = mapped_column(Integer, default=600)
    access_list_id: Mapped[int | None] = mapped_column(ForeignKey("access_lists.id", ondelete="RESTRICT"), nullable=True)
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    username: Mapped[str] = mapped_column(String(128), default="system")
    action: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[str] = mapped_column(Text, default="")


class CheckEvent(Base):
    """History of all checks and states: one entry per status change (not per run).
    Feeds the history view in the UI and the notifications."""
    __tablename__ = "check_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)     # dnssec | address | caa | dane | tls | health | cert | nginx
    subject: Mapped[str] = mapped_column(String(255), index=True)  # zone, hostname, server, certificate …
    status: Mapped[str] = mapped_column(String(16))
    previous: Mapped[str | None] = mapped_column(String(16), nullable=True)
    message: Mapped[str] = mapped_column(Text, default="")


class CheckStatus(Base):
    """Last known status per subject – independent of the history retention. Otherwise every
    unchanged state would be reported as "new" after old events have been cleaned up."""
    __tablename__ = "check_status"
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)
    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    status: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(Text, default="")
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class NotifyQueue(Base):
    """Pending notifications. Survives restarts; delivery attempts with increasing delays."""
    __tablename__ = "notify_queue"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    channel_id: Mapped[str] = mapped_column(String(16), index=True)
    event: Mapped[dict] = mapped_column(JSONB)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_try: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    last_error: Mapped[str] = mapped_column(Text, default="")


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)


DEFAULT_SETTINGS: dict[str, Any] = {
    "le_email": "",
    "le_staging": False,
    "default_action": "404",       # 404 | 444 | redirect
    "default_redirect": "",
    "health_interval_default": 10,
    "dnssec_enabled": True,
    "dnssec_resolvers": ["cloudflare", "quad9", "google"],
    "dnssec_custom_url": "",
    "dnssec_exclude": ["local", "lan", "internal", "home.arpa", "localhost"],  # internal suffixes, never queried
    "checks_expected": [],         # expected public addresses: IPs or DynDNS names
    "checks_dane": False,          # check TLSA/DANE
    "checks_tls": "public",        # check the served certificate: public | local | off
    "checks_partial_problem": False,  # report "partially reachable" (e.g. IPv4 only) as a problem
    "events_keep_days": 365,       # history retention
    "language": "de",              # language of the installation: de | en
    "notify_channels": [],         # notification channels (secrets encrypted)
}

engine = create_engine(settings.database_url, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


# Columns added after the first version. create_all() only creates missing tables, not missing
# columns – these idempotent statements take care of that.
_UPGRADES = [
    "ALTER TABLE audit_log ALTER COLUMN username TYPE VARCHAR(128)",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT false",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NOT NULL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_codes JSONB NOT NULL DEFAULT '[]'",
    "ALTER TABLE proxy_hosts ADD COLUMN IF NOT EXISTS target_label VARCHAR(64) NOT NULL DEFAULT ''",
    "ALTER TABLE proxy_hosts ADD COLUMN IF NOT EXISTS http3 BOOLEAN NOT NULL DEFAULT false",
    "ALTER TABLE proxy_hosts ADD COLUMN IF NOT EXISTS upstream_verify BOOLEAN NOT NULL DEFAULT false",
    "ALTER TABLE certificates ADD COLUMN IF NOT EXISTS challenge VARCHAR(8) NOT NULL DEFAULT 'http'",
    "ALTER TABLE certificates ADD COLUMN IF NOT EXISTS dns_credential_id INTEGER "
    "REFERENCES dns_credentials(id) ON DELETE RESTRICT",
    # existing rows were issued with certbot's former default (ECDSA P-256); new requests default to P-384
    "ALTER TABLE certificates ADD COLUMN IF NOT EXISTS key_type VARCHAR(8) NOT NULL DEFAULT 'ec256'",
]


def init_db() -> None:
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        for stmt in _UPGRADES:
            conn.execute(text(stmt))


@contextmanager
def session_scope() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_db() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


def get_settings(db: Session) -> dict[str, Any]:
    out = dict(DEFAULT_SETTINGS)
    for row in db.scalars(select(Setting)):
        out[row.key] = row.value
    return out


current_api_key: contextvars.ContextVar[str | None] = contextvars.ContextVar("current_api_key", default=None)


def audit(db: Session, username: str, action: str, target: str = "", detail: str = "") -> None:
    key = current_api_key.get()
    if key and username not in ("system",):
        from .i18n import _
        username = _("{user} (API-Schlüssel „{key}“)", user=username, key=key)[:128]
    db.add(AuditLog(username=username, action=action, target=target[:255], detail=detail))
