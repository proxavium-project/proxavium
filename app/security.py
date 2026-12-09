"""Login, Sitzungen, Passwort-Hashes, CSRF-Schutz."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import bcrypt
import pyotp
import segno
from fastapi import Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .config import settings
from .i18n import _
from .db import ApiKey, User, UserSession, get_db

COOKIE = "proxavium_session"
CSRF_HEADER = "x-proxavium"

# --------------------------------------------------------------------------- Passwords (UI)
_N, _R, _P = 2 ** 15, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=64 * 1024 * 1024)
    return f"scrypt${_N}${_R}${_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(8))


def htpasswd_hash(password: str) -> str:
    """bcrypt ($2b$) – supported by nginx through libcrypt/libxcrypt."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=10)).decode()


# --------------------------------------------------------------------------- Sessions
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


_token_hash = token_hash  # internal alias


def create_session(db: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db.execute(delete(UserSession).where(UserSession.expires_at < now))
    db.add(UserSession(token_hash=_token_hash(token), user_id=user.id,
                       expires_at=now + timedelta(hours=settings.session_hours)))
    return token


def destroy_session(db: Session, token: str | None) -> None:
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == _token_hash(token)))


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Signed-in user – via session cookie (browser) or API key (scripts)."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return _user_from_api_key(request, db, auth[7:].strip())
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, _("Nicht angemeldet"))
    sess = db.get(UserSession, _token_hash(token))
    if not sess or sess.expires_at < datetime.now(timezone.utc):
        raise HTTPException(401, _("Sitzung abgelaufen"))
    user = db.get(User, sess.user_id)
    if not user:
        raise HTTPException(401, _("Nicht angemeldet"))
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(403, _("CSRF-Header fehlt"))
    request.state.api_key = None
    return user


def session_user(request: Request, user: User = Depends(current_user)) -> User:
    """Browser session only: a key must not manage keys."""
    if getattr(request.state, "api_key", None) is not None:
        raise HTTPException(403, _("Dafür ist eine Anmeldung in der Oberfläche nötig, kein API-Schlüssel"))
    return user


# --------------------------------------------------------------------------- API keys
API_KEY_PREFIX = "pxv_"


def new_api_key() -> tuple[str, str, str]:
    """(plain-text key, hash, visible prefix)"""
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return key, _token_hash(key), key[:12]


def _user_from_api_key(request: Request, db: Session, key: str) -> User:
    if not key.startswith(API_KEY_PREFIX):
        raise HTTPException(401, _("Ungültiger API-Schlüssel"))
    ak = db.scalar(select(ApiKey).where(ApiKey.key_hash == _token_hash(key)))
    now = datetime.now(timezone.utc)
    if not ak or not ak.enabled:
        raise HTTPException(401, _("Ungültiger API-Schlüssel"))
    if ak.expires_at and ak.expires_at < now:
        raise HTTPException(401, _("API-Schlüssel abgelaufen"))
    if ak.scope != "write" and request.method not in ("GET", "HEAD", "OPTIONS"):
        raise HTTPException(403, _("Dieser API-Schlüssel darf nur lesen"))
    user = db.get(User, ak.user_id)
    if not user:
        raise HTTPException(401, _("Ungültiger API-Schlüssel"))
    if not ak.last_used_at or (now - ak.last_used_at).total_seconds() > 60:   # do not write on every call
        ak.last_used_at = now
        db.commit()
    request.state.api_key = ak
    return user


# --------------------------------------------------------------------------- Brute-force throttle
class LoginThrottle:
    """Each attempt is counted *before* the password check (``hit``), so that parallel requests
    cannot slip past the limit between check and booking. A successful attempt is released again
    with ``undo`` (or ``reset``)."""

    def __init__(self, max_attempts: int = 5, window: int = 300) -> None:
        self.max, self.window = max_attempts, window
        self.fails: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def _prune(self, key: str) -> deque:
        q = self.fails[key]
        while q and q[0] < time.time() - self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        with self.lock:
            return len(self._prune(key)) >= self.max

    def hit(self, key: str) -> bool:
        """Books an attempt. False: limit reached, do not even try the password."""
        with self.lock:
            q = self._prune(key)
            if len(q) >= self.max:
                return False
            q.append(time.time())
            return True

    def undo(self, key: str) -> None:
        """Releases the most recently booked attempt (the attempt was legitimate)."""
        with self.lock:
            q = self._prune(key)
            if q:
                q.pop()

    def fail(self, key: str) -> None:
        with self.lock:
            self._prune(key).append(time.time())

    def reset(self, key: str) -> None:
        with self.lock:
            self.fails.pop(key, None)


throttle = LoginThrottle()


def check_login(db: Session, user: User | None, password: str) -> bool:
    if user is None:
        verify_password(password, _DUMMY_HASH)  # constant time, no user oracle
        return False
    return verify_password(password, user.password_hash)


# --------------------------------------------------------------------------- Two-factor (TOTP)
TOTP_ISSUER = "Proxavium"


def totp_new_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=TOTP_ISSUER)


def totp_qr_data_uri(uri: str) -> str:
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#111", light="#fff")


def totp_match_step(secret: str, code: str, window: int = 1) -> int | None:
    """Returns the time step the code matches (±window × 30 s), otherwise None."""
    code = re.sub(r"\s", "", code)
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    now = totp.timecode(datetime.now(timezone.utc))
    for step in range(now - window, now + window + 1):
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def _norm_recovery(code: str) -> str:
    return re.sub(r"[^a-z0-9]", "", code.lower())


def recovery_hash(code: str) -> str:
    return hashlib.sha256(_norm_recovery(code).encode()).hexdigest()


def new_recovery_codes(n: int = 10) -> tuple[list[str], list[str]]:
    """(plain text for display, hashes for the database)"""
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(n)]
    return codes, [recovery_hash(c) for c in codes]


def verify_second_factor(user: User, code: str) -> str | None:
    """Verifies a TOTP code or a recovery code and consumes it.
    Returns "totp", "recovery" or None. The caller must commit."""
    from sqlalchemy.orm import Session as OrmSession

    from .crypto import decrypt
    # Lock the row: without it two parallel requests could both consume the same code
    # (replay within the time window). The lock is released with the caller's commit/rollback.
    db = OrmSession.object_session(user)
    if db is not None:
        db.execute(select(User).where(User.id == user.id).with_for_update())
        db.refresh(user)
    if not user.totp_enabled or not user.totp_secret:
        return None
    step = totp_match_step(decrypt(user.totp_secret), code)
    if step is not None:
        if step <= (user.totp_last_step or 0):
            return None  # code already used (replay)
        user.totp_last_step = step
        return "totp"
    h = recovery_hash(code)
    if len(_norm_recovery(code)) == 12:
        for stored in list(user.recovery_codes or []):
            if hmac.compare_digest(stored, h):
                user.recovery_codes = [c for c in user.recovery_codes if c != stored]
                return "recovery"
    return None
