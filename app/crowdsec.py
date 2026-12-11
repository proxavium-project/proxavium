"""Integration with a CrowdSec Local API (LAPI), e.g. on an OPNsense firewall.

Proxavium signs in like `cscli` as a "machine" (POST /v1/watchers/login) and can then
- create manual decisions – same alert structure as `cscli decisions add`,
- read the latest alerts including decisions (GET /v1/alerts) and
- remove individual decisions (DELETE /v1/decisions/{id}).
Blocks are enforced by the bouncers, e.g. the OPNsense firewall bouncer."""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from .crypto import SecretError, decrypt, encrypt
from .db import Setting, get_settings
from .i18n import _

DURATION_RE = re.compile(r"^(\d+h)?(\d+m)?(\d+s)?$")
# On login the LAPI requires a User-Agent of the form "Name/Version" (exactly one "/") and
# otherwise rejects with "incorrect Username or Password" (pkg/apiserver/middlewares/v1/jwt.go).
import os as _os

USER_AGENT = f"proxavium/{_os.environ.get('PROXAVIUM_VERSION', 'dev').replace('/', '-') or 'dev'}"


class LapiError(Exception):
    def __init__(self, message: str, status: int = 502, **extra):
        super().__init__(message)
        self.status = status
        self.extra = extra


# --------------------------------------------------------------------------- Settings
def load_config(db: Session) -> dict:
    s = get_settings(db)
    return {"url": (s.get("crowdsec_url") or "").rstrip("/"), "machine": s.get("crowdsec_machine") or "",
            "password_enc": s.get("crowdsec_password") or "", "verify_tls": s.get("crowdsec_verify_tls", True)}


def public_config(db: Session) -> dict:
    c = load_config(db)
    return {"url": c["url"], "machine": c["machine"], "password_set": bool(c["password_enc"]),
            "verify_tls": c["verify_tls"], "configured": bool(c["url"] and c["machine"] and c["password_enc"])}


def save_config(db: Session, url: str, machine: str, password: str, verify_tls: bool) -> None:
    values = {"crowdsec_url": url.rstrip("/"), "crowdsec_machine": machine, "crowdsec_verify_tls": verify_tls}
    if password:
        values["crowdsec_password"] = encrypt(password)
    for k, v in values.items():
        row = db.get(Setting, k)
        if row:
            row.value = v
        else:
            db.add(Setting(key=k, value=v))
    _tokens.clear()


# --------------------------------------------------------------------------- HTTP & login
_tokens: dict[tuple, tuple[str, float]] = {}
_lock = threading.Lock()


def _client(cfg: dict) -> httpx.Client:
    return httpx.Client(base_url=cfg["url"] + "/v1", timeout=10, verify=bool(cfg["verify_tls"]), trust_env=False,
                        headers={"User-Agent": USER_AGENT})


def _error_text(r: httpx.Response) -> str:
    try:
        data = r.json()
        return data.get("message") or data.get("errors") or r.text
    except ValueError:
        return r.text[:300] or f"HTTP {r.status_code}"


def _login(cfg: dict, client: httpx.Client) -> str:
    key = (cfg["url"], cfg["machine"])
    with _lock:
        tok = _tokens.get(key)
        if tok and tok[1] > time.time() + 60:
            return tok[0]
    try:
        password = decrypt(cfg["password_enc"])
    except SecretError as e:
        raise LapiError(str(e), 400) from e
    try:
        r = client.post("/watchers/login", json={"machine_id": cfg["machine"], "password": password, "scenarios": []})
    except httpx.HTTPError as e:
        raise LapiError(_("LAPI nicht erreichbar ({url}): {err}", url=cfg["url"], err=f"{e.__class__.__name__}: {e}")) from e
    if r.status_code in (401, 403):
        raise LapiError(_("Anmeldung an der LAPI fehlgeschlagen – Machine-Name und Passwort prüfen "
                          "(auf der LAPI: cscli machines list). Antwort: {answer}", answer=_error_text(r)), 400)
    if r.status_code != 200:
        raise LapiError(_("LAPI-Login: HTTP {code} – {answer}", code=r.status_code, answer=_error_text(r)))
    data = r.json()
    try:
        expires = datetime.fromisoformat(data["expire"].replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError):
        expires = time.time() + 600
    with _lock:
        _tokens[key] = (data["token"], expires)
    return data["token"]


def _request(db: Session, method: str, path: str, **kw) -> httpx.Response:
    cfg = load_config(db)
    if not (cfg["url"] and cfg["machine"] and cfg["password_enc"]):
        raise LapiError(_("CrowdSec ist noch nicht eingerichtet"), 400)
    with _client(cfg) as client:
        for attempt in (1, 2):
            token = _login(cfg, client)
            try:
                r = client.request(method, path, headers={"Authorization": f"Bearer {token}"}, **kw)
            except httpx.HTTPError as e:
                raise LapiError(_("LAPI nicht erreichbar: {err}", err=f"{e.__class__.__name__}: {e}")) from e
            if r.status_code == 401 and attempt == 1:
                _tokens.pop((cfg["url"], cfg["machine"]), None)  # token expired → sign in again
                continue
            return r
    return r  # pragma: no cover


# --------------------------------------------------------------------------- Operations
def test_connection(db: Session) -> dict:
    r = _request(db, "GET", "/alerts", params={"limit": 1, "include_capi": "false"})
    if r.status_code != 200:
        raise LapiError(_("Alerts abrufen: HTTP {code} – {answer}", code=r.status_code, answer=_error_text(r)))
    return {"ok": True}


def normalize_target(value: str) -> tuple[str, str]:
    """Validate IP or CIDR → (scope, value). Single hosts (/32, /128) become "Ip"."""
    value = value.strip()
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return "Ip", str(net.network_address)
            if net.prefixlen < (8 if net.version == 4 else 32):
                raise LapiError(_("Das Netz {net} ist zu groß – damit würdest du einen erheblichen Teil des "
                                  "Internets sperren", net=net), 422)
            return "Range", str(net)
        return "Ip", str(ipaddress.ip_address(value))
    except ValueError as e:
        raise LapiError(_("„{value}“ ist keine gültige IP-Adresse oder kein gültiges Netz (CIDR)", value=value), 422) from e


def check_allowlist(db: Session, value: str) -> str | None:
    """Returns the reason if the address is on a CrowdSec allowlist (LAPI ≥ 1.6.8)."""
    r = _request(db, "GET", f"/allowlists/check/{quote(value, safe='')}")
    if r.status_code in (404, 405):  # older LAPI without allowlists
        return None
    if r.status_code != 200:
        return None
    data = r.json()
    return (data.get("reason") or "Allowlist") if data.get("allowlisted") else None


def add_decision(db: Session, value: str, duration: str, reason: str, dtype: str, username: str,
                 bypass_allowlist: bool = False) -> dict:
    """Like `cscli decisions add`: one alert with one manual decision."""
    scope, value = normalize_target(value)
    duration = normalize_duration(duration)
    if not bypass_allowlist:
        listed = check_allowlist(db, value)
        if listed:
            raise LapiError(_("{value} steht auf einer CrowdSec-Allowlist ({listed}) und würde ohnehin "
                              "nicht gesperrt. Zum Erzwingen „Allowlist ignorieren“ wählen.", value=value, listed=listed),
                            409, allowlisted=True)
    reason = reason.strip() or f"manual '{dtype}' from Proxavium ({username})"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    alert = {
        "scenario": reason, "scenario_hash": "", "scenario_version": "", "message": reason,
        "events_count": 1, "events": [], "start_at": now, "stop_at": now, "capacity": 0, "leakspeed": "0",
        "simulated": False, "remediation": True, "kind": "cscli",
        "source": {"scope": scope, "value": value, "ip": value, "range": "", "as_name": "", "as_number": "",
                   "cn": ""},
        "decisions": [{"duration": duration, "scope": scope, "value": value, "type": dtype,
                       "scenario": reason, "origin": "cscli"}],
    }
    r = _request(db, "POST", "/alerts", json=[alert])
    if r.status_code not in (200, 201):
        raise LapiError(_("Meldung abgelehnt: HTTP {code} – {answer}", code=r.status_code, answer=_error_text(r)))
    return {"scope": scope, "value": value, "duration": duration, "type": dtype, "reason": reason,
            "alert_ids": r.json() if r.content else []}


def normalize_duration(duration: str) -> str:
    """Go duration for the LAPI. Go does not understand days (7d) – they are converted to hours."""
    d = duration.strip().lower().replace(" ", "")
    m = re.fullmatch(r"(\d+)d(.*)", d)
    if m:
        rest = m.group(2)
        extra_h = re.match(r"(\d+)h", rest)
        hours = int(m.group(1)) * 24 + (int(extra_h.group(1)) if extra_h else 0)
        d = f"{hours}h" + (rest[extra_h.end():] if extra_h else rest)
    if not d or not DURATION_RE.fullmatch(d) or not re.search(r"[1-9]", d):
        raise LapiError(_("Dauer im Format wie 30m, 4h, 7d oder 168h angeben"), 422)
    return d


def _active(duration: str | None) -> bool:
    return bool(duration) and not duration.startswith("-")


def list_alerts(db: Session, since: str = "24h", active_only: bool = False, limit: int = 100,
                ip: str = "") -> list[dict]:
    params: dict = {"include_capi": "false", "limit": max(1, min(limit, 500))}
    if since:
        params["since"] = since
    if active_only:
        params["has_active_decision"] = "true"
    if ip:
        scope, value = normalize_target(ip)
        params["ip" if scope == "Ip" else "range"] = value
    r = _request(db, "GET", "/alerts", params=params)
    if r.status_code != 200:
        raise LapiError(_("Alerts abrufen: HTTP {code} – {answer}", code=r.status_code, answer=_error_text(r)))
    out = []
    for a in r.json() or []:
        src = a.get("source") or {}
        decisions = [{"id": d.get("id"), "type": d.get("type"), "scope": d.get("scope"), "value": d.get("value"),
                      "origin": d.get("origin"), "duration": d.get("duration"), "active": _active(d.get("duration")),
                      "simulated": d.get("simulated", False)} for d in (a.get("decisions") or [])]
        out.append({
            "id": a.get("id"), "created_at": a.get("created_at"), "machine_id": a.get("machine_id"),
            "scenario": a.get("scenario"), "message": a.get("message"), "events_count": a.get("events_count"),
            "kind": a.get("kind"),
            "source": {"scope": src.get("scope"), "value": src.get("value") or src.get("ip") or src.get("range"),
                       "cn": src.get("cn"), "as_name": src.get("as_name"), "as_number": src.get("as_number")},
            "decisions": decisions, "active": any(d["active"] for d in decisions),
            "manual": any(d["origin"] == "cscli" for d in decisions),
        })
    out.sort(key=lambda x: x["created_at"] or "", reverse=True)
    return out


def delete_decision(db: Session, decision_id: int) -> int:
    r = _request(db, "DELETE", f"/decisions/{int(decision_id)}")
    if r.status_code != 200:
        raise LapiError(_("Aufheben abgelehnt: HTTP {code} – {answer}", code=r.status_code, answer=_error_text(r)))
    try:
        return int(r.json().get("nbDeleted", 0))
    except (ValueError, AttributeError):
        return 0
