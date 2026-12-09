"""Generates the nginx configuration, tests it with `nginx -t`, activates it atomically
and rolls back automatically on errors."""
from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Iterator

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import certs, health
from .config import env, settings
from .db import AccessList, Certificate, ProxyHost, Stream, get_settings
from .i18n import _

log = logging.getLogger("proxavium.nginx")

_jinja = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
    undefined=StrictUndefined, autoescape=False,
)

# One configuration change at a time: database change, test, activation, commit.
apply_lock = threading.RLock()

last_apply: dict = {"ok": None, "at": None, "message": "Noch nicht angewendet"}


class ConfigError(Exception):
    """nginx rejected the configuration."""


# --------------------------------------------------------------------------- Detection
@lru_cache
def nginx_version() -> tuple[int, int, int]:
    out = subprocess.run([settings.nginx_bin, "-v"], capture_output=True, text=True).stderr
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)  # type: ignore[return-value]


@lru_cache
def nginx_build_flags() -> str:
    return subprocess.run([settings.nginx_bin, "-V"], capture_output=True, text=True).stderr


def has_stream_module() -> bool:
    flags = nginx_build_flags()
    if "--with-stream=dynamic" in flags:
        return _modules_include() is not None
    return "--with-stream" in flags


@lru_cache
def _modules_include() -> str | None:
    d = Path("/etc/nginx/modules-enabled")
    if d.is_dir() and any(d.glob("*.conf")):
        return str(d / "*.conf")
    return None


def has_http3() -> bool:
    """HTTP/3 (QUIC) needs nginx >= 1.25 built with --with-http_v3_module (official packages/Docker image)."""
    return nginx_version() >= (1, 25, 0) and "--with-http_v3_module" in nginx_build_flags()


@lru_cache
def ipv6_available() -> bool:
    if env("PROXAVIUM_IPV6"):
        return env("PROXAVIUM_IPV6").lower() == "true"
    try:
        return bool(Path("/proc/net/if_inet6").read_text().strip())
    except OSError:
        return False


def _mime_types() -> str:
    for p in ("/etc/nginx/mime.types", "/usr/local/nginx/conf/mime.types"):
        if Path(p).exists():
            return p
    return "mime.types"


# --------------------------------------------------------------------------- Rendering
def _servers_with_state(kind: str, obj_id: int, servers: list[dict], hc: dict) -> list[dict]:
    """Marks servers the health check reports as failed with `down`.
    Fail-open: if really all servers are down, all stay active."""
    out = [dict(s, down=False) for s in servers]
    if not hc.get("enabled"):
        return out
    down = health.monitor.down_addresses(kind, obj_id)
    for s in out:
        s["down"] = s["address"] in down
    if all(s["down"] for s in out):
        for s in out:
            s["down"] = False
    return out


def render(db: Session) -> dict[str, str]:
    """Generates all files (relative path -> content) from the session's current database state."""
    cfg = get_settings(db)
    major, minor, patch = nginx_version()
    common = dict(
        log_dir=settings.log_dir, acme_webroot=settings.acme_webroot,
        http_port=settings.http_port, https_port=settings.https_port,
        ipv6=ipv6_available(),
        http2_mode="directive" if (major, minor, patch) >= (1, 25, 1) else "listen",
    )
    files: dict[str, str] = {}

    acls = {a.id: a for a in db.scalars(select(AccessList))}
    for a in acls.values():
        if a.users:
            files[f"htpasswd/acl-{a.id}"] = "".join(f"{u['username']}:{u['hash']}\n" for u in a.users)

    def acl_ctx(acl_id: int | None) -> dict | None:
        a = acls.get(acl_id) if acl_id else None
        if not a:
            return None
        return dict(id=a.id, satisfy=a.satisfy, default_action=a.default_action,
                    rules=a.rules, users=a.users, realm=re.sub(r'["\\\x00-\x1f]', "", a.name) or _("Geschützt"))

    certificates = {c.id: c for c in db.scalars(select(Certificate))}

    http3_ok = has_http3()
    any_http3 = False
    for h in db.scalars(select(ProxyHost).where(ProxyHost.enabled.is_(True)).order_by(ProxyHost.id)):
        ssl = None
        if h.certificate_id and h.certificate_id in certificates:
            paths = certs.cert_files(certificates[h.certificate_id])
            if paths:
                ssl = {"cert": paths[0], "key": paths[1]}
        h3 = bool(ssl and h.http3 and http3_ok)
        any_http3 = any_http3 or h3
        files[f"http.d/host-{h.id}.conf"] = _jinja.get_template("host.conf.j2").render(
            h=h, ssl=ssl, cert_missing=bool(h.certificate_id and not ssl), acl=acl_ctx(h.access_list_id), http3=h3,
            servers=_servers_with_state("host", h.id, h.servers, h.health), **common)

    # The QUIC listener with "reuseport" may appear only once per port → in the default server
    files["http.d/00-default.conf"] = _jinja.get_template("default.conf.j2").render(
        default_action=cfg["default_action"], default_redirect=cfg["default_redirect"],
        http3=any_http3, **common)

    streams = list(db.scalars(select(Stream).where(Stream.enabled.is_(True)).order_by(Stream.id)))
    for s in streams:
        files[f"stream.d/stream-{s.id}.conf"] = _jinja.get_template("stream.conf.j2").render(
            s=s, acl=acl_ctx(s.access_list_id),
            servers=_servers_with_state("stream", s.id, s.servers, s.health), **common)

    files["nginx.conf"] = _jinja.get_template("nginx.conf.j2").render(
        modules_include=_modules_include(), worker_user=settings.worker_user,
        pid_file=settings.pid_file, mime_types=_mime_types(),
        has_streams=bool(streams), **common)
    return files


# --------------------------------------------------------------------------- Files & test
def _write_tree(target: Path, files: dict[str, str]) -> None:
    if target.exists():
        shutil.rmtree(target)
    (target / "http.d").mkdir(parents=True)
    (target / "stream.d").mkdir()
    (target / "htpasswd").mkdir()
    try:
        import pwd
        worker_gid = pwd.getpwnam(settings.worker_user).pw_gid
    except (KeyError, ImportError):
        worker_gid = None
    for rel, content in files.items():
        p = target / rel
        p.write_text(content)
        if rel.startswith("htpasswd/"):
            # Workers read the file on every request – readable for their group only
            os.chmod(p, 0o640)
            if worker_gid is not None and os.geteuid() == 0:
                os.chown(p, 0, worker_gid)
    if worker_gid is not None and os.geteuid() == 0:
        os.chown(target / "htpasswd", 0, worker_gid)
    os.chmod(target / "htpasswd", 0o750)


def _clean_error(text: str, base: Path) -> str:
    lines = []
    for line in text.splitlines():
        if "syntax is ok" in line or "test failed" in line or "test is successful" in line:
            continue
        line = re.sub(r"^nginx: ", "", line)
        line = re.sub(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ", "", line)
        line = re.sub(r"\d+#\d+: ", "", line)
        line = line.replace(str(base) + "/", "")
        lines.append(line)
    if any("[emerg]" in l for l in lines):  # show warnings only when there is no real error
        lines = [l for l in lines if "[warn]" not in l]
    return "\n".join(lines).strip() or text.strip()


def test_files(files: dict[str, str]) -> None:
    _write_tree(settings.staging_dir, files)
    proc = subprocess.run([settings.nginx_bin, "-t", "-q", "-c", str(settings.staging_dir / "nginx.conf")],
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise ConfigError(_clean_error(proc.stderr + proc.stdout, settings.staging_dir))


# --------------------------------------------------------------------------- Process
def nginx_pid() -> int | None:
    try:
        pid = int(settings.pid_file.read_text().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def _error_log() -> Path:
    return settings.log_dir / "error.log"


def _workers(master: int) -> set[int]:
    """PIDs of the worker processes (Linux /proc)."""
    out = set()
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                fields = (d / "stat").read_text().rsplit(")", 1)[1].split()
                if int(fields[1]) == master:
                    out.add(int(d.name))
            except (OSError, IndexError, ValueError):
                continue
    return out


RELOAD_TIMEOUT = float(env("PROXAVIUM_RELOAD_TIMEOUT", "15"))


def _old_workers_done(old: set[int]) -> bool:
    """Old workers keep accepting connections with the old configuration for a moment after a reload.
    Only once each has exited or renamed itself to "worker process is shutting down" (nginx closes
    its listen sockets right after that) does nginx serve the new configuration exclusively."""
    for pid in old:
        try:
            title = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ")
        except OSError:
            continue  # already exited
        if b"shutting down" not in title:
            return False
    return True


def _wait_reload(master: int, before: set[int], offset: int, timeout: float = RELOAD_TIMEOUT) -> str:
    """Waits until nginx starts new workers (= reload succeeded) or logs an error.
    Returns an empty string on success, otherwise the error message. Without confirmation the reload
    counts as failed – better to roll back than to report an unconfirmed configuration as active."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(0.05)
        try:
            with open(_error_log(), "rb") as f:
                f.seek(offset)
                chunk = f.read().decode(errors="replace")
        except OSError:
            chunk = ""
        bad = [l for l in chunk.splitlines() if "[emerg]" in l or "[alert]" in l]
        if bad:
            return _settle_errors(offset, chunk)
        if _workers(master) - before and _old_workers_done(before):
            time.sleep(0.02)  # closing the listen sockets follows the rename immediately
            return ""
    try:
        os.kill(master, 0)
        alive = True
    except OSError:
        alive = False
    if not alive:
        return _("nginx-Hauptprozess ist während des Neuladens verschwunden")
    return _("nginx hat die neue Konfiguration nicht innerhalb von {timeout} s übernommen "
             "(keine neuen Worker-Prozesse gestartet). Ist der Container überlastet oder hängt nginx?", timeout=f"{timeout:.0f}")


def _settle_errors(offset: int, chunk: str, quiet: float = 0.8, limit: float = 6.0) -> str:
    """A failed reload is not over at its first error line: for an occupied port nginx retries
    bind() five times at 500 ms intervals and logs each attempt. Wait until the error log stays
    quiet, so that the next reload (typically the rollback) does not pick up these late lines as its
    own errors. Returns the error lines of this attempt, de-duplicated."""
    size, quiet_since, deadline = len(chunk), time.time(), time.time() + limit
    while "still could not bind()" not in chunk and time.time() - quiet_since < quiet and time.time() < deadline:
        time.sleep(0.1)
        try:
            with open(_error_log(), "rb") as f:
                f.seek(offset)
                chunk = f.read().decode(errors="replace")
        except OSError:
            break
        if len(chunk) != size:
            size, quiet_since = len(chunk), time.time()
    bad = [l for l in chunk.splitlines() if "[emerg]" in l or "[alert]" in l]
    return "\n".join(dict.fromkeys(bad))


def _log_size() -> int:
    try:
        return _error_log().stat().st_size
    except OSError:
        return 0


def start_nginx() -> None:
    if not settings.manage_nginx or nginx_pid():
        return
    proc = subprocess.run([settings.nginx_bin, "-c", str(settings.live_dir / "nginx.conf")],
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise ConfigError(_("nginx konnte nicht gestartet werden:\n") + _clean_error(proc.stderr, settings.live_dir))
    log.info("nginx started")


def _reload() -> None:
    """Sends SIGHUP and verifies that nginx picked up the new configuration."""
    if not settings.manage_nginx:
        return
    pid = nginx_pid()
    if not pid:
        start_nginx()
        return
    offset, before = _log_size(), _workers(pid)
    os.kill(pid, signal.SIGHUP)
    errors = _wait_reload(pid, before, offset)
    if errors:
        raise ConfigError(_clean_error(errors, settings.live_dir))


def reopen_logs() -> None:
    pid = nginx_pid()
    if pid:
        os.kill(pid, signal.SIGUSR1)


def stop_nginx() -> None:
    pid = nginx_pid()
    if pid:
        os.kill(pid, signal.SIGQUIT)


# --------------------------------------------------------------------------- Applying
def apply(db: Session) -> None:
    """Renders, tests, activates. Raises ConfigError if nginx rejects – the previous
    configuration then stays active."""
    with apply_lock:
        files = render(db)
        try:
            test_files(files)
        except ConfigError as e:
            _record(False, str(e))
            raise
        live, staging, backup = settings.live_dir, settings.staging_dir, settings.backup_dir
        if backup.exists():
            shutil.rmtree(backup)
        if live.exists():
            live.rename(backup)
        staging.rename(live)
        try:
            _reload()
        except ConfigError as e:
            log.warning("Reload failed, rolling back: %s", e)
            if restore_previous():
                _record(False, _("Neu laden fehlgeschlagen, vorherige Konfiguration wiederhergestellt:") + f"\n{e}")
            else:
                # nginx state unclear → keep reconciling with the database until it succeeds
                _record(False, _("Neu laden fehlgeschlagen, und auch die vorherige Konfiguration wurde von nginx "
                                 "nicht bestätigt. Proxavium versucht den Abgleich erneut.") + f"\n{e}")
                mark_pending(_("Wiederherstellung nach fehlgeschlagenem Neuladen"), str(e))
            raise ConfigError(_("nginx konnte die neue Konfiguration nicht laden:") + f"\n{e}") from e
        _record(True, _("Konfiguration aktiv"))


def restore_previous() -> bool:
    """Restores the configuration that was active before the last apply() and loads it.
    True only if nginx confirmed the reload."""
    with apply_lock:
        live, backup = settings.live_dir, settings.backup_dir
        if not backup.exists():
            return False
        if live.exists():
            shutil.rmtree(live)
        backup.rename(live)
        try:
            _reload()
        except ConfigError as e:
            log.error("The previous configuration could not be loaded either: %s", e)
            return False
        return True


def _record(ok: bool, message: str) -> None:
    prev = last_apply["ok"]
    last_apply.update(ok=ok, at=datetime.now(timezone.utc).isoformat(), message=message)
    if not ok:
        _event("failed", message)
    elif prev is False and not pending["needed"]:
        _event("ok", _("Konfiguration wieder erfolgreich angewendet"))


# Subject of nginx configuration events; language-neutral because it is part of the status key.
CONFIG_SUBJECT = "nginx.conf"


def _event(status: str, message: str) -> None:
    """Configuration status change into the history (and thus to the notifications)."""
    from . import events
    events.record_many([("nginx", CONFIG_SUBJECT, status, message)])


def clear_pending() -> None:
    """Call only once the new configuration is active AND (if needed) stored."""
    with apply_lock:
        was_pending = pending["needed"]
        pending.update(needed=False, reasons=[], error="", since=None, attempts=0, next_try=0.0)
    if was_pending:
        _event("ok", _("Ausstehende Änderung angewendet"))


def retry_delay(attempts: int) -> float:
    """2, 4, 8 … at most RETRY_MAX seconds. The exponent is capped BEFORE exponentiation –
    2.0 ** 1024 would overflow otherwise (OverflowError after about 17 hours of continuous failure)."""
    return min(RETRY_MAX, 2.0 ** min(max(attempts, 1), 16))


def mark_pending(reason: str, error: str) -> None:
    """Mark a change as pending; it is retried with increasing delays."""
    with apply_lock:
        if reason not in pending["reasons"]:
            pending["reasons"] = (pending["reasons"] + [reason])[-10:]
        pending["attempts"] += 1
        pending.update(needed=True, error=error,
                       since=pending["since"] or datetime.now(timezone.utc).isoformat(),
                       next_try=time.time() + retry_delay(pending["attempts"]))
    log.warning("Change (%s) not applied, retrying in %.0f s: %s",
                reason, pending["next_try"] - time.time(), error)
    _event("pending", f"{reason}: {error}")


# --------------------------------------------------------------------------- Pending changes
# Changes not triggered by a user (health check status changes, newly issued certificates) must not
# get lost when applying happens to fail – e.g. because another backend's hostname is briefly
# unresolvable. They are retried with increasing delays (2, 4, 8 … max. 60 s) until they succeed.
pending: dict = {"needed": False, "reasons": [], "error": "", "since": None, "attempts": 0, "next_try": 0.0}
RETRY_MAX = 60.0


def request_apply(reason: str) -> bool:
    """Regenerate and activate the configuration; mark it pending on errors."""
    from .db import session_scope
    err = ""
    try:
        with apply_lock:
            with session_scope() as db:
                apply(db)
            clear_pending()
        return True
    except ConfigError as e:
        err = str(e)
    except Exception as e:  # noqa: BLE001 – z. B. Datenbank kurz weg
        err = f"{e.__class__.__name__}: {e}"
    mark_pending(reason, err)
    return False


def retry_pending() -> None:
    """Called by the health and maintenance threads. If a change is in progress we do not wait –
    the next call (within a second at most) tries again."""
    if not pending["needed"] or not apply_lock.acquire(blocking=False):
        return
    try:
        if not pending["needed"] or time.time() < pending["next_try"]:  # re-check under the lock
            return
        reasons = list(pending["reasons"])
        if request_apply(reasons[-1] if reasons else "Wiederholung"):
            log.info("Pending change applied (%s)", ", ".join(reasons))
    finally:
        apply_lock.release()


def pending_info() -> dict:
    return {k: pending[k] for k in ("needed", "reasons", "error", "since", "attempts")} | {
        "next_try_in": max(0, round(pending["next_try"] - time.time())) if pending["needed"] else None}


@contextmanager
def config_change(db: Session) -> Iterator[None]:
    """Database change + new nginx configuration as one unit:
    if nginx rejects, the database change is discarded as well."""
    with apply_lock:
        try:
            yield
            db.flush()
            apply(db)
        except Exception:
            db.rollback()
            raise
        try:
            db.commit()
        except Exception as e:
            # nginx already runs the new configuration, but the database did not store it →
            # reset nginx to the previous state so that both match again.
            db.rollback()
            log.error("Database commit failed, resetting nginx: %s", e)
            restored = restore_previous()
            _record(False, _("Speichern in der Datenbank fehlgeschlagen. ") + (
                _("Vorherige Konfiguration wiederhergestellt.") if restored else
                _("Auch die vorherige Konfiguration wurde von nginx nicht bestätigt.")) + f"\n{e}")
            # The restored file configuration may not know about health changes that arrived in the
            # meantime → reconcile with the database state afterwards.
            mark_pending(_("Abgleich nach fehlgeschlagenem Speichern"), str(e))
            raise
        clear_pending()  # the new configuration is active and stored


def current_config_text() -> str:
    parts = []
    live = settings.live_dir
    for p in [live / "nginx.conf", *sorted((live / "http.d").glob("*.conf")),
              *sorted((live / "stream.d").glob("*.conf"))]:
        if p.exists():
            parts.append(f"# ===== {p.relative_to(live)} =====\n{p.read_text()}")
    return "\n".join(parts)


def bootstrap(db: Session) -> None:
    """At startup: apply the current configuration. If that fails (e.g. a backend hostname cannot be
    resolved right now), the last working configuration is used – and as a last resort a minimal
    configuration so that the UI and ACME keep working."""
    settings.ensure_dirs()
    with apply_lock:
        try:
            files = render(db)
            test_files(files)
            if settings.live_dir.exists():
                shutil.rmtree(settings.live_dir)
            settings.staging_dir.rename(settings.live_dir)
            _record(True, "Konfiguration aktiv")
            clear_pending()
        except ConfigError as e:
            log.error("Configuration from the database is invalid: %s", e)
            ok_live = (settings.live_dir / "nginx.conf").exists() and subprocess.run(
                [settings.nginx_bin, "-t", "-q", "-c", str(settings.live_dir / "nginx.conf")],
                capture_output=True).returncode == 0
            if not ok_live:
                minimal = {k: v for k, v in files.items() if k in ("nginx.conf", "http.d/00-default.conf")}
                minimal["nginx.conf"] = minimal["nginx.conf"].replace("include stream.d/*.conf;", "")
                _write_tree(settings.live_dir, minimal)
            _record(False, _("Beim Start fehlgeschlagen, ältere Konfiguration aktiv:") + f"\n{e}")
            mark_pending(_("Start von Proxavium"), str(e))  # otherwise the older configuration would stay until the next change
        if nginx_pid():
            try:
                _reload()
            except ConfigError as e:
                _record(False, str(e))
                mark_pending(_("Start von Proxavium"), str(e))
        else:
            start_nginx()
