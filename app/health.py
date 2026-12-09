"""Active health checks. nginx Open Source only knows passive checks (max_fails);
Proxavium probes the backends itself and takes failed servers out of rotation via `down`."""
from __future__ import annotations

import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from .i18n import _

log = logging.getLogger("proxavium.health")


@dataclass
class ServerState:
    healthy: bool = True
    fails: int = 0
    successes: int = 0
    last_check: float = 0.0
    last_error: str = ""
    changed_at: str = ""
    latency_ms: float | None = None


_VERIFY_CTX = None


def _verify_ctx():
    """Chain check against the system trust store. The name is not checked here, because health
    checks dial the backend by IP – nginx itself verifies the name (proxy_ssl_name $host)."""
    global _VERIFY_CTX
    if _VERIFY_CTX is None:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        _VERIFY_CTX = ctx
    return _VERIFY_CTX


@dataclass
class Target:
    kind: str           # host | stream
    obj_id: int
    address: str
    hc: dict
    scheme: str = "http"
    host_header: str | None = None
    verify: bool = False   # verify the TLS certificate of HTTPS backends (mirrors the host setting)


@dataclass
class Monitor:
    states: dict[tuple[str, int, str], ServerState] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    # ------------------------------------------------------------ Queries
    def down_addresses(self, kind: str, obj_id: int) -> set[str]:
        with self.lock:
            return {k[2] for k, st in self.states.items() if k[0] == kind and k[1] == obj_id and not st.healthy}

    def snapshot(self) -> dict[str, dict[int, dict[str, dict]]]:
        out: dict[str, dict[int, dict[str, dict]]] = {"host": {}, "stream": {}}
        with self.lock:
            for (kind, oid, addr), st in self.states.items():
                out[kind].setdefault(oid, {})[addr] = {
                    "healthy": st.healthy, "last_error": st.last_error, "changed_at": st.changed_at,
                    "latency_ms": st.latency_ms, "checked": st.last_check > 0,
                    "checked_at": datetime.fromtimestamp(st.last_check, timezone.utc).isoformat()
                    if st.last_check else None,
                }
        return out

    # ------------------------------------------------------------ Probes
    @staticmethod
    def _check(t: Target) -> tuple[bool, str, float]:
        timeout = float(t.hc.get("timeout", 3))
        start = time.monotonic()
        try:
            if t.hc.get("type") == "tcp":
                host, port = t.address.rsplit(":", 1)
                with socket.create_connection((host.strip("[]"), int(port)), timeout=timeout):
                    pass
            else:
                url = f"{t.scheme}://{t.address}{t.hc.get('path', '/')}"
                headers = {"User-Agent": "Proxavium-HealthCheck"}
                if t.host_header:
                    headers["Host"] = t.host_header
                r = httpx.get(url, headers=headers, timeout=timeout, verify=_verify_ctx() if t.verify else False,
                              follow_redirects=False, trust_env=False)
                lo, _, hi = t.hc.get("expect", "200-399").partition("-")
                if not int(lo) <= r.status_code <= int(hi or lo):
                    return False, f"HTTP {r.status_code}", (time.monotonic() - start) * 1000
            return True, "", (time.monotonic() - start) * 1000
        except Exception as e:  # noqa: BLE001
            msg = str(e) or e.__class__.__name__
            return False, msg[:200], (time.monotonic() - start) * 1000

    def _load_targets(self) -> list[Target]:
        from sqlalchemy import select

        from .db import ProxyHost, Stream, session_scope
        targets: list[Target] = []
        with session_scope() as db:
            for h in db.scalars(select(ProxyHost).where(ProxyHost.enabled.is_(True), ProxyHost.kind == "proxy")):
                if h.health.get("enabled"):
                    for s in h.servers:
                        targets.append(Target("host", h.id, s["address"], h.health, h.upstream_scheme,
                                              h.domains[0] if h.domains else None, bool(h.upstream_verify)))
            for st in db.scalars(select(Stream).where(Stream.enabled.is_(True))):
                if st.health.get("enabled") and st.protocol != "udp":
                    for s in st.servers:
                        targets.append(Target("stream", st.id, s["address"], dict(st.health, type="tcp")))
        return targets

    def run_once(self, targets: list[Target], pool: ThreadPoolExecutor, force: bool = False) -> bool:
        """Runs the checks that are due. Returns True if a status changed."""
        now = time.time()
        keys = {(t.kind, t.obj_id, t.address) for t in targets}
        changed = False
        with self.lock:
            for k in list(self.states):
                if k not in keys:
                    if not self.states[k].healthy:
                        changed = True
                    del self.states[k]
            due = []
            for t in targets:
                st = self.states.setdefault((t.kind, t.obj_id, t.address), ServerState())
                if force or now - st.last_check >= float(t.hc.get("interval", 10)):
                    st.last_check = now
                    due.append(t)
        results = list(zip(due, pool.map(self._check, due)))
        with self.lock:
            for t, (ok, err, latency) in results:
                st = self.states.get((t.kind, t.obj_id, t.address))
                if st is None:
                    continue
                st.latency_ms = round(latency, 1) if ok else None
                st.last_error = err
                if ok:
                    st.successes += 1
                    st.fails = 0
                    if not st.healthy and st.successes >= int(t.hc.get("rise", 2)):
                        st.healthy, changed = True, True
                        st.changed_at = datetime.now(timezone.utc).isoformat()
                        log.info("%s #%s %s is back up", t.kind, t.obj_id, t.address)
                else:
                    st.fails += 1
                    st.successes = 0
                    if st.healthy and st.fails >= int(t.hc.get("fall", 3)):
                        st.healthy, changed = False, True
                        st.changed_at = datetime.now(timezone.utc).isoformat()
                        log.warning("%s #%s %s is down: %s", t.kind, t.obj_id, t.address, err)
        return changed

    def handle_change(self) -> None:
        """Status change: write the audit entry and hand it to nginx (or mark it pending)."""
        from . import nginx
        from .db import audit, session_scope
        snap = self.snapshot()
        down = [f"{k} #{i} {a}" for k, objs in snap.items() for i, srv in objs.items()
                for a, st in srv.items() if not st["healthy"]]
        # Audit entry independent of applying: if storing fails (database briefly gone), the change
        # must still go to nginx or be marked pending.
        try:
            with session_scope() as db:
                audit(db, "system", "health.change", "", _("Ausgefallen: {servers}", servers=", ".join(down) or _("keine")))
                names = self._names(db, snap)
            from . import events
            events.record_many([("health", f"{names.get((k, i), f'{k} #{i}')} → {a}",
                                 "up" if st["healthy"] else "down", st["last_error"] or "")
                                for k, objs in snap.items() for i, srv in objs.items() for a, st in srv.items()])
        except Exception:  # noqa: BLE001
            log.exception("Health status change could not be recorded")
        nginx.request_apply(_("Health-Check: ") + (_("{servers} ausgefallen", servers=", ".join(down)) if down
                                                   else _("alle Server erreichbar")))

    @staticmethod
    def _names(db, snap) -> dict[tuple[str, int], str]:
        from sqlalchemy import select

        from .db import ProxyHost, Stream
        out: dict[tuple[str, int], str] = {}
        if snap.get("host"):
            for h in db.scalars(select(ProxyHost).where(ProxyHost.id.in_(list(snap["host"])))):
                out[("host", h.id)] = h.domains[0] if h.domains else f"Host #{h.id}"
        if snap.get("stream"):
            for st in db.scalars(select(Stream).where(Stream.id.in_(list(snap["stream"])))):
                out[("stream", st.id)] = f"Stream :{st.listen_port}"
        return out

    def _loop(self) -> None:
        from . import nginx
        from .db import audit, session_scope
        pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="hc")
        targets: list[Target] = []
        last_load = 0.0
        while not self._stop.is_set():
            try:
                if time.time() - last_load > 3:
                    targets, last_load = self._load_targets(), time.time()
                if self.run_once(targets, pool):
                    self.handle_change()
                nginx.retry_pending()
            except Exception:  # noqa: BLE001
                log.exception("Health check loop")
            self._stop.wait(1.0)
        pool.shutdown(wait=False)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="health", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


monitor = Monitor()
