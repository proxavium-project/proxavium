"""Per-hostname checks, complementing the DNSSEC check of the zones (dnssec.py):

- address  public A/AAAA records, compared with the expected addresses (IPs or DynDNS names)
- caa      CAA records: is Let's Encrypt allowed to issue for this name at all?
- dane     TLSA record for _443._tcp matching the managed certificate? (optional)
- tls      is the managed certificate really served via the public address?

DNS queries use DNS-over-HTTPS via the chosen resolvers, as for DNSSEC. All results of a run go to
the history (events.py) as status changes and from there to the notifications."""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.rcode
import dns.rdatatype
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from . import dnssec, events
from .config import env
from .i18n import _

log = logging.getLogger("proxavium.checks")
TLS_TIMEOUT = 6.0
TLS_PORT = int(env("PROXAVIUM_CHECK_TLS_PORT", "443"))
PROBE_LABEL = "proxavium-probe"   # wildcard hosts are checked via an arbitrary subname
LE_CAA = "letsencrypt.org"


def probe_name(domain: str) -> str:
    return f"{PROBE_LABEL}.{domain[2:]}" if domain.startswith("*.") else domain


# --------------------------------------------------------------------------- DNS helpers
def _records(url: str, name: str, rdtype: str, session=None):
    """Records of one type in the answer section (the resolver follows CNAME chains). Returns (rcode, [rdata])."""
    r = dnssec.query(url, name, rdtype, cd=True, session=session)
    rt = dns.rdatatype.from_text(rdtype)
    return r.rcode(), [rd for rrset in r.answer if rrset.rdtype == rt for rd in rrset]


def resolve_addresses(url: str, name: str, session=None) -> tuple[list[str], bool]:
    """All public A and AAAA addresses. Second value: the name exists (no NXDOMAIN)."""
    out: list[str] = []
    exists = True
    for rdtype in ("A", "AAAA"):
        rcode, rds = _records(url, name, rdtype, session)
        if rcode == dns.rcode.NXDOMAIN:
            exists = False
        elif rcode != dns.rcode.NOERROR:
            raise RuntimeError(_("Resolver antwortet mit {rcode}", rcode=dns.rcode.to_text(rcode)))
        out += [rd.to_text() for rd in rds]
    return sorted(set(out)), exists


def expected_addresses(url: str, expected: list[str], session=None) -> tuple[set[str], list[str]]:
    """Expected addresses: IPs as given, hostnames (DynDNS) are resolved. Second value: errors."""
    out: set[str] = set()
    errors: list[str] = []
    for item in expected:
        item = item.strip()
        if not item:
            continue
        try:
            out.add(str(ipaddress.ip_address(item)))
            continue
        except ValueError:
            pass
        try:
            addrs, _ = resolve_addresses(url, item, session)
            if addrs:
                out.update(addrs)
            else:
                errors.append(_("{item} hat keine öffentliche Adresse", item=item))
        except Exception as e:  # noqa: BLE001
            errors.append(f"{item}: {e}")
    return out, errors


def check_address(url: str, domain: str, expected: set[str], expected_errors: list[str], session=None) -> dict:
    res = {"status": "error", "message": "", "addresses": [], "exists": True}
    try:
        addrs, exists = resolve_addresses(url, probe_name(domain), session)
    except Exception as e:  # noqa: BLE001
        res["message"] = _("Abfrage fehlgeschlagen: {err}", err=str(e)[:250])
        res["failed"] = True
        return res
    res["addresses"], res["exists"] = addrs, exists
    if not addrs:
        if not exists:   # internal-only name: no problem, just a note
            res["status"] = "none"
            res["message"] = _("Der Name existiert im öffentlichen DNS nicht – normal bei rein internen Namen")
        else:
            res["status"] = "missing"
            res["message"] = _("Keine A-/AAAA-Einträge – der Name zeigt nirgendwohin")
        return res
    if not expected:
        res["status"] = "ok"
        res["message"] = _("Keine erwartete Adresse hinterlegt – nur Anzeige")
        if expected_errors:
            res["message"] = _("Erwartete Adresse nicht auflösbar: {errors}", errors="; ".join(expected_errors))
        return res
    wrong = [a for a in addrs if a not in expected]
    if wrong:
        res["status"] = "mismatch"
        res["message"] = _("Zeigt auf {wrong} statt auf {expected} – veralteter Eintrag oder falsches CNAME-Ziel?",
                           wrong=", ".join(wrong), expected=", ".join(sorted(expected)))
    else:
        res["status"] = "ok"
    return res


# --------------------------------------------------------------------------- CAA
def _caa_lookup(url: str, name: str, session=None) -> tuple[str | None, list[dict]]:
    """CAA per RFC 8659: start at the name and walk upwards until a record is found."""
    labels = name.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        rcode, rds = _records(url, cand, "CAA", session)
        if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            raise RuntimeError(_("Resolver antwortet mit {rcode}", rcode=dns.rcode.to_text(rcode)))
        if rds:
            return cand, [{"flags": rd.flags, "tag": rd.tag.decode(), "value": rd.value.decode()} for rd in rds]
    return None, []


def check_caa(url: str, domain: str, needs_le: bool, session=None) -> dict:
    res = {"status": "error", "message": "", "records": [], "at": None}
    try:
        at, records = _caa_lookup(url, probe_name(domain), session)
    except Exception as e:  # noqa: BLE001
        res["message"] = _("Abfrage fehlgeschlagen: {err}", err=str(e)[:250])
        res["failed"] = True
        return res
    res["records"], res["at"] = records, at
    if not records:
        res["status"] = "none"
        res["message"] = _("Kein CAA-Eintrag – jede Zertifizierungsstelle darf ausstellen")
        return res
    wildcard = domain.startswith("*.")
    tag = lambda r: r["tag"].lower()  # noqa: E731
    issue = [r["value"].split(";")[0].strip().lower() for r in records if tag(r) == "issue"]
    issuewild = [r["value"].split(";")[0].strip().lower() for r in records if tag(r) == "issuewild"]
    unknown_critical = [r for r in records if tag(r) not in ("issue", "issuewild", "iodef", "issuemail", "contactemail", "contactphone")
                        and int(r["flags"]) & 128]
    if unknown_critical:
        # RFC 8659 §4.2: unknown property with the critical flag → no CA may issue
        res["status"] = "blocked" if needs_le else "ok"
        res["message"] = _("CAA bei {at} enthält die unbekannte, als kritisch markierte Eigenschaft "
                           "„{tag}“ – keine Zertifizierungsstelle darf ausstellen", at=at, tag=unknown_critical[0]["tag"])
        return res
    if not issue and not issuewild:
        # Only iodef/contact properties: no restriction, any CA may issue (RFC 8659 §4.2)
        res["status"] = "ok"
        res["message"] = _("CAA bei {at} enthält keine issue-/issuewild-Eigenschaft (nur {tags}) – jede "
                           "Zertifizierungsstelle darf ausstellen", at=at, tags=", ".join(sorted({tag(r) for r in records})))
        return res
    # RFC 8659 §4.3: issuewild only applies to wildcard names; for ordinary names only issue counts.
    # If the relevant property is absent there is no restriction – unlike an empty value (";"),
    # which explicitly allows nobody.
    relevant = issuewild if (wildcard and issuewild) else issue
    if not relevant:
        res["status"] = "ok"
        res["message"] = (_("CAA bei {at} enthält keine für Wildcard-Zertifikate geltende Einschränkung", at=at) if wildcard
                          else _("CAA bei {at} enthält keine für gewöhnliche Zertifikate geltende Einschränkung", at=at))
        return res
    allowed = [v for v in relevant if v]
    desc = _("CAA bei {at}: {allowed}", at=at, allowed=", ".join(allowed) if allowed else _("niemand (leerer Eintrag)"))
    if needs_le and LE_CAA not in allowed:
        res["status"] = "blocked"
        res["message"] = _("{desc}. Let's Encrypt darf hier nicht ausstellen – die nächste Erneuerung schlägt fehl. "
                           "Eintrag „0 {prop} \"{ca}\"“ ergänzen.", desc=desc,
                           prop="issuewild" if wildcard and issuewild else "issue", ca=LE_CAA)
    else:
        res["status"] = "ok"
        res["message"] = desc
    return res


# --------------------------------------------------------------------------- Certificates
def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_summary(cert: x509.Certificate) -> dict:
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    cn = next((a.value for a in cert.subject if a.oid == x509.NameOID.COMMON_NAME), "")
    issuer = next((a.value for a in cert.issuer if a.oid == x509.NameOID.COMMON_NAME), "")
    return {"subject": cn, "sans": list(sans), "issuer": issuer,
            "not_after": cert.not_valid_after_utc.isoformat(), "fingerprint": _fingerprint(cert)}


def fetch_served_cert(host: str, sni: str, port: int | None = None) -> x509.Certificate:
    port = port or TLS_PORT
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=TLS_TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError(_("Server lieferte kein Zertifikat"))
    return x509.load_der_x509_certificate(der)


def check_tls(domain: str, managed: x509.Certificate | None, targets: list[str], mode: str) -> dict:
    """mode: public (via ALL resolved addresses, v4 and v6) | local (127.0.0.1, checks nginx itself only).
    Every address counts: if the AAAA record points to a different server than the A record, IPv6
    visitors see a different certificate than IPv4 visitors – that should stand out."""
    res = {"status": "error", "message": "", "served": None, "via": None, "per_address": {}}
    if managed is None:
        res["status"] = "none"
        res["message"] = _("Kein Zertifikat zugeordnet (nur HTTP)")
        return res
    sni = probe_name(domain)
    hosts = ["127.0.0.1"] if mode == "local" else targets
    if not hosts:
        res["status"] = "unreachable"
        res["message"] = _("Keine öffentliche Adresse, nichts zu verbinden")
        return res
    managed_fp = _fingerprint(managed)
    for h in sorted(hosts, key=lambda a: ":" in a):   # IPv4 first
        try:
            served = fetch_served_cert(h, sni)
        except Exception as e:  # noqa: BLE001
            res["per_address"][h] = {"status": "unreachable", "error": f"{e.__class__.__name__}: {e}"[:160], "served": None}
            continue
        summary = cert_summary(served)
        res["per_address"][h] = {"status": "ok" if summary["fingerprint"] == managed_fp else "mismatch", "served": summary}
    ok = [h for h, r in res["per_address"].items() if r["status"] == "ok"]
    bad = [h for h, r in res["per_address"].items() if r["status"] == "mismatch"]
    down = [h for h, r in res["per_address"].items() if r["status"] == "unreachable"]
    if bad:
        h = bad[0]
        s = res["per_address"][h]["served"]
        res["status"], res["via"], res["served"] = "mismatch", h, s
        res["message"] = _("Über {bad} wird ein anderes Zertifikat ausgeliefert: {subject}, Aussteller {issuer}, gültig bis {until}. ",
                           bad=", ".join(bad), subject=s["subject"] or "–", issuer=s["issuer"] or "–",
                           until=f"{datetime.fromisoformat(s['not_after']):%d.%m.%Y}")
        res["message"] += (_("Über {ok} stimmt es – die Adressen zeigen auf verschiedene Server (A- und AAAA-Eintrag prüfen).", ok=", ".join(ok))
                           if ok else _("Zeigt die Adresse auf den richtigen Server? Wurde nginx nach der Erneuerung neu geladen?"))
    elif ok:
        res["via"], res["served"] = ok[0], res["per_address"][ok[0]]["served"]
        if down:
            res["status"] = "partial"
            res["message"] = _("Über {ok} stimmt das Zertifikat, {down} ist von hier nicht erreichbar – "
                               "entweder fehlt dem Container der Weg dorthin (meist IPv6) oder die Adresse ist wirklich tot.",
                               ok=", ".join(ok), down=", ".join(down))
        else:
            res["status"] = "ok"
            res["message"] = _("Ausgeliefert wird das verwaltete Zertifikat (über {ok})", ok=", ".join(ok))
    else:
        res["status"] = "unreachable"
        errors = "; ".join(f"{h}: {r['error']}" for h, r in res["per_address"].items())
        res["message"] = _("Port {port} nicht erreichbar: {errors}", port=TLS_PORT, errors=errors) + (
            _(". Von innen klappt das nur, wenn die Firewall NAT-Reflection kann – sonst in den Einstellungen "
              "auf „lokal gegen nginx“ umstellen.") if mode == "public" else "")
    return res


# --------------------------------------------------------------------------- DANE / TLSA
def _tlsa_data(cert: x509.Certificate, selector: int, matching: int) -> bytes:
    data = (cert.public_bytes(serialization.Encoding.DER) if selector == 0 else
            cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    if matching == 1:
        return hashlib.sha256(data).digest()
    if matching == 2:
        return hashlib.sha512(data).digest()
    return data


def tlsa_matches(record, chain: list[x509.Certificate]) -> bool:
    """usage 1/3: end-entity certificate; usage 0/2: a certificate of the chain (CA)."""
    candidates = chain[:1] if record.usage in (1, 3) else chain[1:] or chain
    return any(_tlsa_data(c, record.selector, record.mtype) == record.cert for c in candidates)


def check_dane(url: str, domain: str, chain: list[x509.Certificate], zone_secure: bool | None, session=None) -> dict:
    res = {"status": "error", "message": "", "records": []}
    name = f"_443._tcp.{probe_name(domain)}"
    try:
        rcode, rds = _records(url, name, "TLSA", session)
    except Exception as e:  # noqa: BLE001
        res["message"] = _("Abfrage fehlgeschlagen: {err}", err=str(e)[:250])
        res["failed"] = True
        return res
    if not rds:
        res["status"] = "none"
        res["message"] = _("Kein TLSA-Eintrag vorhanden")
        return res
    res["records"] = [f"{rd.usage} {rd.selector} {rd.mtype} {rd.cert.hex()[:16]}…" for rd in rds]
    if not chain:
        res["status"] = "mismatch"
        res["message"] = _("TLSA-Eintrag vorhanden, aber dem Host ist kein Zertifikat zugeordnet")
        return res
    if any(tlsa_matches(rd, chain) for rd in rds):
        res["status"] = "ok"
        res["message"] = _("{n} TLSA-Eintrag/-Einträge, einer passt zum verwalteten Zertifikat", n=len(rds))
        if zone_secure is False:
            res["message"] += _(" – ohne DNSSEC der Zone ist DANE aber wirkungslos")
    else:
        res["status"] = "mismatch"
        res["message"] = _("Kein TLSA-Eintrag passt zum verwalteten Zertifikat – DANE-prüfende Clients lehnen die "
                           "Verbindung ab. Nach jeder Erneuerung muss der TLSA-Eintrag nachgezogen werden "
                           "(bei Let's Encrypt am besten „3 1 1“ auf den Schlüssel, der bleibt gleich).")
    return res


# --------------------------------------------------------------------------- Full run
class HostChecker:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}
        self.last_run: str | None = None
        self.running = False
        self.lock = threading.Lock()

    def run(self, hosts: dict[str, dict], resolvers: dict[str, tuple[str, str]], cfg: dict,
            zone_status: dict[str, str] | None = None) -> None:
        """hosts: {Hostname: {"host_ids": [...], "chain": [x509…] | [], "needs_le": bool, "zone": str | None}}"""
        with self.lock:
            if self.running:
                return
            self.running = True
        try:
            if not resolvers:
                return
            order = list(resolvers)
            sessions = {rid: dnssec._session() for rid in order}
            urls = [resolvers[rid][1] for rid in order]
            sess = [sessions[rid] for rid in order]
            dane_on, tls_mode = bool(cfg.get("checks_dane")), cfg.get("checks_tls", "public")
            expected, exp_err = _first_ok(urls, sess, lambda u, s: expected_addresses(u, cfg.get("checks_expected") or [], s),
                                          default=(set(), [_("Kein Resolver erreichbar")]))
            zone_status = zone_status or {}

            def one(domain: str) -> dict:
                meta = hosts[domain]
                chain = meta.get("chain") or []
                out = {"domain": domain, "host_ids": meta["host_ids"], "zone": meta.get("zone")}
                out["address"] = _first_ok(urls, sess, lambda u, s: check_address(u, domain, expected, exp_err, s))
                if out["address"].get("exists") is False:   # not public: the remaining checks make no sense
                    skip = {"status": "none", "message": _("Name ist öffentlich nicht vorhanden")}
                    out.update(caa=dict(skip, records=[], at=None), dane=dict(skip, records=[]), tls=dict(skip, served=None, via=None))
                    return out
                out["caa"] = _first_ok(urls, sess, lambda u, s: check_caa(u, domain, meta.get("needs_le", False), s))
                zs = zone_status.get(meta.get("zone") or "")
                out["dane"] = (_first_ok(urls, sess, lambda u, s: check_dane(u, domain, chain, zs == "secure" if zs else None, s))
                               if dane_on else {"status": "off", "message": _("DANE-Prüfung ist ausgeschaltet"), "records": []})
                out["tls"] = (check_tls(domain, chain[0] if chain else None, out["address"].get("addresses", []), tls_mode)
                              if tls_mode != "off" else {"status": "off", "message": _("TLS-Prüfung ist ausgeschaltet")})
                return out

            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(one, list(hosts)))
            for s in sessions.values():
                if s is not None:
                    s.close()
            self.results = {r["domain"]: r for r in rows}
            self.last_run = datetime.now(timezone.utc).isoformat()
            items = []
            for r in rows:
                for kind in ("address", "caa", "dane", "tls"):
                    st = r[kind]["status"]
                    if st != "off":
                        items.append((kind, r["domain"], st, r[kind]["message"]))
            events.record_many(items)
            bad = [r["domain"] for r in rows if any(r[k]["status"] in events.PROBLEM for k in ("address", "caa", "dane", "tls"))]
            log.info("Host checks: %d hostnames, %d with problems", len(rows), len(bad))
        finally:
            self.running = False

    def prune(self, domains: set[str]) -> None:
        with self.lock:
            for d in list(self.results):
                if d not in domains:
                    del self.results[d]

    def problems(self, partial_is_problem: bool = False) -> list[dict]:
        bad = events.PROBLEM | (events.WARN if partial_is_problem else set())
        out = []
        for r in self.results.values():
            for kind in ("address", "caa", "dane", "tls"):
                if r[kind]["status"] in bad:
                    out.append({"kind": kind, "domain": r["domain"], "status": r[kind]["status"], "message": r[kind]["message"]})
        return out


def _first_ok(urls: list[str], sessions: list, fn, default=None):
    """Run fn at the first resolver that is reachable (result status ≠ error caused by unreachability)."""
    last = default
    for u, s in zip(urls, sessions):
        try:
            res = fn(u, s)
        except Exception as e:  # noqa: BLE001
            last = default if default is not None else {"status": "error", "message": _("Resolver nicht erreichbar: {err}", err=str(e)[:250])}
            continue
        if isinstance(res, dict) and res.get("failed"):
            last = res
            continue
        return res
    return last if last is not None else {"status": "error", "message": _("Kein Resolver erreichbar")}


checker = HostChecker()
_last_auto = 0.0


def due(interval_hours: float) -> bool:
    global _last_auto
    if time.time() - _last_auto >= interval_hours * 3600:
        _last_auto = time.time()
        return True
    return False
