"""DNSSEC check of the proxy hosts' domains via public validating resolvers.

Queries go over DNS-over-HTTPS (RFC 8484, port 443). On many networks (e.g. OPNsense with DNS
redirection) port 53 would never reach Cloudflare & Co. but the local resolver – DoH reliably
reaches the chosen resolver.

Not the individual hostname is checked but the responsible zone (e.g. example.org for
cs1.example.org). Many hostnames point to DynDNS addresses via CNAME – their zone is not ours and
is therefore not assessed.

Result per zone and resolver:
- secure    answer with AD flag: signature chain valid up to the root
- insecure  no validation because the zone (or the chain) is not signed
- bogus     resolver answers SERVFAIL, but normally with the CD flag (no validation) → DNSSEC broken
- missing   domain does not exist in public DNS (normal for internal-only domains)
- error     resolution fails even without validation, or the resolver is unreachable"""
from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import httpx

from .config import env
from .i18n import _

log = logging.getLogger("proxavium.dnssec")

# URLs can be overridden via PROXAVIUM_DOH_CLOUDFLARE / _QUAD9 / _GOOGLE
RESOLVERS = {rid: (label, env(f"PROXAVIUM_DOH_{rid.upper()}", url)) for rid, label, url in [
    ("cloudflare", "Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("quad9", "Quad9", "https://dns.quad9.net/dns-query"),
    ("google", "Google", "https://dns.google/dns-query"),
]}
DEFAULT_RESOLVERS = ["cloudflare", "quad9", "google"]
TIMEOUT = 6.0

EDE_DE = {   # keys for _(); German in the source by design
    0: "Sonstiger Fehler", 1: "Nicht unterstützter DNSKEY-Algorithmus", 2: "Nicht unterstützter DS-Hash-Typ",
    3: "Veraltete Antwort aus dem Cache", 5: "DNSSEC unbestimmt", 6: "DNSSEC ungültig",
    7: "Signatur abgelaufen", 8: "Signatur noch nicht gültig", 9: "Kein DNSKEY passt zum DS-Eintrag",
    10: "Signaturen (RRSIG) fehlen", 11: "DNSKEY ohne Zone-Key-Bit", 12: "NSEC-Nachweis fehlt",
    13: "Antwort aus dem Fehler-Cache", 15: "Vom Resolver blockiert", 16: "Zensiert", 17: "Vom Resolver gefiltert",
    18: "Abfrage verboten", 20: "Nicht autoritativ", 22: "Kein Nameserver der Zone erreichbar",
    23: "Netzwerkfehler", 24: "Ungültige Daten", 25: "Signatur abgelaufen, bevor sie gültig war",
}
SEVERITY = {"excluded": -1, "secure": 0, "missing": 1, "insecure": 1, "mixed": 2, "error": 3, "bogus": 4}
DEFAULT_EXCLUDE = ["local", "lan", "internal", "home.arpa", "localhost"]   # RFC 6762, 8375, reserved by ICANN


def normalize_suffix(v: str) -> str:
    return v.strip().lower().lstrip("*").strip(".")


def excluded(domain: str, suffixes: list[str]) -> bool:
    """Internal name? Suffix comparison: "lan" matches lan, nas.lan and a.b.lan."""
    d = domain[2:] if domain.startswith("*.") else domain
    d = d.lower().rstrip(".")
    return any(d == sfx or d.endswith("." + sfx) for sfx in suffixes if sfx)


# --------------------------------------------------------------------------- Sessions
def _session():
    """Reuse one HTTP connection per resolver and run (saves TLS handshakes).
    dnspython ≥ 2.9 expects an httpx2.Client for that, older versions an httpx.Client."""
    import dns.query as q
    try:
        if getattr(q, "_have_httpx2", False):
            import httpx2
            # http2=True is mandatory: Quad9 rejects DoH over HTTP/1.1 with status 505 (RFC 8484, section 5.2)
            return httpx2.Client(http1=True, http2=True, timeout=TIMEOUT, headers={"User-Agent": "proxavium/1.0"})
        if getattr(q, "_have_httpx", False):
            return httpx.Client(http1=True, http2=True, timeout=TIMEOUT, headers={"User-Agent": "proxavium/1.0"})
    except Exception:  # noqa: BLE001
        pass
    return None  # dnspython then opens the connection itself


# --------------------------------------------------------------------------- Queries
def query(url: str, name: str, rdtype: str, cd: bool = False, session: httpx.Client | None = None):
    """One DoH query with the DO bit (DNSSEC data) and the AD bit (validation status requested)."""
    q = dns.message.make_query(name, rdtype, want_dnssec=True, payload=1232)
    q.flags |= dns.flags.AD
    if cd:
        q.flags |= dns.flags.CD
    return dns.query.https(q, url, timeout=TIMEOUT, session=session)


def _ede(msg) -> list[dict]:
    out = []
    for opt in getattr(msg, "options", None) or []:
        if isinstance(opt, dns.edns.EDEOption):
            code = int(opt.code)
            out.append({"code": code, "text": _(EDE_DE[code]) if code in EDE_DE else f"Code {code}", "extra": opt.text or ""})
    return out


def _rrsigs(msg) -> list:
    return [rd for rrset in msg.answer if rrset.rdtype == dns.rdatatype.RRSIG for rd in rrset]


def _owned(msg, name: str, rdtype) -> bool:
    """Does the answer section contain a record of this type owned directly by the name (not via CNAME)?"""
    return any(rrset.rdtype == rdtype and rrset.name.to_text(omit_final_dot=True) == name for rrset in msg.answer)


def _blocked(ede: list[dict]) -> bool:
    return any(e["code"] in (15, 16, 17) for e in ede)


def find_zone(name: str, url: str, session=None) -> dict:
    """Responsible zone of a hostname: walking upwards, the first level with its own SOA record.

    CNAME chains are deliberately not followed: cs1.example.org → something.dyndns.org belongs to
    example.org in DNSSEC terms, not to dyndns.org. Hence only a SOA owned by the queried name itself
    counts. The TLD itself is never treated as the zone."""
    out = {"zone": None, "status": "ok", "message": "", "ede": [], "unreachable": False}
    labels = name.rstrip(".").split(".")
    try:
        for i in range(max(len(labels) - 1, 1)):
            cand = ".".join(labels[i:])
            r = query(url, cand, "SOA", cd=True, session=session)
            rcode = r.rcode()
            if i == 0:
                out["ede"] = _ede(r)
                if _blocked(out["ede"]):
                    out.update(status="error", message=_("Der Resolver blockiert diese Domain (z. B. als schädlich eingestuft)"))
                    return out
                if rcode == dns.rcode.NXDOMAIN:
                    out.update(status="missing", message=_("Die Domain existiert im öffentlichen DNS nicht – normal bei "
                                                           "rein internen Namen, sonst DNS-Eintrag prüfen"))
                    return out
                if rcode == dns.rcode.SERVFAIL:
                    reasons = ", ".join(e["text"] for e in out["ede"])
                    out.update(status="error", message=_("Auflösung schlägt fehl (auch ohne DNSSEC-Prüfung)")
                                                       + (f": {reasons}" if reasons else ""))
                    return out
                if rcode != dns.rcode.NOERROR:
                    out.update(status="error", message=_("Resolver antwortet mit {rcode}", rcode=dns.rcode.to_text(rcode)))
                    return out
            if rcode == dns.rcode.NOERROR and _owned(r, cand, dns.rdatatype.SOA):
                out["zone"] = cand
                return out
        out.update(status="error", message=_("Zuständige Zone nicht ermittelbar"))
    except Exception as e:  # noqa: BLE001
        out.update(status="error", unreachable=True,
                   message=_("Resolver nicht erreichbar: {err}", err=f"{e.__class__.__name__}: {e}"[:250]))
    return out


def check_zone(zone: str, url: str, session=None) -> dict:
    """DNSSEC status of a zone at one resolver, checked on the zone's own SOA record."""
    res: dict = {"status": "error", "message": "", "ede": [], "algorithm": "",
                 "sig_expires": None, "sig_inception": None, "ds": None, "dnskey": None}
    try:
        r = query(url, zone, "SOA", session=session)
        rcode = r.rcode()
        res["ede"] = _ede(r)
        answer_msg = r
        if rcode == dns.rcode.SERVFAIL:
            r_cd = query(url, zone, "SOA", cd=True, session=session)   # without validation
            if r_cd.rcode() == dns.rcode.NOERROR:
                res["status"] = "bogus"
                reasons = ", ".join(e["text"] + (f" ({e['extra']})" if e["extra"] else "") for e in res["ede"])
                res["message"] = _("DNSSEC-Prüfung schlägt fehl") + (f": {reasons}" if reasons else "") + \
                    _(". Validierende Resolver liefern für diese Zone keine Antwort – sie ist für viele Nutzer nicht erreichbar.")
                answer_msg = r_cd
            else:
                res["message"] = _("Auflösung schlägt fehl (auch ohne DNSSEC-Prüfung)") + (
                    ": " + ", ".join(e["text"] for e in res["ede"]) if res["ede"] else "")
                return res
        elif rcode == dns.rcode.NOERROR:
            if _blocked(res["ede"]):
                res["message"] = _("Der Resolver blockiert diese Zone (z. B. als schädlich eingestuft)")
                return res
            res["status"] = "secure" if r.flags & dns.flags.AD else "insecure"
        else:
            res["message"] = _("Resolver antwortet mit {rcode}", rcode=dns.rcode.to_text(rcode))
            return res

        sigs = _rrsigs(answer_msg)
        if sigs:
            first = min(sigs, key=lambda s: s.expiration)
            res["sig_expires"] = datetime.fromtimestamp(first.expiration, timezone.utc).isoformat()
            res["sig_inception"] = datetime.fromtimestamp(first.inception, timezone.utc).isoformat()
            res["algorithm"] = dns.dnssec.Algorithm.to_text(first.algorithm)

        if res["status"] == "insecure":
            # Why not secure? Common mistake: the zone is signed, but the DS is missing at the registrar.
            ds = query(url, zone, "DS", session=session)
            key = query(url, zone, "DNSKEY", cd=True, session=session)
            res["ds"], res["dnskey"] = _owned(ds, zone, dns.rdatatype.DS), _owned(key, zone, dns.rdatatype.DNSKEY)
            if res["dnskey"] and not res["ds"]:
                res["message"] = _("Die Zone {zone} ist signiert, aber beim Registrar ist kein DS-Eintrag hinterlegt – "
                                   "DNSSEC ist dadurch wirkungslos. DS beim Registrar eintragen.", zone=zone)
            elif res["ds"]:
                res["message"] = _("DS-Eintrag vorhanden, der Resolver bestätigt die Kette aber nicht")
            else:
                res["message"] = _("Die Zone {zone} ist nicht mit DNSSEC signiert", zone=zone)
        elif res["status"] == "secure" and res["sig_expires"]:
            exp = datetime.fromisoformat(res["sig_expires"])
            inc = datetime.fromisoformat(res["sig_inception"])
            left, total = (exp - datetime.now(timezone.utc)).total_seconds(), (exp - inc).total_seconds()
            # Signatures are normally renewed long before expiry. Less than 20 % remaining lifetime
            # suggests that re-signing at the DNS provider is stuck.
            if total > 0 and left < 0.2 * total:
                res["message"] = _("Signatur läuft bald ab ({when} UTC) – wird sie nicht erneuert?", when=f"{exp:%d.%m.%Y %H:%M}")
                res["expiring"] = True
    except Exception as e:  # noqa: BLE001
        res["status"] = "error"
        res["unreachable"] = True
        res["message"] = _("Resolver nicht erreichbar: {err}", err=f"{e.__class__.__name__}: {e}"[:250])
    return res


# --------------------------------------------------------------------------- Full run
def _base(domain: str) -> str:
    return domain[2:] if domain.startswith("*.") else domain


STATUS_DE = {"secure": "gesichert", "insecure": "nicht signiert", "missing": "nicht öffentlich",
             "bogus": "ungültig", "error": "Fehler"}


def summarize(per: dict[str, dict], labels: dict[str, str] | None = None) -> dict:
    labels = labels or {}
    states = {r["status"] for r in per.values()}
    if not per:
        overall = "error"
    elif len(states) == 1:
        overall = states.pop()
    elif "bogus" in states:
        overall = "bogus"
    elif "error" in states and len(states - {"error"}) == 1 and "bogus" not in states:
        overall = (states - {"error"}).pop()  # one resolver unreachable, the others agree
    else:
        overall = "mixed"
    first = next((r for r in per.values() if r["status"] == overall), next(iter(per.values()), {}))
    message = first.get("message", "")
    if overall == "mixed":
        detail = ", ".join(f"{labels.get(rid, rid)}: {_(STATUS_DE.get(r['status'], r['status']))}"
                           for rid, r in per.items())
        message = _("Die Resolver kommen zu unterschiedlichen Ergebnissen ({detail}). Das ist oft nur vorübergehend, "
                    "etwa kurz nach einem Schlüsselwechsel oder einer Änderung am DS-Eintrag; hält es an, Zone prüfen.",
                    detail=detail)
    elif len(states) > 1 and "error" in states and overall != "bogus":
        down = ", ".join(labels.get(rid, rid) for rid, r in per.items() if r["status"] == "error")
        message = (message + " " if message else "") + _("({down} lieferte kein Ergebnis.)", down=down)
    return {"overall": overall, "message": message,
            "algorithm": first.get("algorithm", ""), "sig_expires": first.get("sig_expires"),
            "expiring": any(r.get("expiring") for r in per.values())}


class Checker:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}   # zone or domain → row
        self.checked: set[str] = set()       # domains considered in the last run
        self.last_run: str | None = None
        self.running = False
        self.lock = threading.Lock()

    def run(self, domains: dict[str, list[int]], resolvers: dict[str, tuple[str, str]]) -> None:
        """domains: {hostname: [host ids]}. Result: one row per zone (key = zone) or per domain that
        cannot be assigned to a zone (not public / error)."""
        with self.lock:
            if self.running:
                return
            self.running = True
        try:
            sessions = {rid: _session() for rid in resolvers}
            labels = {rid: lbl for rid, (lbl, _url) in resolvers.items()}
            order = list(resolvers)

            def locate(domain: str) -> dict:
                # Determine the zone at all resolvers. A single one might serve a stale cache or filter,
                # so a found zone wins over "not present" or an error.
                found = [find_zone(_base(domain), resolvers[rid][1], sessions[rid]) for rid in order]
                zones = [f["zone"] for f in found if f["zone"]]
                if zones:
                    best = max(set(zones), key=zones.count)
                    return next(f for f in found if f["zone"] == best)
                if not found:
                    return {"status": "error", "message": _("Kein Resolver ausgewählt"), "zone": None}
                for status in ("missing", "error"):   # agreement? otherwise the most informative message
                    hits = [f for f in found if f["status"] == status and not f.get("unreachable")]
                    if hits:
                        return hits[0]
                return found[0]   # all resolvers unreachable

            with ThreadPoolExecutor(max_workers=8) as pool:
                located = dict(zip(domains, pool.map(locate, list(domains))))
                zones = sorted({f["zone"] for f in located.values() if f["zone"]})
                jobs = [(z, rid) for z in zones for rid in order]
                checked = dict(zip(jobs, pool.map(lambda j: check_zone(j[0], resolvers[j[1]][1], sessions[j[1]]), jobs)))
            for sess in sessions.values():
                if sess is not None:
                    sess.close()

            results: dict[str, dict] = {}
            for domain, found in located.items():
                if found["zone"]:
                    row = results.setdefault(found["zone"], {"zone": found["zone"], "domains": [], "host_ids": [],
                                                             "per_resolver": {rid: checked[(found["zone"], rid)]
                                                                              for rid in order}})
                else:   # not public or error: own row per domain
                    row = results.setdefault(domain, {"zone": None, "domains": [], "host_ids": [], "per_resolver": {},
                                                      "overall": found["status"], "message": found["message"],
                                                      "unreachable": found.get("unreachable", False),
                                                      "algorithm": "", "sig_expires": None, "expiring": False})
                row["domains"].append(domain)
                row["host_ids"] = sorted(set(row["host_ids"]) | set(domains[domain]))
            for row in results.values():
                if row["zone"]:
                    row.update(summarize(row["per_resolver"], labels))
                row["domains"].sort(key=lambda d: (d.lstrip("*."), d.startswith("*")))
            self.results = results
            self.checked = set(domains)
            self.last_run = datetime.now(timezone.utc).isoformat()
            bad = [d for d in results.values() if d["overall"] in ("bogus", "mixed") or d["expiring"]]
            log.info("DNSSEC check: %d domains in %d zones, %d with problems", len(domains), len(zones), len(bad))
        finally:
            self.running = False

    def run_async(self, domains, resolvers) -> bool:
        if self.running:
            return False
        threading.Thread(target=self.run, args=(domains, resolvers), daemon=True, name="dnssec").start()
        return True

    def prune(self, domains: set[str]) -> None:
        """Remove deleted, disabled or excluded hostnames from the results."""
        with self.lock:
            for key, row in list(self.results.items()):
                row["domains"] = [d for d in row["domains"] if d in domains]
                if not row["domains"]:
                    del self.results[key]
            self.checked &= domains

    def problems(self) -> list[dict]:
        res = list(self.results.values())
        # Per-resolver results plus hostnames without a zone where already the zone lookup failed.
        # Internal-only names ("not public") do not count – otherwise all() over an empty list would be true.
        per = [bool(r.get("unreachable")) for d in res for r in d["per_resolver"].values()]
        per += [bool(d.get("unreachable")) for d in res if not d["per_resolver"] and d["overall"] == "error"]
        if per and all(per):
            # Not a single resolver answers: one message instead of one per domain
            return [{"domain": _("Alle Domains"), "overall": "error", "expiring": False,
                     "message": _("Keiner der DNS-Resolver ist erreichbar. Der Proxavium-Container braucht ausgehend "
                                  "HTTPS (Port 443) zu den Resolvern.")}]
        return [{"domain": d["zone"] or d["domains"][0], "overall": d["overall"], "message": d["message"],
                 "expiring": d["expiring"]}
                for d in sorted(self.results.values(), key=lambda x: -SEVERITY.get(x["overall"], 0))
                if d["overall"] in ("bogus", "mixed", "error") or d["expiring"]]


checker = Checker()
_last_auto = 0.0


def due(interval_hours: float) -> bool:
    global _last_auto
    if time.time() - _last_auto >= interval_hours * 3600:
        _last_auto = time.time()
        return True
    return False
