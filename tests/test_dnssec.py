"""DNSSEC check against a local DoH test server (tests/doh_mock.py) - no internet needed."""
import os
import sys

import pytest
from pydantic import ValidationError

sys.path.insert(0, os.path.dirname(__file__))
import doh_mock  # noqa: E402

from app import dnssec  # noqa: E402
from app.schemas import DnssecSettingsIn  # noqa: E402


@pytest.fixture(scope="module")
def doh():
    srv, url = doh_mock.start()
    yield url
    srv.shutdown()


def zone_of(doh, name, path="/dns-query"):
    return dnssec.find_zone(name, doh + path, dnssec._session())


def check(doh, zone, path="/dns-query"):
    return dnssec.check_zone(zone, doh + path, dnssec._session())


# ------------------------------------------------------------------ find zone
def test_find_zone_walks_up_to_apex(doh):
    assert zone_of(doh, "secure.test")["zone"] == "secure.test"
    assert zone_of(doh, "www.secure.test")["zone"] == "secure.test"
    assert zone_of(doh, "a.b.c.unsigned.test")["zone"] == "unsigned.test"


def test_find_zone_ignores_cname_target(doh):
    """cname.secure.test -> home.dyn.test (DynDNS): secure.test is evaluated, not dyn.test."""
    f = zone_of(doh, "cname.secure.test")
    assert f["zone"] == "secure.test" and f["status"] == "ok"


def test_find_zone_missing_blocked_error(doh):
    assert zone_of(doh, "intern.example.invalid")["status"] == "missing"
    b = zone_of(doh, "blocked.test")
    assert b["status"] == "error" and "blockiert" in b["message"]
    g = zone_of(doh, "gone.test")
    assert g["status"] == "error" and "auch ohne DNSSEC-Prüfung" in g["message"]
    u = dnssec.find_zone("secure.test", "http://127.0.0.1:9/dns-query", None)
    assert u["status"] == "error" and u["message"].startswith("Resolver nicht erreichbar")


# ------------------------------------------------------------------ check zone
def test_secure(doh):
    r = check(doh, "secure.test")
    assert r["status"] == "secure"
    assert r["algorithm"] == "ECDSAP256SHA256" and r["sig_expires"]
    assert not r.get("expiring") and not r["message"]


def test_unsigned(doh):
    r = check(doh, "unsigned.test")
    assert r["status"] == "insecure"
    assert r["ds"] is False and r["dnskey"] is False
    assert "nicht mit DNSSEC signiert" in r["message"]


def test_signed_without_ds(doh):
    r = check(doh, "nods.test")
    assert r["status"] == "insecure"
    assert r["dnskey"] is True and r["ds"] is False
    assert "kein DS-Eintrag" in r["message"]


def test_bogus_with_reason(doh):
    r = check(doh, "bogus.test")
    assert r["status"] == "bogus"
    assert [e["code"] for e in r["ede"]] == [7]
    assert "Signatur abgelaufen" in r["message"]
    assert r["sig_expires"]   # the unvalidated answer (CD) still carries the signature data


def test_expiring_signature(doh):
    r = check(doh, "expiring.test")
    assert r["status"] == "secure" and r["expiring"] is True
    assert "läuft bald ab" in r["message"]


def test_unreachable_resolver():
    r = dnssec.check_zone("secure.test", "http://127.0.0.1:9/dns-query", None)
    assert r["status"] == "error" and r["message"].startswith("Resolver nicht erreichbar")


# ------------------------------------------------------------------ summary and full run
def _r(status, **kw):
    return {"status": status, "message": kw.pop("message", ""), **kw}


def test_summarize_rules():
    labels = {"a": "Cloudflare", "b": "Quad9", "c": "Google"}
    assert dnssec.summarize({"a": _r("secure"), "b": _r("secure")})["overall"] == "secure"
    assert dnssec.summarize({"a": _r("secure"), "b": _r("bogus")})["overall"] == "bogus"
    one_down = dnssec.summarize({"a": _r("secure"), "b": _r("error"), "c": _r("secure")}, labels)
    assert one_down["overall"] == "secure" and "Quad9 lieferte kein Ergebnis" in one_down["message"]
    mixed = dnssec.summarize({"a": _r("secure"), "b": _r("insecure"), "c": _r("secure")}, labels)
    assert mixed["overall"] == "mixed"
    assert "Cloudflare: gesichert" in mixed["message"] and "Quad9: nicht signiert" in mixed["message"]
    assert dnssec.summarize({})["overall"] == "error"


def test_checker_groups_domains_by_zone(doh):
    c = dnssec.Checker()
    doh_mock.queries.clear()
    resolvers = {"cloudflare": ("Cloudflare", doh + "/dns-query"), "quad9": ("Quad9", doh + "/dns-query2")}
    domains = {"secure.test": [1], "*.secure.test": [2], "cname.secure.test": [3], "cs1.mixed.test": [4],
               "bogus.test": [5], "www.unsigned.test": [6], "intern.example.invalid": [7], "blocked.test": [8]}
    c.run(domains, resolvers)
    rows = {k: (r["overall"], r["domains"]) for k, r in c.results.items()}
    assert rows == {
        "secure.test": ("secure", ["cname.secure.test", "secure.test", "*.secure.test"]),
        "mixed.test": ("mixed", ["cs1.mixed.test"]),
        "bogus.test": ("bogus", ["bogus.test"]),
        "unsigned.test": ("insecure", ["www.unsigned.test"]),
        "intern.example.invalid": ("missing", ["intern.example.invalid"]),
        "blocked.test": ("error", ["blocked.test"]),
    }
    assert c.results["secure.test"]["host_ids"] == [1, 2, 3]
    assert c.results["secure.test"]["zone"] == "secure.test"
    assert c.results["intern.example.invalid"]["zone"] is None
    assert [p["domain"] for p in c.problems()] == ["bogus.test", "blocked.test", "mixed.test"]
    assert c.checked == set(domains) and c.last_run and not c.running
    # checked per zone, not per hostname: secure.test only once per resolver
    soa_checks = [q for q in doh_mock.queries if q[1] == "secure.test" and q[2] == "SOA" and not q[3]]
    assert len(soa_checks) == 2


def test_problems_collapse_when_no_resolver_reachable():
    c = dnssec.Checker()
    c.run({"a.test": [1], "b.test": [2]}, {"x": ("X", "http://127.0.0.1:9/dns-query")})
    p = c.problems()
    assert len(p) == 1 and "Port 443" in p[0]["message"]


def test_settings_validation():
    assert DnssecSettingsIn(enabled=True, resolvers=["quad9"]).resolvers == ["quad9"]
    assert DnssecSettingsIn(enabled=True, resolvers=[], custom_url="https://dns.example.net/dns-query")
    with pytest.raises(ValidationError):
        DnssecSettingsIn(enabled=True, resolvers=[])            # nothing to check
    with pytest.raises(ValidationError):
        DnssecSettingsIn(enabled=True, resolvers=["opendns"])   # unknown resolver
    with pytest.raises(ValidationError):
        DnssecSettingsIn(resolvers=["google"], custom_url="ftp://dns.example.net")


def test_api_settings_and_run(db, doh, monkeypatch):
    import time

    from fastapi.testclient import TestClient

    from app.db import ProxyHost, User
    from app.main import app
    from app.security import hash_password
    monkeypatch.setitem(dnssec.RESOLVERS, "cloudflare", ("Cloudflare", doh + "/dns-query"))
    monkeypatch.setitem(dnssec.RESOLVERS, "quad9", ("Quad9", doh + "/dns-query2"))
    monkeypatch.setattr(dnssec, "checker", dnssec.Checker())
    db.add(User(username="anna", password_hash=hash_password("passwort123")))
    srv = [{"address": "127.0.0.1:9001", "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}]
    db.add(ProxyHost(domains=["cs1.secure.test", "bogus.test"], servers=srv, health={}))
    db.add(ProxyHost(domains=["www.secure.test"], servers=srv, health={}))
    db.add(ProxyHost(domains=["off.test"], servers=srv, health={}, enabled=False))
    db.commit()
    with TestClient(app) as client:
        client.headers["X-Proxavium"] = "1"
        assert client.post("/api/auth/login", json={"username": "anna", "password": "passwort123"}).status_code == 200
        assert client.put("/api/checks/settings", json={"enabled": True, "resolvers": []}).status_code == 422
        st = client.put("/api/checks/settings", json={"enabled": True, "resolvers": ["cloudflare", "quad9"]}).json()
        assert st["active"] == {"cloudflare": "Cloudflare", "quad9": "Quad9"}
        assert sorted(d for r in st["zones"] for d in r["domains"]) == ["bogus.test", "cs1.secure.test", "www.secure.test"]
        assert client.post("/api/checks/run").status_code == 200
        for _ in range(50):
            st = client.get("/api/checks").json()
            if not st["running"] and st["last_run"]:
                break
            time.sleep(0.1)
        assert [(r["zone"], r["overall"], r["domains"]) for r in st["zones"]] == [
            ("bogus.test", "bogus", ["bogus.test"]), ("secure.test", "secure", ["cs1.secure.test", "www.secure.test"])]
        assert st["zones"][1]["host_ids"] == [1, 2]
        problems = client.get("/api/status").json()["check_problems"]
        assert [p["domain"] for p in problems if p["kind"] == "dnssec"] == ["bogus.test"]
        assert {r["domain"] for r in st["hosts"]} == {"bogus.test", "cs1.secure.test", "www.secure.test"}


def test_session_offers_http2():
    """Quad9 rejects DoH over HTTP/1.1 with status 505 - the connection must offer HTTP/2."""
    s = dnssec._session()
    assert s is not None
    pool = s._transport._pool
    assert pool._http2 is True and pool._http1 is True
    s.close()


def test_exclude_suffixes():
    assert dnssec.excluded("nas.lan", ["lan"]) and dnssec.excluded("lan", ["lan"]) and dnssec.excluded("*.home.arpa", ["home.arpa"])
    assert not dnssec.excluded("nas.lan.example.org", ["lan"]) and not dnssec.excluded("wlan.example.org", ["lan"])
    assert dnssec.excluded("NAS.Fritz.Box", ["fritz.box"])
    v = DnssecSettingsIn(resolvers=["google"], exclude=[" .LAN ", "*.fritz.box", "lan", ""]).exclude
    assert v == ["lan", "fritz.box"]
    with pytest.raises(ValidationError):
        DnssecSettingsIn(resolvers=["google"], exclude=["bad suffix"])


def test_problems_not_collapsed_for_internal_only():
    """Internal domains only: per_resolver is empty - that must not count as "no resolver reachable"."""
    c = dnssec.Checker()
    c.results = {"nas.intern": {"zone": None, "domains": ["nas.intern"], "host_ids": [1], "per_resolver": {},
                                "overall": "missing", "message": "", "expiring": False}}
    assert c.problems() == []


def test_prune_removes_stale_domains():
    c = dnssec.Checker()
    c.results = {"z.test": {"zone": "z.test", "domains": ["a.z.test", "b.z.test"], "host_ids": [1, 2], "per_resolver": {},
                            "overall": "secure", "message": "", "expiring": False},
                 "gone.test": {"zone": "gone.test", "domains": ["gone.test"], "host_ids": [3], "per_resolver": {},
                               "overall": "bogus", "message": "kaputt", "expiring": False}}
    c.checked = {"a.z.test", "b.z.test", "gone.test"}
    c.prune({"a.z.test"})
    assert list(c.results) == ["z.test"] and c.results["z.test"]["domains"] == ["a.z.test"]
    assert c.checked == {"a.z.test"} and c.problems() == []


def test_locate_consults_all_resolvers(doh):
    """One resolver answers NXDOMAIN (cache/filter), the others know the zone: the zone wins."""
    c = dnssec.Checker()
    resolvers = {"dead": ("Tot", "http://127.0.0.1:9/dns-query"), "ok": ("Ok", doh + "/dns-query")}
    c.run({"www.secure.test": [1], "intern.example.invalid": [2]}, resolvers)
    assert c.results["secure.test"]["overall"] == "secure"      # "ok" found the zone, "dead" unreachable
    assert c.results["intern.example.invalid"]["overall"] == "missing"   # agreement where reachable


def test_api_stale_results_and_exclusions(db, doh, monkeypatch):
    from fastapi.testclient import TestClient

    from app.db import ProxyHost, User
    from app.main import app
    from app.security import hash_password
    monkeypatch.setitem(dnssec.RESOLVERS, "cloudflare", ("Cloudflare", doh + "/dns-query"))
    monkeypatch.setattr(dnssec, "checker", dnssec.Checker())
    db.add(User(username="anna", password_hash=hash_password("passwort123")))
    srv = [{"address": "127.0.0.1:9001", "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}]
    bad = ProxyHost(domains=["bogus.test"], servers=srv, health={})
    db.add(bad)
    db.add(ProxyHost(domains=["nas.lan", "www.secure.test"], servers=srv, health={}))
    db.commit()
    with TestClient(app) as client:
        client.headers["X-Proxavium"] = "1"
        client.post("/api/auth/login", json={"username": "anna", "password": "passwort123"})
        client.put("/api/checks/settings", json={"enabled": True, "resolvers": ["cloudflare"], "exclude": ["lan"]})
        st = client.get("/api/checks").json()
        internal = [r for r in st["zones"] if r["overall"] == "excluded"]
        assert [r["domains"] for r in internal] == [["nas.lan"]]
        assert not any(q[1].endswith("nas.lan") for q in doh_mock.queries)   # never queried externally
        # check synchronously, then disable the host -> warning disappears immediately, not only on the next run
        domains = {"bogus.test": [bad.id], "www.secure.test": [2]}
        dnssec.checker.run(domains, {"cloudflare": dnssec.RESOLVERS["cloudflare"]})
        assert [p["domain"] for p in client.get("/api/status").json()["check_problems"]] == ["bogus.test"]
        assert client.post(f"/api/hosts/{bad.id}/toggle").status_code == 200   # disable
        assert client.get("/api/status").json()["check_problems"] == []
        assert [r["zone"] for r in client.get("/api/checks").json()["zones"] if r["zone"]] == ["secure.test"]
        # check disabled -> no warnings in the overview
        assert client.post(f"/api/hosts/{bad.id}/toggle").status_code == 200   # enable again
        dnssec.checker.run(domains, {"cloudflare": dnssec.RESOLVERS["cloudflare"]})
        assert client.get("/api/status").json()["check_problems"]
        client.put("/api/checks/settings", json={"enabled": False, "resolvers": ["cloudflare"]})
        assert client.get("/api/status").json()["check_problems"] == []
