"""DoH test server (RFC 8484, POST application/dns-message) that behaves like a validating
resolver (Cloudflare/Quad9/Google) - behaviour verified against dns.google:
valid -> AD flag + RRSIG; broken -> SERVFAIL + EDE, with the CD flag a normal answer."""
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rrset

SIG = "AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjFFVQUTf6v58fLjwBd0YI0EzrAcQqBGCzh/RStIoO8g0NfnfL2MTJRkxoXbfDaUeVPQuYEhg37NZWAJQ9VnMVDxP/VHL496M/QZxkjf5/Efucp2gaDX6RS6CXpoY68LsvPVjR0ZSwzz1apAzvN9dlzEheX7ICJBBtuA6G3LQpzW5hOA2hzCTMjJPJ8LbqF6dsV6DoBQzgul0sGIcGOYl7OyQdXfZ57relSQageu+ipAdTTJ25AsRTAoub8ONGcLmqrAmRLKBP1dfwhYB4N7knNnulqQxA+Uk1ihz0="


def _t(dt):
    return dt.strftime("%Y%m%d%H%M%S")


def rrsig(zone, name, days_left, days_valid=14, covers="A"):
    now = datetime.now(timezone.utc)
    exp, inc = now + timedelta(days=days_left), now + timedelta(days=days_left) - timedelta(days=days_valid)
    return dns.rrset.from_text(name + ".", 300, "IN", "RRSIG",
                               f"{covers} 13 2 300 {_t(exp)} {_t(inc)} 12345 {zone}. {SIG}")


ZONES = {  # zone: (kind, address)
    "secure.test": ("secure", "192.0.2.10"), "unsigned.test": ("unsigned", "192.0.2.20"),
    "nods.test": ("nods", "192.0.2.30"), "bogus.test": ("bogus", "192.0.2.40"),
    "expiring.test": ("expiring", "192.0.2.50"), "gone.test": ("gone", None),
    "blocked.test": ("blocked", None), "mixed.test": ("secure", "192.0.2.60"),
    "dyn.test": ("unsigned", "203.0.113.9"),       # "DynDNS provider", target of CNAMEs
}
CNAME_TARGET = "home.dyn.test"                     # every name cname.<zone> points here via CNAME
V6 = {"secure.test": "2001:db8::10"}               # zones with AAAA
CAA = {"secure.test": ['0 issue "letsencrypt.org"', '0 issuewild ";"'],   # wildcards: nobody
       "unsigned.test": ['0 issue "digicert.com"'], "nods.test": ['0 issue "letsencrypt.org"'],
       "mixed.test": ['0 iodef "mailto:caa@mixed.test"'],            # iodef only: no restriction
       "expiring.test": ['0 issuewild ";"'],                           # issuewild only: ordinary names unrestricted
       "bogus.test": ['128 futuretag "x"', '0 issue "letsencrypt.org"']}  # unknown + critical: nobody
TLSA: dict[str, list[str]] = {}                    # "_443._tcp.<name>" -> ["3 1 1 <hex>", ...], filled by tests
# Special subnames: wrong.<zone> points elsewhere, noaddr.<zone> has no address,
# tls.<zone> points to 127.0.0.1 (for the TLS test server)
SPECIAL_A = {"wrong": "198.51.100.7", "tls": "127.0.0.1"}
queries = []


def answer(wire: bytes, path: str) -> bytes:
    q = dns.message.from_wire(wire)
    qname = q.question[0].name.to_text(omit_final_dot=True)
    qtype = dns.rdatatype.to_text(q.question[0].rdtype)
    cd = bool(q.flags & dns.flags.CD)
    queries.append((path, qname, qtype, cd))
    zone = next((z for z in ZONES if qname == z or qname.endswith("." + z)), None)
    r = dns.message.make_response(q)
    r.flags |= dns.flags.RA
    if zone is None:
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r.to_wire()
    kind, addr = ZONES[zone]
    if zone == "mixed.test" and path.endswith("2"):
        kind = "unsigned"                              # the second "resolver" sees it differently
    soa = dns.rrset.from_text(zone + ".", 300, "IN", "SOA", f"ns1.{zone}. hostmaster.{zone}. 1 7200 900 1209600 300")
    if kind == "gone":
        r.set_rcode(dns.rcode.SERVFAIL)
        r.use_edns(0, dns.flags.DO, 1232, options=[dns.edns.EDEOption(22, "no reachable authority")])
        return r.to_wire()
    if kind == "blocked":
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.use_edns(0, dns.flags.DO, 1232, options=[dns.edns.EDEOption(17, "blocked by threat intelligence")])
        return r.to_wire()
    if kind == "bogus" and not cd:
        r.set_rcode(dns.rcode.SERVFAIL)
        r.use_edns(0, dns.flags.DO, 1232, options=[dns.edns.EDEOption(7, "signature expired for bogus.test/SOA")])
        return r.to_wire()
    signed = kind in ("secure", "expiring", "bogus", "nods")
    if qname.startswith("cname."):
        # Like a real resolver: CNAME in the answer section, then SOA of the target zone in the authority section
        r.answer.append(dns.rrset.from_text(qname + ".", 300, "IN", "CNAME", CNAME_TARGET + "."))
        if signed:
            r.answer.append(rrsig(zone, qname, 10, covers="CNAME"))
        tz = CNAME_TARGET.split(".", 1)[1]
        if qtype == "A":
            r.answer.append(dns.rrset.from_text(CNAME_TARGET + ".", 300, "IN", "A", ZONES[tz][1]))
        else:
            r.authority.append(dns.rrset.from_text(tz + ".", 300, "IN", "SOA",
                                                   f"ns1.{tz}. hostmaster.{tz}. 1 7200 900 1209600 300"))
        return r.to_wire()   # target is unsigned: no AD
    if qtype == "SOA" and qname == zone:
        r.answer.append(soa)
        if signed:
            r.answer.append(rrsig(zone, zone, 1 if kind == "expiring" else (-1 if kind == "bogus" else 10), covers="SOA"))
    elif qtype in ("A", "AAAA") and qname.split(".")[0] == "noaddr":
        r.authority.append(soa)
    elif qtype == "A" and qname.split(".")[0] in SPECIAL_A:
        r.answer.append(dns.rrset.from_text(qname + ".", 300, "IN", "A", SPECIAL_A[qname.split(".")[0]]))
    elif qtype == "AAAA" and qname.split(".")[0] in SPECIAL_A:
        r.authority.append(soa)
    elif qtype == "A" and addr:
        r.answer.append(dns.rrset.from_text(qname + ".", 300, "IN", "A", addr))
        if signed:
            r.answer.append(rrsig(zone, qname, 1 if kind == "expiring" else (-1 if kind == "bogus" else 10)))
    elif qtype == "AAAA" and zone in V6:
        r.answer.append(dns.rrset.from_text(qname + ".", 300, "IN", "AAAA", V6[zone]))
    elif qtype == "CAA" and qname == zone and CAA.get(zone):
        r.answer.append(dns.rrset.from_text(zone + ".", 300, "IN", "CAA", *CAA[zone]))
    elif qtype == "TLSA" and qname in TLSA:
        r.answer.append(dns.rrset.from_text(qname + ".", 300, "IN", "TLSA", *TLSA[qname]))
    elif qtype == "DS" and qname == zone and kind in ("secure", "expiring", "bogus"):
        r.answer.append(dns.rrset.from_text(zone + ".", 300, "IN", "DS", "12345 13 2 " + "AB" * 32))
    elif qtype == "DNSKEY" and qname == zone and signed:
        r.answer.append(dns.rrset.from_text(zone + ".", 300, "IN", "DNSKEY", f"257 3 13 {SIG[:88]}"))
    else:
        r.authority.append(soa)
    if kind in ("secure", "expiring") and not cd:
        r.flags |= dns.flags.AD
    return r.to_wire()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers.get("Content-Type") == "application/dns-message"
        out = answer(body, self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def start(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


if __name__ == "__main__":
    import sys
    import time
    srv, url = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8053)
    print(url, flush=True)
    while True:
        time.sleep(3600)
