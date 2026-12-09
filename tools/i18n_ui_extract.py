"""Collect translatable UI texts: text nodes and selected attributes from index.html,
string literals in Alpine expressions, and t('…') calls and marked literals in app.js."""
import html as htmllib
import json
import re
import sys
from html.parser import HTMLParser

SKIP_TAGS = {"script", "style", "code", "pre"}
ATTRS = ("placeholder", "title", "aria-label", "alt")
X_ATTR = re.compile(r'^(x-|:|@)')
WORD = re.compile(r'[A-Za-zÄÖÜäöüß]{2,}')


# lower-case German words in literals that the code heuristic would otherwise treat as identifiers
GERMAN_LOWER = {"abgelaufen", "aktiv", "ausgefallen", "erlauben", "fehlt", "gespeichert", "gestoppt", "sperren",
                "vorhanden", "zertifikat", "noch nie benutzt", "nicht vorhanden", "nicht erreichbar", "gerade eben",
                "nur lesen"}



class P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.texts = []
        self.attrs = []
        self.lits = []

    def handle_starttag(self, tag, attrs):
        self.stack.append(tag)
        for k, v in attrs:
            if v is None:
                continue
            if k in ATTRS and WORD.search(v):
                self.attrs.append(v.strip())
            elif X_ATTR.match(k):
                for q in re.findall(r"'((?:[^'\\]|\\.)*)'", v):
                    if WORD.search(q) and (q.strip() in GERMAN_LOWER or not re.fullmatch(r"[a-z0-9_./#\-\s:%]+", q)):
                        self.lits.append(q)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_data(self, data):
        if any(t in SKIP_TAGS for t in self.stack):
            return
        t = " ".join(data.split())
        if t and WORD.search(t):
            self.texts.append(t)


# texts that stay the same in every language (names, codes, examples, protocol terms)
IGNORE = {
    "WebSockets", "Timeout", "HTTP/2", "HTTP/3", "HSTS",
    "FAIL",
    "cfgExport", "cfgImport", "cfgRestore",
    "GitHub", "Open Source (MIT)", "Website", "github.com/proxavium-project/proxavium",
    "Proxavium ",
    "Proxavium", "Prox", "avium", "DE", "EN", "nginx", "CrowdSec", "DNSSEC", "CAA", "DANE", "DANE/TLSA", "TLS", "TLSA",
    "TCP", "UDP", "TCP/UDP", "TCP + UDP", "TCP+UDP", "HTTP", "HTTPS", "HTTP/3 (QUIC)", "API", "TLS / HTTPS", "DNS-API",
    "SHA-256", "SHA-1", "OCSP", "STARTTLS (587)", "TLS/SSL (465)", "IP", "IPv6", "DNSViz", "ntfy", "Gotify", "Discord",
    "Telegram", "Topic", "Captcha", "Let's Encrypt", "/api/docs", "GET", "POST", "PUT", "DELETE", "Enter",
    "Tab", "Backspace", "X-Proxavium", "Content-Type", "QR-Code für die Authenticator-App",
    "HTTPS · HTTP/3", "DNS: ", "HTTP ", ", HTTPS ", ", GUI ", " (EDE ", "DNSSEC: ", "123456:ABC…", "/health",
    "https://dns.example.net/dns-query", "local, lan, internal, home.arpa, fritz.box",
    "203.0.113.5, 2001:db8::5 oder mein.dyndns.org", "203.0.113.7 oder 198.51.100.0/24", "admin@example.com",
    "https://example.com", "https://neue-domain.de", "192.168.0.0/24 oder 203.0.113.7", "example.com",
    "http://192.168.1.1:8080", "mail.example.org", "proxavium@example.org", "admin@example.org, zweiter@example.org",
    "https://n8n.example.org/webhook/proxavium", "https://ntfy.sh", "proxavium", "https://gotify.example.org",
    "https://discord.com/api/webhooks/…", "app.example.com, www.app.example.com", "Chat-ID", "Bot-Token",
    "Deutsch", "English", "(prefers-color-scheme: dark)",
    "Webhook-Adresse", " ms", "Version ", "Auto", " Std", " Min", "Zone ", "Kopiert",
}


def js_candidates(js: str) -> list[str]:
    out = [m.replace("\\'", "'") for m in re.findall(r"\bt\('((?:[^'\\]|\\.)*)'", js)]   # t('…') immer
    for m in re.finditer(r"'((?:[^'\\\n]|\\.)*)'", js):
        q = m.group(1).replace("\\'", "'")
        if not re.search(r"[A-Za-zÄÖÜäöüß]{2,}", q):
            continue
        if q not in GERMAN_LOWER and re.fullmatch(r"[a-z0-9_.:/#\-\[\]@=,%+*?\\|&;<>()~]+", q):   # Code-artig
            continue
        if q.startswith(("/", "#", "http", "proxavium.", ".")):
            continue
        if q not in out:
            out.append(q)
    return out


def collect(root="."):
    p = P()
    p.feed(open(f"{root}/app/static/index.html", encoding="utf-8").read())
    js = open(f"{root}/app/static/app.js", encoding="utf-8").read()
    out = []
    for k in p.texts + p.attrs + p.lits + js_candidates(js):
        k = k.replace("\\'", "'")
        if k in IGNORE or k in out or re.fullmatch(r"[\s\d.,:;%()–\-/+·×]+", k):
            continue
        out.append(k)
    return out


if __name__ == "__main__":
    keys = collect()
    print(json.dumps(keys, ensure_ascii=False, indent=0))
    print(len(keys), file=sys.stderr)
