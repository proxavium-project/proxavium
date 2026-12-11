"""Input validation. Everything that ends up in the nginx configuration is checked strictly here so
that nobody can inject directives through a form field
(the only deliberate exception: the "custom configuration" field)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from .i18n import _
from pydantic import BaseModel, Field, field_validator, model_validator

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(?:\*\.)?(?:{LABEL}\.)*{LABEL}$")
HOSTNAME_RE = re.compile(rf"^(?:{LABEL}\.)*{LABEL}$", re.IGNORECASE)
URL_RE = re.compile(r"^https?://[^\s;{}'\"\\$`]+$")
PATH_RE = re.compile(r"^/[^\s;{}'\"\\$`]*$")
SIZE_RE = re.compile(r"^\d{1,6}[kKmMgG]?$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
EXPECT_RE = re.compile(r"^\d{3}(-\d{3})?$")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def validate_address(value: str) -> str:
    """host:port, ipv4:port or [ipv6]:port"""
    value = value.strip()
    if value.startswith("["):
        m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\]:(\d{1,5})", value)
        if not m:
            raise ValueError(_("Ungültige Adresse: {value}", value=value))
        ipaddress.IPv6Address(m.group(1))
        host, port = m.group(1), m.group(2)
    else:
        if value.count(":") != 1:
            raise ValueError(_("Adresse muss die Form host:port haben: {value}", value=value))
        host, port = value.split(":")
        if not port.isdigit():
            raise ValueError(_("Ungültiger Port: {port}", port=port))
        if not HOSTNAME_RE.fullmatch(host):
            raise ValueError(_("Ungültiger Hostname: {host}", host=host))
    if not 1 <= int(port) <= 65535:
        raise ValueError(_("Ungültiger Port: {port}", port=port))
    return value


class UpstreamServer(BaseModel):
    address: str
    weight: int = Field(1, ge=1, le=1000)
    backup: bool = False
    max_fails: int = Field(3, ge=0, le=100)
    fail_timeout: int = Field(10, ge=1, le=3600)

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        return validate_address(v)


class HealthCheck(BaseModel):
    enabled: bool = False
    type: Literal["http", "tcp"] = "http"
    path: str = "/"
    interval: int = Field(10, ge=2, le=3600)
    timeout: int = Field(3, ge=1, le=60)
    fall: int = Field(3, ge=1, le=20)
    rise: int = Field(2, ge=1, le=20)
    expect: str = "200-399"

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        if not PATH_RE.fullmatch(v):
            raise ValueError(_("Pfad muss mit / beginnen und darf keine Leer- oder Sonderzeichen enthalten"))
        return v

    @field_validator("expect")
    @classmethod
    def _expect(cls, v: str) -> str:
        if not EXPECT_RE.fullmatch(v):
            raise ValueError(_("Erwarteter Status z. B. 200 oder 200-399"))
        return v


LbMethod = Literal["round_robin", "least_conn", "ip_hash", "random"]


class ProxyHostIn(BaseModel):
    kind: Literal["proxy", "redirect"] = "proxy"
    domains: list[str] = Field(min_length=1, max_length=100)
    enabled: bool = True
    upstream_scheme: Literal["http", "https"] = "http"
    upstream_verify: bool = False   # proxy_ssl_verify: check the backend certificate against the system trust store
    lb_method: LbMethod = "round_robin"
    servers: list[UpstreamServer] = Field(default_factory=list, max_length=64)
    health: HealthCheck = Field(default_factory=HealthCheck)
    websockets: bool = True
    client_max_body_size: str = "10m"
    read_timeout: int = Field(60, ge=1, le=86400)
    redirect_target: str = ""
    redirect_code: Literal[301, 302, 307, 308] = 301
    preserve_path: bool = True
    certificate_id: int | None = None
    force_https: bool = True
    http2: bool = True
    http3: bool = False
    hsts: bool = False
    access_list_id: int | None = None
    custom_config: str = Field("", max_length=20000)
    comment: str = Field("", max_length=2000)
    target_label: str = Field("", max_length=64)

    @field_validator("target_label")
    @classmethod
    def _label(cls, v: str) -> str:
        v = " ".join(v.split())  # strip line breaks and repeated spaces
        if len(v) > 64:
            raise ValueError(_("Zielsystem: höchstens 64 Zeichen"))
        return v

    @field_validator("domains")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for d in v:
            d = d.strip().lower().rstrip(".")
            if not d:
                continue
            if not DOMAIN_RE.fullmatch(d):
                raise ValueError(_("Ungültiger Domainname: {d}", d=d))
            if d not in out:
                out.append(d)
        if not out:
            raise ValueError(_("Mindestens eine Domain angeben"))
        return out

    @field_validator("client_max_body_size")
    @classmethod
    def _size(cls, v: str) -> str:
        if not SIZE_RE.fullmatch(v):
            raise ValueError(_("Größe z. B. 10m, 512k, 1g oder 0 (unbegrenzt)"))
        return v

    @model_validator(mode="after")
    def _kind(self) -> "ProxyHostIn":
        if self.kind == "proxy":
            if not self.servers:
                raise ValueError(_("Mindestens ein Ziel-Server ist nötig"))
            if all(s.backup for s in self.servers):
                raise ValueError(_("Mindestens ein Server darf kein Backup-Server sein"))
            if self.lb_method in ("ip_hash", "random") and any(s.backup for s in self.servers):
                raise ValueError(_("Backup-Server sind mit ip_hash/random nicht möglich"))
        else:
            if not URL_RE.fullmatch(self.redirect_target):
                raise ValueError(_("Weiterleitungsziel muss eine URL wie https://example.com sein"))
        return self


class StreamIn(BaseModel):
    listen_port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp", "both"] = "tcp"
    enabled: bool = True
    lb_method: Literal["round_robin", "least_conn", "hash", "random"] = "round_robin"
    servers: list[UpstreamServer] = Field(min_length=1, max_length=64)
    health: HealthCheck = Field(default_factory=lambda: HealthCheck(type="tcp"))
    proxy_timeout: int = Field(600, ge=1, le=86400)
    access_list_id: int | None = None
    comment: str = Field("", max_length=2000)

    @model_validator(mode="after")
    def _check(self) -> "StreamIn":
        if all(s.backup for s in self.servers):
            raise ValueError(_("Mindestens ein Server darf kein Backup-Server sein"))
        if self.lb_method in ("hash", "random") and any(s.backup for s in self.servers):
            raise ValueError(_("Backup-Server sind mit hash/random nicht möglich"))
        self.health.type = "tcp"  # streams: TCP checks only
        return self


class AccessRule(BaseModel):
    action: Literal["allow", "deny"]
    address: str

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        v = v.strip()
        if v == "all":
            return v
        return str(ipaddress.ip_network(v, strict=False))


class AuthUserIn(BaseModel):
    username: str
    password: str = ""  # empty = keep the existing password

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        if not USERNAME_RE.fullmatch(v):
            raise ValueError(_("Benutzername: nur Buchstaben, Ziffern und . _ @ -"))
        return v


class AccessListIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    satisfy: Literal["all", "any"] = "all"
    default_action: Literal["allow", "deny"] = "deny"
    rules: list[AccessRule] = Field(default_factory=list, max_length=500)
    users: list[AuthUserIn] = Field(default_factory=list, max_length=500)
    comment: str = Field("", max_length=2000)

    @model_validator(mode="after")
    def _check(self) -> "AccessListIn":
        names = [u.username for u in self.users]
        if len(names) != len(set(names)):
            raise ValueError(_("Benutzernamen müssen eindeutig sein"))
        if not self.rules and not self.users:
            raise ValueError(_("Mindestens eine IP-Regel oder ein Benutzer ist nötig"))
        return self


class LetsEncryptIn(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=100)
    email: str = ""
    challenge: Literal["http", "dns"] = "http"
    dns_credential_id: int | None = None
    # keep in sync with certs.KEY_TYPES; P-384 default per Let's Encrypt recommendation (Dec 2026)
    key_type: Literal["ec256", "ec384", "rsa3072", "rsa4096"] = "ec384"

    @field_validator("domains")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        out = []
        for d in v:
            d = d.strip().lower()
            if not DOMAIN_RE.fullmatch(d):
                raise ValueError(_("Ungültiger Domainname: {d}", d=d))
            if d not in out:
                out.append(d)
        return out

    @model_validator(mode="after")
    def _check(self) -> "LetsEncryptIn":
        if self.challenge == "http":
            wild = [d for d in self.domains if d.startswith("*.")]
            if wild:
                raise ValueError(_("Wildcard-Zertifikate ({names}) gehen nur per DNS-Challenge", names=", ".join(wild)))
        elif self.dns_credential_id is None:
            raise ValueError(_("Für die DNS-Challenge einen DNS-Zugang auswählen"))
        return self


class DnsCredentialIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    provider: str
    values: dict[str, str] = Field(default_factory=dict)  # empty secrets = leave unchanged
    propagation_seconds: int | None = Field(None, ge=5, le=3600)

    @field_validator("provider")
    @classmethod
    def _provider(cls, v: str) -> str:
        from .dns_providers import PROVIDERS
        if v not in PROVIDERS:
            raise ValueError(_("Unbekannter DNS-Anbieter"))
        return v

    @field_validator("values")
    @classmethod
    def _values(cls, v: dict[str, str]) -> dict[str, str]:
        out = {}
        for k, val in v.items():
            val = (val or "").strip()
            if len(val) > 4000 or any(ord(c) < 32 for c in val):
                raise ValueError(_("Ungültiger Wert für {k}", k=k))
            out[k] = val
        return out


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    totp: str = Field("", max_length=64)   # code from the authenticator app or a recovery code


class TotpSetupIn(BaseModel):
    password: str = Field(max_length=256)


class TotpCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class TotpDisableIn(BaseModel):
    password: str = Field(max_length=256)
    code: str = Field(min_length=6, max_length=32)


class UserIn(BaseModel):
    username: str
    password: str = Field(min_length=10, max_length=256)

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        if not USERNAME_RE.fullmatch(v):
            raise ValueError(_("Benutzername: nur Buchstaben, Ziffern und . _ @ -"))
        return v


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class SettingsIn(BaseModel):
    le_email: str = ""
    le_staging: bool = False
    default_action: Literal["404", "444", "redirect"] = "404"
    default_redirect: str = ""

    @model_validator(mode="after")
    def _check(self) -> "SettingsIn":
        if self.default_action == "redirect" and not URL_RE.fullmatch(self.default_redirect):
            raise ValueError(_("Für die Standard-Weiterleitung eine gültige URL angeben"))
        if self.le_email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", self.le_email):
            raise ValueError(_("Ungültige E-Mail-Adresse"))
        return self


class CertKeyTypeIn(BaseModel):
    key_type: Literal["ec256", "ec384", "rsa3072", "rsa4096"]


class CertExportIn(BaseModel):
    format: Literal["fullchain", "cert", "chain", "key", "bundle", "pfx"]
    password: str = ""        # re-confirmation, required as soon as the private key is included
    totp: str = ""            # plus the 2FA code, if enabled
    pfx_password: str = Field("", max_length=256)
    legacy: bool = False      # PFX with 3DES/SHA1 for older Windows versions


class CrowdsecConfigIn(BaseModel):
    url: str = Field(max_length=300)
    machine: str = Field(min_length=1, max_length=128)
    password: str = Field("", max_length=512)   # empty = keep the stored password
    verify_tls: bool = True

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip().rstrip("/")
        if v.endswith("/v1"):
            v = v[:-3]
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-\[\]:]+(:\d+)?", v):
            raise ValueError(_("LAPI-Adresse wie http://192.168.1.1:8080 angeben"))
        return v


class CrowdsecDecisionIn(BaseModel):
    value: str = Field(min_length=2, max_length=64)
    duration: str = Field("4h", max_length=16)
    reason: str = Field("", max_length=200)
    type: Literal["ban", "captcha"] = "ban"
    bypass_allowlist: bool = False
    confirm_self: bool = False       # block own IP anyway


class DnssecSettingsIn(BaseModel):
    enabled: bool = True
    resolvers: list[Literal["cloudflare", "quad9", "google"]] = Field(default_factory=list)
    custom_url: str = Field("", max_length=300)
    exclude: list[str] = Field(default_factory=list, max_length=100)   # internal DNS suffixes, e.g. lan, fritz.box
    expected: list[str] = Field(default_factory=list, max_length=20)   # expected public IPs or DynDNS names
    dane: bool = False
    tls_mode: Literal["public", "local", "off"] = "public"
    partial_problem: bool = False
    keep_days: int = Field(365, ge=7, le=3650)

    @field_validator("expected")
    @classmethod
    def _expected(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            item = raw.strip().lower()
            if not item:
                continue
            try:
                item = str(ipaddress.ip_address(item))
            except ValueError:
                if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", item):
                    raise ValueError(_("Erwartete Adresse: IP oder Hostname erwartet, nicht {raw}", raw=raw.strip())) from None
            if item not in out:
                out.append(item)
        return out

    @field_validator("exclude")
    @classmethod
    def _exclude(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            sfx = raw.strip().lower().lstrip("*").strip(".")
            if not sfx:
                continue
            if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*", sfx) or len(sfx) > 253:
                raise ValueError(_("Ungültiges Suffix: {raw}", raw=raw.strip()))
            if sfx not in out:
                out.append(sfx)
        return out

    @field_validator("custom_url")
    @classmethod
    def _url(cls, v: str) -> str:
        v = v.strip()
        if v and not re.fullmatch(r"https?://[^\s'\"<>]+", v):
            raise ValueError(_("Eigener Resolver: DoH-Adresse wie https://dns.example.net/dns-query angeben"))
        return v

    @model_validator(mode="after")
    def _check(self) -> "DnssecSettingsIn":
        if self.enabled and not self.resolvers and not self.custom_url:
            raise ValueError(_("Mindestens einen Resolver auswählen"))
        return self


class ChannelIn(BaseModel):
    """Notification channel. Secrets (password, token, webhook URL) go into `secrets`;
    left empty, they stay unchanged on edit."""
    type: Literal["email", "webhook", "ntfy", "gotify", "discord", "telegram"]
    name: str = Field(..., min_length=1, max_length=64)
    enabled: bool = True
    kinds: list[Literal["dnssec", "address", "caa", "dane", "tls", "cert", "health", "nginx"]] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return " ".join(v.split())

    @model_validator(mode="after")
    def _check(self) -> "ChannelIn":
        c = {k: (v.strip() if isinstance(v, str) else v) for k, v in self.config.items()}
        need = {"email": ["host", "recipients"], "webhook": [], "ntfy": ["url", "topic"], "gotify": ["url"],
                "discord": [], "telegram": ["chat_id"]}[self.type]
        for k in need:
            if not c.get(k):
                raise ValueError(_("Angabe fehlt: {k}", k=k))
        if self.type == "email":
            rec = c["recipients"] if isinstance(c["recipients"], list) else re.split(r"[\s,;]+", c["recipients"])
            rec = [r.strip() for r in rec if r.strip()]
            if not rec or any(not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", r) for r in rec):
                raise ValueError(_("Empfänger: gültige E-Mail-Adressen angeben"))
            c["recipients"] = rec
            # no line breaks or control characters in anything that becomes an SMTP command or header
            host = str(c.get("host") or "").rstrip(".")
            if not HOSTNAME_RE.fullmatch(host) and not _is_ip(host):
                raise ValueError(_("SMTP-Server: Hostname oder IP-Adresse angeben"))
            c["host"] = host
            if c.get("sender") and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", str(c["sender"])):
                raise ValueError(_("Absender: gültige E-Mail-Adresse angeben"))
            if any(ch in str(c.get("username") or "") for ch in "\r\n\x00"):
                raise ValueError(_("Benutzername enthält ungültige Zeichen"))
            c["port"] = int(c.get("port") or 587)
            if not 1 <= c["port"] <= 65535:
                raise ValueError(_("Ungültiger Port: {port}", port=c["port"]))
            if c.get("security", "starttls") not in ("starttls", "tls", "none"):
                raise ValueError(_("Verschlüsselung: starttls, tls oder none"))
            c.setdefault("security", "starttls")
            c["verify_tls"] = bool(c.get("verify_tls", True))
        if self.type == "ntfy" and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", str(c.get("topic") or "")):
            raise ValueError(_("ntfy-Thema: nur Buchstaben, Ziffern und . _ -"))
        if self.type == "telegram" and not re.fullmatch(r"@?[A-Za-z0-9_-]{1,64}", str(c.get("chat_id") or "")):
            raise ValueError(_("Chat-ID: Zahl oder Name wie @kanal"))
        for k in ("url",):
            if c.get(k) and not re.fullmatch(r"https?://[^\s'\"<>]+", c[k]):
                raise ValueError(_("Adresse muss mit http:// oder https:// beginnen"))
        if self.type == "discord" and self.secrets.get("url") and not self.secrets["url"].startswith("https://"):
            raise ValueError(_("Discord-Webhook-Adresse muss mit https:// beginnen"))
        if self.type == "webhook" and c.get("url"):
            # older exports and scripts still deliver the URL in the plain config: it belongs in
            # the encrypted secrets (it often carries the access token) and never in the database
            self.secrets.setdefault("url", str(c.pop("url")))
        if self.type == "webhook" and self.secrets.get("url") \
                and not re.fullmatch(r"https?://[^\s'\"<>]+", self.secrets["url"]):
            raise ValueError(_("Adresse muss mit http:// oder https:// beginnen"))
        keep = {"email": ["host", "port", "security", "username", "sender", "recipients", "verify_tls"], "webhook": [],
                "ntfy": ["url", "topic"], "gotify": ["url"], "discord": [], "telegram": ["chat_id"]}[self.type]
        self.config = {k: v for k, v in c.items() if k in keep}
        self.secrets = {k: v.strip() for k, v in self.secrets.items() if isinstance(v, str)}
        return self


class ApiKeyIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    scope: Literal["read", "write"] = "read"
    expires_days: int | None = Field(None, ge=1, le=3650)   # None = unlimited

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return " ".join(v.split())


class LanguageIn(BaseModel):
    language: Literal["de", "en"]


class TransferExportIn(BaseModel):
    include_secrets: bool = False          # DNS values, channel secrets, password hashes, certificate material
    include_users: bool = False            # only together with include_secrets
    passphrase: str = Field("", max_length=1024)
    password: str = Field("", max_length=256)   # re-confirmation, required with include_secrets
    totp: str = Field("", max_length=64)


class TransferPlanIn(BaseModel):
    token: str = Field(min_length=8, max_length=64)
    mode: Literal["merge", "replace"] = "merge"
    decisions: dict[str, Literal["keep", "import"]] = Field(default_factory=dict)
    include_settings: bool = False
    include_users: bool = True
    request_certs: bool = False


class TransferApplyIn(TransferPlanIn):
    password: str = Field("", max_length=256)
    totp: str = Field("", max_length=64)


class ConfirmIn(BaseModel):
    password: str = Field("", max_length=256)
    totp: str = Field("", max_length=64)
