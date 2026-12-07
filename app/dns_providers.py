"""DNS providers for the DNS-01 challenge (certbot plugins).

Each entry describes the certbot plugin and the fields of its credentials file.
INI keys follow certbot's convention: <plugin>_<field>, hyphens become underscores,
e.g. dns-ionos + prefix -> dns_ionos_prefix.

Labels, hints and help texts are German source strings; they are translated via
``_()`` when exposed to the UI (see ``public_list``)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .i18n import _


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    secret: bool = False
    required: bool = True
    default: str = ""
    hint: str = ""


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    plugin: str
    fields: tuple[Field, ...]
    propagation: int          # default propagation wait of the plugin in seconds
    help: str = ""
    placeholders: dict = field(default_factory=dict)  # required plugin keys that may stay empty

    def ini_values(self, values: dict[str, str]) -> dict[str, str]:
        """Values for the certbot credentials file (keys already carry the plugin prefix)."""
        prefix = self.plugin.replace("-", "_") + "_"
        out = {}
        for f in self.fields:
            v = (values.get(f.key) or f.default or self.placeholders.get(f.key, "")).strip()
            if v:
                out[f"{prefix}{f.key.replace('-', '_')}"] = v
        return out

    def write_ini(self, path, values: dict[str, str]) -> None:
        """Write the file with configobj (the way certbot reads it), so values containing
        #, = or quotes are safe."""
        import os

        from configobj import ConfigObj
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        cfg = ConfigObj(str(path), encoding="utf-8")
        cfg.update(self.ini_values(values))
        cfg.write()
        os.chmod(path, 0o600)


PROVIDERS: dict[str, Provider] = {p.id: p for p in [
    Provider(
        "ionos", "IONOS", "dns-ionos",
        (Field("prefix", "Öffentliches Präfix"),
         Field("secret", "Geheimer Schlüssel", secret=True),
         Field("endpoint", "API-Endpunkt", default="https://api.hosting.ionos.com", required=False)),
        propagation=10,
        help="API-Schlüssel im IONOS Developer-Portal (developer.hosting.ionos.de) unter „API-Keys“ anlegen. "
             "Er besteht aus einem öffentlichen Präfix und einem geheimen Schlüssel."),
    Provider(
        "hetzner", "Hetzner (Console / Cloud DNS)", "dns-hetzner",
        (Field("api_token", "API-Token", secret=True),),
        propagation=60,
        help="In der Hetzner Console im Projekt unter Sicherheit → API-Tokens ein Token mit Lese- und "
             "Schreibrechten anlegen."),
    Provider(
        "inwx", "INWX", "dns-inwx",
        (Field("username", "Benutzername"),
         Field("password", "Passwort", secret=True),
         Field("shared_secret", "2FA-Shared-Secret", secret=True, required=False,
               hint="Nur nötig, wenn für das Konto die Zwei-Faktor-Anmeldung aktiv ist."),
         Field("url", "API-URL", default="https://api.domrobot.com/xmlrpc/", required=False)),
        propagation=60,
        help="Am besten einen eigenen INWX-Unterbenutzer nur für die DNS-Verwaltung anlegen.",
        placeholders={"shared_secret": "nicht-gesetzt"}),
    Provider(
        "netcup", "netcup", "dns-netcup",
        (Field("customer-id", "Kundennummer"),
         Field("api-key", "API-Key", secret=True),
         Field("api-password", "API-Passwort", secret=True)),
        propagation=900,
        help="API-Key und API-Passwort im netcup CCP unter Stammdaten → API erzeugen. "
             "netcup verteilt DNS-Änderungen langsam, daher wartet Proxavium standardmäßig 15 Minuten."),
    Provider(
        "cloudflare", "Cloudflare", "dns-cloudflare",
        (Field("api_token", "API-Token", secret=True),),
        propagation=10,
        help="Im Cloudflare-Dashboard ein API-Token mit der Berechtigung Zone → DNS → Bearbeiten anlegen."),
    Provider(
        "desec", "deSEC", "dns-desec",
        (Field("token", "API-Token", secret=True),),
        propagation=80,
        help="Token unter desec.io → Token Management anlegen."),
    Provider(
        "digitalocean", "DigitalOcean", "dns-digitalocean",
        (Field("token", "API-Token", secret=True),),
        propagation=10,
        help="Personal Access Token mit Schreibrechten für Domains anlegen."),
    Provider(
        "ovh", "OVH", "dns-ovh",
        (Field("endpoint", "Endpunkt", default="ovh-eu", required=False, hint="z. B. ovh-eu, ovh-ca"),
         Field("application_key", "Application Key"),
         Field("application_secret", "Application Secret", secret=True),
         Field("consumer_key", "Consumer Key", secret=True)),
        propagation=120,
        help="Schlüssel unter eu.api.ovh.com/createToken mit GET/PUT/POST/DELETE auf /domain/zone/* anlegen."),
    Provider(
        "rfc2136", "Eigener DNS-Server (RFC 2136 / TSIG)", "dns-rfc2136",
        (Field("server", "DNS-Server (IP)"),
         Field("port", "Port", default="53", required=False),
         Field("name", "TSIG-Schlüsselname"),
         Field("secret", "TSIG-Secret (Base64)", secret=True),
         Field("algorithm", "Algorithmus", default="HMAC-SHA512", required=False)),
        propagation=60,
        help="Für BIND, Knot, PowerDNS u. a. mit dynamischen Updates per TSIG-Schlüssel."),
]}


def public_list() -> list[dict]:
    """Provider list for the UI with labels, hints and help texts in the current language."""
    out = []
    for p in PROVIDERS.values():
        fields = []
        for f in p.fields:
            d = dict(f.__dict__)
            d["label"] = _(f.label)
            d["hint"] = _(f.hint) if f.hint else ""
            fields.append(d)
        out.append({"id": p.id, "label": _(p.label), "help": _(p.help) if p.help else "",
                    "propagation": p.propagation, "fields": fields})
    return out
