<p align="center"><img src="app/static/img/wordmark.svg" alt="Proxavium" width="320"></p>

# Proxavium – Beyond Reverse Proxy.

*Deutsch · [English](README.md) · Website: [proxavium.de](https://proxavium.de)*

[![Build](https://github.com/proxavium-project/proxavium/actions/workflows/docker.yml/badge.svg)](https://github.com/proxavium-project/proxavium/actions/workflows/docker.yml) [![Image](https://img.shields.io/badge/image-ghcr.io%2Fproxavium--project%2Fproxavium-blue)](https://github.com/proxavium-project/proxavium/pkgs/container/proxavium) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Manage. Secure. Monitor.**

Proxavium ist eine quelloffene, selbst gehostete Edge-Management-Plattform. Sie vereint die Verwaltung von NGINX als Reverse Proxy, Load-Balancing, automatisches Zertifikatsmanagement, integrierte Sicherheit, DNS- und TLS-Monitoring sowie Benachrichtigungen über mehrere Kanäle in einer einzigen Weboberfläche.

Gebaut für Homelabs, professionelle IT-Umgebungen und Unternehmensinfrastruktur.

Keine Abos. Keine Cloud-Abhängigkeit für die Verwaltungsplattform. Keine Funktionen hinter Bezahlschranken. MIT-lizenziert.

Alles kommt in einem Docker-Compose-Stack: nginx, die Weboberfläche und PostgreSQL.

<p align="center"><img src="docs/screenshots/de/hosts.png" alt="Proxavium: Liste der Proxy-Hosts mit Zielsystemen, Health-Checks und TLS-Status" width="900"></p>

## Funktionen

- **Proxy-Hosts:** mehrere Domains pro Host (auch Wildcards), WebSockets, Upload-Limit und Timeouts. Optional ein **Zielsystem** (z. B. `DOCKERSRV22`) als eigene Spalte, nach der sich sortieren und filtern lässt.
- **Load-Balancing:** mehrere Ziel-Server mit Gewichtung und Backup-Servern. Verfahren: Round Robin, Least Connections, IP-Hash oder Random.
- **Aktive Health-Checks:** Proxavium prüft die Backends selbst per HTTP oder TCP. Ausgefallene Server werden automatisch aus der Rotation genommen und nach Erholung wieder aufgenommen. nginx Open Source kann das selbst nicht.
- **Weiterleitungen:** 301, 302, 307 oder 308, wahlweise mit Übernahme von Pfad und Parametern.
- **Let's Encrypt:** Zertifikat mit einem Klick anfordern. Die Erneuerung läuft automatisch 30 Tage vor Ablauf. Eine Testumgebung (Staging) lässt sich zuschalten. Zwei Nachweisverfahren stehen zur Wahl:
  - *HTTP-Challenge* über Port 80.
  - *DNS-Challenge* über die API deines DNS-Anbieters: IONOS, Hetzner, INWX, netcup, Cloudflare, deSEC, DigitalOcean, OVH oder ein eigener DNS-Server per RFC 2136. Damit gehen auch **Wildcard-Zertifikate** und Server, die aus dem Internet nicht erreichbar sind. Die API-Schlüssel werden verschlüsselt gespeichert.
- **Schlüsseltyp wählbar:** ECDSA P-384 als Standard – das folgt der Empfehlung von Let's Encrypt vom Dezember 2026 –, alternativ ECDSA P-256 oder RSA 3072/4096. Bei bestehenden Zertifikaten lässt sich der Typ über das ⋯-Menü umstellen; er gilt ab der nächsten Erneuerung, auf Wunsch sofort.
- **Zertifikate ansehen und exportieren:**
  - Detailansicht mit Domains, Laufzeit, Aussteller, Schlüsseltyp, Fingerabdrücken und der kompletten Kette inklusive Prüfung, ob sie vollständig ist und der Schlüssel passt.
  - Export als `fullchain.pem`, `cert.pem`, `chain.pem`, `privkey.pem`, als Bundle (Schlüssel + Kette, z. B. für HAProxy) oder als **PFX/PKCS#12** mit Passwort. PFX gibt es modern (AES-256) oder für ältere Windows-Versionen (3DES).
  - Wer den privaten Schlüssel exportieren will, muss Passwort und ggf. 2FA-Code erneut eingeben. Jeder Export steht im Protokoll.
- **Geprüftes Backend-TLS (optional):** Bei HTTPS-Backends kann Proxavium das Zertifikat des Backends gegen die öffentlichen Zertifizierungsstellen prüfen (`proxy_ssl_verify`, gilt auch für die Health-Checks). Standardmäßig aus, damit selbst signierte Backends weiter funktionieren.
- **HTTP/3 (QUIC)** pro Host zuschaltbar. Proxavium erkennt selbst, ob das nginx im Image das kann.
- **Eigene Zertifikate** hochladen. Proxavium prüft dabei, ob Schlüssel und Zertifikat zusammenpassen, und liest Domains und Ablaufdatum aus.
- **Zugriffslisten:** IP-Regeln (erlauben/sperren, CIDR) und Benutzer mit Passwort (Basic Auth, bcrypt). Beide lassen sich kombinieren, wahlweise mit „IP **und** Passwort“ oder „IP **oder** Passwort“. Sie schützen auch Weiterleitungs-Hosts, und eine Liste, die alle Einträge verliert, sperrt die dahinterliegenden Hosts, statt sie zu öffnen (fail closed).
- **TCP/UDP-Streams** mit Load-Balancing, Health-Checks und IP-Regeln, z. B. für Datenbanken, MQTT, SSH oder DNS.
- **Sicheres Anwenden:** Jede Änderung wird erst mit `nginx -t` geprüft. Lehnt nginx sie ab, wird auch die Datenbank-Änderung verworfen und die Fehlermeldung direkt im Formular angezeigt. Scheitert der Reload selbst (z. B. weil ein Port belegt ist), stellt Proxavium automatisch die vorherige Konfiguration wieder her.
- **Eigene nginx-Direktiven** pro Host für Sonderfälle, ebenfalls geprüft.
- **Logs und Protokoll:** Zugriffs- und Fehlerlog pro Host, Stream-Log und ein Änderungsprotokoll (wer hat wann was geändert). Logdateien werden automatisch rotiert.
- **Export und Import der gesamten Konfiguration** als JSON, wahlweise mit Geheimnissen, Zertifikaten und Benutzern (mit Passphrase verschlüsselt). Import mit Vorschau samt `nginx -t`, Modus *Zusammenführen* (jeden Konflikt einzeln entscheiden) oder *Ersetzen*, automatischer Snapshot vor jedem Import, per Klick wiederherstellbar.
- **Zwei-Faktor-Anmeldung (TOTP)** mit jeder Authenticator-App, dazu Wiederherstellungscodes. Ein anderer Admin kann die 2FA bei Verlust des Handys zurücksetzen.
- **Mehrere Benutzer** mit Login. Passwörter werden mit scrypt gehasht, Sitzungen liegen serverseitig. Dazu kommen CSRF-Schutz und eine Bremse gegen Brute-Force-Versuche.
- **Deutsch und Englisch**, helles und dunkles Design.
- **REST-API** für alle Funktionen, mit API-Schlüsseln für Skripte und interaktiver Dokumentation unter `/api/docs` (auch ohne Internetzugang).
- **CrowdSec-Anbindung (optional):**
  - Ein Log-Prozessor-Container liest die nginx-Logs und meldet Angriffe an deine zentrale LAPI, z. B. auf der OPNsense.
  - Auf der Seite **CrowdSec** in der GUI meldest du IPs oder Netze manuell (wie `cscli decisions add`), siehst die zuletzt gemeldeten Adressen samt Land, Netzbetreiber und Restlaufzeit und kannst Sperren wieder aufheben.
- **DNS- und TLS-Prüfungen von außen:** DNSSEC der zuständigen Zone, öffentliche A-/AAAA-Einträge gegen deine erwartete Adresse (IP oder DynDNS-Name), CAA (darf Let's Encrypt ausstellen?), optional DANE/TLSA und ein Vergleich des wirklich ausgelieferten TLS-Zertifikats mit dem verwalteten. Abfragen laufen per DNS-over-HTTPS bei Cloudflare, Quad9 und Google.
- **Verlauf und Benachrichtigungen:** Webhook-Adressen werden verschlüsselt gespeichert (sie enthalten oft das Zugriffsgeheimnis, z. B. bei Slack oder n8n), SMTP-Verbindungen prüfen standardmäßig das Serverzertifikat, und Fehlermeldungen speichern keine Antworttexte externer Dienste – nur Status und Begründung, von Geheimnissen bereinigt, erreichen Log und Änderungsprotokoll. Jeder Statuswechsel (Prüfungen, Zertifikate, Health-Checks, nginx-Konfiguration) landet dauerhaft in PostgreSQL und geht an die eingerichteten Kanäle: E-Mail (SMTP), Webhook (JSON), ntfy, Gotify, Discord, Telegram.
- **Watchdog:** Stürzt nginx ab, wird es automatisch neu gestartet. Zusätzlich gibt es einen Docker-Healthcheck.

## Screenshots

| | |
|---|---|
| <img src="docs/screenshots/de/overview.png" alt="Übersicht"> | <img src="docs/screenshots/de/host-edit.png" alt="Host bearbeiten"> |
| **Übersicht:** nginx-Status, Health-Checks und offene DNS-/TLS-Befunde auf einen Blick | **Load-Balancing:** mehrere Ziel-Server mit Gewichtung und Backup-Server |
| <img src="docs/screenshots/de/checks.png" alt="DNS- und TLS-Prüfungen"> | <img src="docs/screenshots/de/certificates.png" alt="Zertifikate"> |
| **DNS & TLS:** DNSSEC, Adressen, CAA, DANE und das ausgelieferte Zertifikat je Hostname | **Zertifikate:** Let's Encrypt per HTTP- oder DNS-Challenge, dazu eigene Zertifikate |
| <img src="docs/screenshots/de/streams.png" alt="TCP/UDP-Streams"> | <img src="docs/screenshots/de/hosts-dark.png" alt="Dunkles Design"> |
| **TCP/UDP-Streams** mit Health-Checks und Zugriffslisten | **Dunkles Design**, nach Systemeinstellung oder pro Browser umschaltbar |

*Die Screenshots zeigen eine Demo-Installation mit Beispiel-Domains und -Adressen.*

## Schnellstart

```bash
git clone https://github.com/proxavium-project/proxavium.git && cd proxavium
cp docker-compose.sample.yml docker-compose.yml   # Vorlage – danach an deine Umgebung anpassen
cp .env.example .env                              # POSTGRES_PASSWORD setzen!
docker compose up -d
```

Compose lädt das fertige Image `ghcr.io/proxavium-project/proxavium` (amd64 und arm64, z. B. Raspberry Pi 4/5). Die mitgelieferte `docker-compose.sample.yml` ist nur eine Vorlage; deine eigene `docker-compose.yml` ignoriert Git, ein Update überschreibt sie also nicht.

| Image-Tag | Inhalt |
|---|---|
| `latest` | Aktuelles Release – empfohlen |
| `1.2`, `1.2.3` | Feste Release-Linie bzw. Version |
| `edge` | Aktueller Stand des `main`-Branches, zum Testen |

Jedes Image durchläuft vor der Freigabe ein Release-Gate: Abhängigkeiten und Repository werden auf exakt dem Commit gescannt (pip-audit, Trivy), beide Plattform-Images werden einmal als Kandidat in einem eigenen Kandidaten-Package gebaut, per Digest gescannt, und nur ein sauberer Kandidat wird auf die Release-Tags gehoben – nie neu gebaut. Abgelehnte Kandidaten werden sofort entfernt, übrige nach sieben Tagen. `latest` und die `X.Y`-Tags wandern nur bei stabilen Releases; ein Pre-Release wie `v1.2.0-rc1` bekommt genau seine eigenen Tags. Jeder Build spielt die aktuellen Debian-Sicherheitsupdates über das Basis-Image, und Release-Images werden wöchentlich über dasselbe Gate neu gebaut – sie enthalten so immer die aktuellen Sicherheitsupdates von `nginx:stable` und Debian. Wer das Image selbst bauen will, ersetzt in der `docker-compose.yml` `image:` durch `build: .` und startet mit `docker compose up -d --build`.

Die Web-GUI ist standardmäßig **nur auf dem Server selbst** erreichbar (`127.0.0.1:81`). Für den Zugriff aus dem LAN trägst du in der `.env` die LAN-IP des Servers ein, z. B. `PROXAVIUM_ADMIN_BIND=192.168.1.10`.

Danach `http://<server>:81` öffnen und den ersten Administrator anlegen. Alternativ setzt du `PROXAVIUM_ADMIN_USER` und `PROXAVIUM_ADMIN_PASSWORD` in der `.env`.

| Port | Zweck |
|------|-------|
| 80   | HTTP (auch für die Let's-Encrypt-Prüfung) |
| 443  | HTTPS |
| 81   | Web-GUI |

### Ersten Host anlegen

1. Unter **Proxy-Hosts** auf **+ Host hinzufügen** klicken.
2. Domain eintragen, z. B. `cloud.example.com`, und den Ziel-Server angeben, z. B. `192.168.1.20:8080`.
3. Im Reiter **TLS / HTTPS** die Option „Neues Let's-Encrypt-Zertifikat anfordern“ wählen.
4. Speichern. Der Host ist sofort per HTTP aktiv. Sobald das Zertifikat da ist, normalerweise nach wenigen Sekunden, schaltet Proxavium HTTPS samt Umleitung automatisch ein.

Damit Let's Encrypt funktioniert, muss die Domain per DNS auf diesen Server zeigen und Port 80 aus dem Internet erreichbar sein.

### Zertifikate per DNS-Challenge (z. B. IONOS)

1. Beim DNS-Anbieter einen API-Schlüssel anlegen. Bei **IONOS**: im [Developer-Portal](https://developer.hosting.ionos.de) unter „API-Keys“. Du bekommst ein *öffentliches Präfix* und einen *geheimen Schlüssel*.
2. In Proxavium unter **Zertifikate → DNS-Zugänge** einen Zugang anlegen, Anbieter wählen und beide Werte eintragen.
3. Bei **+ Let's Encrypt** (oder direkt im Host unter *TLS / HTTPS*) „DNS-API“ wählen. Wildcards wie `*.example.com` sind dann möglich.

certbot setzt einen TXT-Eintrag `_acme-challenge`, wartet die eingestellte Wartezeit ab, lässt Let's Encrypt prüfen und löscht den Eintrag wieder. Scheitert die Ausstellung mit „NXDOMAIN“ oder „incorrect TXT record“, erhöhst du am DNS-Zugang die Wartezeit, z. B. auf 120 Sekunden. Die Zugangsdaten liegen nur während des certbot-Laufs als Datei auf der Platte (Rechte 600), sonst ausschließlich verschlüsselt in der Datenbank.

### Zwei-Faktor-Anmeldung

Unter **Einstellungen → Zwei-Faktor-Anmeldung → Einrichten** den QR-Code mit einer Authenticator-App scannen (z. B. Aegis, 2FAS, Google oder Microsoft Authenticator, Bitwarden) und den Code bestätigen. Danach zeigt Proxavium **einmalig 10 Wiederherstellungscodes** an. Jeder davon ersetzt einmal den App-Code. Bewahre sie im Passwortmanager auf.

- Jeder App-Code gilt nur einmal. Nach dem Einrichten also auf den nächsten Code warten, bevor du dich neu anmeldest.
- Handy verloren? Mit einem Wiederherstellungscode anmelden oder einen anderen Admin unter *Einstellungen → Benutzer → 2FA zurücksetzen* klicken lassen.
- Die Uhrzeit von Server und Handy muss stimmen, ±30 Sekunden werden toleriert.

### HTTP/3 (QUIC)

Im Host unter **TLS / HTTPS → HTTP/3 (QUIC) aktivieren** einschalten. Das geht nur bei Hosts mit Zertifikat. Zusätzlich nötig:

1. In der `docker-compose.yml` den UDP-Port freigeben: `- "443:443/udp"`.
2. Auf der Firewall bzw. OPNsense **UDP 443** zum Proxy weiterleiten, nicht nur TCP.

Proxavium erzeugt dafür einen QUIC-Listener und den Header `Alt-Svc`, über den Browser erfahren, dass HTTP/3 verfügbar ist. Die Option `reuseport` steht automatisch genau einmal in der Konfiguration, wie nginx es verlangt. Kommt UDP nicht durch, nutzen Browser einfach weiter HTTP/2. Prüfen kannst du es z. B. in den Entwicklertools des Browsers (Spalte „Protokoll“ zeigt `h3`) oder mit `curl --http3 -I https://deine-domain`.

Ob dein nginx HTTP/3 kann, steht unter *Einstellungen → nginx*. Das offizielle Image `nginx:stable` bringt das Modul mit.

### DNS- und TLS-Prüfungen

Die Seite **DNS & TLS** prüft die Hostnamen aller aktiven Proxy-Hosts so, wie ein Besucher sie sieht. DNS-Abfragen gehen per **DNS-over-HTTPS** (Port 443) an die großen öffentlichen, validierenden Resolver **Cloudflare, Quad9 und Google**. Über Port 53 würde die Abfrage in vielen Netzen gar nicht dort ankommen, weil z. B. die OPNsense DNS auf ihren eigenen Resolver umleitet. Unter *Einstellungen* auf der Seite lassen sich Resolver abwählen und ein eigener DoH-Resolver ergänzen.

**Hostnamen** (Tab 1), eine Zeile je Hostname:

| Prüfung | Was geprüft wird |
|---|---|
| DNSSEC | Status der zuständigen Zone, siehe unten |
| Adressen | Öffentliche A-/AAAA-Einträge (CNAME-Ketten aufgelöst). Mit hinterlegter *erwarteter Adresse* (eine oder mehrere IPs oder ein DynDNS-Name) wird jede abweichende Adresse als **Abweichung** gemeldet, typisch bei veralteten Einträgen oder falschen CNAME-Zielen. Ohne Erwartung nur Anzeige. |
| CAA | CAA-Einträge nach RFC 8659 (vom Namen aufwärts bis zum ersten Treffer). Nutzt der Host ein Let's-Encrypt-Zertifikat und `letsencrypt.org` fehlt in `issue` bzw. `issuewild`, ist die nächste Erneuerung zum Scheitern verurteilt: **Blockiert**. Kein CAA ist kein Fehler; ein Eintrag nur mit `iodef`/Kontaktangaben ebenso wenig (keine Einschränkung). `issuewild` gilt nur für Wildcard-Namen (RFC 8659 §4.3): Ein Eintrag nur mit `issuewild` schränkt gewöhnliche Zertifikate nicht ein. Eine unbekannte Eigenschaft mit Critical-Flag sperrt dagegen jede CA. |
| DANE/TLSA | Optional. TLSA-Einträge unter `_443._tcp.<host>` werden gegen das verwaltete Zertifikat geprüft (Usage 0–3, Selector 0/1, Matching 0/1/2). Passt keiner, lehnen DANE-prüfende Clients ab: **Abweichung**. Ohne DNSSEC der Zone ist DANE wirkungslos, das steht dann dabei. |
| TLS-Zertifikat | Verbindung zu **jeder** öffentlichen Adresse (A und AAAA) mit SNI, Vergleich des ausgelieferten Zertifikats (SHA-256-Fingerabdruck) mit dem verwalteten. **Abweichung** heißt: Die Adresse zeigt auf einen anderen Server, oder nginx hat nach der Erneuerung nicht neu geladen. Stimmt es über IPv4, aber nicht über IPv6, steht das so da: Dann zeigen A- und AAAA-Eintrag auf verschiedene Server. Ist eine Adresse von hier gar nicht erreichbar, die andere aber in Ordnung, heißt das **Teilweise erreichbar**: ein Hinweis, kein Fehler, weil dem Container oft schlicht der IPv6-Weg fehlt. Wer das als Problem gemeldet haben will, schaltet es in den Einstellungen ein. Kann die Firewall keine NAT-Reflection, ist Port 443 von innen nicht erreichbar; dann in den Einstellungen auf *lokal gegen nginx* umstellen (prüft nur, ob nginx das richtige Zertifikat hat). |

**Zonen (DNSSEC)** (Tab 2): Geprüft wird bewusst die Zone (z. B. `example.org`) und nicht der einzelne Hostname. Die meisten Hostnamen sind Subdomains, die oft per CNAME auf eine DynDNS-Adresse zeigen; deren Zone gehört dem DynDNS-Anbieter und wird nicht bewertet. Proxavium sucht die Zone von unten nach oben über SOA-Einträge, die dem Namen selbst gehören, CNAME-Ketten werden dabei nicht verfolgt. Eine Zeile fasst alle Hostnamen derselben Zone zusammen.

| Status | Bedeutung |
|---|---|
| Gesichert | Signaturkette bis zur Root gültig |
| Nicht signiert | Zone nutzt kein DNSSEC, das ist kein Fehler. Sonderfall: Ist die Zone signiert, aber beim Registrar fehlt der DS-Eintrag, weist Proxavium eigens darauf hin. |
| Nicht öffentlich | Hostname existiert im öffentlichen DNS nicht, z. B. bei rein internen Namen |
| **Ungültig** | DNSSEC ist kaputt, etwa durch abgelaufene Signaturen oder einen falschen DS-Eintrag. Validierende Resolver liefern dann **gar keine Antwort**, und die Seite ist für viele Nutzer nicht erreichbar. Den Grund nennt der Resolver selbst (Extended DNS Errors). |
| Signatur läuft ab | Weniger als 20 % der Signaturlaufzeit übrig, das Neusignieren beim DNS-Anbieter hängt vermutlich |
| Uneinheitlich | Die Resolver kommen zu unterschiedlichen Ergebnissen, oft nur kurz nach einem Schlüsselwechsel |

**Interne Namen bleiben intern:** Hostnamen mit Endungen aus der Ausschlussliste (Standard: `local`, `lan`, `internal`, `home.arpa`, `localhost`; erweiterbar, z. B. um `fritz.box` oder eine interne Firmendomain) werden nie an die öffentlichen Resolver gesendet und erscheinen als „Intern“. Die Zone eines Hostnamens wird bei allen gewählten Resolvern ermittelt; kennt ein Resolver sie nicht (veralteter Cache, Filter), zählt die Antwort der anderen. Ergebnisse gelöschter oder deaktivierter Hosts verschwinden sofort; ist die Prüfung abgeschaltet, zeigt die Übersicht keine Warnungen.

**Verlauf** (Tab 3): Jeder Statuswechsel wird dauerhaft in PostgreSQL gespeichert (Tabelle `check_events`), nicht jeder Lauf. Der zuletzt bekannte Status je Thema liegt getrennt davon in `check_status`, damit nach dem Aufräumen alter Ereignisse kein unveränderter Zustand erneut gemeldet wird. Das hält den Verlauf lesbar: Man sieht, wann eine Zone ungültig wurde und wann sie wieder in Ordnung war. Aufbewahrung einstellbar (Standard 365 Tage). Auch Zertifikate (ausgestellt, fehlgeschlagen, läuft ab), Health-Checks (Server ausgefallen/zurück) und die nginx-Konfiguration (Anwenden fehlgeschlagen, ausstehend, wieder in Ordnung) stehen im Verlauf.

Geprüft wird beim Start, danach alle 6 Stunden (`PROXAVIUM_DNSSEC_INTERVAL`), neue Hostnamen innerhalb weniger Minuten und jederzeit über **Jetzt prüfen**. Probleme erscheinen zusätzlich in der Übersicht und als Symbol in der Host-Liste. Der Proxavium-Container braucht dafür ausgehend HTTPS zu den Resolvern und zu den eigenen öffentlichen Adressen.

### Benachrichtigungen

Unter **Einstellungen → Benachrichtigungen** legst du Kanäle an. Gemeldet wird **jeder Statuswechsel genau einmal**, Entwarnungen eingeschlossen: Eine Zone wird ungültig → eine Meldung; sie ist wieder in Ordnung → eine Meldung. Ein Lauf alle sechs Stunden erzeugt also keine Wiederholungen. Je Kanal wählst du, welche Arten gemeldet werden: DNSSEC, Adressen, CAA, DANE, TLS-Zertifikat, Zertifikate, Health-Checks, nginx-Konfiguration.

| Kanal | Angaben |
|---|---|
| E-Mail (SMTP) | Server, Port, STARTTLS/TLS/keine, Benutzer und Passwort, Absender, Empfänger |
| Webhook (JSON) | Adresse, optional Bearer-Token. POST mit `{"source":"proxavium","event":"tls","subject":"cs1.example.org","status":"mismatch","previous":"ok","problem":true,"message":"…","title":"…","time":"…","instance":"…"}`, passt zu n8n, Home Assistant oder eigenen Skripten |
| ntfy | Server (z. B. `https://ntfy.sh` oder eigene Instanz), Topic, optional Zugriffstoken. Probleme kommen mit Priorität „high“ |
| Gotify | Server, App-Token |
| Discord | Webhook-Adresse des Kanals (Kanal → Integrationen → Webhooks) |
| Telegram | Bot-Token (von @BotFather) und Chat-ID |

Passwörter, Tokens und die Discord-Adresse werden verschlüsselt gespeichert (`secret.key`). **Testen** schickt eine Testmeldung und zeigt den Fehler, wenn etwas nicht stimmt. Meldungen landen zuerst in einer Warteschlange in PostgreSQL (Tabelle `notify_queue`), und zwar in derselben Transaktion wie das Ereignis selbst (Transactional Outbox): Entweder sind Ereignis, Status und Meldung gespeichert oder nichts davon. So kann auch ein Neustart im falschen Moment keine Meldung verschlucken. Scheitert die Zustellung (Mailserver weg, ntfy nicht erreichbar), versucht Proxavium es mit wachsendem Abstand erneut: nach 1, 2, 4 … Minuten, höchstens alle sechs Stunden, nach zwölf Fehlversuchen wird die Meldung verworfen. Der erste Fehlversuch und das Verwerfen stehen im Protokoll, der Stand der Warteschlange unter den Kanälen. Der Absendername in Meldungen ist der Hostname des Containers; mit `PROXAVIUM_INSTANCE_NAME` lässt er sich setzen.

### Streams und Ports

Jeder Stream-Port muss in `docker-compose.yml` freigegeben sein, z. B. `"5432:5432"` oder `"53:53/udp"`. Bei sehr vielen Ports kann `network_mode: host` einfacher sein. Dann den `ports:`-Block entfernen und in `PROXAVIUM_DATABASE_URL` die Adresse der Datenbank anpassen.

### CrowdSec mit zentraler LAPI (z. B. OPNsense)

Proxavium schreibt seine nginx-Logs in einem Format, das der CrowdSec-Parser `crowdsecurity/nginx-logs` versteht. Ein optionaler CrowdSec-Container liest diese Logs mit und meldet Angriffe an deine zentrale LAPI. Dazu gehören Scans, Login-Brute-Force auf passwortgeschützte Hosts und bekannte CVE-Exploits. Gesperrt wird dann direkt auf der OPNsense durch deren Firewall-Bouncer, noch bevor die Pakete den Proxy erreichen. Im Proxy selbst läuft keine eigene LAPI und keine Datenbank. Alerts und Entscheidungen landen auf der OPNsense.

**Auf der OPNsense:**

1. *Dienste → CrowdSec → Einstellungen:* die LAPI auf der LAN-Adresse lauschen lassen statt auf `127.0.0.1` (Port standardmäßig 8080) und anwenden.
2. Eine Firewall-Regel anlegen, die den Proxy-Server auf TCP 8080 der OPNsense zulässt.
3. Per SSH einen Zugang für den Proxy anlegen:
   ```bash
   cscli machines add proxavium --password 'ein-langes-zufaelliges-passwort' -f /dev/null
   ```
   `-f /dev/null` ist wichtig. Ohne diese Option überschreibt `cscli` die Zugangsdaten des CrowdSec-Agenten der OPNsense selbst.

**Auf dem Proxy-Server** in der `.env`:

```env
COMPOSE_PROFILES=crowdsec
CROWDSEC_LAPI_URL=http://192.168.1.1:8080
CROWDSEC_AGENT_USER=proxavium
CROWDSEC_AGENT_PASSWORD=ein-langes-zufaelliges-passwort
```

Danach `docker compose up -d` ausführen. Prüfen kannst du es so:

```bash
docker compose exec crowdsec cscli metrics show acquisition parsers   # werden Zeilen gelesen und erkannt?
cscli machines list                                                   # auf der OPNsense: „proxavium“ sollte aktiv sein
```

Gut zu wissen:

- **Echte Client-IPs sind Pflicht.** Stehen in den Logs Adressen wie `172.18.0.1` statt der echten Besucher-IPs, verschleiert Docker die Herkunft. Das passiert z. B. bei IPv6 mit dem Userland-Proxy. Dann `network_mode: host` verwenden. Private Adressen stehen bei CrowdSec standardmäßig auf der Whitelist, sonst würde der Proxy sich selbst sperren.
- **Testen aus dem LAN löst nichts aus**, ebenfalls wegen dieser Whitelist. Zum Testen eine öffentliche Adresse verwenden, z. B. per Mobilfunk.
- Gesperrt wird nur Verkehr, der über die OPNsense läuft. Clients im selben Netz wie der Proxy umgehen die Sperre.
- Die Web-GUI auf Port 81 schreibt keine nginx-Logs. Liegt sie hinter einem Proxavium-Host (siehe unten), wird sie mit erfasst.

#### CrowdSec in der GUI: manuell melden und Meldungen ansehen

Unabhängig vom Log-Prozessor kann sich die GUI selbst an der LAPI anmelden, mit einem eigenen Zugang:

```bash
# auf der OPNsense / LAPI:
cscli machines add proxavium-gui --password 'ein-langes-zufaelliges-passwort' -f /dev/null
```

Danach in Proxavium unter **CrowdSec → Verbindung einrichten** die LAPI-Adresse (z. B. `http://192.168.1.1:8080`), `proxavium-gui` und das Passwort eintragen. Das Passwort wird verschlüsselt gespeichert.

- **Melden:** IP oder Netz (CIDR), Dauer (z. B. 4 Stunden, 7 Tage oder eigene Angaben wie `90m`/`14d`) und optional einen Grund eingeben. Proxavium schickt denselben Alert wie `cscli decisions add`, der Firewall-Bouncer der OPNsense sperrt dann innerhalb seines Abfrage-Intervalls.
- **Schutzmechanismen:** Proxavium warnt, wenn deine eigene IP im gesperrten Bereich liegt oder die Adresse auf einer CrowdSec-Allowlist steht. Netze größer als /8 (IPv4) bzw. /32 (IPv6) lehnt es ab.
- **Zuletzt gemeldet:** Alerts der letzten Stunde bis 30 Tage, auch die deines Log-Prozessors, mit Land, Netzbetreiber, Szenario und Restlaufzeit. Filter für „nur aktive Sperren“ und „nur manuelle“, Suche nach IP oder Netz, Aufheben einzelner Sperren. Community-Blocklisten werden ausgeblendet.
- Alle Meldungen und Aufhebungen stehen im Änderungsprotokoll von Proxavium.

### Bind Mounts statt Docker-Volumes

Funktioniert ohne `chown`: Beide Container starten als root und kümmern sich selbst um die Rechte.

```yaml
    volumes:
      - ./data/proxavium:/data                        # statt proxavium-data und proxavium-logs
      - ./data/postgres:/var/lib/postgresql/data    # db
      - ./data/proxavium/logs:/var/log/proxavium:ro     # crowdsec, falls genutzt
```

- Die Dateien unter `./data/proxavium` gehören auf dem Host root. Die htpasswd-Dateien gehören zusätzlich der Gruppe mit GID 101, das ist der nginx-Benutzer im Container. Zum Ansehen oder Sichern brauchst du also `sudo`.
- Postgres stellt die Rechte für `./data/postgres` beim Start selbst auf seinen eigenen Benutzer um (UID 70 im Alpine-Image).
- Ist der Ordner auf dem Host nur für root zugänglich (z. B. 700), ergänzt Proxavium beim Start das Recht zum Durchqueren (`o+x`). Ohne das kämen die nginx-Worker nicht an die Let's-Encrypt-Challenge und die Passwortdateien.
- Setze in der Compose-Datei **kein** `user:`, sonst darf nginx die Ports 80/443 nicht öffnen.
- **SELinux** (Fedora, RHEL, Rocky …): Bind Mounts mit `:Z` versehen, z. B. `./data/proxavium:/data:Z`.
- Ordner auf **NFS mit root_squash** funktionieren nicht, weil root im Container dort keine Schreibrechte hat.

## Sicherheit der GUI

Die GUI läuft auf Port 81 über unverschlüsseltes HTTP. Empfehlung:

- Port 81 nur im LAN oder VPN erreichbar machen. Die Vorlage bindet ihn standardmäßig an `127.0.0.1`, mit `PROXAVIUM_ADMIN_BIND` setzt du die LAN-IP.
- **Oder** die GUI über Proxavium selbst ausliefern: einen Proxy-Host `proxy.example.com` → `127.0.0.1:81` mit Let's Encrypt und einer Zugriffsliste anlegen. Danach `PROXAVIUM_SECURE_COOKIES=true` setzen und Port 81 nicht mehr nach außen freigeben.

Das Feld „Eigene nginx-Konfiguration“ erlaubt beliebige nginx-Direktiven. Jeder GUI-Benutzer ist deshalb faktisch Administrator des Proxys. Alle anderen Felder werden streng validiert, damit über sie keine Direktiven eingeschleust werden können.

## Umgebungsvariablen

| Variable | Standard | Bedeutung |
|---|---|---|
| `PROXAVIUM_DATABASE_URL` | – | PostgreSQL-Verbindung, z. B. `postgresql+psycopg://user:pw@host:5432/db` |
| `PROXAVIUM_DATA_DIR` | `/data` | Erzeugte Konfiguration, Zertifikate, Logs |
| `PROXAVIUM_ADMIN_USER` / `_PASSWORD` | leer | Ersten Admin automatisch anlegen |
| `PROXAVIUM_ADMIN_BIND` | `127.0.0.1` | Nur Compose: Adresse, an die Port 81 gebunden wird (z. B. die LAN-IP) |
| `PROXAVIUM_RELOAD_TIMEOUT` | `15` | Sekunden, die nginx zum Bestätigen eines Neuladens hat |
| `PROXAVIUM_ADMIN_PORT` | `81` | Port der GUI |
| `PROXAVIUM_SECURE_COOKIES` | `false` | `true`, wenn die GUI nur per HTTPS erreichbar ist |
| `PROXAVIUM_SECRET_KEY` | leer | Schlüssel für gespeicherte Geheimnisse; leer = `/data/secret.key` |
| `PROXAVIUM_SESSION_HOURS` | `12` | Gültigkeit einer Anmeldung |
| `PROXAVIUM_HEALTHCHECKS` | `true` | Aktive Health-Checks an/aus |
| `PROXAVIUM_IPV6` | automatisch | IPv6-Listener erzwingen (`true`/`false`) |
| `PROXAVIUM_DNSSEC_INTERVAL` | `6` | Stunden zwischen zwei automatischen DNSSEC-Prüfungen |
| `PROXAVIUM_DOH_CLOUDFLARE` / `_QUAD9` / `_GOOGLE` | offizielle Adressen | Andere DoH-Adresse für den jeweiligen Resolver |
| `PROXAVIUM_INSTANCE_NAME` | Container-Hostname | Name dieser Installation in Benachrichtigungen |
| `PROXAVIUM_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Vertrauenswürdige Proxys für `X-Forwarded-For` (für die richtige Client-IP im Protokoll). Nur eigene Proxys eintragen: Wer hier erlaubt ist, kann seine Client-IP fälschen – und damit auch die Login-Drossel umgehen |

### Sprache und Design

Proxavium gibt es auf **Deutsch und Englisch**. Die Sprache gilt für die ganze Installation (Oberfläche, API-Fehlertexte, Prüfungstexte, Benachrichtigungen), damit alles zusammenpasst; umschalten über die **Flaggen** unten in der Seitenleiste (Einstellung `language`, auch per `PUT /api/settings/language`). Deutsch ist der Quelltext; Englisch kommt aus zwei Wörterbüchern (`app/i18n_en.py` für das Backend, `app/static/i18n/en.json` für die Oberfläche). Der Server ersetzt die Texte der Oberfläche beim Ausliefern, es gibt keinen Build-Schritt. Ein Test prüft, dass kein Text ohne Übersetzung ist. Schon gespeicherte Verlaufseinträge behalten die Sprache, in der sie entstanden sind.

Eine weitere Sprache ergänzen: `app/i18n_<kürzel>.py` und `app/static/i18n/<kürzel>.json` nach dem Muster der englischen Dateien anlegen und das Kürzel in `app/i18n.py` (`LANGUAGES`) eintragen.

Das Design folgt standardmäßig der Systemeinstellung (hell/dunkel); der **Sonne/Mond-Schalter** unter dem Logo legt es pro Browser fest (gespeichert in `localStorage`).

Der Quellcode (Kommentare, Docstrings, Logmeldungen) ist durchgehend englisch; die Oberflächentexte sind auf Deutsch geschrieben und werden übersetzt.

### REST-API und API-Schlüssel

Die API läuft auf dem GUI-Port (`http://<ip>:81/api/…`), die interaktive Dokumentation unter `/api/docs`; Swagger UI wird lokal mitgeliefert, es braucht keinen Internetzugang im Browser. Zwei Wege zur Anmeldung:

- **Sitzung** (wie der Browser): `POST /api/auth/login` mit `{"username","password"}` (bei 2FA zusätzlich `"totp"`), danach Cookie `proxavium_session` mitsenden und bei allem außer GET den Header `X-Proxavium: 1` (CSRF-Schutz).
- **API-Schlüssel** (für Skripte, n8n, Monitoring): unter *Einstellungen → API* anlegen und als `Authorization: Bearer pxv_…` senden, ohne Cookie und ohne CSRF-Header. Jeder Schlüssel ist *nur lesen* oder *lesen und schreiben*, optional mit Ablaufdatum, jederzeit deaktivier- oder löschbar. Gespeichert wird nur ein Hash; der Schlüssel selbst wird genau einmal angezeigt. Aktionen per Schlüssel stehen im Protokoll mit dem Schlüsselnamen. Schlüssel verwalten geht nur per Sitzung, nie per Schlüssel.

```bash
curl -H "Authorization: Bearer pxv_…" http://<ip>:81/api/hosts
curl -H "Authorization: Bearer pxv_…" -X POST http://<ip>:81/api/checks/run
```

Im Sample-Compose ist Port 81 nur auf `127.0.0.1` gebunden; `PROXAVIUM_ADMIN_BIND=0.0.0.0` (oder die LAN-IP) öffnet ihn fürs Netz. Die API spricht Klartext-HTTP, also nur im vertrauenswürdigen Netz oder hinter einem eigenen HTTPS-Host nutzen.

### Hinweis zu certbot

certbot lässt nur eine Instanz je Konfigurationsverzeichnis zu. Proxavium führt deshalb alle certbot-Aufrufe (Ausstellen, Erneuern, Löschen) nacheinander aus; werden mehrere Zertifikate gleichzeitig angefordert, laufen sie der Reihe nach, der Status zeigt so lange „ausstehend“. Die Deprecation-Warnungen zu DSA, die certbot und die acme-Bibliothek derzeit ausgeben, sind harmlos und werden aus den Fehlermeldungen herausgefiltert.

### Logo

Das Logo (`app/static/img/`) ist eine Buchstabenmarke „Px“ in Inter ExtraBold, als Pfade eingebettet, damit es ohne installierte Schrift überall gleich aussieht. Inter steht unter der SIL Open Font License. Vorhanden sind `logo.svg` (Favicon, Seitenleiste), `wordmark.svg` (Schriftzug) und PNGs in 32, 180, 192 und 512 px.

## Aktualisieren

Neue Versionen und Sicherheitsupdates für den ganzen Stack (Proxavium, nginx, Debian-Pakete, certbot, Postgres, CrowdSec):

```bash
git pull                     # aktuelle Vorlagen und CrowdSec-Dateien (deine docker-compose.yml bleibt unberührt)
docker compose pull
docker compose up -d
```

Die laufende Version steht unten in der Seitenleiste. Datenbankänderungen spielt Proxavium beim Start selbst ein.

Wer das Image selbst baut (`build: .`), nimmt stattdessen `docker compose build --pull --no-cache && docker compose up -d` – ein einfaches `--build` verwendet das zwischengespeicherte `nginx:stable`.

## Datensicherung

Gesichert werden müssen die PostgreSQL-Datenbank (alle Einstellungen und der Prüf-Verlauf) und das Volume `/data`. Darin liegen die Zertifikate und **`secret.key`**. Ohne diese Datei lassen sich die gespeicherten DNS-API-Schlüssel und 2FA-Secrets nicht mehr entschlüsseln. Alternativ legst du den Schlüssel selbst fest (`PROXAVIUM_SECRET_KEY`) und bewahrst ihn im Passwortmanager auf. Die Logs im eigenen Volume `proxavium-logs` sind optional. Die nginx-Konfiguration wird bei jedem Start aus der Datenbank neu erzeugt.

Die Befehle laufen im Ordner mit deiner `docker-compose.yml`. `/data` wird direkt aus dem laufenden Dienst `proxavium` gelesen, die Sicherung hängt also nicht an Volume-Namen: Die ändern sich mit dem Compose-Projektnamen, und bei Bind Mounts gibt es gar kein Volume. Ein Befehl mit falschem Volume-Namen würde nicht scheitern – Docker legt dafür ein leeres Volume an, und `tar` schreibt ein gültiges, aber leeres Archiv.

```bash
(
  set -eu
  umask 077   # Ordner und Dateien nur für dich lesbar: private Schlüssel, secret.key, Passwort-Hashes
  mkdir -p backups
  part=$(mktemp -d "backups/partial.proxavium-$(date +%Y%m%d-%H%M%S)-XXXXXX")   # eindeutig, atomar mit Modus 700 angelegt; nach Abschluss umbenannt
  dir="backups/${part#backups/partial.}"
  docker compose exec -T db pg_dump -U proxavium -d proxavium --clean --if-exists > "$part/proxavium.sql"
  docker compose exec -T proxavium tar czf - -C /data --exclude=./logs . > "$part/proxavium-data.tgz"
  [ ! -e "$dir" ] || { echo "ERROR: $dir already exists" >&2; exit 1; }   # mv würde hineinschieben
  mv "$part" "$dir"
  echo "Backup written to $dir"
  # sollte secret.key zeigen (außer bei gesetztem PROXAVIUM_SECRET_KEY) und je Let's-Encrypt-Zertifikat einen Ordner
  tar tzf "$dir/proxavium-data.tgz" | grep -E '^\./(secret\.key|letsencrypt/live/[^/]+/)$' \
    || echo "WARNING: neither secret.key nor certificates in the archive - check the backup"
)
```

- Jeder Lauf schreibt in einen neuen Ordner `backups/proxavium-<Datum>-<Uhrzeit>-<Zufall>` und überschreibt nie ein älteres Backup. `mktemp -d` macht den Namen auch dann eindeutig, wenn automatisierte Läufe in derselben Sekunde starten (sonst würde `mv` den neuen Ordner *in* einen bestehenden verschieben), und legt ihn mit Modus `700` an. `umask` wirkt nur auf neu angelegte Dateien – eine vorhandene Datei behält beim Überschreiben ihre Rechte, das kann hier nicht passieren.
- Bis beide Dateien vollständig sind, heißt der Ordner `partial.proxavium-…`. `set -e` bricht beim ersten Fehler ab: Ein gescheiterter Lauf hinterlässt einen `partial.`-Ordner, das letzte gute Backup bleibt unberührt. `partial.`-Ordner löschen, nachdem du die Ursache geklärt hast.
- Das `-T` ist wichtig: Ohne legt Compose ein Terminal an und verfälscht den Binärdatenstrom. Die Klammern führen alles in einer Subshell aus, `umask` und `set -e` gelten in deiner Shell danach nicht weiter.
- Gab es `backups/` schon, behält der Ordner seine Rechte; die Backup-Ordner darin sind in jedem Fall `700`. Kopien außer Haus genauso geschützt aufbewahren, alte Ordner selbst löschen.

### Wiederherstellen

Auf demselben oder einem neuen Server, mit deiner `docker-compose.yml` und `.env` (ein gesetzter `PROXAVIUM_SECRET_KEY` muss derselbe sein wie vorher). `B` auf den Backup-Ordner setzen, der zurückgespielt werden soll:

```bash
B=backups/proxavium-20261208-120000-a1B2c3
docker compose stop proxavium
docker compose up -d --wait db
docker compose exec -T db psql -U proxavium -d proxavium -v ON_ERROR_STOP=1 -q < "$B/proxavium.sql"
docker compose run --rm --no-deps -T --entrypoint tar proxavium xzf - -C /data < "$B/proxavium-data.tgz"
docker compose up -d
docker compose exec proxavium python -m app.selfcheck
```

`app.selfcheck` prüft die Wiederherstellung: Datenbankschema, ob sich jedes gespeicherte Geheimnis mit dem aktuellen Schlüssel entschlüsseln lässt und ob zu jedem Zertifikat die Dateien und die certbot-Erneuerungskonfiguration da sind. Fehlt etwas, endet es mit Exit-Code 1.

Startet Proxavium mit einer Datenbank, die verschlüsselte Geheimnisse enthält, aber ohne `secret.key`, erzeugt es keinen neuen Schlüssel. Stattdessen erscheint eine Warnung in der Übersicht – so funktioniert das spätere Zurückspielen des richtigen Schlüssels noch.

### Sicherung testen

In einen Wegwerf-Stack unter anderem Projektnamen zurückspielen, und zwar in einer Kopie des Ordners, damit auch relative Bind Mounts woanders hinzeigen. `docker compose run` veröffentlicht keine Ports, das läuft also neben der Live-Installation:

```bash
B=backups/proxavium-20261208-120000-a1B2c3
mkdir -m 700 ~/pxv-restore-test && cp docker-compose.yml .env "$B"/proxavium.sql "$B"/proxavium-data.tgz ~/pxv-restore-test/
cd ~/pxv-restore-test
docker compose -p pxv-restore-test up -d --wait db
docker compose -p pxv-restore-test exec -T db psql -U proxavium -d proxavium -v ON_ERROR_STOP=1 -q < proxavium.sql
docker compose -p pxv-restore-test run --rm --no-deps -T --entrypoint tar proxavium xzf - -C /data < proxavium-data.tgz
docker compose -p pxv-restore-test run --rm --no-deps --entrypoint python proxavium -m app.selfcheck
docker compose -p pxv-restore-test down -v
```

**Absolute Bind-Mount-Pfade** (z. B. `/srv/proxavium/data:/data`) in der kopierten `docker-compose.yml` zeigen weiterhin auf die Live-Daten – in der Kopie vorher ändern, sonst überschreibt der Test deine Installation.

## Konfiguration exportieren und importieren

Unter *Einstellungen → Konfiguration exportieren und importieren* lässt sich die gesamte Konfiguration als eine JSON-Datei herunterladen und in dieselbe oder eine andere Proxavium-Instanz laden, z. B. für den Umzug auf einen neuen Server, für einen zweiten Proxy oder als lesbare Kopie in einer Versionsverwaltung.

**Was die Datei enthält:** DNS-Zugangsdaten, Zertifikate, Zugriffslisten, Benachrichtigungskanäle, Proxy-Hosts, Streams und die Einstellungen. Benutzer sind optional. Nicht enthalten: API-Schlüssel, Logs, Änderungsprotokoll und Prüfverlauf.

**Zwei Arten von Export:**

- *Ohne Geheimnisse* (Standard): nur die Konfiguration, keine API-Schlüssel der DNS-Anbieter, keine Passwörter der Zugriffslisten, keine Tokens der Kanäle, keine privaten Schlüssel. Die Datei ist lesbar und immer gleich sortiert, zwei Exporte lassen sich also mit `diff` vergleichen. Beim Import einer solchen Datei werden fehlende Geheimnisse von gleichnamigen lokalen Einträgen übernommen.
- *Mit Geheimnissen und Zertifikaten*: zusätzlich DNS-API-Schlüssel, Passwörter der Zugriffslisten, Tokens der Kanäle, die Zertifikatsdateien (bei Let's Encrypt die komplette certbot-Lineage inklusive Erneuerungskonfiguration und der ACME-Konten) und optional die Benutzer mit Passwort-Hashes und 2FA-Geheimnissen. Dieser Teil wird mit einer Passphrase von mindestens 12 Zeichen verschlüsselt (scrypt + AES-256-GCM) und ist seit Formatversion 2 kryptografisch an den Klartext-Teil der Datei gebunden – wer Hosts oder Zugriffslisten an der Verschlüsselung vorbei bearbeitet, macht die Datei ungültig. Dateien älterer Versionen (Format 1) lassen sich weiter importieren. Eine Datei, deren Kopf Geheimnisse ankündigt, deren verschlüsselter Teil aber entfernt wurde, wird abgelehnt, die Vorschau sagt deutlich, wenn eine Datei gar keine Geheimnisse enthält, und die automatischen Snapshots sind auf dieselbe Weise an ihren Inhalt gebunden. Ein Export mit Geheimnissen verlangt die erneute Eingabe deines Passworts (und des 2FA-Codes) und ist nur im Browser möglich, nicht per API-Schlüssel.

**Der Import** beginnt immer mit einer Vorschau: Proxavium prüft die Datei, spielt sie in einem Probelauf samt `nginx -t` durch und zeigt, was sich ändern würde, bevor irgendetwas angefasst wird. Zwei Modi:

- *Zusammenführen:* Neue Einträge kommen hinzu, unveränderte werden übersprungen. Bei jedem Konflikt (gleicher Name, überschneidende Domains, gleicher Port …) entscheidest du pro Eintrag, ob die lokale Fassung bleibt oder die aus der Datei übernommen wird; die Vorschau zeigt, welche Felder sich unterscheiden. Alles, was es nur hier gibt, bleibt erhalten.
- *Ersetzen:* Der Stand aus der Datei ersetzt die Konfiguration; Einträge, die es nur hier gibt, werden entfernt. Benutzer werden nie gelöscht, vorhandene ACME-Konten nie überschrieben.

<p align="center"><img src="docs/screenshots/de/transfer.png" alt="Import prüfen: Zusammenführen oder Ersetzen, Änderungsliste und Konfliktentscheidung je Eintrag" width="900"></p>

Einstellungen und Benutzer werden nur übernommen, wenn du die jeweilige Option anhakst. Importierte Werte durchlaufen dieselbe strenge Validierung wie die Formulare, und Shell-Befehle (certbot-Renewal-Hooks) werden aus importierten Erneuerungskonfigurationen entfernt. Let's-Encrypt-Zertifikate, deren Dateien nicht in der Datei stecken, lassen sich direkt nach dem Import neu anfordern. Lehnt nginx das Ergebnis ab, bleibt alles unverändert.

**Rückgängig machen:** Vor jedem Import sichert Proxavium den bisherigen Stand als Snapshot (`/data/snapshots`, mit dem Instanzschlüssel verschlüsselt, die fünf neuesten bleiben erhalten). *Wiederherstellen …* in der Liste „Stand vor früheren Importen“ spielt ihn zurück. Nach jedem Import läuft die Selbstprüfung (`app.selfcheck`, siehe [Wiederherstellen](#wiederherstellen)) und ihr Ergebnis wird angezeigt.

Dasselbe geht über die API (nur mit Sitzung, siehe `/api/docs`): `POST /api/transfer/export`, `POST /api/transfer/upload` (Datei + Passphrase → Token und Vorschau), `POST /api/transfer/plan`, `POST /api/transfer/apply`, `GET /api/transfer/snapshots`, `POST /api/transfer/snapshots/{name}/restore`.

Der Export ersetzt nicht die [Datensicherung](#datensicherung): `secret.key`, Verlauf und Logs sind nicht enthalten. Für den Ernstfall Datenbank und `/data` sichern.

## Wie es funktioniert

```
Browser ──► GUI/API (FastAPI, Port 81) ──► PostgreSQL
                     │
                     ├─ rendert nginx-Konfiguration (Jinja2) → /data/nginx/staging
                     ├─ nginx -t  ── Fehler? → DB-Rollback, Meldung im Formular
                     ├─ staging → live (atomar umbenannt), alte Version → backup
                     ├─ SIGHUP an nginx ── Fehler? → backup → live, erneut laden
                     ├─ Health-Checks → ausgefallene Server bekommen „down“
                     └─ certbot (Webroot) → Zertifikate in /data/letsencrypt
```

Ein Neuladen gilt erst als erfolgreich, wenn nginx neue Worker gestartet hat und alle alten keine neuen Verbindungen mehr annehmen. Bestätigt nginx das nicht innerhalb von 15 Sekunden (`PROXAVIUM_RELOAD_TIMEOUT`), rollt Proxavium zurück. Scheitert nach dem Neuladen das Speichern in der Datenbank, wird nginx ebenfalls auf den vorherigen Stand zurückgesetzt, damit Datenbank und laufende Konfiguration immer zusammenpassen.

Automatische Änderungen gehen nicht verloren, wenn das Anwenden gerade scheitert. Dazu gehören Statuswechsel der Health-Checks, neu ausgestellte Zertifikate, ein Start von Proxavium mit kurzzeitig nicht auflösbarem Backend und ein Abgleich nach einem fehlgeschlagenen Speichern. Proxavium versucht sie mit wachsendem Abstand (2, 4, 8 … höchstens 60 Sekunden) erneut und zeigt in der Übersicht eine Warnung, bis es geklappt hat.

Gut zu wissen: nginx löst Hostnamen von Ziel-Servern beim Laden der Konfiguration auf. Ist ein Hostname nicht auflösbar, wird die Änderung abgelehnt. Beim Start fällt Proxavium in diesem Fall auf die letzte funktionierende Konfiguration zurück, damit alle anderen Hosts weiterlaufen.

## Entwicklung

```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt pytest
# lokale Postgres-DB + nginx vorausgesetzt (Proxavium startet und verwaltet nginx selbst)
export PROXAVIUM_DATABASE_URL=postgresql+psycopg://proxavium:proxavium@localhost/proxavium
export PROXAVIUM_DATA_DIR=/tmp/proxavium PROXAVIUM_STOP_NGINX_ON_EXIT=false
uvicorn app.main:app --port 8181 --reload

# Tests (eigene Test-Datenbank, nutzt nginx -t)
PROXAVIUM_TEST_DATABASE_URL=postgresql+psycopg://proxavium:proxavium@localhost/proxavium_test pytest
```

Die Tests leeren die Test-Datenbank. Deshalb muss deren Name auf `_test` enden, und `PROXAVIUM_DATABASE_URL` wird bewusst ignoriert.

Die Oberfläche ist reines HTML/CSS mit [Alpine.js](https://alpinejs.dev) (liegt im Repo). Es gibt keinen Build-Schritt.

GitHub Actions führt bei jedem Push und Pull Request die Tests aus (Python 3.11 und 3.13, PostgreSQL, echtes `nginx -t`). Pushes auf `main` veröffentlichen das Image `edge`; ein Release entsteht durch einen Versions-Tag:

```bash
git tag v1.2.0 && git push origin v1.2.0   # baut und veröffentlicht :1.2.0, :1.2 und :latest
```

## Noch nicht enthalten / Ideen

- Pfad-basiertes Routing mit eigenen Zielen pro `location` über die GUI (heute über „Eigene Konfiguration“ möglich)
- Rollen (nur lesen / Admin), 2FA-Pflicht für alle Benutzer, feinere API-Schlüssel-Rechte (je Bereich statt lesen/schreiben)
- Weitere DNS-Anbieter (z. B. Strato, all-inkl) – für viele gibt es noch kein zuverlässiges certbot-Plugin
- Datenbank-Migrationen mit Alembic für künftige Schema-Änderungen (bisher legt Proxavium fehlende Tabellen und Spalten beim Start selbst an)
- Verwaltung mehrerer Proxy-Server über Agents

## Lizenz

MIT
