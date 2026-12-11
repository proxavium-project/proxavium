<p align="center"><img src="app/static/img/wordmark.svg" alt="Proxavium" width="320"></p>

# Proxavium – Beyond Reverse Proxy.

*English · [Deutsch](README.de.md) · Website: [proxavium.com](https://proxavium.com)*

[![Build](https://github.com/proxavium-project/proxavium/actions/workflows/docker.yml/badge.svg)](https://github.com/proxavium-project/proxavium/actions/workflows/docker.yml) [![Image](https://img.shields.io/badge/image-ghcr.io%2Fproxavium--project%2Fproxavium-blue)](https://github.com/proxavium-project/proxavium/pkgs/container/proxavium) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Manage. Secure. Monitor.**

Proxavium is an open-source, self-hosted edge management platform that combines NGINX reverse proxy management, load balancing, automated certificate management, integrated security, DNS and TLS monitoring, and multi-channel notifications in a single web interface.

Built for homelabs, professional IT environments and enterprise infrastructure.

No subscriptions. No cloud dependencies for the management platform. No feature paywalls. MIT licensed.

Everything ships in one Docker Compose stack: nginx, the web interface and PostgreSQL.

<p align="center"><img src="docs/screenshots/en/hosts.png" alt="Proxavium: list of proxy hosts with target systems, health checks and TLS status" width="900"></p>

## Features

- **Proxy hosts:** several domains per host (wildcards included), WebSockets, upload limit and timeouts. Optionally a **target system** (e.g. `DOCKERSRV22`) as its own column to sort and filter by.
- **Load balancing:** several upstream servers with weights and backup servers. Methods: round robin, least connections, IP hash or random.
- **Active health checks:** Proxavium probes the backends itself via HTTP or TCP. Failed servers are taken out of rotation automatically and put back once they recover. nginx Open Source cannot do this on its own.
- **Redirects:** 301, 302, 307 or 308, optionally keeping path and query string.
- **Let's Encrypt:** request a certificate with one click. Renewal runs automatically 30 days before expiry. A staging environment can be enabled. Two challenge types are available:
  - *HTTP challenge* over port 80.
  - *DNS challenge* via the API of your DNS provider: IONOS, Hetzner, INWX, netcup, Cloudflare, deSEC, DigitalOcean, OVH or your own DNS server via RFC 2136. This also enables **wildcard certificates** and servers that are not reachable from the internet. API keys are stored encrypted.
- **Selectable key type:** ECDSA P-384 by default – following Let's Encrypt's December 2026 recommendation – or ECDSA P-256 and RSA 3072/4096. Existing certificates can be switched via the ⋯ menu; the new type applies at the next renewal, or immediately on request.
- **View and export certificates:**
  - Detail view with domains, validity, issuer, key type, fingerprints and the complete chain, including a check whether the chain is complete and the key matches.
  - Export as `fullchain.pem`, `cert.pem`, `chain.pem`, `privkey.pem`, as a bundle (key + chain, e.g. for HAProxy) or as **PFX/PKCS#12** with a password. PFX is available in modern (AES-256) or legacy Windows (3DES) flavour.
  - Exporting the private key requires re-entering the password and, if enabled, the 2FA code. Every export is written to the audit log.
- **Verified backend TLS (optional):** for HTTPS backends Proxavium can check the backend certificate against the public certificate authorities (`proxy_ssl_verify`, also used by the health checks). Off by default, so self-signed backends keep working.
- **HTTP/3 (QUIC)** per host. Proxavium detects on its own whether the nginx in the image supports it.
- **Upload your own certificates.** Proxavium verifies that key and certificate match and reads domains and expiry date.
- **Access lists:** IP rules (allow/deny, CIDR) and users with passwords (basic auth, bcrypt). Both can be combined as "IP **and** password" or "IP **or** password". They also protect redirect hosts, and a list that loses all its entries locks the hosts behind it instead of opening them (fail closed).
- **TCP/UDP streams** with load balancing, health checks and IP rules, e.g. for databases, MQTT, SSH or DNS.
- **Safe apply:** every change is validated with `nginx -t` first. If nginx rejects it, the database change is rolled back as well and the error is shown right in the form. If the reload itself fails (e.g. because a port is in use), Proxavium restores the previous configuration automatically.
- **Custom nginx directives** per host for special cases, validated the same way.
- **Logs and audit log:** access and error log per host, stream log and a change log (who changed what, when). Log files are rotated automatically.
- **Export and import of the whole configuration** as JSON, optionally with secrets, certificates and users (encrypted with a passphrase). Import with preview incl. `nginx -t`, mode *merge* (decide each conflict) or *replace*, automatic snapshot before each import that can be restored with one click.
- **Two-factor authentication (TOTP)** with any authenticator app, plus recovery codes. Another admin can reset 2FA if a phone is lost.
- **Multiple users** with login. Passwords are hashed with scrypt, sessions are server-side. CSRF protection and a brute-force throttle are included.
- **German and English**, light and dark theme.
- **REST API** for everything, with API keys for scripts and interactive documentation at `/api/docs` (works offline).
- **CrowdSec integration (optional):**
  - A log processor container reads the nginx logs and reports attacks to your central LAPI, e.g. on OPNsense.
  - On the **CrowdSec** page in the GUI you can report IPs or networks manually (like `cscli decisions add`), see recently reported addresses with country, network operator and remaining time, and lift bans again.
- **External DNS and TLS checks:** DNSSEC of the responsible zone, public A/AAAA records against your expected address (IP or DynDNS name), CAA (may Let's Encrypt issue?), optional DANE/TLSA and a comparison of the TLS certificate actually served with the managed one. Queries go via DNS-over-HTTPS to Cloudflare, Quad9 and Google.
- **History and notifications:** webhook addresses are stored encrypted (they often contain the access token, e.g. Slack or n8n), SMTP connections verify the server certificate by default, and error messages never store response bodies of external services - only fixed error texts such as the status code, scrubbed of secrets, reach logs and the audit log. Every status change (checks, certificates, health checks, nginx configuration) is stored permanently in PostgreSQL and sent to the configured channels: e-mail (SMTP), webhook (JSON), ntfy, Gotify, Discord, Telegram.
- **Watchdog:** if nginx crashes it is restarted automatically. A Docker health check is included as well.

## Screenshots

| | |
|---|---|
| <img src="docs/screenshots/en/overview.png" alt="Overview"> | <img src="docs/screenshots/en/host-edit.png" alt="Editing a host"> |
| **Overview:** nginx status, health checks and open DNS/TLS findings at a glance | **Load balancing:** several upstream servers with weights and a backup server |
| <img src="docs/screenshots/en/checks.png" alt="DNS and TLS checks"> | <img src="docs/screenshots/en/certificates.png" alt="Certificates"> |
| **DNS & TLS:** DNSSEC, addresses, CAA, DANE and the served certificate per hostname | **Certificates:** Let's Encrypt via HTTP or DNS challenge, plus your own certificates |
| <img src="docs/screenshots/en/streams.png" alt="TCP/UDP streams"> | <img src="docs/screenshots/en/hosts-dark.png" alt="Dark theme"> |
| **TCP/UDP streams** with health checks and access lists | **Dark theme**, following the system setting or switched per browser |

*The screenshots show a demo installation with example domains and addresses.*

## Quick start

```bash
git clone https://github.com/proxavium-project/proxavium.git && cd proxavium
cp docker-compose.sample.yml docker-compose.yml   # template - adjust to your environment afterwards
cp .env.example .env                              # set POSTGRES_PASSWORD!
docker compose up -d
```

Compose pulls the prebuilt image `ghcr.io/proxavium-project/proxavium` (amd64 and arm64, e.g. Raspberry Pi 4/5). The bundled `docker-compose.sample.yml` is only a template; your own `docker-compose.yml` is ignored by Git, so updates never overwrite it.

| Image tag | Contents |
|---|---|
| `latest` | Current release – recommended |
| `1.2`, `1.2.3` | A fixed release line or version |
| `edge` | Current state of the `main` branch, for testing |

Every image goes through a release gate before its tags move: dependencies and repository are scanned (pip-audit, Trivy) on the exact commit, both platform images are built once as a candidate in a separate candidate package, scanned by digest, and only a clean candidate is promoted to the release tags - never rebuilt. Rejected candidates are removed right away, remaining ones after seven days. `latest` and the `X.Y` tags only ever move for stable releases; a pre-release such as `v1.2.0-rc1` gets exactly its own tags. Every build applies the current Debian security updates on top of the base image, and release images are rebuilt weekly through the same gate, so they always contain the latest security updates of `nginx:stable` and Debian. To build the image yourself instead, replace `image:` with `build: .` in `docker-compose.yml` and run `docker compose up -d --build`.

By default the web GUI is reachable **only on the server itself** (`127.0.0.1:81`). For access from the LAN, put the LAN IP of the server into `.env`, e.g. `PROXAVIUM_ADMIN_BIND=192.168.1.10`.

Then open `http://<server>:81` and create the first administrator. Alternatively set `PROXAVIUM_ADMIN_USER` and `PROXAVIUM_ADMIN_PASSWORD` in `.env`.

| Port | Purpose |
|------|---------|
| 80   | HTTP (also for the Let's Encrypt challenge) |
| 443  | HTTPS |
| 81   | Web GUI |

### Creating the first host

1. Under **Proxy hosts** click **+ Add host**.
2. Enter a domain, e.g. `cloud.example.com`, and the upstream server, e.g. `192.168.1.20:8080`.
3. In the **TLS / HTTPS** tab choose "Request a new Let's Encrypt certificate".
4. Save. The host is active via HTTP immediately. As soon as the certificate arrives, usually within seconds, Proxavium enables HTTPS including the redirect automatically.

For Let's Encrypt to work, the domain must point to this server in DNS and port 80 must be reachable from the internet.

### Certificates via DNS challenge (e.g. IONOS)

1. Create an API key at your DNS provider. For **IONOS**: in the [developer portal](https://developer.hosting.ionos.de) under "API Keys". You get a *public prefix* and a *secret key*.
2. In Proxavium under **Certificates → DNS credentials** create a credential, pick the provider and enter both values.
3. Under **+ Let's Encrypt** (or directly in the host under *TLS / HTTPS*) choose "DNS API". Wildcards such as `*.example.com` are now possible.

certbot creates a TXT record `_acme-challenge`, waits for the configured propagation time, lets Let's Encrypt verify it and removes the record again. If issuance fails with "NXDOMAIN" or "incorrect TXT record", increase the wait time on the DNS credential, e.g. to 120 seconds. The credentials exist as a file on disk (mode 600) only while certbot runs; otherwise they are stored encrypted in the database only.

### Two-factor authentication

Under **Settings → Two-factor authentication → Set up**, scan the QR code with an authenticator app (e.g. Aegis, 2FAS, Google or Microsoft Authenticator, Bitwarden) and confirm the code. Proxavium then shows **10 recovery codes once**. Each of them replaces the app code one time. Keep them in your password manager.

- Each app code is valid only once. After setting up, wait for the next code before signing in again.
- Lost your phone? Sign in with a recovery code or have another admin click *Settings → Users → Reset 2FA*.
- Server and phone clocks must be correct; ±30 seconds are tolerated.

### HTTP/3 (QUIC)

Enable it in the host under **TLS / HTTPS → Enable HTTP/3 (QUIC)**. This is only possible for hosts with a certificate. Additionally required:

1. Expose the UDP port in `docker-compose.yml`: `- "443:443/udp"`.
2. Forward **UDP 443** to the proxy on your firewall / OPNsense, not just TCP.

Proxavium generates a QUIC listener and the `Alt-Svc` header that tells browsers HTTP/3 is available. The `reuseport` option appears exactly once in the configuration, as nginx requires. If UDP does not get through, browsers simply keep using HTTP/2. You can verify it in the browser's developer tools (the "Protocol" column shows `h3`) or with `curl --http3 -I https://your-domain`.

Whether your nginx supports HTTP/3 is shown under *Settings → nginx*. The official `nginx:stable` image ships the module.

### DNS and TLS checks

The **DNS & TLS** page checks the hostnames of all active proxy hosts the way a visitor sees them. DNS queries go via **DNS-over-HTTPS** (port 443) to the large public validating resolvers **Cloudflare, Quad9 and Google**. Over port 53 the query would often never reach them, because e.g. OPNsense redirects DNS to its own resolver. Under *Settings* on that page you can deselect resolvers and add your own DoH resolver.

**Hostnames** (tab 1), one row per hostname:

| Check | What is checked |
|---|---|
| DNSSEC | Status of the responsible zone, see below |
| Addresses | Public A/AAAA records (CNAME chains resolved). With an *expected address* configured (one or more IPs or a DynDNS name), every deviating address is reported as a **mismatch**, typical for stale records or wrong CNAME targets. Without an expectation the addresses are only displayed. |
| CAA | CAA records per RFC 8659 (from the name upwards to the first hit). If the host uses a Let's Encrypt certificate and `letsencrypt.org` is missing from `issue` or `issuewild`, the next renewal is bound to fail: **blocked**. No CAA is not an error; neither is a record with only `iodef`/contact properties (no restriction). `issuewild` applies to wildcard names only (RFC 8659 §4.3): a record with only `issuewild` does not restrict ordinary certificates. An unknown property with the critical flag, however, blocks every CA. |
| DANE/TLSA | Optional. TLSA records under `_443._tcp.<host>` are checked against the managed certificate (usage 0–3, selector 0/1, matching 0/1/2). If none matches, DANE-validating clients reject the connection: **mismatch**. Without DNSSEC on the zone DANE is ineffective, which is noted. |
| TLS certificate | Connection to **every** public address (A and AAAA) with SNI, comparing the served certificate (SHA-256 fingerprint) with the managed one. **Mismatch** means: the address points to another server, or nginx did not reload after renewal. If it matches over IPv4 but not over IPv6, it says so: A and AAAA then point to different servers. If one address is unreachable from here but the other is fine, the status is **partially reachable**: a hint, not an error, because the container often simply lacks an IPv6 route. If you want that reported as a problem, enable it in the settings. If your firewall cannot do NAT reflection, port 443 is not reachable from inside; then switch to *locally against nginx* in the settings (only verifies that nginx serves the right certificate). |

**Zones (DNSSEC)** (tab 2): deliberately the zone (e.g. `example.org`) is checked, not the individual hostname. Most hostnames are subdomains that often point to a DynDNS address via CNAME; that zone belongs to the DynDNS provider and is not evaluated. Proxavium finds the zone bottom-up via SOA records owned by the name itself; CNAME chains are not followed. One row summarises all hostnames of the same zone.

| Status | Meaning |
|---|---|
| Secure | Signature chain valid up to the root |
| Unsigned | Zone does not use DNSSEC, which is not an error. Special case: if the zone is signed but the DS record is missing at the registrar, Proxavium points that out explicitly. |
| Not public | Hostname does not exist in public DNS, e.g. purely internal names |
| **Bogus** | DNSSEC is broken, e.g. expired signatures or a wrong DS record. Validating resolvers then return **no answer at all**, and the site is unreachable for many users. The resolver names the reason itself (Extended DNS Errors). |
| Signature expiring | Less than 20 % of the signature lifetime left; re-signing at the DNS provider is probably stuck |
| Inconsistent | The resolvers disagree, often only briefly after a key rollover |

**Internal names stay internal:** hostnames with suffixes from the exclusion list (default: `local`, `lan`, `internal`, `home.arpa`, `localhost`; extensible, e.g. with `fritz.box` or an internal company domain) are never sent to the public resolvers and appear as "Internal". The zone of a hostname is determined at all selected resolvers; if one does not know it (stale cache, filter), the answers of the others count. Results of deleted or disabled hosts disappear immediately; with the check disabled, the overview shows no warnings.

**History** (tab 3): every status change is stored permanently in PostgreSQL (table `check_events`), not every run. The last known status per subject is kept separately in `check_status`, so that cleaning up old events never causes an unchanged state to be reported again. This keeps the history readable: you can see when a zone became bogus and when it was fine again. Retention is configurable (default 365 days). Certificates (issued, failed, expiring), health checks (server down/back) and the nginx configuration (apply failed, pending, ok again) appear in the history as well.

Checks run at startup, then every 6 hours (`PROXAVIUM_DNSSEC_INTERVAL`), for new hostnames within a few minutes, and at any time via **Check now**. Problems also appear in the overview and as an icon in the host list. The Proxavium container needs outbound HTTPS to the resolvers and to its own public addresses for this.

### Notifications

Under **Settings → Notifications** you create channels. **Every status change is reported exactly once**, all-clears included: a zone becomes bogus → one message; it is fine again → one message. A run every six hours therefore produces no repeats. Per channel you choose which kinds are reported: DNSSEC, addresses, CAA, DANE, TLS certificate, certificates, health checks, nginx configuration.

| Channel | Settings |
|---|---|
| E-mail (SMTP) | Server, port, STARTTLS/TLS/none, user and password, sender, recipient |
| Webhook (JSON) | URL, optional bearer token. POST with `{"source":"proxavium","event":"tls","subject":"cs1.example.org","status":"mismatch","previous":"ok","problem":true,"message":"…","title":"…","time":"…","instance":"…"}`, suitable for n8n, Home Assistant or your own scripts |
| ntfy | Server (e.g. `https://ntfy.sh` or your own instance), topic, optional access token. Problems are sent with priority "high" |
| Gotify | Server, app token |
| Discord | Webhook URL of the channel (channel → Integrations → Webhooks) |
| Telegram | Bot token (from @BotFather) and chat ID |

Passwords, tokens and the Discord URL are stored encrypted (`secret.key`). **Test** sends a test message and shows the error if something is wrong. Messages first go into a queue in PostgreSQL (table `notify_queue`), in the same transaction as the event itself (transactional outbox): either event, status and message are stored, or none of them. So even a restart at the wrong moment cannot swallow a message. If delivery fails (mail server down, ntfy unreachable), Proxavium retries with growing intervals: after 1, 2, 4 … minutes, at most every six hours; after twelve failed attempts the message is dropped. The first failure and the drop are written to the audit log; the queue status is shown below the channels. The sender name in messages is the container hostname; it can be set with `PROXAVIUM_INSTANCE_NAME`.

### Streams and ports

Every stream port must be exposed in `docker-compose.yml`, e.g. `"5432:5432"` or `"53:53/udp"`. With very many ports, `network_mode: host` may be simpler. Then remove the `ports:` block and adjust the database address in `PROXAVIUM_DATABASE_URL`.

### CrowdSec with a central LAPI (e.g. OPNsense)

Proxavium writes its nginx logs in a format understood by the CrowdSec parser `crowdsecurity/nginx-logs`. An optional CrowdSec container reads these logs and reports attacks to your central LAPI. This covers scans, login brute force on password-protected hosts and known CVE exploits. Blocking then happens directly on OPNsense through its firewall bouncer, before packets even reach the proxy. The proxy itself runs no LAPI and no database of its own. Alerts and decisions live on OPNsense.

**On OPNsense:**

1. *Services → CrowdSec → Settings:* make the LAPI listen on the LAN address instead of `127.0.0.1` (port 8080 by default) and apply.
2. Create a firewall rule allowing the proxy server to reach TCP 8080 on OPNsense.
3. Via SSH, create a machine account for the proxy:
   ```bash
   cscli machines add proxavium --password 'a-long-random-password' -f /dev/null
   ```
   `-f /dev/null` matters. Without it, `cscli` overwrites the credentials of OPNsense's own CrowdSec agent.

**On the proxy server** in `.env`:

```env
COMPOSE_PROFILES=crowdsec
CROWDSEC_LAPI_URL=http://192.168.1.1:8080
CROWDSEC_AGENT_USER=proxavium
CROWDSEC_AGENT_PASSWORD=a-long-random-password
```

Then run `docker compose up -d`. Verify with:

```bash
docker compose exec crowdsec cscli metrics show acquisition parsers   # are lines read and parsed?
cscli machines list                                                   # on OPNsense: "proxavium" should be active
```

Good to know:

- **Real client IPs are mandatory.** If the logs show addresses like `172.18.0.1` instead of real visitor IPs, Docker is masking the origin. This happens e.g. with IPv6 and the userland proxy. Use `network_mode: host` in that case. Private addresses are whitelisted in CrowdSec by default, otherwise the proxy would ban itself.
- **Testing from the LAN triggers nothing**, for the same whitelist reason. Test from a public address, e.g. via mobile data.
- Only traffic passing through OPNsense is blocked. Clients in the same network as the proxy bypass the ban.
- The web GUI on port 81 writes no nginx logs. If it sits behind a Proxavium host (see below), it is covered.

#### CrowdSec in the GUI: report manually and view alerts

Independent of the log processor, the GUI itself can sign in to the LAPI with its own account:

```bash
# on OPNsense / the LAPI:
cscli machines add proxavium-gui --password 'a-long-random-password' -f /dev/null
```

Then in Proxavium under **CrowdSec → Set up connection** enter the LAPI address (e.g. `http://192.168.1.1:8080`), `proxavium-gui` and the password. The password is stored encrypted.

- **Report:** enter an IP or network (CIDR), a duration (e.g. 4 hours, 7 days or custom values like `90m`/`14d`) and optionally a reason. Proxavium sends the same alert as `cscli decisions add`; the OPNsense firewall bouncer then blocks within its polling interval.
- **Safeguards:** Proxavium warns if your own IP falls into the banned range or the address is on a CrowdSec allowlist. Networks larger than /8 (IPv4) or /32 (IPv6) are rejected.
- **Recently reported:** alerts from the last hour up to 30 days, including those of your log processor, with country, network operator, scenario and remaining time. Filters for "active bans only" and "manual only", search by IP or network, lifting individual bans. Community blocklists are hidden.
- All reports and lifted bans are written to Proxavium's audit log.

### Bind mounts instead of Docker volumes

Works without `chown`: both containers start as root and take care of permissions themselves.

```yaml
    volumes:
      - ./data/proxavium:/data                        # instead of proxavium-data and proxavium-logs
      - ./data/postgres:/var/lib/postgresql/data    # db
      - ./data/proxavium/logs:/var/log/proxavium:ro     # crowdsec, if used
```

- The files under `./data/proxavium` are owned by root on the host. The htpasswd files additionally belong to the group with GID 101, the nginx user in the container. So you need `sudo` to view or back them up.
- Postgres adjusts the permissions of `./data/postgres` to its own user at startup (UID 70 in the Alpine image).
- If the folder on the host is accessible to root only (e.g. 700), Proxavium adds the traverse permission (`o+x`) at startup. Without it the nginx workers could not reach the Let's Encrypt challenge and the password files.
- Do **not** set `user:` in the Compose file, otherwise nginx may not open ports 80/443.
- **SELinux** (Fedora, RHEL, Rocky …): add `:Z` to bind mounts, e.g. `./data/proxavium:/data:Z`.
- Folders on **NFS with root_squash** do not work, because root in the container has no write access there.

## Securing the GUI

The GUI runs on port 81 over plain HTTP. Recommendation:

- Make port 81 reachable only from the LAN or a VPN. The template binds it to `127.0.0.1` by default; `PROXAVIUM_ADMIN_BIND` sets the LAN IP.
- **Or** serve the GUI through Proxavium itself: create a proxy host `proxy.example.com` → `127.0.0.1:81` with Let's Encrypt and an access list. Then set `PROXAVIUM_SECURE_COOKIES=true` and stop exposing port 81.

The "Custom nginx configuration" field allows arbitrary nginx directives. Every GUI user is therefore effectively an administrator of the proxy. All other fields are validated strictly so no directives can be injected through them.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `PROXAVIUM_DATABASE_URL` | – | PostgreSQL connection, e.g. `postgresql+psycopg://user:pw@host:5432/db` |
| `PROXAVIUM_DATA_DIR` | `/data` | Generated configuration, certificates, logs |
| `PROXAVIUM_ADMIN_USER` / `_PASSWORD` | empty | Create the first admin automatically |
| `PROXAVIUM_ADMIN_BIND` | `127.0.0.1` | Compose only: address port 81 is bound to (e.g. the LAN IP) |
| `PROXAVIUM_RELOAD_TIMEOUT` | `15` | Seconds nginx has to confirm a reload |
| `PROXAVIUM_ADMIN_PORT` | `81` | GUI port |
| `PROXAVIUM_SECURE_COOKIES` | `false` | `true` if the GUI is reachable via HTTPS only |
| `PROXAVIUM_SECRET_KEY` | empty | Key for stored secrets; empty = `/data/secret.key` |
| `PROXAVIUM_SESSION_HOURS` | `12` | Session lifetime |
| `PROXAVIUM_HEALTHCHECKS` | `true` | Active health checks on/off |
| `PROXAVIUM_IPV6` | automatic | Force IPv6 listeners (`true`/`false`) |
| `PROXAVIUM_DNSSEC_INTERVAL` | `6` | Hours between two automatic DNSSEC checks |
| `PROXAVIUM_DOH_CLOUDFLARE` / `_QUAD9` / `_GOOGLE` | official addresses | Alternative DoH URL for the respective resolver |
| `PROXAVIUM_INSTANCE_NAME` | container hostname | Name of this installation in notifications |
| `PROXAVIUM_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted proxies for `X-Forwarded-For` (for the correct client IP in the audit log). Only list proxies you control: anyone allowed here can spoof their client IP and with it the login throttle |

### Language and theme

Proxavium is available in **German and English**. The language applies to the whole installation (UI, API error texts, check texts, notifications) so everything matches; switch with the **flags** at the bottom of the sidebar (setting `language`, also via `PUT /api/settings/language`). German is the source text; English comes from two dictionaries (`app/i18n_en.py` for the backend, `app/static/i18n/en.json` for the UI). The server substitutes the UI texts when serving; there is no build step. A test verifies that no text is left without a translation. History entries already stored keep the language they were created in.

Adding another language: create `app/i18n_<code>.py` and `app/static/i18n/<code>.json` following the English files and add the code to `LANGUAGES` in `app/i18n.py`.

The theme follows the system preference (light/dark) by default; the **sun/moon switch** below the logo sets it per browser (stored in `localStorage`).

Source code (comments, docstrings, log messages) is entirely in English; UI texts are written in German and translated.

### REST API and API keys

The API runs on the GUI port (`http://<ip>:81/api/…`), the interactive documentation at `/api/docs`; Swagger UI is bundled locally, no internet access is needed in the browser. Two ways to authenticate:

- **Session** (like the browser): `POST /api/auth/login` with `{"username","password"}` (plus `"totp"` with 2FA enabled), then send the cookie `proxavium_session` and, for everything except GET, the header `X-Proxavium: 1` (CSRF protection).
- **API key** (for scripts, n8n, monitoring): create under *Settings → API* and send as `Authorization: Bearer pxv_…`, without cookie and without CSRF header. Each key is *read-only* or *read and write*, optionally with an expiry date, and can be disabled or deleted at any time. Only a hash is stored; the key itself is shown exactly once. Actions via key appear in the audit log with the key name. Managing keys is only possible via session, never via key.

```bash
curl -H "Authorization: Bearer pxv_…" http://<ip>:81/api/hosts
curl -H "Authorization: Bearer pxv_…" -X POST http://<ip>:81/api/checks/run
```

In the sample Compose file port 81 is bound to `127.0.0.1` only; `PROXAVIUM_ADMIN_BIND=0.0.0.0` (or the LAN IP) opens it to the network. The API speaks plain HTTP, so use it only in a trusted network or behind your own HTTPS host.

### Note on certbot

certbot allows only one instance per configuration directory. Proxavium therefore runs all certbot calls (issue, renew, delete) one after another; if several certificates are requested at once they are processed in sequence and the status shows "pending" meanwhile. The DSA deprecation warnings currently emitted by certbot and the acme library are harmless and are filtered out of the error messages.

### Logo

The logo (`app/static/img/`) is a "Px" letter mark in Inter ExtraBold, embedded as paths so it looks the same everywhere without the font installed. Inter is licensed under the SIL Open Font License. Available: `logo.svg` (favicon, sidebar), `wordmark.svg` and PNGs in 32, 180, 192 and 512 px.

## Updating

New releases and security updates for the whole stack (Proxavium, nginx, Debian packages, certbot, Postgres, CrowdSec):

```bash
git pull                     # updated templates and CrowdSec files (your docker-compose.yml stays untouched)
docker compose pull
docker compose up -d
```

The running version is shown at the bottom of the sidebar. Database changes are applied automatically at startup.

If you build the image yourself (`build: .`), use `docker compose build --pull --no-cache && docker compose up -d` instead – a plain `--build` reuses the cached `nginx:stable`.

## Backup

Back up the PostgreSQL database (all settings and the check history) and the `/data` volume. It holds the certificates and **`secret.key`**. Without that file the stored DNS API keys and 2FA secrets can no longer be decrypted. Alternatively set the key yourself (`PROXAVIUM_SECRET_KEY`) and keep it in your password manager. The logs in the separate `proxavium-logs` volume are optional. The nginx configuration is regenerated from the database at every start.

Run the commands in the folder with your `docker-compose.yml`. `/data` is read straight from the running `proxavium` service, so the backup does not depend on volume names: those change with the Compose project name, and with bind mounts there is no volume at all. A command with a wrong volume name would not fail – Docker creates an empty volume for it and `tar` writes a valid but empty archive.

```bash
(
  set -eu
  umask 077   # folder and files readable by you only: private keys, secret.key, password hashes
  mkdir -p backups
  part=$(mktemp -d "backups/partial.proxavium-$(date +%Y%m%d-%H%M%S)-XXXXXX")   # unique, created atomically with mode 700; renamed once complete
  dir="backups/${part#backups/partial.}"
  docker compose exec -T db pg_dump -U proxavium -d proxavium --clean --if-exists > "$part/proxavium.sql"
  docker compose exec -T proxavium tar czf - -C /data --exclude=./logs . > "$part/proxavium-data.tgz"
  [ ! -e "$dir" ] || { echo "ERROR: $dir already exists" >&2; exit 1; }   # mv would move into it
  mv "$part" "$dir"
  echo "Backup written to $dir"
  # should list secret.key (unless PROXAVIUM_SECRET_KEY is set) and one folder per Let's Encrypt certificate
  tar tzf "$dir/proxavium-data.tgz" | grep -E '^\./(secret\.key|letsencrypt/live/[^/]+/)$' \
    || echo "WARNING: neither secret.key nor certificates in the archive - check the backup"
)
```

- Every run writes a new folder `backups/proxavium-<date>-<time>-<random>`, so a run never overwrites an older backup. `mktemp -d` makes the name unique even when automated runs start within the same second (without that, `mv` would move the new folder *into* an existing one) and creates it with mode `700`. `umask` only applies to newly created files – an existing file keeps its permissions when it is overwritten, which cannot happen here.
- Until both files are complete the folder is called `partial.proxavium-…`. `set -e` stops at the first error, so a failed run leaves a `partial.` folder behind and the last good backup untouched. Delete `partial.` folders after checking what went wrong.
- `-T` matters: without it Compose allocates a terminal and corrupts the binary stream. The parentheses run everything in a subshell, so neither `umask` nor `set -e` stays in effect in your shell.
- If `backups/` already existed, it keeps its permissions; the backup folders inside are `700` either way. Keep copies off-site equally protected, and delete old folders yourself.

### Restore

On the same or a new server, with your `docker-compose.yml` and `.env` (an existing `PROXAVIUM_SECRET_KEY` must be the same as before). Set `B` to the backup folder you want to restore:

```bash
B=backups/proxavium-20261208-120000-a1B2c3
docker compose stop proxavium
docker compose up -d --wait db
docker compose exec -T db psql -U proxavium -d proxavium -v ON_ERROR_STOP=1 -q < "$B/proxavium.sql"
docker compose run --rm --no-deps -T --entrypoint tar proxavium xzf - -C /data < "$B/proxavium-data.tgz"
docker compose up -d
docker compose exec proxavium python -m app.selfcheck
```

`app.selfcheck` verifies the restore: database schema, every stored secret decrypts with the current key, and every certificate has its files and its certbot renewal configuration. It exits with 1 if anything is missing.

If Proxavium starts with a database that contains encrypted secrets but without `secret.key`, it does not create a new key. It shows a warning in the overview instead, so a later restore of the right key still works.

### Testing a backup

Restore into a throwaway stack under another project name, in a copy of the folder so that relative bind mounts point somewhere new as well. `docker compose run` publishes no ports, so this runs next to the live installation:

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

**Absolute bind mount paths** (e.g. `/srv/proxavium/data:/data`) in the copied `docker-compose.yml` still point to the live data – change them in the copy first, or the test overwrites your installation.

## Exporting and importing the configuration

Under *Settings → Export and import the configuration* the whole configuration can be downloaded as one JSON file and loaded into the same or another Proxavium instance, e.g. to move to a new server, to set up a second proxy or to keep a readable copy in version control.

**What the file contains:** DNS credentials, certificates, access lists, notification channels, proxy hosts, streams and the settings. Users are optional. Not included: API keys, logs, the audit log and the check history.

**Two kinds of export:**

- *Without secrets* (default): configuration only, no API keys of DNS providers, no passwords of access lists, no channel tokens, no private keys. The file is readable and sorted deterministically, so two exports can be compared with `diff`. When importing such a file, missing secrets are taken over from local entries with the same name.
- *With secrets and certificates*: additionally DNS API keys, access list passwords, channel tokens, the certificate files (for Let's Encrypt the complete certbot lineage including renewal configuration and the ACME accounts) and optionally the users with password hashes and 2FA secrets. This part is encrypted with a passphrase of at least 12 characters (scrypt + AES-256-GCM) and, since format version 2, cryptographically bound to the plain part of the file - editing hosts or access lists around the encryption invalidates the file. Files from older versions (format 1) can still be imported. A file whose header announces secrets but whose encrypted part was removed is rejected, the preview says clearly when a file carries no secrets at all, and the automatic snapshots are bound to their content the same way. Exporting secrets requires re-entering your password (and the 2FA code) and is only possible in the browser, not with an API key.

**Importing** always starts with a preview: Proxavium checks the file, applies it in a dry run including `nginx -t` and shows what would change before anything is touched. Two modes:

- *Merge:* new entries are added, unchanged ones are skipped. For every conflict (same name, overlapping domains, same port …) you choose per entry whether to keep the local version or take the one from the file; the preview shows which fields differ. Everything that exists only locally stays.
- *Replace:* the state from the file replaces the configuration; entries that exist only locally are removed. Users are never deleted, and existing ACME accounts are never overwritten.

<p align="center"><img src="docs/screenshots/en/transfer.png" alt="Reviewing an import: merge or replace, list of changes and per-entry conflict decisions" width="900"></p>

Settings and users are only applied if you tick the respective option. Imported values get the same strict validation as the forms, and shell commands (certbot renewal hooks) are removed from imported renewal configurations. Let's Encrypt certificates whose files are not in the file can be requested again right after the import. If nginx rejects the result, nothing is changed.

**Undo:** before every import Proxavium saves the previous state as a snapshot (`/data/snapshots`, encrypted with the instance key, the five newest are kept). *Restore …* in the list "State before earlier imports" puts it back; it only accepts complete snapshots sealed and integrity-bound with the instance key, never ordinary export files. After every import the self-check (`app.selfcheck`, see [Restore](#restore)) runs and its result is shown.

The same works via the API (session only, see `/api/docs`): `POST /api/transfer/export`, `POST /api/transfer/upload` (file + passphrase → token and preview), `POST /api/transfer/plan`, `POST /api/transfer/apply`, `GET /api/transfer/snapshots`, `POST /api/transfer/snapshots/{name}/restore`.

The export is not a replacement for the [backup](#backup): it does not contain `secret.key`, the history or the logs. For disaster recovery, back up the database and `/data`.

## How it works

```
Browser ──► GUI/API (FastAPI, port 81) ──► PostgreSQL
                     │
                     ├─ renders nginx configuration (Jinja2) → /data/nginx/staging
                     ├─ nginx -t  ── error? → DB rollback, message in the form
                     ├─ staging → live (atomic rename), old version → backup
                     ├─ SIGHUP to nginx ── error? → backup → live, reload again
                     ├─ health checks → failed servers are marked "down"
                     └─ certbot (webroot) → certificates in /data/letsencrypt
```

A reload counts as successful only once nginx has started new workers and all old ones have stopped accepting connections. If nginx does not confirm within 15 seconds (`PROXAVIUM_RELOAD_TIMEOUT`), Proxavium rolls back. If saving to the database fails after the reload, nginx is reset to the previous state as well, so database and running configuration always match.

Automatic changes are not lost if applying fails at that moment. This includes health check status changes, newly issued certificates, a Proxavium start with a temporarily unresolvable backend and a reconciliation after a failed save. Proxavium retries with growing intervals (2, 4, 8 … at most 60 seconds) and shows a warning in the overview until it succeeds.

Good to know: nginx resolves upstream hostnames when loading the configuration. If a hostname cannot be resolved, the change is rejected. At startup Proxavium falls back to the last working configuration in that case, so all other hosts keep running.

## Development

```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt pytest
# requires a local Postgres DB + nginx (Proxavium starts and manages nginx itself)
export PROXAVIUM_DATABASE_URL=postgresql+psycopg://proxavium:proxavium@localhost/proxavium
export PROXAVIUM_DATA_DIR=/tmp/proxavium PROXAVIUM_STOP_NGINX_ON_EXIT=false
uvicorn app.main:app --port 8181 --reload

# tests (separate test database, uses nginx -t)
PROXAVIUM_TEST_DATABASE_URL=postgresql+psycopg://proxavium:proxavium@localhost/proxavium_test pytest
```

The tests wipe the test database. Its name must therefore end in `_test`, and `PROXAVIUM_DATABASE_URL` is deliberately ignored.

The UI is plain HTML/CSS with [Alpine.js](https://alpinejs.dev) (bundled in the repo). There is no build step.

GitHub Actions runs the tests (Python 3.11 and 3.13, PostgreSQL, real `nginx -t`) for every push and pull request. Pushes to `main` publish the `edge` image; a release is published by pushing a version tag:

```bash
git tag v1.2.0 && git push origin v1.2.0   # builds and publishes :1.2.0, :1.2 and :latest
```

## Not included yet / ideas

- Path-based routing with separate targets per `location` via the GUI (possible today via "Custom configuration")
- Roles (read-only / admin), mandatory 2FA for all users, finer API key scopes (per area instead of read/write)
- More DNS providers (e.g. Strato, all-inkl) – for many there is no reliable certbot plugin yet
- Database migrations with Alembic for future schema changes (so far Proxavium creates missing tables and columns at startup)
- Managing several proxy servers via agents

## Licence

MIT
