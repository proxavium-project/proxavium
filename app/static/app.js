// Proxavium - user interface (Alpine.js, no build step)

class ApiError extends Error {
  constructor(message, nginxError, data) { super(message); this.nginxError = nginxError || ''; this.data = data || {}; }
}

// Field names shown for import conflicts ("differences: …")
const CONFLICT_FIELDS = {
  kind: 'Art', domains: 'Domains', enabled: 'Aktiv', upstream_scheme: 'Ziel-Protokoll', upstream_verify: 'Backend-TLS prüfen', lb_method: 'Verteilung',
  servers: 'Ziel-Server', health: 'Health-Check', websockets: 'WebSockets', client_max_body_size: 'Max. Upload',
  read_timeout: 'Timeout', redirect_target: 'Weiterleitungsziel', redirect_code: 'Statuscode', preserve_path: 'Pfad beibehalten',
  certificate_id: 'Zertifikat', force_https: 'HTTPS erzwingen', http2: 'HTTP/2', http3: 'HTTP/3', hsts: 'HSTS',
  access_list_id: 'Zugriffsliste', custom_config: 'Eigene Konfiguration', comment: 'Kommentar', target_label: 'Zielsystem',
  listen_port: 'Port', protocol: 'Protokoll', proxy_timeout: 'Timeout', satisfy: 'Verknüpfung', default_action: 'Standardaktion',
  rules: 'IP-Regeln', users: 'Benutzer', config: 'Einstellungen', kinds: 'Ereignisse', provider: 'Anbieter',
  propagation_seconds: 'Wartezeit', values: 'Zugangsdaten', secret: 'Zugangsdaten', material: 'Zertifikatsmaterial',
  password: 'Passwort und 2FA',
};

const FIELD_NAMES = {
  domains: 'Domains', servers: 'Server', address: 'Adresse', redirect_target: 'Weiterleitungsziel',
  client_max_body_size: 'Max. Upload', path: 'Pfad', expect: 'Erwarteter Status', listen_port: 'Port',
  rules: 'IP-Regel', users: 'Benutzer', username: 'Benutzername', password: 'Passwort', name: 'Name',
  new_password: 'Neues Passwort', default_redirect: 'Weiterleitung', le_email: 'E-Mail',
};

function formatDetail(data) {
  if (!data || typeof data === 'string') return data || 'Unbekannter Fehler';
  const d = data.detail;
  if (Array.isArray(d)) {
    return d.map(e => {
      const loc = (e.loc || []).filter(p => p !== 'body').map(p => typeof p === 'number' ? `#${p + 1}` : (FIELD_NAMES[p] || p));
      const msg = String(e.msg || '').replace(/^Value error, /, '').replace(/^String should have at least (\d+) characters?/, 'Mindestens $1 Zeichen')
        .replace(/^List should have at least 1 item.*/, 'Mindestens ein Eintrag nötig');
      return loc.length ? `${loc.join(' › ')}: ${msg}` : msg;
    }).join('\n');
  }
  return d || 'Unbekannter Fehler';
}

const blankServer = () => ({ address: '', weight: 1, backup: false, max_fails: 3, fail_timeout: 10 });
const blankHealth = (type = 'http') => ({ enabled: false, type, path: '/', interval: 10, timeout: 3, fall: 3, rise: 2, expect: '200-399' });

// Runtime translation (for texts with placeholders). Static texts in index.html and app.js are
// already replaced by the server when serving, based on static/i18n/<language>.json.
const I18N = window.I18N || {};
function t(key, vars) {
  let s = Object.prototype.hasOwnProperty.call(I18N, key) ? I18N[key] : key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.split('{' + k + '}').join(String(v));
  return s;
}

document.addEventListener('alpine:init', () => {
  Alpine.data('app', () => ({
    screen: 'loading',       // loading | setup | login | main
    user: null,
    theme: (() => {   // effective theme: stored choice, otherwise the system preference
      try { const t = localStorage.getItem('proxavium.theme'); if (t === 'light' || t === 'dark') return t; } catch (_) { /* no storage */ }
      return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    })(),
    lang: window.LANG || 'de',
    repoUrl: 'https://github.com/proxavium-project/proxavium',
    view: 'dashboard',
    auth: { username: '', password: '', password2: '', totp: '' },
    totpStep: false,
    twofa: { enabled: false, recovery_codes_left: 0 },
    dnsCreds: [], dnsProviders: [], exportFormats: [], certView: null,
    ds: { state: null, onlyProblems: false, detail: null, hostDetail: null, settingsOpen: false, form: null, timer: null,
          tab: 'hosts', history: [], kinds: {}, histKind: '', histFilter: '' },
    notifyChannels: [], notifyTypes: {}, notifyKinds: {}, notifyQueue: null, apiKeys: [],
    // configuration export & import
    xfer: { file: null, passphrase: '', busy: false, error: '', needPass: false, token: null, plan: null, planBusy: false,
            opts: { mode: 'merge', decisions: {}, include_settings: false, include_users: true, request_certs: false },
            result: null, snapshots: [] },
    cs: { config: null, alerts: [], loading: false, error: '', since: '24h', active: false, manualOnly: false, search: '', lastLoad: 0 },
    ban: { value: '', duration: '4h', customDuration: '', type: 'ban', reason: '', bypass: false, allowlisted: false, error: '', busy: false },
    hostSort: (() => {
      // stored as "column:direction", e.g. "label:asc"; an older version stored only "asc"/"desc"
      let v = ''; try { v = localStorage.getItem('proxavium.hostSort') || ''; } catch (_) { /* egal */ }
      const [a, b] = v.includes(':') ? v.split(':') : ['domain', v];
      return { key: a === 'label' ? 'label' : 'domain', dir: b === 'desc' ? 'desc' : 'asc' };
    })(),
    authError: '',
    status: null,
    hosts: [], streams: [], certs: [], acls: [], users: [], auditRows: [],
    settings: {},
    filter: '',
    toasts: [],
    modal: null,             // host | stream | acl | le | upload | viewer | user | password
    tab: 'general',
    form: {},
    formError: '',
    nginxError: '',
    saving: false,
    domainInput: '',
    viewer: { title: '', content: '', source: null },
    logFile: 'error',
    logContent: '',
    timer: null,

    // ------------------------------------------------------------------ startup
    async init() {
      window.addEventListener('hashchange', () => this.route());
      // position dropdown menus (⋯) relative to the viewport - otherwise the table edge clips them
      document.addEventListener('toggle', (e) => {
        const d = e.target;
        if (!(d instanceof HTMLDetailsElement) || !d.classList.contains('menu') || !d.open) return;
        document.querySelectorAll('details.menu[open]').forEach(o => { if (o !== d) o.open = false; });
        const r = d.querySelector('summary').getBoundingClientRect(), m = d.querySelector('.menu-list');
        m.style.position = 'fixed'; m.style.right = 'auto';
        const below = r.bottom + 4, h = m.offsetHeight, w = m.offsetWidth;
        m.style.top = (below + h > window.innerHeight - 8 ? Math.max(8, r.top - h - 4) : below) + 'px';
        m.style.left = Math.max(8, r.right - w) + 'px';
      }, true);
      const closeMenus = () => document.querySelectorAll('details.menu[open]').forEach(o => { o.open = false; });
      window.addEventListener('scroll', closeMenus, true);
      window.addEventListener('resize', closeMenus);
      try {
        const s = await this.api('GET', '/api/auth/state');
        if (s.setup_required) this.screen = 'setup';
        else if (s.user) { this.user = s.user; this.enter(); }
        else this.screen = 'login';
      } catch (e) { this.screen = 'login'; this.authError = e.message; }
    },

    enter() {
      this.screen = 'main';
      this.route();
      clearInterval(this.timer);
      this.timer = setInterval(() => this.poll(), 5000);
    },

    route() {
      const v = (location.hash || '#dashboard').slice(1);
      const views = ['dashboard', 'hosts', 'streams', 'certs', 'checks', 'acls', 'crowdsec', 'audit', 'settings'];
      if (location.hash === '#dnssec') location.hash = '#checks';
      this.view = views.includes(v) ? v : 'dashboard';
      this.filter = '';
      this.modal = null;
      this.load();
    },

    async load() {
      try {
        const v = this.view;
        if (v === 'dashboard') { await Promise.all([this.loadStatus(), this.loadList('hosts'), this.loadList('certs')]); }
        if (v === 'hosts') await Promise.all([this.loadList('hosts'), this.loadList('certs'), this.loadList('acls'), this.loadStatus(), this.loadDnssec().catch(() => {})]);
        if (v === 'streams') await Promise.all([this.loadList('streams'), this.loadList('acls'), this.loadStatus()]);
        if (v === 'certs') await Promise.all([this.loadList('certs'), this.loadDns()]);
        if (v === 'acls') await this.loadList('acls');
        if (v === 'crowdsec') await this.loadCrowdsec();
        if (v === 'checks') await this.loadDnssec();
        if (v === 'audit') await Promise.all([this.loadAudit(), this.loadList('hosts'), this.loadLog()]);
        if (v === 'settings') await Promise.all([this.loadSettings(), this.loadList('users'), this.loadStatus(), this.load2fa(), this.loadChannels(), this.loadKeys(), this.loadSnapshots()]);
      } catch (e) { this.toast(e.message, 'error'); }
    },

    async poll() {
      if (this.screen !== 'main' || document.hidden) return;
      try {
        if (this.view === 'dashboard') await this.loadStatus();
        if (this.view === 'hosts' && !this.modal) await this.loadList('hosts');
        if (this.view === 'streams' && !this.modal) await this.loadList('streams');
        if (this.view === 'crowdsec' && !this.modal && this.cs.config && this.cs.config.configured && Date.now() - this.cs.lastLoad > 30000) await this.loadCsAlerts(true);
        if ((this.view === 'certs' || this.view === 'hosts' || this.view === 'dashboard') && this.certs.some(c => c.status === 'pending')) await this.loadList('certs');
      } catch (_) { /* still */ }
    },

    // ------------------------------------------------------------------ API
    async api(method, url, body, isForm = false) {
      const opts = { method, headers: { 'X-Proxavium': '1' }, credentials: 'same-origin' };
      if (body !== undefined && !isForm) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
      if (isForm) opts.body = body;
      let r;
      try { r = await fetch(url, opts); } catch (_) { throw new ApiError('Server nicht erreichbar'); }
      const ct = r.headers.get('content-type') || '';
      const data = ct.includes('json') ? await r.json() : await r.text();
      if (r.status === 401 && !url.startsWith('/api/auth/')) {
        this.screen = 'login'; this.user = null; clearInterval(this.timer);
        throw new ApiError('Bitte erneut anmelden');
      }
      if (!r.ok) throw new ApiError(formatDetail(data), data && data.nginx_error, typeof data === 'object' ? data : {});
      return data;
    },

    async loadList(kind) {
      const urls = { hosts: '/api/hosts', streams: '/api/streams', certs: '/api/certificates', acls: '/api/access-lists', users: '/api/users' };
      this[kind] = await this.api('GET', urls[kind]);
    },
    async loadStatus() { this.status = await this.api('GET', '/api/status'); },
    async load2fa() { this.twofa = await this.api('GET', '/api/auth/2fa'); },
    async loadDns() {
      const [creds, provs] = await Promise.all([this.api('GET', '/api/dns-credentials'),
        this.dnsProviders.length ? Promise.resolve(this.dnsProviders) : this.api('GET', '/api/dns-providers')]);
      this.dnsCreds = creds; this.dnsProviders = provs;
    },
    async loadSettings() { this.settings = await this.api('GET', '/api/settings'); },
    async loadAudit() { this.auditRows = await this.api('GET', '/api/audit?limit=300'); },
    async loadLog() {
      try { this.logContent = (await this.api('GET', `/api/logs?file=${encodeURIComponent(this.logFile)}&lines=300`)).content || '(leer)'; }
      catch (e) { this.logContent = e.message; }
    },

    toast(text, type = 'ok') {
      const id = Math.random();
      this.toasts.push({ id, text, type });
      setTimeout(() => { this.toasts = this.toasts.filter(t => t.id !== id); }, type === 'error' ? 7000 : 3000);
    },

    // ------------------------------------------------------------------ authentication
    async doSetup() {
      this.authError = '';
      if (this.auth.password !== this.auth.password2) { this.authError = 'Passwörter stimmen nicht überein'; return; }
      try {
        const r = await this.api('POST', '/api/auth/setup', { username: this.auth.username, password: this.auth.password });
        this.user = r.user; this.auth = { username: '', password: '', password2: '' }; this.enter();
      } catch (e) { this.authError = e.message; }
    },
    async doLogin() {
      this.authError = '';
      try {
        const r = await this.api('POST', '/api/auth/login', { username: this.auth.username, password: this.auth.password, totp: this.auth.totp });
        this.user = r.user; this.auth.password = ''; this.auth.totp = ''; this.totpStep = false; this.enter();
      } catch (e) {
        if (e.data.totp_required) {
          // the first time only ask for the code, without an error message
          if (this.totpStep) this.authError = e.message;
          this.totpStep = true; this.auth.totp = '';
          this.$nextTick(() => { const el = document.querySelector('input[autocomplete=one-time-code]'); if (el) el.focus(); });
        } else { this.authError = e.message; this.totpStep = false; }
      }
    },
    cancelTotp() { this.totpStep = false; this.auth.totp = ''; this.auth.password = ''; this.authError = ''; },
    toggleTheme() {
      this.theme = this.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('proxavium.theme', this.theme); } catch (_) { /* no storage */ }
      document.documentElement.setAttribute('data-theme', this.theme);
    },
    async setLang(l) {
      if (l === this.lang) return;
      try { await this.api('PUT', '/api/settings/language', { language: l }); location.reload(); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    async logout() {
      await this.api('POST', '/api/auth/logout').catch(() => {});
      clearInterval(this.timer); this.user = null; this.screen = 'login';
    },

    // ------------------------------------------------------------------ modals
    open(type, form, tab = 'general') {
      this.modal = type; this.form = form; this.tab = tab;
      this.formError = ''; this.nginxError = ''; this.saving = false; this.domainInput = '';
      this.$nextTick(() => { const el = document.querySelector('.modal [autofocus]'); if (el) el.focus(); });
    },
    close() { this.modal = null; },

    async submit(fn) {
      this.saving = true; this.formError = ''; this.nginxError = '';
      try { await fn(); }
      catch (e) { this.formError = e.message; this.nginxError = e.nginxError; }
      finally { this.saving = false; }
    },

    // ------------------------------------------------------------------ domain input
    addDomains() {
      const parts = this.domainInput.split(/[\s,;]+/).map(d => d.trim().toLowerCase()).filter(Boolean);
      for (const p of parts) if (!this.form.domains.includes(p)) this.form.domains.push(p);
      this.domainInput = '';
    },
    domainKey(e) {
      if (['Enter', ',', ' ', 'Tab'].includes(e.key) && this.domainInput.trim()) { e.preventDefault(); this.addDomains(); }
      else if (e.key === 'Backspace' && !this.domainInput && this.form.domains.length) this.form.domains.pop();
    },

    // ------------------------------------------------------------------ hosts
    hostForm(h) {
      if (!h) {
        return { id: null, kind: 'proxy', domains: [], enabled: true, upstream_scheme: 'http', upstream_verify: false, lb_method: 'round_robin',
          servers: [blankServer()], health: blankHealth(), websockets: true, client_max_body_size: '10m', read_timeout: 60,
          target_label: '', redirect_target: '', redirect_code: 301, preserve_path: true, cert_choice: '', force_https: true, http2: true,
          hsts: false, http3: false, access_list_id: '', custom_config: '', comment: '', le_email: this.settings.le_email || '', le_challenge: 'http', le_dns_id: this.defaultDnsId() };
      }
      const f = JSON.parse(JSON.stringify(h));
      f.servers = (f.servers.length ? f.servers : [blankServer()]).map(({ state, ...s }) => s);
      f.cert_choice = f.certificate_id ? String(f.certificate_id) : '';
      f.access_list_id = f.access_list_id ? String(f.access_list_id) : '';
      f.le_email = this.settings.le_email || '';
      f.le_challenge = 'http'; f.le_dns_id = this.defaultDnsId();
      return f;
    },
    sortedHosts() {
      const cmp = (x, y) => x.localeCompare(y, 'de', { numeric: true, sensitivity: 'base' });
      const dom = h => (h.domains[0] || '').replace(/^\*\./, '');
      const dir = this.hostSort.dir === 'desc' ? -1 : 1;
      return [...this.filtered(this.hosts, ['domains', 'servers', 'redirect_target', 'comment', 'target_label'])]
        .sort((a, b) => {
          if (this.hostSort.key === 'label') {
            // hosts without a target system always last, within a system sorted by domain
            const la = a.target_label || '', lb = b.target_label || '';
            if (!la !== !lb) return la ? -1 : 1;
            return dir * cmp(la, lb) || cmp(dom(a), dom(b));
          }
          return dir * cmp(dom(a), dom(b));
        });
    },
    sortHostsBy(key) {
      this.hostSort = this.hostSort.key === key ? { key, dir: this.hostSort.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'asc' };
      try { localStorage.setItem('proxavium.hostSort', `${this.hostSort.key}:${this.hostSort.dir}`); } catch (_) { /* egal */ }
    },
    sortMark(key) { return this.hostSort.key !== key ? '' : (this.hostSort.dir === 'asc' ? '▲' : '▼'); },
    knownLabels() { return [...new Set(this.hosts.map(h => h.target_label).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'de', { numeric: true })); },
    latency(s) {
      const st = s.state;
      const when = st && st.checked_at ? ' – zuletzt geprüft ' + new Date(st.checked_at).toLocaleTimeString('de-DE') : '';
      if (!st || !st.checked) return { text: '…', cls: 'muted', title: 'Noch nicht geprüft' };
      if (!st.healthy) return { text: 'ausgefallen', cls: 'bad', title: (st.last_error || 'nicht erreichbar') + when };
      if (st.latency_ms == null) return { text: 'Fehler', cls: 'warn', title: (st.last_error || 'letzte Prüfung fehlgeschlagen') + when };
      const ms = st.latency_ms;
      return { text: (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + ' ms', cls: ms >= 1000 ? 'warn' : 'ok', title: s.address + when };
    },
    async duplicateHost(h) {
      await this.openHost(h);
      Object.assign(this.form, { id: null, domains: [], copy_of: h.domains[0],
        comment: h.comment ? h.comment + ' (Kopie)' : '' });
      this.$nextTick(() => { const el = document.querySelector('.modal .chips input'); if (el) el.focus(); });
    },
    async openHost(h) {
      if (!this.settings.le_email) this.loadSettings().catch(() => {});
      await Promise.all([this.loadList('certs'), this.loadList('acls'), this.loadDns(), this.status ? null : this.loadStatus()]).catch(() => {});
      this.open('host', this.hostForm(h));
    },
    hostPayload(f) {
      const p = { ...f };
      ['id', 'copy_of', 'cert_choice', 'le_email', 'le_challenge', 'le_dns_id', 'certificate', 'created_at', 'updated_at'].forEach(k => delete p[k]);
      p.certificate_id = f.cert_choice && f.cert_choice !== 'new' ? Number(f.cert_choice) : null;
      p.access_list_id = f.access_list_id ? Number(f.access_list_id) : null;
      p.servers = f.kind === 'proxy' ? f.servers.filter(s => s.address.trim()).map(s => ({ ...s, address: s.address.trim(),
        weight: Number(s.weight) || 1, max_fails: Number(s.max_fails), fail_timeout: Number(s.fail_timeout) })) : [];
      p.read_timeout = Number(p.read_timeout);
      p.redirect_code = Number(p.redirect_code);
      p.health = { ...f.health, interval: Number(f.health.interval), timeout: Number(f.health.timeout), fall: Number(f.health.fall), rise: Number(f.health.rise) };
      return p;
    },
    saveHost() {
      return this.submit(async () => {
        if (this.domainInput.trim()) this.addDomains();
        const f = this.form;
        // validate the certificate request first so the host is not saved while the certificate fails
        if (f.cert_choice === 'new') {
          if (f.le_challenge === 'http' && this.hasWildcard(f.domains)) { this.tab = 'tls'; throw new ApiError('Wildcard-Domains gehen nur mit der DNS-Challenge (Reiter TLS / HTTPS)'); }
          if (f.le_challenge === 'dns' && !f.le_dns_id) { this.tab = 'tls'; throw new ApiError('Bitte im Reiter TLS / HTTPS einen DNS-Zugang auswählen'); }
        }
        const payload = this.hostPayload(f);
        const saved = f.id ? await this.api('PUT', `/api/hosts/${f.id}`, payload) : await this.api('POST', '/api/hosts', payload);
        f.id = saved.id;
        if (f.cert_choice === 'new') {
          const cert = await this.api('POST', '/api/certificates/letsencrypt', { domains: payload.domains, email: f.le_email,
            challenge: f.le_challenge, dns_credential_id: f.le_challenge === 'dns' && f.le_dns_id ? Number(f.le_dns_id) : null });
          await this.api('PUT', `/api/hosts/${saved.id}`, { ...payload, certificate_id: cert.id });
          this.toast('Host gespeichert – Zertifikat wird angefordert …');
        } else this.toast('Host gespeichert und aktiv');
        this.close(); await this.loadList('hosts'); await this.loadList('certs');
      });
    },
    async toggleHost(h) {
      try { await this.api('POST', `/api/hosts/${h.id}/toggle`); await this.loadList('hosts'); this.toast(h.enabled ? 'Host deaktiviert' : 'Host aktiviert'); }
      catch (e) { this.toast(e.message + (e.nginxError ? '\n' + e.nginxError : ''), 'error'); }
    },
    async deleteHost(h) {
      if (!confirm(t('Host {name} wirklich löschen?', { name: h.domains.join(', ') }))) return;
      try { await this.api('DELETE', `/api/hosts/${h.id}`); await this.loadList('hosts'); this.toast('Host gelöscht'); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    async showHostConfig(h) {
      this.viewer = { title: `nginx-Konfiguration: ${h.domains[0]}`, content: 'Lade …', source: `/api/hosts/${h.id}/preview` };
      this.open('viewer', {});
      await this.refreshViewer();
    },
    async showHostLog(h, type = 'access') {
      const file = type === 'access' ? `host-${h.id}` : `hosterr-${h.id}`;
      this.viewer = { title: `${type === 'access' ? 'Zugriffslog' : 'Fehlerlog'}: ${h.domains[0]}`, content: 'Lade …', source: `/api/logs?file=${file}&lines=500`, log: true };
      this.open('viewer', {});
      await this.refreshViewer();
    },
    async refreshViewer() {
      try {
        const r = await this.api('GET', this.viewer.source);
        this.viewer.content = (typeof r === 'string' ? r : r.content) || '(leer)';
        this.$nextTick(() => { const el = document.querySelector('.viewer pre'); if (el && this.viewer.log) el.scrollTop = el.scrollHeight; });
      } catch (e) { this.viewer.content = e.message; }
    },
    async showFullConfig() {
      this.viewer = { title: 'Aktive nginx-Konfiguration', content: 'Lade …', source: '/api/config' };
      this.open('viewer', {});
      await this.refreshViewer();
    },

    // ------------------------------------------------------------------ display helpers
    filtered(list, fields) {
      const q = this.filter.trim().toLowerCase();
      if (!q) return list;
      return list.filter(item => fields.some(f => JSON.stringify(item[f] ?? '').toLowerCase().includes(q)));
    },
    hostState(h) {
      if (!h.enabled) return { cls: 'off', text: 'Deaktiviert' };
      if (h.kind === 'redirect') return { cls: 'ok', text: 'Aktiv' };
      const st = h.servers.map(s => s.state).filter(Boolean);
      const down = st.filter(s => !s.healthy).length;
      if (!h.health.enabled || !st.length) return { cls: 'ok', text: 'Aktiv' };
      if (down === 0) return { cls: 'ok', text: 'Alle Server erreichbar' };
      if (down === h.servers.length) return { cls: 'bad', text: 'Kein Server erreichbar' };
      return { cls: 'warn', text: t('{down} von {total} Servern ausgefallen', { down, total: h.servers.length }) };
    },
    serverState(s) {
      if (!s.state) return '';
      return s.state.healthy ? 'ok' : 'bad';
    },
    serverTitle(s) {
      if (!s.state) return 'Kein Health-Check';
      return s.state.healthy ? t('Erreichbar') + (s.state.latency_ms != null ? ` (${s.state.latency_ms} ms)` : '') : t('Ausgefallen: {error}', { error: s.state.last_error });
    },
    certLabel(id) { const c = this.certs.find(c => c.id === id); return c ? c.name : '–'; },
    aclLabel(id) { const a = this.acls.find(a => a.id === id); return a ? a.name : '–'; },
    certBadge(c) {
      if (c.status === 'pending') return { cls: 'info', text: 'Wird angefordert …' };
      if (c.status === 'error') return { cls: 'bad', text: 'Fehler' };
      if (c.days_left == null) return { cls: 'info', text: c.status };
      if (c.days_left < 0) return { cls: 'bad', text: 'Abgelaufen' };
      if (c.days_left < 14) return { cls: 'warn', text: t('noch {n} Tage', { n: c.days_left }) };
      return { cls: 'ok', text: t('noch {n} Tage', { n: c.days_left }) };
    },
    hostCertBadge(h) {
      if (!h.certificate) return null;
      const c = this.certs.find(x => x.id === h.certificate.id);
      if (c && c.status === 'pending') return { cls: 'info', text: 'TLS wartet' };
      if (!h.certificate.active) return { cls: 'bad', text: 'TLS inaktiv' };
      return { cls: 'ok', text: h.http3 && this.status && this.status.nginx.http3 ? 'HTTPS · HTTP/3' : 'HTTPS' };
    },
    fmtDate(s) { if (!s) return '–'; const d = new Date(s); return d.toLocaleDateString('de-DE') + ' ' + d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' }); },
    lbLabel(m) { return { round_robin: 'Reihum', least_conn: 'Wenigste Verbindungen', ip_hash: 'Client-IP (Sticky)', hash: 'Client-IP (Sticky)', random: 'Zufällig' }[m] || m; },

    // ------------------------------------------------------------------ streams
    streamForm(s) {
      if (!s) return { id: null, listen_port: '', protocol: 'tcp', enabled: true, lb_method: 'round_robin', servers: [blankServer()],
        health: blankHealth('tcp'), proxy_timeout: 600, access_list_id: '', comment: '' };
      const f = JSON.parse(JSON.stringify(s));
      f.servers = f.servers.map(({ state, ...x }) => x);
      f.access_list_id = f.access_list_id ? String(f.access_list_id) : '';
      return f;
    },
    async openStream(s) {
      await this.loadList('acls').catch(() => {});
      this.open('stream', this.streamForm(s));
    },
    saveStream() {
      return this.submit(async () => {
        const f = this.form;
        const p = { ...f, listen_port: Number(f.listen_port), proxy_timeout: Number(f.proxy_timeout),
          access_list_id: f.access_list_id ? Number(f.access_list_id) : null,
          servers: f.servers.filter(s => s.address.trim()).map(s => ({ ...s, address: s.address.trim(), weight: Number(s.weight) || 1,
            max_fails: Number(s.max_fails), fail_timeout: Number(s.fail_timeout) })),
          health: { ...f.health, interval: Number(f.health.interval), timeout: Number(f.health.timeout), fall: Number(f.health.fall), rise: Number(f.health.rise) } };
        ['id', 'created_at', 'updated_at'].forEach(k => delete p[k]);
        if (f.id) await this.api('PUT', `/api/streams/${f.id}`, p); else await this.api('POST', '/api/streams', p);
        this.toast('Stream gespeichert und aktiv'); this.close(); await this.loadList('streams');
      });
    },
    async toggleStream(s) {
      try { await this.api('POST', `/api/streams/${s.id}/toggle`); await this.loadList('streams'); }
      catch (e) { this.toast(e.message + (e.nginxError ? '\n' + e.nginxError : ''), 'error'); }
    },
    async deleteStream(s) {
      if (!confirm(t('Stream auf Port {port} wirklich löschen?', { port: s.listen_port }))) return;
      try { await this.api('DELETE', `/api/streams/${s.id}`); await this.loadList('streams'); this.toast('Stream gelöscht'); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    streamState(s) {
      if (!s.enabled) return { cls: 'off', text: 'Deaktiviert' };
      const st = s.servers.map(x => x.state).filter(Boolean);
      const down = st.filter(x => !x.healthy).length;
      if (!s.health.enabled || !st.length) return { cls: 'ok', text: 'Aktiv' };
      if (down === 0) return { cls: 'ok', text: 'Alle Server erreichbar' };
      if (down === s.servers.length) return { cls: 'bad', text: 'Kein Server erreichbar' };
      return { cls: 'warn', text: t('{down} von {total} ausgefallen', { down, total: s.servers.length }) };
    },
    ipAcls() { return this.acls.filter(a => a.rules.length); },

    // ------------------------------------------------------------------ certificates
    async openLE(domains = []) {
      if (!this.settings.le_email) await this.loadSettings().catch(() => {});
      await this.loadDns().catch(() => {});
      this.open('le', { domains: [...domains], email: this.settings.le_email || '', challenge: this.dnsCreds.length ? 'dns' : 'http',
        dns_credential_id: this.defaultDnsId(), key_type: 'ec384' });
    },
    saveLE() {
      return this.submit(async () => {
        if (this.domainInput.trim()) this.addDomains();
        await this.api('POST', '/api/certificates/letsencrypt', { domains: this.form.domains, email: this.form.email,
          challenge: this.form.challenge, dns_credential_id: this.form.challenge === 'dns' && this.form.dns_credential_id ? Number(this.form.dns_credential_id) : null,
          key_type: this.form.key_type });
        this.toast('Zertifikat wird angefordert …'); this.close(); await Promise.all([this.loadList('certs'), this.loadDns()]);
      });
    },
    saveUpload() {
      return this.submit(async () => {
        const certFile = this.$refs.certFile.files[0], keyFile = this.$refs.keyFile.files[0];
        if (!certFile || !keyFile) throw new ApiError('Bitte Zertifikat und Schlüssel auswählen');
        const fd = new FormData();
        fd.append('name', this.form.name || certFile.name); fd.append('certificate', certFile); fd.append('key', keyFile);
        await this.api('POST', '/api/certificates/upload', fd, true);
        this.toast('Zertifikat hochgeladen'); this.close(); await this.loadList('certs');
      });
    },
    keyTypeLabel(kt) {
      return { ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', rsa3072: 'RSA 3072', rsa4096: 'RSA 4096' }[kt] || 'ECDSA P-256';
    },
    openKeyType(c) {
      this.open('keytype', { id: c.id, name: c.name, key_type: c.key_type || 'ec256' });
    },
    saveKeyType(renew) {
      return this.submit(async () => {
        await this.api('POST', `/api/certificates/${this.form.id}/key-type`, { key_type: this.form.key_type });
        if (renew) await this.api('POST', `/api/certificates/${this.form.id}/renew`);
        this.toast(renew ? 'Erneuerung gestartet' : 'Schlüsseltyp gespeichert'); this.close(); await this.loadList('certs');
      });
    },
    async renewCert(c) {
      try { await this.api('POST', `/api/certificates/${c.id}/renew`); this.toast('Erneuerung gestartet'); await this.loadList('certs'); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    async deleteCert(c) {
      if (!confirm(t('Zertifikat „{name}“ wirklich löschen?', { name: c.name }))) return;
      try { await this.api('DELETE', `/api/certificates/${c.id}`); this.toast('Zertifikat gelöscht'); await this.loadList('certs'); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    showCertError(c) {
      this.viewer = { title: t('Fehler bei {name}', { name: c.name }), content: c.last_error || '', source: null };
      this.open('viewer', {});
    },

    // ------------------------------------------------------------------ access lists
    aclForm(a) {
      if (!a) return { id: null, name: '', satisfy: 'all', default_action: 'deny', rules: [], users: [], comment: '' };
      const f = JSON.parse(JSON.stringify(a));
      f.users = f.users.map(u => ({ username: u.username, password: '', existing: true }));
      return f;
    },
    saveAcl() {
      return this.submit(async () => {
        const f = this.form;
        const p = { name: f.name, satisfy: f.satisfy, default_action: f.default_action, comment: f.comment,
          rules: f.rules.filter(r => r.address.trim()), users: f.users.filter(u => u.username.trim()).map(u => ({ username: u.username.trim(), password: u.password })) };
        if (f.id) await this.api('PUT', `/api/access-lists/${f.id}`, p); else await this.api('POST', '/api/access-lists', p);
        this.toast('Zugriffsliste gespeichert'); this.close(); await this.loadList('acls');
      });
    },
    async deleteAcl(a) {
      if (!confirm(t('Zugriffsliste „{name}“ wirklich löschen?', { name: a.name }))) return;
      try { await this.api('DELETE', `/api/access-lists/${a.id}`); this.toast('Zugriffsliste gelöscht'); await this.loadList('acls'); }
      catch (e) { this.toast(e.message, 'error'); }
    },

    // ------------------------------------------------------------------ view & export certificate
    async showCert(c) {
      try {
        this.certView = await this.api('GET', `/api/certificates/${c.id}/details`);
        this.open('certview', {});
      } catch (e) { this.toast(e.message, 'error'); }
    },
    certDate(s) { return s ? new Date(s).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' }) : '–'; },
    copyText(text, what = 'Kopiert') {
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(() => this.toast(what))
        .catch(() => this.toast('Kopieren nicht möglich – bitte markieren und kopieren', 'error'));
    },
    async openExport(c) {
      if (!this.exportFormats.length) this.exportFormats = await this.api('GET', '/api/certificates/export-formats');
      await this.load2fa().catch(() => {});
      this.open('export', { cert: c, format: 'fullchain', password: '', totp: '', pfx_password: '', pfx_password2: '', legacy: false });
    },
    exportNeedsKey() { const f = this.exportFormats.find(x => x.id === this.form.format); return f && f.has_key; },
    doExport() {
      return this.submit(async () => {
        const f = this.form;
        if (f.format === 'pfx' && f.pfx_password !== f.pfx_password2) throw new ApiError('Die PFX-Passwörter stimmen nicht überein');
        const r = await fetch(`/api/certificates/${f.cert.id}/export`, { method: 'POST', credentials: 'same-origin',
          headers: { 'X-Proxavium': '1', 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: f.format, password: f.password, totp: f.totp, pfx_password: f.pfx_password, legacy: f.legacy }) });
        if (r.status === 401) { this.screen = 'login'; throw new ApiError('Bitte erneut anmelden'); }
        if (!r.ok) { const d = await r.json().catch(() => ({})); throw new ApiError(formatDetail(d)); }
        const name = ((r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/) || [])[1] || 'zertifikat';
        const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob()); a.download = name; a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
        f.password = ''; f.totp = '';
        this.toast(t('{name} heruntergeladen', { name }));
        if (!this.exportNeedsKey()) this.close();
      });
    },

    // ------------------------------------------------------------------ DNS & TLS
    async loadDnssec() {
      this.ds.state = await this.api('GET', '/api/checks');
      clearTimeout(this.ds.timer);
      if (this.ds.state.running && this.view === 'checks') this.ds.timer = setTimeout(() => this.loadDnssec().catch(() => {}), 1500);
      else if (this.view === 'checks' && this.ds.tab === 'history') this.loadHistory().catch(() => {});
    },
    async runDnssec() {
      try { await this.api('POST', '/api/checks/run'); this.ds.state.running = true; setTimeout(() => this.loadDnssec(), 800); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    async loadHistory() {
      const r = await this.api('GET', '/api/checks/history?limit=500' + (this.ds.histKind ? '&kind=' + this.ds.histKind : ''));
      this.ds.history = r.events; this.ds.kinds = r.kinds;
    },
    histRows() {
      const q = this.ds.histFilter.trim().toLowerCase();
      return q ? this.ds.history.filter(e => (e.subject + ' ' + e.message).toLowerCase().includes(q)) : this.ds.history;
    },
    openDsSettings() {
      const s = this.ds.state;
      this.ds.form = { enabled: s.enabled, custom_url: s.custom_url, resolvers: s.resolvers.filter(r => r.enabled).map(r => r.id),
                       exclude: (s.exclude || []).join(', '), expected: (s.expected || []).join(', '), dane: s.dane,
                       tls_mode: s.tls_mode, partial_problem: s.partial_problem, keep_days: s.keep_days };
      this.ds.settingsOpen = true;
    },
    async saveDsSettings() {
      try {
        const split = v => (v || '').split(/[\s,;]+/).filter(Boolean);
        const body = { ...this.ds.form, exclude: split(this.ds.form.exclude), expected: split(this.ds.form.expected) };
        this.ds.state = await this.api('PUT', '/api/checks/settings', body);
        this.ds.settingsOpen = false; this.toast('Einstellungen gespeichert');
      } catch (e) { this.toast(e.message, 'error'); }
    },
    isProblem(st) { return ['bogus', 'mixed', 'error', 'expiring', 'mismatch', 'missing', 'blocked', 'unreachable', 'down', 'failed', 'pending', 'expired', 'partial'].includes(st); },
    dsRows() {
      const rows = (this.ds.state && this.ds.state.zones) || [];
      return this.ds.onlyProblems ? rows.filter(r => ['bogus', 'mixed', 'error'].includes(r.overall) || r.expiring) : rows;
    },
    dsHostRows() {
      const rows = (this.ds.state && this.ds.state.hosts) || [];
      return this.ds.onlyProblems ? rows.filter(r => this.isProblem(r.zone_status) || ['address', 'caa', 'dane', 'tls'].some(k => this.isProblem(r[k].status))) : rows;
    },
    dsBadge(status, expiring = false) {
      if (status === 'secure' && expiring) return { cls: 'warn', text: 'Signatur läuft ab' };
      return ({ secure: { cls: 'ok', text: 'Gesichert' }, insecure: { cls: '', text: 'Nicht signiert' },
        missing: { cls: '', text: 'Nicht öffentlich' }, excluded: { cls: '', text: 'Intern' }, bogus: { cls: 'bad', text: 'Ungültig' },
        mixed: { cls: 'warn', text: 'Uneinheitlich' }, error: { cls: 'bad', text: 'Fehler' } })[status]
        || { cls: 'info', text: 'Noch nicht geprüft' };
    },
    statusBadge(status, kind = '') {
      if (kind === 'dnssec') return this.dsBadge(status === 'expiring' ? 'secure' : status, status === 'expiring');
      if (kind === 'health') return ({ up: { cls: 'ok', text: 'Erreichbar' }, down: { cls: 'bad', text: 'Ausgefallen' } })[status] || { cls: '', text: status };
      return ({ ok: { cls: 'ok', text: 'In Ordnung' }, valid: { cls: 'ok', text: 'Gültig' }, up: { cls: 'ok', text: 'Erreichbar' },
        none: { cls: '', text: 'Nicht vorhanden' }, off: { cls: '', text: 'Aus' }, missing: { cls: 'warn', text: 'Fehlt' },
        mismatch: { cls: 'bad', text: 'Abweichung' }, blocked: { cls: 'bad', text: 'Blockiert' }, unreachable: { cls: 'warn', text: 'Nicht erreichbar' },
        partial: { cls: 'warn', text: 'Teilweise erreichbar' },
        error: { cls: 'bad', text: 'Fehler' }, expiring: { cls: 'warn', text: 'Läuft ab' }, expired: { cls: 'bad', text: 'Abgelaufen' },
        failed: { cls: 'bad', text: 'Fehlgeschlagen' }, pending: { cls: 'warn', text: 'Ausstehend' }, down: { cls: 'bad', text: 'Ausgefallen' },
        secure: { cls: 'ok', text: 'Gesichert' }, insecure: { cls: '', text: 'Nicht signiert' }, bogus: { cls: 'bad', text: 'Ungültig' },
        mixed: { cls: 'warn', text: 'Uneinheitlich' } })[status] || { cls: 'info', text: status || 'Noch nicht geprüft' };
    },
    kindName(k) {
      return ({ dnssec: 'DNSSEC', address: 'Adressen', caa: 'CAA', dane: 'DANE/TLSA', tls: 'TLS-Zertifikat', cert: 'Zertifikat',
        health: 'Health-Check', nginx: 'nginx-Konfiguration' })[k] || this.ds.kinds[k] || k;
    },
    dsFor(domain) { return this.ds.state && (this.ds.state.zones || []).find(r => r.overall && (r.domains || []).includes(domain)); },
    dsShield(domain) {
      const r = this.dsFor(domain);
      if (!r) return null;
      if (r.overall === 'secure' && !r.expiring) return { cls: 'ok', title: 'DNSSEC: Zone ' + r.zone + ' gesichert' };
      if (r.overall === 'bogus' || r.overall === 'mixed' || r.expiring) return { cls: r.overall === 'bogus' ? 'bad' : 'warn', title: 'DNSSEC (Zone ' + r.zone + '): ' + (r.message || this.dsBadge(r.overall).text) };
      return null;   // unsigned / not public: no icon, to keep the list calm
    },
    // ------------------------------------------------------------------ configuration export & import
    async loadSnapshots() { this.xfer.snapshots = await this.api('GET', '/api/transfer/snapshots').catch(() => []); },
    async openCfgExport() {
      await this.load2fa().catch(() => {});
      this.open('cfgExport', { include_secrets: false, include_users: false, passphrase: '', passphrase2: '', password: '', totp: '' });
    },
    doCfgExport() {
      return this.submit(async () => {
        const f = this.form;
        if (f.include_secrets && f.passphrase !== f.passphrase2) throw new ApiError('Die Passphrasen stimmen nicht überein');
        const r = await fetch('/api/transfer/export', { method: 'POST', credentials: 'same-origin',
          headers: { 'X-Proxavium': '1', 'Content-Type': 'application/json' },
          body: JSON.stringify({ include_secrets: f.include_secrets, include_users: f.include_secrets && f.include_users,
                                 passphrase: f.include_secrets ? f.passphrase : '', password: f.password, totp: f.totp }) });
        if (r.status === 401) { this.screen = 'login'; throw new ApiError('Bitte erneut anmelden'); }
        if (!r.ok) { const d = await r.json().catch(() => ({})); throw new ApiError(formatDetail(d)); }
        const name = ((r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/) || [])[1] || 'proxavium-config.json';
        const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob()); a.download = name; a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
        this.toast(t('{name} heruntergeladen', { name }));
        this.close();
      });
    },
    async cfgUpload() {
      const x = this.xfer;
      if (!x.file) return;
      x.busy = true; x.error = '';
      try {
        const fd = new FormData(); fd.append('file', x.file); fd.append('passphrase', x.passphrase);
        const r = await this.api('POST', '/api/transfer/upload', fd, true);
        x.token = r.token; x.plan = r.plan; x.result = null; x.needPass = false;
        x.opts = { mode: 'merge', decisions: {}, include_settings: false, include_users: true, request_certs: false };
        await this.load2fa().catch(() => {});
        this.open('cfgImport', { password: '', totp: '' });
      } catch (e) {
        x.error = e.message; x.needPass = !!(e.data && e.data.passphrase_needed);
      } finally { x.busy = false; }
    },
    cfgMode(mode) {
      const o = this.xfer.opts;
      o.mode = mode; o.include_settings = mode === 'replace';
      this.cfgReplan();
    },
    cfgDecideAll(decision) {
      for (const c of this.xfer.plan.conflicts) this.xfer.opts.decisions[c.id] = decision;
      this.cfgReplan();
    },
    cfgReplan() {
      clearTimeout(this._replanTimer);
      this._replanTimer = setTimeout(async () => {
        const x = this.xfer;
        x.planBusy = true; this.formError = '';
        try { x.plan = await this.api('POST', '/api/transfer/plan', { token: x.token, ...x.opts }); }
        catch (e) { this.formError = e.message; }
        finally { x.planBusy = false; }
      }, 250);
    },
    cfgDecision(c) { return this.xfer.opts.decisions[c.id] || c.decision; },
    cfgFields(c) { return (c.fields || []).map(f => CONFLICT_FIELDS[f] || f).join(', '); },
    cfgEntity(e) {
      return { proxy_hosts: 'Proxy-Hosts', streams: 'Streams', certificates: 'Zertifikate', access_lists: 'Zugriffslisten',
               dns_credentials: 'DNS-Zugänge', notify_channels: 'Benachrichtigungskanäle', users: 'Benutzer',
               settings: 'Einstellungen' }[e] || e;
    },
    cfgRows() {
      const p = this.xfer.plan;
      return p ? Object.entries(p.counts).filter(([, c]) => Object.values(c).some(v => v)).map(([e, c]) => ({ e, ...c })) : [];
    },
    cfgApply() {
      return this.submit(async () => {
        const x = this.xfer;
        x.result = await this.api('POST', '/api/transfer/apply', { token: x.token, ...x.opts, password: this.form.password, totp: this.form.totp });
        x.token = null; x.file = null; x.passphrase = '';
        const input = document.getElementById('cfg-file'); if (input) input.value = '';
        this.toast('Konfiguration importiert');
        await Promise.all([this.loadStatus(), this.loadSettings(), this.loadSnapshots(), this.loadList('users'),
                           this.loadChannels(), this.loadKeys()]).catch(() => {});
      });
    },
    async openRestore(s) {
      await this.load2fa().catch(() => {});
      this.xfer.result = null;
      this.open('cfgRestore', { snapshot: s, password: '', totp: '' });
    },
    doRestore() {
      return this.submit(async () => {
        this.xfer.result = await this.api('POST', `/api/transfer/snapshots/${encodeURIComponent(this.form.snapshot.name)}/restore`,
                                          { password: this.form.password, totp: this.form.totp });
        this.toast('Stand vor dem Import wiederhergestellt');
        await Promise.all([this.loadStatus(), this.loadSettings(), this.loadSnapshots(), this.loadList('users')]).catch(() => {});
      });
    },
    snapshotDate(s) { return this.certDate(s.created_at); },

    // project website: German site for the German UI, English site otherwise
    siteUrl() { return this.lang === 'de' ? 'https://proxavium.de' : 'https://proxavium.com'; },
    siteHost() { return this.siteUrl().replace('https://', ''); },
    // problem of the other host checks (TLS, CAA, addresses, DANE) as a small badge in the host list
    hostShield(domain) {
      const r = this.ds.state && (this.ds.state.hosts || []).find(x => x.domain === domain);
      if (!r) return null;
      const short = { tls: 'TLS', caa: 'CAA', address: 'IP', dane: 'DANE' };
      for (const k of ['tls', 'caa', 'address', 'dane']) {
        const c = r[k];
        if (c && this.isProblem(c.status)) {
          const b = this.statusBadge(c.status);
          return { cls: b.cls === 'bad' ? 'bad' : 'warn', text: short[k], title: this.kindName(k) + ': ' + (c.message || b.text) };
        }
      }
      return null;
    },

    // ------------------------------------------------------------------ API keys
    async loadKeys() { this.apiKeys = await this.api('GET', '/api/keys'); },
    openKey() { this.open('apikey', { name: '', scope: 'read', expires_days: null, key: null }); },
    async saveKey() {
      this.saving = true; this.formError = '';
      try {
        const r = await this.api('POST', '/api/keys', { name: this.form.name, scope: this.form.scope, expires_days: this.form.expires_days || null });
        this.form.key = r.key; await this.loadKeys();
      } catch (e) { this.formError = e.message; } finally { this.saving = false; }
    },
    async toggleKey(k) {
      try { await this.api('POST', '/api/keys/' + k.id + '/toggle'); await this.loadKeys(); } catch (e) { this.toast(e.message, 'error'); }
    },
    async deleteKey(k) {
      if (!confirm('Schlüssel „' + k.name + '“ löschen? Skripte, die ihn benutzen, verlieren sofort den Zugriff.')) return;
      try { await this.api('DELETE', '/api/keys/' + k.id); await this.loadKeys(); this.toast('Schlüssel gelöscht'); } catch (e) { this.toast(e.message, 'error'); }
    },

    // ------------------------------------------------------------------ notifications
    async loadChannels() {
      const r = await this.api('GET', '/api/notify/channels');
      this.notifyChannels = r.channels; this.notifyTypes = r.types; this.notifyKinds = r.kinds; this.notifyQueue = r.queue || null;
    },
    openChannel(c) {
      const allKinds = Object.keys(this.notifyKinds);
      this.open('channel', c ? { id: c.id, type: c.type, name: c.name, enabled: c.enabled, kinds: [...c.kinds], config: { verify_tls: true, ...c.config,
          recipients: Array.isArray(c.config.recipients) ? c.config.recipients.join(', ') : (c.config.recipients || '') },
          secrets: {}, secret_set: c.secret_set || {} }
        : { id: null, type: 'email', name: '', enabled: true, kinds: allKinds, config: { security: 'starttls', port: 587, verify_tls: true }, secrets: {}, secret_set: {} });
    },
    async saveChannel() {
      this.saving = true; this.formError = '';
      try {
        const f = this.form;
        const body = { type: f.type, name: f.name, enabled: f.enabled, kinds: f.kinds, config: { ...f.config }, secrets: f.secrets };
        const r = await this.api(f.id ? 'PUT' : 'POST', '/api/notify/channels' + (f.id ? '/' + f.id : ''), body);
        this.notifyChannels = r.channels; this.close(); this.toast('Kanal gespeichert');
      } catch (e) { this.formError = e.message; } finally { this.saving = false; }
    },
    async testChannel(c) {
      c.testing = true;
      try {
        const r = await this.api('POST', '/api/notify/channels/' + c.id + '/test');
        if (r.ok) this.toast('Testmeldung gesendet'); else this.toast('Senden fehlgeschlagen: ' + r.error, 'error');
        await this.loadChannels();
      } catch (e) { this.toast(e.message, 'error'); } finally { c.testing = false; }
    },
    async deleteChannel(c) {
      if (!confirm('Kanal „' + c.name + '“ löschen?')) return;
      try { this.notifyChannels = (await this.api('DELETE', '/api/notify/channels/' + c.id)).channels; this.toast('Kanal gelöscht'); }
      catch (e) { this.toast(e.message, 'error'); }
    },

    // ------------------------------------------------------------------ CrowdSec
    async loadCrowdsec() {
      this.cs.config = await this.api('GET', '/api/crowdsec/config');
      if (this.cs.config.configured) await this.loadCsAlerts();
    },
    async loadCsAlerts(quiet = false) {
      if (!quiet) this.cs.loading = true;
      try {
        const q = new URLSearchParams({ since: this.cs.since, active: this.cs.active ? 'true' : 'false', limit: '200' });
        if (this.cs.search.trim()) q.set('ip', this.cs.search.trim());
        this.cs.alerts = await this.api('GET', '/api/crowdsec/alerts?' + q);
        this.cs.error = '';
      } catch (e) { this.cs.error = e.message; }
      finally { this.cs.loading = false; this.cs.lastLoad = Date.now(); }
    },
    csRows() { return this.cs.manualOnly ? this.cs.alerts.filter(a => a.manual) : this.cs.alerts; },
    openCsConfig() {
      const c = this.cs.config || {};
      this.open('crowdsec', { url: c.url || '', machine: c.machine || 'proxavium-gui', password: '', password_set: !!c.password_set, verify_tls: c.verify_tls !== false });
    },
    saveCsConfig() {
      return this.submit(async () => {
        const r = await this.api('PUT', '/api/crowdsec/config', { url: this.form.url, machine: this.form.machine, password: this.form.password, verify_tls: this.form.verify_tls });
        this.cs.config = r;
        if (!r.test.ok) throw new ApiError('Gespeichert, aber die Verbindung klappt nicht:\n' + r.test.error);
        this.toast('Verbindung zur LAPI steht'); this.close(); await this.loadCsAlerts();
      });
    },
    async testCs() {
      try { await this.api('POST', '/api/crowdsec/test'); this.toast('Verbindung zur LAPI steht'); this.cs.error = ''; }
      catch (e) { this.cs.error = e.message; this.toast(e.message, 'error'); }
    },
    isPrivate(v) {
      const ip = (v || '').trim().split('/')[0];
      return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|f[cd][0-9a-f]{2}:|fe80:|::1$)/i.test(ip);
    },
    async sendBan(confirmSelf = false) {
      const b = this.ban;
      b.error = ''; b.busy = true;
      try {
        const duration = b.duration === 'custom' ? b.customDuration.trim() : b.duration;
        const r = await this.api('POST', '/api/crowdsec/decisions', { value: b.value, duration, type: b.type, reason: b.reason,
          bypass_allowlist: b.bypass, confirm_self: confirmSelf });
        this.toast(t('{value} für {duration} gemeldet – die Bouncer sperren in Kürze', { value: r.value, duration: this.fmtGoDuration(r.duration) }));
        Object.assign(b, { value: '', reason: '', bypass: false, allowlisted: false });
        await this.loadCsAlerts(true);
      } catch (e) {
        if (e.data.self_block) {
          b.busy = false;
          if (confirm(e.message + '\n\nTrotzdem melden?')) return this.sendBan(true);
          return;
        }
        b.allowlisted = !!e.data.allowlisted; b.error = e.message;
      } finally { b.busy = false; }
    },
    async unban(a, d) {
      if (!confirm(t('Sperre für {value} aufheben?', { value: d.value }))) return;
      try { await this.api('DELETE', `/api/crowdsec/decisions/${d.id}?value=${encodeURIComponent(d.value)}`); this.toast('Sperre aufgehoben'); await this.loadCsAlerts(true); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    fmtGoDuration(s) {
      if (!s) return '–';
      const neg = s.startsWith('-'); const m = s.replace('-', '').match(/(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?/) || [];
      let h = +(m[1] || 0), min = +(m[2] || 0); const sec = +(m[3] || 0);
      const d = Math.floor(h / 24); h %= 24;
      const parts = d ? [d + ' T', h ? h + ' Std' : ''] : h ? [h + ' Std', min ? min + ' Min' : ''] : [min ? min + ' Min' : Math.round(sec) + ' s'];
      return (neg ? '−' : '') + parts.filter(Boolean).join(' ');
    },
    csWhen(s) {
      if (!s) return '–';
      const diff = (Date.now() - new Date(s)) / 1000;
      if (diff < 60) return 'gerade eben';
      if (diff < 3600) return t('vor {n} Min', { n: Math.round(diff / 60) });
      if (diff < 86400) return t('vor {n} Std', { n: Math.round(diff / 3600) });
      return new Date(s).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' });
    },
    flag(cn) { return cn && /^[A-Z]{2}$/.test(cn) ? String.fromCodePoint(...[...cn].map(c => 127397 + c.charCodeAt(0))) + ' ' + cn : ''; },

    // ------------------------------------------------------------------ DNS credentials
    provider(id) { return this.dnsProviders.find(p => p.id === id) || { fields: [], label: id, help: '', propagation: 60 }; },
    defaultDnsId() { return this.dnsCreds.length === 1 ? String(this.dnsCreds[0].id) : ''; },
    hasWildcard(domains) { return (domains || []).some(d => d.startsWith('*.')); },
    async openDns(c) {
      if (!this.dnsProviders.length) await this.loadDns();
      const f = c ? { id: c.id, name: c.name, provider: c.provider, propagation_seconds: c.propagation_seconds ?? '', values: {}, isSet: {} }
                  : { id: null, name: '', provider: 'ionos', propagation_seconds: '', values: {}, isSet: {} };
      if (c) for (const [k, v] of Object.entries(c.fields)) { if ('value' in v) f.values[k] = v.value; else f.isSet[k] = v.set; }
      this.open('dns', f);
    },
    saveDns() {
      return this.submit(async () => {
        const f = this.form, prov = this.provider(f.provider), values = {};
        for (const fld of prov.fields) values[fld.key] = f.values[fld.key] || '';
        const p = { name: f.name, provider: f.provider, values, propagation_seconds: f.propagation_seconds === '' ? null : Number(f.propagation_seconds) };
        if (f.id) await this.api('PUT', `/api/dns-credentials/${f.id}`, p); else await this.api('POST', '/api/dns-credentials', p);
        this.toast('DNS-Zugang gespeichert'); this.close(); await this.loadDns();
      });
    },
    async deleteDns(c) {
      if (!confirm(t('DNS-Zugang „{name}“ wirklich löschen?', { name: c.name }))) return;
      try { await this.api('DELETE', `/api/dns-credentials/${c.id}`); this.toast('DNS-Zugang gelöscht'); await this.loadDns(); }
      catch (e) { this.toast(e.message, 'error'); }
    },

    // ------------------------------------------------------------------ two-factor
    openTotpSetup() { this.open('totp', { step: 'password', password: '', code: '', secret: '', qr: '', codes: [] }); },
    totpStart() {
      return this.submit(async () => {
        const r = await this.api('POST', '/api/auth/2fa/setup', { password: this.form.password });
        Object.assign(this.form, { step: 'scan', secret: r.secret, qr: r.qr, password: '' });
        this.$nextTick(() => { const el = document.querySelector('.modal input[autocomplete=one-time-code]'); if (el) el.focus(); });
      });
    },
    totpEnable() {
      return this.submit(async () => {
        const r = await this.api('POST', '/api/auth/2fa/enable', { code: this.form.code });
        Object.assign(this.form, { step: 'codes', codes: r.recovery_codes });
        await this.load2fa();
      });
    },
    openTotpCodes() { this.open('totp', { step: 'renew', code: '', codes: [] }); },
    totpRenew() {
      return this.submit(async () => {
        const r = await this.api('POST', '/api/auth/2fa/recovery-codes', { code: this.form.code });
        Object.assign(this.form, { step: 'codes', codes: r.recovery_codes });
        await this.load2fa();
      });
    },
    openTotpDisable() { this.open('totp', { step: 'disable', password: '', code: '' }); },
    totpDisable() {
      return this.submit(async () => {
        await this.api('POST', '/api/auth/2fa/disable', { password: this.form.password, code: this.form.code });
        this.toast('Zwei-Faktor-Anmeldung deaktiviert'); this.close(); await this.load2fa();
      });
    },
    copyCodes() {
      const text = this.form.codes.join('\n');
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(() => this.toast('Codes kopiert'))
        .catch(() => this.toast('Kopieren nicht möglich – bitte markieren und kopieren', 'error'));
    },
    downloadCodes() {
      const blob = new Blob([t('Proxavium – Wiederherstellungscodes für {user}', { user: this.user }) + `\n\n${this.form.codes.join('\n')}\n`], { type: 'text/plain' });
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = t('proxavium-wiederherstellungscodes') + `-${this.user}.txt`; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    },
    async resetUser2fa(u) {
      if (!confirm(t('Zwei-Faktor-Anmeldung für {user} zurücksetzen? Danach reicht für diesen Benutzer wieder das Passwort.', { user: u.username }))) return;
      try { await this.api('DELETE', `/api/users/${u.id}/2fa`); this.toast('2FA zurückgesetzt'); await this.loadList('users'); }
      catch (e) { this.toast(e.message, 'error'); }
    },

    // ------------------------------------------------------------------ settings & users
    async saveSettings() {
      try {
        this.settings = await this.api('PUT', '/api/settings', {
          le_email: this.settings.le_email || '', le_staging: !!this.settings.le_staging,
          default_action: this.settings.default_action, default_redirect: this.settings.default_redirect || '' });
        this.toast('Einstellungen gespeichert');
      } catch (e) { this.toast(e.message + (e.nginxError ? '\n' + e.nginxError : ''), 'error'); }
    },
    saveUser() {
      return this.submit(async () => {
        await this.api('POST', '/api/users', { username: this.form.username, password: this.form.password });
        this.toast('Benutzer angelegt'); this.close(); await this.loadList('users');
      });
    },
    async deleteUser(u) {
      if (!confirm(t('Benutzer {user} löschen?', { user: u.username }))) return;
      try { await this.api('DELETE', `/api/users/${u.id}`); await this.loadList('users'); this.toast('Benutzer gelöscht'); }
      catch (e) { this.toast(e.message, 'error'); }
    },
    savePassword() {
      return this.submit(async () => {
        if (this.form.new_password !== this.form.new_password2) throw new ApiError('Neue Passwörter stimmen nicht überein');
        await this.api('POST', '/api/auth/password', { current_password: this.form.current_password, new_password: this.form.new_password });
        this.toast('Passwort geändert'); this.close();
      });
    },
    async reapply() {
      try { await this.api('POST', '/api/config/apply'); this.toast('Konfiguration neu angewendet'); await this.loadStatus(); }
      catch (e) { this.toast(e.message + (e.nginxError ? '\n' + e.nginxError : ''), 'error'); }
    },
    auditLabel(a) {
      return { 'host.create': 'Host angelegt', 'host.update': 'Host geändert', 'host.delete': 'Host gelöscht', 'host.enable': 'Host aktiviert',
        'host.disable': 'Host deaktiviert', 'stream.create': 'Stream angelegt', 'stream.update': 'Stream geändert', 'stream.delete': 'Stream gelöscht',
        'stream.enable': 'Stream aktiviert', 'stream.disable': 'Stream deaktiviert', 'acl.create': 'Zugriffsliste angelegt',
        'acl.update': 'Zugriffsliste geändert', 'acl.delete': 'Zugriffsliste gelöscht', 'cert.request': 'Zertifikat angefordert',
        'cert.issued': 'Zertifikat ausgestellt', 'cert.failed': 'Zertifikat fehlgeschlagen', 'cert.upload': 'Zertifikat hochgeladen',
        'cert.renew': 'Zertifikat erneuert', 'cert.export': 'Zertifikat exportiert', 'crowdsec.ban': 'An CrowdSec gemeldet', 'dnssec.settings': 'DNSSEC-Einstellungen geändert', 'checks.settings': 'Prüf-Einstellungen geändert', 'notify.channel': 'Benachrichtigungskanal', 'notify.failed': 'Benachrichtigung fehlgeschlagen', 'notify.dropped': 'Benachrichtigung verworfen', 'apikey.create': 'API-Schlüssel angelegt', 'apikey.toggle': 'API-Schlüssel umgeschaltet', 'apikey.delete': 'API-Schlüssel gelöscht', 'crowdsec.unban': 'CrowdSec-Sperre aufgehoben', 'crowdsec.config': 'CrowdSec-Verbindung geändert', 'cert.export_denied': 'Export abgelehnt', 'cert.delete': 'Zertifikat gelöscht', 'login': 'Anmeldung', 'login.failed': 'Anmeldung fehlgeschlagen',
        'user.create': 'Benutzer angelegt', 'user.delete': 'Benutzer gelöscht', 'user.password': 'Passwort geändert',
        'settings.update': 'Einstellungen geändert', 'dns.create': 'DNS-Zugang angelegt', 'dns.update': 'DNS-Zugang geändert',
        'dns.delete': 'DNS-Zugang gelöscht', '2fa.enable': '2FA aktiviert', '2fa.disable': '2FA deaktiviert', '2fa.reset': '2FA zurückgesetzt',
        '2fa.recovery_used': 'Wiederherstellungscode benutzt', '2fa.recovery_new': 'Neue Wiederherstellungscodes', 'login.2fa_failed': '2FA-Code falsch', 'config.apply': 'Konfiguration angewendet', 'health.change': 'Health-Status geändert' }[a] || a;
    },
  }));
});
