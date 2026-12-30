import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  apiIssueToken, apiMe, apiServices, apiTokens, apiRevokeToken, apiRenameToken,
  getToken, ServiceSummary,
  apiPasskeys, apiPasskeyRegisterStart, apiPasskeyRegisterFinish, apiPasskeyDelete, Passkey,
} from '../api';
import { createPasskeyCredential, passkeyErrorMessage, passkeySupported } from '../passkeys';
import { ddmConfirm, ddmPrompt } from '../dialog';
import { sharedStyles } from '../styles';
import { icon } from '../icons';

const OPS: { id: string; label: string }[] = [
  { id: 'read', label: 'read (status, files, configs)' },
  { id: 'logs', label: 'container logs' },
  { id: 'files', label: 'write files' },
  { id: 'compose', label: 'compose files & actions' },
  { id: 'meta', label: 'edit service metadata' },
  { id: 'monitoring', label: 'monitoring & notifiers' },
  { id: 'backup', label: 'backups' },
  { id: 'git', label: 'git operations' },
  { id: 'units', label: 'systemd units' },
  { id: 'services', label: 'create/delete services' },
  { id: 'exec', label: 'run commands & exec' },
  { id: 'registry', label: 'image registry (runtime image load)' },
];

const FEATURE_LABELS: Record<string, string> = {
  create_services: 'create services',
  edit_compose: 'edit compose files',
  edit_units: 'edit systemd units',
  run_commands: 'run commands',
  manage_backup: 'manage backups',
  manage_monitoring: 'manage monitoring',
  edit_files: 'edit files & git',
  exec_containers: 'exec in containers',
  mount_files: 'mount files (WebDAV)',
  push_images: 'push container images (registry)',
};

@customElement('ddm-token')
export class DdmToken extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .checks { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 0.3em; }
      .checks label { display: flex; gap: 0.4em; align-items: center; }
      .token-out { width: 100%; font-family: ui-monospace, monospace; font-size: 0.8em; }
      .passkey-header { display: flex; align-items: baseline; justify-content: space-between; gap: 1em; flex-wrap: wrap; }
      .passkey-header h3 { margin: 0; }
      .passkey-description { margin: 0.5em 0 1em; max-width: 65ch; line-height: 1.5; }
      .passkey-list { display: grid; gap: 0.5em; margin: 1em 0; padding: 0; list-style: none; }
      .passkey-item { display: flex; align-items: center; justify-content: space-between; gap: 1em; padding: 0.7em 0.85em; border: 1px solid var(--glass-border); border-radius: 10px; }
      .passkey-details { min-width: 0; overflow-wrap: anywhere; }
      .passkey-details strong, .passkey-details span { display: block; }
      .passkey-details span { margin-top: 0.25em; }
      .passkey-form { display: flex; align-items: end; gap: 0.7em; flex-wrap: wrap; margin-top: 1em; }
      .passkey-form label { display: grid; gap: 0.35em; flex: 1 1 14em; }
      .passkey-form input { width: 100%; }
      .passkey-status { margin: 0.8em 0 0; overflow-wrap: anywhere; }
    `,
  ];

  @state() private me: any = null;
  @state() private services: ServiceSummary[] = [];
  @state() private ttlValue = 60;
  @state() private ttlUnit: 'minutes' | 'hours' | 'days' | 'months' | 'years' = 'minutes';
  @state() private kind: 'full' | 'service' | 'creator' = 'full';
  @state() private scopeServices = false;
  @state() private scopeActions = false;
  @state() private scopeOps = false;
  @state() private scopeCreates = false;
  @state() private createsLimit = 1;
  @state() private manageCreated = true;
  @state() private createDomain = '';
  @state() private browserLogin = true;
  @state() private readOtherFiles = false;
  @state() private tokenName = '';
  @state() private usePublicKey = false;
  @state() private publicKey = '';
  @state() private passkeys: Passkey[] | null = null;
  @state() private passkeyName = '';
  @state() private passkeyBusy = false;
  @state() private passkeyMessage = '';
  @state() private passkeyError = '';
  @state() private selServices = new Set<string>();
  @state() private selActions = new Set<string>();
  @state() private selOps = new Set<string>();
  @state() private issued: {
    token: string;
    expires_at: number;
    token_id?: string;
    public_key_auth?: boolean;
  } | null = null;
  @state() private tokens: any[] = [];
  @state() private tokenQuery = '';
  @state() private msg = '';

  connectedCallback() {
    super.connectedCallback();
    apiMe().then((me: any) => (this.me = me)).catch(() => {});
    apiServices().then((s) => (this.services = s)).catch(() => {});
    this.loadTokens();
    this.loadPasskeys();
  }

  /** jti of the current login session, decoded client-side — used only
   *  to label "(this session)"; revocation stays server-enforced. */
  private get myJti(): string {
    try {
      const t = getToken();
      const payload = JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      return payload.jti ?? '';
    } catch {
      return '';
    }
  }

  private tokenHaystack(t: any): string {
    return [
      t.kind, t.name, t.user, t.ua, t.jti,
      t.services?.join(','), t.actions?.join(','), t.ops?.join(','),
      t.service_creates, t.manage_created, t.create_domain,
      t.browser_login_denied && 'no-browser-login',
      t.public_key && 'key-bound',
      t.read_other_service_files && 'read-other-files',
      t.revoked && 'revoked',
      t.exp * 1000 < Date.now() && 'expired',
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
  }

  private get filteredTokens() {
    const sorted = [...this.tokens].sort(
      (a, b) => (a.kind === 'session' ? 0 : 1) - (b.kind === 'session' ? 0 : 1),
    );
    const q = this.tokenQuery.trim().toLowerCase();
    return q ? sorted.filter((t) => this.tokenHaystack(t).includes(q)) : sorted;
  }

  private async loadTokens() {
    try {
      this.tokens = await apiTokens();
    } catch {
      this.tokens = [];
    }
  }

  private async loadPasskeys() {
    try {
      this.passkeys = await apiPasskeys();
    } catch (error) {
      this.passkeyError = error instanceof Error ? error.message : 'Could not load passkeys.';
    }
  }

  private async registerPasskey() {
    if (!passkeySupported()) {
      this.passkeyError = 'Passkeys require a supported browser and HTTPS (or localhost).';
      return;
    }
    this.passkeyBusy = true;
    this.passkeyMessage = '';
    this.passkeyError = '';
    try {
      const label = this.passkeyName.trim();
      const start = await apiPasskeyRegisterStart(label || undefined);
      const credential = await createPasskeyCredential(start.options);
      const result = await apiPasskeyRegisterFinish(start.ceremony_id, credential);
      this.passkeys = result.passkeys;
      this.passkeyName = '';
      this.passkeyMessage = 'Passkey registered.';
    } catch (error) {
      this.passkeyError = passkeyErrorMessage(error, 'registration');
    } finally {
      this.passkeyBusy = false;
    }
  }

  private async deletePasskey(id: string) {
    if (!(await ddmConfirm('remove this passkey? you can register it again afterwards', { danger: true }))) return;
    this.passkeyBusy = true;
    this.passkeyError = '';
    this.passkeyMessage = '';
    try {
      await apiPasskeyDelete(id);
      this.passkeyMessage = 'Passkey removed.';
      await this.loadPasskeys();
    } catch (error) {
      this.passkeyError = error instanceof Error ? error.message : 'Could not remove passkey.';
    } finally {
      this.passkeyBusy = false;
    }
  }

  private async revoke(jti: string) {
    try {
      await apiRevokeToken(jti);
      this.msg = 'revoked';
      this.loadTokens();
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async renameToken(t: any) {
    const name = await ddmPrompt(
      `label for this ${t.kind === 'session' ? 'session' : 'token'} (empty clears)`,
      t.name ?? '',
      { title: 'Rename token' },
    );
    if (name === null) return;
    try {
      await apiRenameToken(t.jti, name.trim() || null);
      this.msg = 'renamed';
      this.loadTokens();
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  /** Capabilities this user actually has — a scope can only narrow. */
  private capabilities(): { id: string; label: string }[] {
    const caps: { id: string; label: string }[] = [];
    for (const r of this.me?.roles ?? []) caps.push({ id: r, label: `role: ${r}` });
    for (const [k, label] of Object.entries(FEATURE_LABELS)) {
      if (this.me?.features?.[k]) caps.push({ id: k, label });
    }
    if (this.me?.compose_policy === 'unrestricted') {
      caps.push({ id: 'unrestricted', label: 'unrestricted compose policy' });
    }
    return caps;
  }

  /** Token-kind presets: full access, service-scoped, or a
   *  create-N-and-manage-created token. Presets only set the scope
   *  checkboxes below — every selection still narrows, never widens. */
  private setKind(k: 'full' | 'service' | 'creator') {
    this.kind = k;
    if (k === 'full') {
      this.scopeServices = false;
      this.scopeActions = false;
      this.scopeOps = false;
      this.scopeCreates = false;
    } else if (k === 'service') {
      this.scopeServices = true;
      this.scopeCreates = false;
      this.manageCreated = false;
    } else {
      // creation token: no fixed services, capped creations, manages
      // exactly what it created
      this.scopeServices = true;
      this.selServices = new Set();
      this.scopeCreates = true;
      this.manageCreated = true;
      this.scopeActions = false;
      this.scopeOps = false;
    }
  }

  private toggleSet(set: Set<string>, key: string, on: boolean): Set<string> {
    const s = new Set(set);
    if (on) s.add(key); else s.delete(key);
    return s;
  }

  /** Convert the value+unit selection to minutes, capped at 10 years. */
  private ttlMinutes(): number {
    const per: Record<typeof this.ttlUnit, number> = {
      minutes: 1, hours: 60, days: 1440, months: 43200, years: 525600,
    };
    return Math.min(Math.max(1, this.ttlValue) * per[this.ttlUnit], 5_256_000);
  }

  private async generate() {
    this.msg = '';
    this.issued = null;
    const body: {
      ttl_minutes: number;
      services?: string[];
      actions?: string[];
      ops?: string[];
      service_creates?: number;
      manage_created?: boolean;
      create_domain?: string;
      browser_login?: boolean;
      read_other_service_files?: boolean;
      name?: string;
      public_key?: string;
    } = { ttl_minutes: this.ttlMinutes() };
    const name = this.tokenName.trim();
    if (name) body.name = name;
    if (this.kind === 'creator') {
      // creation tokens manage exactly the services they create — an
      // explicit empty allowlist, never the user's full service set
      body.services = [];
      body.service_creates = Math.max(0, this.createsLimit);
      body.manage_created = true;
      const d = this.createDomain.trim();
      if (d) body.create_domain = d;
    } else {
      if (this.scopeServices) body.services = [...this.selServices];
      if (this.scopeCreates) body.service_creates = Math.max(0, this.createsLimit);
      if (this.scopeCreates && this.manageCreated) body.manage_created = true;
      const d = this.createDomain.trim();
      if (d) body.create_domain = d;
    }
    if (!this.browserLogin) body.browser_login = false;
    if (this.readOtherFiles) body.read_other_service_files = true;
    if (this.scopeActions) body.actions = [...this.selActions];
    if (this.scopeOps) body.ops = [...this.selOps];
    if (this.usePublicKey) {
      const key = this.publicKey.trim();
      if (!key) {
        this.msg = 'paste a supported OpenSSH public key first';
        return;
      }
      body.public_key = key;
    }
    try {
      this.issued = await apiIssueToken(body);
      this.loadTokens();
      // Bearer tokens only: the agent prompt embeds the secret, so there is
      // nothing useful to copy for key-bound grants.
      if (!this.issued.public_key_auth) {
        this.copy(
          this.agentPrompt(this.issued.token, this.issued.expires_at),
          'token generated — agent prompt copied to clipboard',
        );
      }
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  /** Condense a User-Agent string to something scannable. */
  private shortUa(ua: string): string {
    const known: [RegExp, string][] = [
      [/Firefox\/([\d.]+)/, 'Firefox $1'],
      [/Edg\/([\d.]+)/, 'Edge $1'],
      [/Chrome\/([\d.]+)/, 'Chrome $1'],
      [/Version\/[\d.]+ Safari/, 'Safari'],
      [/curl\/([\d.]+)/, 'curl $1'],
      [/python-requests\/([\d.]+)/, 'python $1'],
    ];
    for (const [re, name] of known) {
      const m = ua.match(re);
      if (m) return name;
    }
    return ua.slice(0, 32);
  }

  private copy(text: string, note = 'copied') {
    navigator.clipboard?.writeText(text).then(() => (this.msg = note));
  }

  private clientConfig(token: string): string {
    const url = `${location.origin}/mcp`;
    return JSON.stringify(
      {
        mcpServers: {
          ddm: {
            url,
            headers: { Authorization: `Bearer ${token}` },
          },
        },
      },
      null,
      2,
    );
  }

  private restExample(token: string): string {
    return `curl -H "Authorization: Bearer ${token}" \\\n  ${location.origin}/api/services`;
  }

  private keyActivationExample(tokenId: string): string {
    const base = location.origin;
    return `# Key-bound token activation (Python + cryptography)
# Direct TPM/PKCS#11 keys can be used without ssh-agent:
#   DDM_URL=${base} DDM_TOKEN_ID=${tokenId} \\
#   DDM_TOKEN_KEY='pkcs11:token=<token-label>;object=<key-label>;type=private' \\
#   DDM_PKCS11_MODULE=/path/to/tpm2-pkcs11.so ddm-client services
# For keys already loaded in ssh-agent, point DDM_TOKEN_KEY at the .pub file:
#   DDM_URL=${base} DDM_TOKEN_ID=${tokenId} DDM_TOKEN_KEY=~/.ssh/id_ddm.pub ddm-client services
python3 - <<'PY'
import base64, httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_ssh_private_key

base = "${base}"
token_id = "${tokenId}"

r = httpx.post(base + "/api/auth/token-key/challenge",
               json={"token_id": token_id}, timeout=10).json()["data"]
challenge = base64.urlsafe_b64decode(r["challenge"] + "==")
key = load_ssh_private_key(open("id_ddm", "rb").read(), password=None)
signed = b"ddm/token-key-login/v1\\0" + challenge
if isinstance(key, Ed25519PrivateKey):
    signature = key.sign(signed)
elif isinstance(key, rsa.RSAPrivateKey):
    signature = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
elif isinstance(key.curve, ec.SECP256R1):
    signature = key.sign(signed, ec.ECDSA(hashes.SHA256()))
elif isinstance(key.curve, ec.SECP384R1):
    signature = key.sign(signed, ec.ECDSA(hashes.SHA384()))
elif isinstance(key.curve, ec.SECP521R1):
    signature = key.sign(signed, ec.ECDSA(hashes.SHA512()))
else:
    raise SystemExit("unsupported token key type")
sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
login = httpx.post(base + "/api/auth/token-key/login",
                   json={"challenge_id": r["challenge_id"], "signature": sig},
                   timeout=10).json()["data"]
print(login["token"])
PY`;
  }

  /** Ready-to-paste instruction block for an agent prompt: where DDM
   *  lives, how to authenticate, what to do, and the token itself. */
  private agentPrompt(token: string, expiresAt: number): string {
    const base = location.origin;
    let task = 'manage Docker services';
    if (this.kind === 'creator') {
      task =
        'create new services and manage only the services it creates' +
        (this.createDomain.trim() ? ` — public hostnames must stay under ${this.createDomain.trim()}` : '');
    } else if (this.kind === 'service') {
      const svcs = [...this.selServices];
      task = svcs.length ? `manage the service(s): ${svcs.join(', ')}` : 'manage services';
    }
    return [
      `Manage Docker services through DDM (Docker Deployment Manager) at ${base}.`,
      ``,
      `- MCP endpoint: ${base}/mcp — send header \`Authorization: Bearer ${token}\``,
      `- REST API: ${base}/api — same bearer token on every request`,
      `- API reference with tool examples: ${base}/INSTRUCTIONS.md (public, no auth)`,
      ``,
      `Task: ${task}. Work only within what this token permits — it is scoped and enforced server-side.`,
      `Token expires ${new Date(expiresAt * 1000).toLocaleString()}.`,
    ].join('\n');
  }

  render() {
    return html`
      <h2>Access tokens</h2>
      <p class="muted">
        Issue a time-limited bearer token for agents — it works on the
        REST API (<code>/api/*</code>) and the MCP endpoint
        (<code>${location.origin}/mcp</code>). The token acts as
        <b>${this.me?.name ?? '…'}</b>; scope selections below can only narrow
        your permissions.
      </p>
      ${this.msg ? html`<p class="muted">${this.msg}</p>` : ''}

      <div class="card">
        <div class="passkey-header"><h3>Passkeys</h3></div>
        <p class="muted passkey-description">Sign in without a password using a passkey on your device or security key.
          Passkeys require HTTPS (or localhost) and are bound to this host.</p>
        ${this.passkeys === null
          ? html`<p class="muted">${this.passkeyError ? 'Passkeys could not be loaded.' : 'Loading passkeys…'}</p>`
          : this.passkeys.length
          ? html`<ul class="passkey-list">${this.passkeys.map((p) => html`<li class="passkey-item">
              <div class="passkey-details">
                <strong>${p.name || 'Passkey'}</strong>
                <span class="muted">Created ${p.created_at ? new Date(p.created_at * 1000).toLocaleString() : '—'} · ${String(p.id ?? '').slice(0, 18)}…</span>
              </div>
              <button type="button" class="small danger icon-btn" ?disabled=${this.passkeyBusy} title="remove passkey" aria-label=${`Remove ${p.name || 'passkey'}`} @click=${() => this.deletePasskey(p.id)}>${icon('trash')}</button>
            </li>`)}</ul>`
          : html`<p class="muted">No passkeys registered yet.</p>`}
        <div class="passkey-form">
          <label><span class="muted">Passkey label (optional)</span>
          <input maxlength="80" placeholder="passkey label (e.g. laptop)"
            .value=${this.passkeyName}
            @input=${(e: Event) => (this.passkeyName = (e.target as HTMLInputElement).value)}></label>
          <button type="button" class="icon-btn" ?disabled=${this.passkeyBusy || !passkeySupported()} @click=${this.registerPasskey}>
            ${icon('key')}${this.passkeyBusy ? 'Please wait…' : 'Register passkey'}</button>
        </div>
        ${!passkeySupported() ? html`<p class="muted passkey-status">Passkeys require a supported browser and HTTPS (or localhost).</p>` : ''}
        ${this.passkeyMessage ? html`<p class="ok-text passkey-status" role="status">${this.passkeyMessage}</p>` : ''}
        ${this.passkeyError ? html`<p class="error passkey-status" role="alert">${this.passkeyError}</p>` : ''}
      </div>

      <div class="card">
        <div class="row">
          <label>name <input type="text" maxlength="80" style="width:14em" placeholder="optional label"
            .value=${this.tokenName}
            @input=${(e: Event) => (this.tokenName = (e.target as HTMLInputElement).value)}></label>
          <label>lifetime
            <input type="number" min="1" style="width:6em" .value=${String(this.ttlValue)}
              @input=${(e: Event) => (this.ttlValue = Math.max(1, +(e.target as HTMLInputElement).value || 60))}>
            <select .value=${this.ttlUnit}
              @change=${(e: Event) => (this.ttlUnit = (e.target as HTMLSelectElement).value as typeof this.ttlUnit)}>
              <option value="minutes">minutes</option>
              <option value="hours">hours</option>
              <option value="days">days</option>
              <option value="months">months</option>
              <option value="years">years</option>
            </select>
          </label>
          ${([[1, 'hours'], [12, 'hours'], [1, 'days'], [7, 'days'], [30, 'days'], [90, 'days'], [1, 'years'], [10, 'years']] as const).map(
            ([v, u]) => html`<button class="small secondary"
              @click=${() => { this.ttlValue = v; this.ttlUnit = u; }}>
              ${v}${u === 'hours' ? 'h' : u === 'days' ? 'd' : u === 'years' ? 'y' : 'mo'}</button>`,
          )}
        </div>

        <fieldset>
          <legend>token kind</legend>
          <div class="checks">
            <label><input type="radio" name="tokkind" .checked=${this.kind === 'full'}
              @change=${() => this.setKind('full')}> full access — everything you can do</label>
            <label><input type="radio" name="tokkind" .checked=${this.kind === 'service'}
              @change=${() => this.setKind('service')}> service-scoped — full control of picked services</label>
            <label><input type="radio" name="tokkind" .checked=${this.kind === 'creator'}
              @change=${() => this.setKind('creator')}> creation — create N services, manage only those</label>
          </div>
        </fieldset>

        <fieldset>
          <legend>
            <label><input type="checkbox" .checked=${this.scopeServices}
              @change=${(e: Event) => (this.scopeServices = (e.target as HTMLInputElement).checked)}>
              limit to services</label>
          </legend>
          ${this.scopeServices
            ? html`<div class="checks">
                ${this.services.map(
                  (s) => html`<label><input type="checkbox"
                      .checked=${this.selServices.has(s.name)}
                      @change=${(e: Event) =>
                        (this.selServices = this.toggleSet(
                          this.selServices, s.name, (e.target as HTMLInputElement).checked))}>
                    ${s.name}</label>`,
                )}
              </div>`
            : html`<p class="muted">token can access all services you can access</p>`}
        </fieldset>

        <fieldset>
          <legend>
            <label><input type="checkbox" .checked=${this.scopeActions}
              @change=${(e: Event) => (this.scopeActions = (e.target as HTMLInputElement).checked)}>
              limit to capabilities</label>
          </legend>
          ${this.scopeActions
            ? html`<div class="checks">
                ${this.capabilities().map(
                  (c) => html`<label><input type="checkbox"
                      .checked=${this.selActions.has(c.id)}
                      @change=${(e: Event) =>
                        (this.selActions = this.toggleSet(
                          this.selActions, c.id, (e.target as HTMLInputElement).checked))}>
                    ${c.label}</label>`,
                )}
              </div>
              <p class="muted">read access is always included; uncheck everything for a read-only token</p>`
            : html`<p class="muted">token has your full capabilities</p>`}
        </fieldset>

        <fieldset>
          <legend>
            <label><input type="checkbox" .checked=${this.scopeOps}
              @change=${(e: Event) => (this.scopeOps = (e.target as HTMLInputElement).checked)}>
              limit to operations</label>
          </legend>
          ${this.scopeOps
            ? html`<div class="checks">
                ${OPS.map(
                  (o) => html`<label><input type="checkbox"
                      .checked=${this.selOps.has(o.id)}
                      @change=${(e: Event) =>
                        (this.selOps = this.toggleSet(
                          this.selOps, o.id, (e.target as HTMLInputElement).checked))}>
                    ${o.label}</label>`,
                )}
              </div>
              <p class="muted">unchecked categories are denied entirely — e.g. only "read" gives a view-only token</p>`
            : html`<p class="muted">token may perform all operations your capabilities allow</p>`}
        </fieldset>

        <fieldset>
          <legend>
            <label><input type="checkbox" .checked=${this.scopeCreates}
              @change=${(e: Event) => (this.scopeCreates = (e.target as HTMLInputElement).checked)}>
              limit service creations</label>
          </legend>
          ${this.scopeCreates
            ? html`<label>max services this token may create
                <input type="number" min="0" style="width:6em" .value=${String(this.createsLimit)}
                  @input=${(e: Event) => (this.createsLimit = Math.max(0, +(e.target as HTMLInputElement).value || 0))}>
              </label>
              <label><input type="checkbox" .checked=${this.manageCreated}
                @change=${(e: Event) => (this.manageCreated = (e.target as HTMLInputElement).checked)}>
                token may fully manage services it created</label>
              <p class="muted">0 blocks service creation entirely; the count is per token and survives restarts.
                With "manage created" the token can access its own creations even outside the service allowlist —
                pair with an empty service list for a provision-only token.</p>`
            : html`<p class="muted">token may create as many services as your permissions allow</p>`}
        </fieldset>

        <fieldset>
          <legend>compose domain limit <span class="muted">(optional)</span></legend>
          <label>allowed domain
            <input type="text" style="width:16em" placeholder="e.g. example.com — empty = all domains"
              .value=${this.createDomain}
              @input=${(e: Event) => (this.createDomain = (e.target as HTMLInputElement).value)}>
          </label>
          <p class="muted">compose writes (service creation, compose PUT, compose-file uploads) may only declare
            this domain and its subdomains — e.g. <code>app.example.com</code> is allowed, <code>evil.com</code> is not.
            Applies to router labels and domain-like env vars; image registries and internal hostnames are unaffected.</p>
        </fieldset>

        <fieldset>
          <legend>token authentication</legend>
          <label><input type="checkbox" .checked=${this.usePublicKey}
            @change=${(e: Event) => (this.usePublicKey = (e.target as HTMLInputElement).checked)}>
            bind to a public key instead of issuing a bearer secret</label>
          ${this.usePublicKey
            ? html`<textarea style="width:100%;min-height:4em" placeholder="ssh-ed25519 / ecdsa-sha2-nistp384 / sk-ssh-ed25519@openssh.com AAAA… comment"
                .value=${this.publicKey}
                @input=${(e: Event) => (this.publicKey = (e.target as HTMLTextAreaElement).value)}></textarea>
              <p class="muted">the response contains only a token id — no reusable bearer token. The client
                requests a one-time challenge, signs it (with DDM's domain-separation prefix) using the matching private key, and receives a
                short-lived (max 1h) bearer credential. OpenSSH <code>ssh-ed25519</code>, <code>ssh-rsa</code> (SHA-2 signatures), and <code>ecdsa-sha2-nistp256/384/521</code> keys are accepted, plus FIDO security-key types
                <code>sk-ssh-ed25519@openssh.com</code> and <code>sk-ecdsa-sha2-nistp256/384@openssh.com</code>
                (paste the <code>.pub</code> of a key generated with <code>ssh-keygen -t ed25519-sk</code> or
                <code>-t ecdsa-sk</code>). RSA keys must be at least 2048 bits.</p>`
            : html`<p class="muted">default: a symmetric bearer token is generated once and can be used
                directly as <code>Authorization: Bearer …</code>.</p>`}
        </fieldset>

        <fieldset>
          <legend>browser login</legend>
          <label><input type="checkbox" .checked=${this.browserLogin}
            @change=${(e: Event) => (this.browserLogin = (e.target as HTMLInputElement).checked)}>
            allow signing in to the web UI with this token</label>
          <p class="muted">when off, the token still works for API/MCP bearer calls but
            <code>POST /api/auth/token-login</code> and the login page's "sign in with a token"
            reject it. A token minted without this permission can never re-enable it in a child.</p>
        </fieldset>

        <fieldset>
          <legend>cross-service file reads</legend>
          <label><input type="checkbox" .checked=${this.readOtherFiles}
            @change=${(e: Event) => (this.readOtherFiles = (e.target as HTMLInputElement).checked)}>
            allow read-only access to files &amp; config of other services</label>
          <p class="muted">the token may browse/read/download files and view compose/unit files of
            services outside its allowlist — still limited to services <em>you</em> can access.
            Read-only: no writes, exec, git or backup/monitoring config. Privileged files
            (<code>.git</code>, <code>.restic_*</code>, <code>meta.yaml</code>, <code>backup.sh</code>)
            stay denied. Default off.</p>
        </fieldset>

        <button class="icon-btn" title="generate token" aria-label="generate token" @click=${this.generate}>${icon('key')}</button>
      </div>

      ${this.issued
        ? this.issued.public_key_auth
          ? html`<div class="card">
              <h3>key-bound token <span class="muted">expires ${new Date(this.issued.expires_at * 1000).toLocaleString()}</span></h3>
              <p class="ok-text">no bearer secret was generated.</p>
              <p class="muted">activation token id:</p>
              <textarea class="token-out" readonly rows="2">${this.issued.token_id ?? ''}</textarea>
              <div class="toolbar">
                <button class="small secondary" @click=${() => this.copy(this.issued!.token_id ?? '', 'token id copied')}>${icon('copy')} copy token id</button>
                <button class="small secondary"
                  @click=${() => this.copy(this.keyActivationExample(this.issued!.token_id ?? ''), 'activation example copied')}>
                  ${icon('copy')} copy activation example
                </button>
              </div>
              <p class="muted">to use it, request a challenge and sign the decoded challenge bytes with the matching private key:</p>
              <pre>${this.keyActivationExample(this.issued.token_id ?? '')}</pre>
            </div>`
          : html`<div class="card">
              <h3>token <span class="muted">expires ${new Date(this.issued.expires_at * 1000).toLocaleString()}</span></h3>
              <textarea class="token-out" readonly rows="3">${this.issued.token}</textarea>
              <div class="toolbar">
                <button class="small secondary" @click=${() => this.copy(this.issued!.token, 'token copied')}>${icon('copy')} copy token</button>
                <button class="small secondary"
                  @click=${() => this.copy(this.clientConfig(this.issued!.token), 'MCP client config copied')}>
                  ${icon('copy')} copy MCP config
                </button>
                <button class="small secondary"
                  @click=${() => this.copy(this.restExample(this.issued!.token), 'REST example copied')}>
                  ${icon('copy')} copy REST example
                </button>
                <button class="small secondary"
                  @click=${() => this.copy(this.agentPrompt(this.issued!.token, this.issued!.expires_at), 'agent prompt copied')}>
                  ${icon('copy')} copy agent prompt
                </button>
              </div>
              <p class="muted">agent prompt — paste into your agent's instructions:</p>
              <pre>${this.agentPrompt(this.issued.token, this.issued.expires_at)}</pre>
              <p class="muted">REST API usage:</p>
              <pre>${this.restExample(this.issued.token)}</pre>
              <p class="muted">MCP client configuration:</p>
              <pre>${this.clientConfig(this.issued.token)}</pre>
            </div>`
        : ''}

      <div class="card">
        <div class="row">
          <h3>sessions &amp; tokens</h3>
          <span style="flex:1"></span>
          <input placeholder="filter…" style="width:14em"
            .value=${this.tokenQuery}
            @input=${(e: any) => (this.tokenQuery = e.target.value)}>
        </div>
        ${this.tokens.length
          ? html`<table><thead><tr>
              <th></th><th>kind</th><th>name</th><th>user</th><th>client</th><th>scope</th><th>issued</th><th>expires</th><th>state</th>
            </tr></thead>
            <tbody>${this.filteredTokens.map(
              (t) => html`<tr>
                <td>${!t.revoked && t.exp * 1000 > Date.now()
                  ? html`<button class="small danger icon-btn"
                      title=${t.kind === 'session' ? 'sign out session' : 'revoke token'}
                      aria-label=${t.kind === 'session' ? 'sign out session' : 'revoke token'}
                      @click=${() => this.revoke(t.jti)}>${icon('logout')}</button>`
                  : ''}</td>
                <td><span class="badge ${t.kind === 'session' ? 'muted' : ''}">${t.kind || 'token'}</span></td>
                <td>${t.name ?? html`<span class="muted">—</span>`}
                  <button class="small icon-btn" style="margin-left:.3em"
                    title="rename" aria-label="rename token"
                    @click=${() => this.renameToken(t)}>${icon('edit')}</button></td>
                <td>${t.user}${t.jti === this.myJti ? html` <span class="muted">(this session)</span>` : ''}</td>
                <td class="muted" style="max-width:14em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
                  title=${t.ua ?? ''}>${t.ua ? this.shortUa(t.ua) : '—'}</td>
                <td class="muted">${
                  [
                    t.services ? `svc: ${t.services.join(',')}` : '',
                    t.actions ? `act: ${t.actions.join(',')}` : '',
                    t.ops ? `ops: ${t.ops.join(',')}` : '',
                    t.service_creates != null ? `creates: ${t.service_creates}` : '',
                    t.manage_created ? '+manage-created' : '',
                    t.create_domain ? `dom: ${t.create_domain}` : '',
                    t.browser_login_denied ? 'no-browser-login' : '',
                    t.public_key ? 'key-bound' : '',
                    t.read_other_service_files ? '+read-other-files' : '',
                  ].filter(Boolean).join(' · ') || (t.kind === 'session' ? 'login' : 'full')
                }</td>
                <td class="muted">${new Date(t.iat * 1000).toLocaleString()}</td>
                <td class="muted">${new Date(t.exp * 1000).toLocaleString()}</td>
                <td>${t.revoked
                  ? html`<span class="badge err">revoked</span>`
                  : t.exp * 1000 < Date.now()
                    ? html`<span class="badge">expired</span>`
                    : html`<span class="badge ok">active</span>`}</td>
              </tr>`,
            )}${!this.filteredTokens.length
              ? html`<tr><td colspan="9" class="muted">no tokens match the filter</td></tr>`
              : ''}</tbody></table>`
          : html`<p class="muted">nothing yet — login sessions and tokens you generate above appear here</p>`}
        <p class="muted">admins see all users' sessions and tokens; other users see only their own. Revoking a session signs that browser out on its next request.</p>
      </div>
    `;
  }
}
