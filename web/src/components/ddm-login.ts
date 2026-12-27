import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  apiLogin, apiTokenLogin, apiSetupStatus, apiSetupCreate, setToken, ApiError,
  apiPasskeyLoginStart, apiPasskeyLoginFinish,
} from '../api';
import { getPasskeyAssertion, passkeySupported } from '../passkeys';
import { icon } from '../icons';

// The login form deliberately renders in light DOM (see createRenderRoot):
// many password managers and browser autofill implementations do not scan
// inputs inside shadow roots. The selectors below are all scoped under the
// ddm-login tag so they cannot leak into the rest of the application.
const LOGIN_CSS = `
  ddm-login {
    display: block;
    color: #e8edf4;
    --glass-bg: rgba(18, 24, 34, 0.55);
    --glass-border: rgba(255, 255, 255, 0.09);
    --glass-hi: rgba(255, 255, 255, 0.07);
    --accent-1: #6390ff;
    --ring: rgba(124, 156, 255, 0.32);
    --text-dim: #98a3b5;
    font-family: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  ddm-login * { box-sizing: border-box; }
  ddm-login .box {
    max-width: 370px; margin: 16vh auto; padding: 1.8em 1.7em;
    text-align: center;
    background: var(--glass-bg);
    -webkit-backdrop-filter: blur(24px) saturate(160%);
    backdrop-filter: blur(24px) saturate(160%);
    border: 1px solid var(--glass-border);
    border-radius: 18px;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.38), inset 0 1px 0 var(--glass-hi);
  }
  ddm-login .brand {
    font-size: 1.7em; font-weight: 800; letter-spacing: 0.02em;
    background: linear-gradient(120deg, #8fb0ff, #b48cff 60%, #7dd8f0);
    -webkit-background-clip: text; background-clip: text;
    -webkit-text-fill-color: transparent; color: transparent;
    margin: 0 0 0.1em;
  }
  ddm-login .sub { color: var(--text-dim); font-size: 0.85em; margin: 0 0 1.2em; }
  ddm-login label.field { display: block; text-align: left; margin: 0.45em 0; }
  ddm-login label.field span { display: block; color: var(--text-dim); font-size: 0.78em; margin: 0 0 0.22em 0.15em; }
  ddm-login input {
    width: 100%; text-align: left;
    background: rgba(9, 13, 20, 0.55); color: #e8edf4;
    border: 1px solid rgba(255, 255, 255, 0.1); border-radius: 10px;
    padding: 0.55em 0.7em; font-size: 0.93em; font-family: inherit;
    box-shadow: inset 0 1px 3px rgba(0, 0, 0, 0.25);
  }
  ddm-login input::placeholder { color: #6b7484; }
  ddm-login input:focus {
    outline: none; border-color: var(--accent-1);
    box-shadow: 0 0 0 3px var(--ring), inset 0 1px 3px rgba(0, 0, 0, 0.25);
    background: rgba(9, 13, 20, 0.7);
  }
  ddm-login button {
    width: 100%; margin-top: 0.8em; padding: 0.6em 0; font-size: 0.95em;
    display: inline-flex; align-items: center; justify-content: center; gap: 0.45em;
    background: linear-gradient(135deg, rgba(99, 144, 255, 0.92), rgba(139, 92, 246, 0.92));
    color: #fff; border: 1px solid rgba(255, 255, 255, 0.16); border-radius: 10px;
    cursor: pointer; font-weight: 550; font-family: inherit;
    box-shadow: 0 4px 16px rgba(88, 116, 246, 0.28), inset 0 1px 0 rgba(255,255,255,.18);
  }
  ddm-login .ddm-icon { width: 1.05em; height: 1.05em; flex: none; vertical-align: -0.13em; }
  ddm-login button.secondary {
    background: rgba(255, 255, 255, 0.07); border-color: rgba(255,255,255,.12);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.07);
  }
  ddm-login button:disabled { opacity: .45; cursor: not-allowed; }
  ddm-login a { color: #9db8ff; }
  ddm-login .error { color: #fca5a5; }
  html[data-theme="light"] ddm-login { color: #1f2733; }
  html[data-theme="light"] ddm-login input { background: rgba(255,255,255,.68); color: #1f2733; border-color: rgba(15,23,42,.16); }
  html[data-theme="light"] ddm-login input:focus { background: rgba(255,255,255,.9); }
`;

@customElement('ddm-login')
export class DdmLogin extends LitElement {
  @state() private error = '';
  @state() private busy = false;
  @state() private setupNeeded: boolean | null = null;
  @state() private useToken = false;

  createRenderRoot() {
    return this;
  }

  connectedCallback() {
    super.connectedCallback();
    if (!document.getElementById('ddm-login-style')) {
      const style = document.createElement('style');
      style.id = 'ddm-login-style';
      style.textContent = LOGIN_CSS;
      document.head.appendChild(style);
    }
    apiSetupStatus()
      .then((s: any) => (this.setupNeeded = !!s?.needed))
      .catch(() => (this.setupNeeded = false));
  }

  private input(name: string): HTMLInputElement | null {
    return this.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  }

  private async submit(e: Event) {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const name = (form.elements.namedItem('name') as HTMLInputElement).value;
    const password = (form.elements.namedItem('password') as HTMLInputElement).value;
    this.busy = true;
    this.error = '';
    try {
      const r = await apiLogin(name, password);
      setToken(r.token);
      this.dispatchEvent(new CustomEvent('login', { detail: r }));
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : 'login failed';
    } finally {
      this.busy = false;
    }
  }

  private async passkeyLogin() {
    const name = this.input('name')?.value.trim() ?? '';
    if (!name) {
      this.error = 'enter your username first, then use the passkey';
      return;
    }
    this.busy = true;
    this.error = '';
    try {
      const start = await apiPasskeyLoginStart(name);
      const credential = await getPasskeyAssertion(start.options);
      const r = await apiPasskeyLoginFinish(start.ceremony_id, credential);
      setToken(r.token);
      this.dispatchEvent(new CustomEvent('login', { detail: r }));
    } catch (err) {
      this.error = err instanceof ApiError
        ? err.message
        : err instanceof Error ? err.message : 'passkey login failed';
    } finally {
      this.busy = false;
    }
  }

  private async submitToken(e: Event) {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const token = (form.elements.namedItem('token') as HTMLInputElement).value.trim();
    if (!token) return;
    this.busy = true;
    this.error = '';
    try {
      const r = await apiTokenLogin(token);
      setToken(r.token);
      this.dispatchEvent(new CustomEvent('login', { detail: r }));
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : 'token login failed';
    } finally {
      this.busy = false;
    }
  }

  private async submitSetup(e: Event) {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const name = (form.elements.namedItem('name') as HTMLInputElement).value;
    const password = (form.elements.namedItem('password') as HTMLInputElement).value;
    const confirm = (form.elements.namedItem('confirm') as HTMLInputElement).value;
    if (password !== confirm) {
      this.error = 'passwords do not match';
      return;
    }
    this.busy = true;
    this.error = '';
    try {
      await apiSetupCreate(name, password);
      const r = await apiLogin(name, password);
      setToken(r.token);
      this.dispatchEvent(new CustomEvent('login', { detail: r }));
    } catch (err) {
      this.error = err instanceof ApiError ? err.message : 'setup failed';
      this.busy = false;
    }
  }

  render() {
    if (this.setupNeeded) {
      return html`
        <div class="box">
          <p class="brand">DDM</p>
          <p class="sub">first run — create the admin account</p>
          <form method="post" @submit=${this.submitSetup}>
            <label class="field"><span>admin username</span>
              <input id="ddm-setup-user" name="name" autocomplete="username" required>
            </label>
            <label class="field"><span>password (min 8 chars)</span>
              <input id="ddm-setup-password" name="password" type="password" autocomplete="new-password" required>
            </label>
            <label class="field"><span>confirm password</span>
              <input id="ddm-setup-confirm" name="confirm" type="password" autocomplete="new-password" required>
            </label>
            <button ?disabled=${this.busy}>${icon('user-plus')}${this.busy ? '…' : 'Create admin & sign in'}</button>
          </form>
          ${this.error ? html`<p class="error">${this.error}</p>` : ''}
        </div>
      `;
    }
    return html`
      <div class="box">
        <p class="brand">DDM</p>
        <p class="sub">Docker Deployment Manager</p>
        ${this.useToken
          ? html`
            <form @submit=${this.submitToken}>
              <label class="field"><span>access token</span>
                <input name="token" autocomplete="off" required>
              </label>
              <button ?disabled=${this.busy}>${icon('key')}${this.busy ? '…' : 'Sign in with token'}</button>
            </form>
            <p class="sub" style="margin-top:0.8em">
              <a href="#" @click=${(e: Event) => { e.preventDefault(); this.useToken = false; this.error = ''; }}>← username &amp; password</a>
            </p>`
          : html`
            <form method="post" @submit=${this.submit}>
              <label class="field"><span>username</span>
                <input id="ddm-login-user" name="name" autocomplete="username" required>
              </label>
              <label class="field"><span>password</span>
                <input id="ddm-login-password" name="password" type="password" autocomplete="current-password" required>
              </label>
              <button ?disabled=${this.busy}>${icon('users')}${this.busy ? '…' : 'Login'}</button>
              ${passkeySupported()
                ? html`<button type="button" class="secondary" ?disabled=${this.busy} @click=${this.passkeyLogin}>${icon('key')}Sign in with passkey</button>`
                : ''}
            </form>
            <p class="sub" style="margin-top:0.8em">
              <a href="#" @click=${(e: Event) => { e.preventDefault(); this.useToken = true; this.error = ''; }}>sign in with a token instead</a>
            </p>`}
        ${this.error ? html`<p class="error">${this.error}</p>` : ''}
      </div>
    `;
  }
}
