import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { getToken, clearToken, apiMe, apiExecutions, apiHealth, apiMonitorStatus } from '../api';
import { sharedStyles } from '../styles';
import { dirtyCount } from '../dirty';
import { timeAgo } from '../time';
import { ddmConfirm } from '../dialog';
import { icon, type IconName } from '../icons';
import './ddm-login';
import './ddm-service-list';
import './ddm-service-detail';
import './ddm-create';
import './ddm-users';
import './ddm-commands';
import './ddm-monitor-panel';
import './ddm-gitops-panel';
import './ddm-events-view';
import './ddm-executions';
import './ddm-token';
import './ddm-audit';
import './ddm-api-docs';

type View = { name: string; service?: string };

function parseHash(): View {
  const h = location.hash.replace(/^#\/?/, '');
  const [head, arg] = h.split('/');
  if (head === 'service' && arg) return { name: 'service', service: arg };
  return { name: head || 'services' };
}

@customElement('ddm-app')
export class DdmApp extends LitElement {
  static styles = [
    sharedStyles,
    css`
      header {
        display: flex; align-items: center; gap: 0.8em; flex-wrap: wrap;
        position: sticky; top: 12px; z-index: 10;
        margin: 12px 14px 4px; padding: 0.55em 1.1em;
        background: rgba(14, 19, 27, 0.62);
        -webkit-backdrop-filter: blur(24px) saturate(160%);
        backdrop-filter: blur(24px) saturate(160%);
        border: 1px solid var(--glass-border);
        border-radius: 16px;
        box-shadow:
          0 10px 32px rgba(0, 0, 0, 0.4),
          inset 0 1px 0 var(--glass-hi);
      }
      header .brand {
        font-weight: 800; letter-spacing: 0.02em; font-size: 1.05em;
        background: linear-gradient(120deg, #8fb0ff, #b48cff 60%, #7dd8f0);
        -webkit-background-clip: text; background-clip: text;
        -webkit-text-fill-color: transparent; color: transparent;
      }
      nav { display: flex; gap: 0.15em; flex-wrap: wrap; }
      nav a {
        color: var(--text-dim); text-decoration: none;
        display: inline-flex; align-items: center; gap: 0.35em;
        padding: 0.38em 0.85em; border-radius: 999px;
        font-size: 0.88em; font-weight: 500;
        transition: color .15s ease, background .15s ease, box-shadow .15s ease;
      }
      nav a .ddm-icon { width: 0.95em; height: 0.95em; }
      nav a:hover { color: #fff; background: rgba(255, 255, 255, 0.08); }
      nav a.active {
        color: #fff;
        background: linear-gradient(135deg, rgba(99, 144, 255, 0.9), rgba(139, 92, 246, 0.9));
        box-shadow: 0 4px 14px rgba(88, 116, 246, 0.35), inset 0 1px 0 rgba(255,255,255,0.2);
      }
      main { padding: 0 1.4em 2.5em; }
      .spacer { flex: 1; }
      .user-chip {
        display: inline-flex; align-items: center; gap: 0.45em;
        color: var(--text-dim); font-size: 0.85em;
        padding: 0.25em 0.7em; border-radius: 999px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.07);
      }
      .user-chip .dot {
        width: 7px; height: 7px; border-radius: 999px;
        background: #6ee7a0; box-shadow: 0 0 8px #6ee7a0aa;
      }
      :host-context([data-theme="light"]) header {
        background: rgba(255, 255, 255, 0.65);
        box-shadow: 0 10px 32px rgba(30, 41, 59, 0.14), inset 0 1px 0 var(--glass-hi);
      }
      :host-context([data-theme="light"]) nav a:hover { color: #1f2733; background: rgba(15, 23, 42, 0.07); }
      :host-context([data-theme="light"]) nav a.active { color: #fff; }
      :host-context([data-theme="light"]) .user-chip {
        background: rgba(15, 23, 42, 0.05);
        border-color: rgba(15, 23, 42, 0.1);
      }
      nav a { position: relative; }
      .alert-dot {
        display: inline-block; width: 8px; height: 8px; border-radius: 999px;
        background: #ff6b6b; margin-left: 0.35em; vertical-align: middle;
        box-shadow: 0 0 6px #ff6b6baa;
      }
      footer {
        text-align: center; color: var(--text-dim); font-size: 0.78em;
        padding: 0 0 1.4em; opacity: 0.7;
      }
    `,
  ];

  @state() private view: View = parseHash();
  @state() private authed = false;
  @state() private userName = '';
  @state() private isAdmin = false;
  @state() private lastFailure: any = null;
  @state() private monitorAlerts = 0;
  @state() private version = '';
  @state() private theme: 'dark' | 'light' =
    document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  private seenFailures = new Set<string>();
  private loginPortal?: HTMLElement;
  private pollTimer?: number;
  private statusTimer?: number;
  private navGuardBypass = false;

  private toggleTheme() {
    this.theme = this.theme === 'light' ? 'dark' : 'light';
    if (this.theme === 'light') document.documentElement.dataset.theme = 'light';
    else delete document.documentElement.dataset.theme;
    localStorage.setItem('ddm:theme', this.theme);
  }

  // In-app navigation goes through the dirty guard: editors that hold
  // unsaved changes acquire a slot in dirty.ts; cancelling restores the
  // previous hash once (guardBypass) so the confirm can't loop.
  private onNav = () => { void this.guardedNav(); };

  private async guardedNav() {
    const v = parseHash();
    if (this.navGuardBypass) {
      this.navGuardBypass = false;
      this.view = v;
      return;
    }
    const same =
      this.view.name === v.name && (v.name !== 'service' || this.view.service === v.service);
    if (same || dirtyCount() === 0) {
      this.view = v;
      return;
    }
    const leave = await ddmConfirm(
      'You have unsaved changes — leave this page anyway?',
      { title: 'Unsaved changes', danger: true, confirmLabel: 'discard & leave' },
    );
    if (leave) this.view = v;
    else {
      this.navGuardBypass = true;
      history.back();
    }
  }

  connectedCallback() {
    super.connectedCallback();
    window.addEventListener('hashchange', this.onNav);
    if (getToken()) {
      apiMe()
        .then((me: any) => {
          this.authed = true;
          this.userName = me.name;
          this.isAdmin = me.roles?.includes('admin');
          this.postAuth();
        })
        .catch(() => clearToken());
    }
  }

  // Runs once authentication is known — covers both the apiMe path
  // (page load with existing token) and onLogin (fresh login).
  private postAuth() {
    if (this.pollTimer) return;
    this.startFailurePoll();
    this.startStatusPoll();
    apiHealth()
      .then((h: any) => (this.version = h?.version ?? ''))
      .catch(() => {});
  }

  disconnectedCallback() {
    window.removeEventListener('hashchange', this.onNav);
    clearInterval(this.pollTimer);
    clearInterval(this.statusTimer);
    this.loginPortal?.remove();
    super.disconnectedCallback();
  }

  // Password managers scan the document, not shadow trees. Since ddm-app's
  // normal UI lives in a shadow root, the login component is projected into
  // document.body while unauthenticated; inside it renders in light DOM too,
  // so username/password inputs are ordinary document inputs.
  private syncLoginPortal() {
    if (this.authed) {
      // Remove the form entirely so no password value remains sitting in a
      // hidden document input for the lifetime of the authenticated SPA.
      this.loginPortal?.remove();
      this.loginPortal = undefined;
      return;
    }
    if (!this.loginPortal || !this.loginPortal.isConnected) {
      const el = document.createElement('ddm-login') as HTMLElement;
      el.addEventListener('login', (e) => this.onLogin(e as CustomEvent));
      document.body.appendChild(el);
      this.loginPortal = el;
    }
  }

  updated() {
    this.syncLoginPortal();
  }

  // Surface the most recent failed execution so async actions (backup,
  // commands, git syncs) don't fail silently in the background.
  private startFailurePoll() {
    let first = true;
    const tick = async () => {
      try {
        const list: any[] = await apiExecutions();
        const failed = (list ?? [])
          .filter((e) => e.success === false && e.finished_at)
          .sort((a, b) => String(b.finished_at).localeCompare(String(a.finished_at)))[0];
        if (failed && !this.seenFailures.has(failed.id)) {
          // seed on the first poll so a stale historical failure doesn't
          // banner on every login
          if (first) this.seenFailures.add(failed.id);
          else {
            this.seenFailures.add(failed.id);
            this.lastFailure = failed;
          }
        }
      } catch { /* transient — keep polling */ }
      first = false;
    };
    tick();
    this.pollTimer = setInterval(tick, 15000) as unknown as number;
  }

  // Monitoring alert count drives the header indicator — same cadence as
  // the failure poll, failures are non-fatal here.
  private startStatusPoll() {
    const tick = async () => {
      try {
        const st: any = await apiMonitorStatus();
        this.monitorAlerts = Object.values(st ?? {}).filter((v: any) => {
          const s = String(v?.state ?? v?.status ?? (typeof v === 'string' ? v : ''));
          return ['alerting', 'firing', 'down', 'error'].includes(s);
        }).length;
      } catch { /* transient */ }
    };
    tick();
    this.statusTimer = setInterval(tick, 30000) as unknown as number;
  }

  private onLogin(e: CustomEvent) {
    this.authed = true;
    this.userName = e.detail.name;
    this.isAdmin = e.detail.roles?.includes('admin');
    this.postAuth();
  }

  private logout() {
    clearToken();
    this.authed = false;
  }

  private navLink(v: string, label: string, iconName?: IconName) {
    const active = this.view.name === v || (v === 'services' && this.view.name === 'service');
    const dot =
      v === 'monitor' && this.monitorAlerts > 0
        ? html`<span class="alert-dot" title="${this.monitorAlerts} service(s) alerting"></span>`
        : '';
    return html`<a class="${active ? 'active' : ''}" href="#/${v === 'services' ? '' : v}">
      ${iconName ? icon(iconName) : ''}${label}${dot}</a>`;
  }

  render() {
    if (!this.authed) {
      return html``;
    }
    return html`
      <header>
        <span class="brand">DDM</span>
        <nav>
          ${this.navLink('services', 'Services', 'container')}
          ${this.navLink('commands', 'Commands', 'terminal')}
          ${this.navLink('monitor', 'Monitoring', 'activity')}
          ${this.navLink('events', 'Events', 'bell')}
          ${this.navLink('executions', 'Executions', 'history')}
          ${this.isAdmin ? this.navLink('users', 'Users', 'users') : ''}
          ${this.isAdmin ? this.navLink('audit', 'Audit', 'list') : ''}
          ${this.isAdmin ? this.navLink('gitops', 'GitOps', 'gitops') : ''}
          ${this.navLink('token', 'Tokens', 'key')}
          ${this.navLink('api', 'API', 'book')}
        </nav>
        <span class="spacer"></span>
        <a class="user-chip" style="text-decoration:none"
          href="https://github.com/ulikoehler/DockerDeploymentManager"
          target="_blank" rel="noopener" title="documentation">${icon('book')}docs</a>
        <span class="user-chip"><span class="dot"></span>${this.userName}</span>
        <button class="secondary small icon-btn" title="toggle light/dark theme"
          aria-label="toggle light/dark theme" @click=${this.toggleTheme}>${icon(this.theme === 'light' ? 'moon' : 'sun')}</button>
        <button class="secondary small icon-btn" title="log out" aria-label="log out" @click=${this.logout}>${icon('logout')}</button>
      </header>
      <main>
        ${this.lastFailure
          ? html`<div class="card" style="border-left:3px solid #e5534b;display:flex;gap:.8em;align-items:center">
              <span class="error">${icon('alert')}</span>
              <span style="flex:1">execution failed: <b>${this.lastFailure.title}</b>
                <span class="muted">— ${this.lastFailure.service ?? 'global'} · ${this.lastFailure.user} · ${timeAgo(this.lastFailure.finished_at)}</span></span>
              <a href="#/executions">${icon('history')}view executions</a>
              <button class="small secondary icon-btn" title="dismiss" aria-label="dismiss"
                @click=${() => (this.lastFailure = null)}>${icon('x')}</button>
            </div>`
          : ''}
        ${this.renderView()}
      </main>
      ${this.version ? html`<footer>DDM v${this.version}</footer>` : ''}
    `;
  }

  private renderView() {
    switch (this.view.name) {
      case 'service':
        return html`<ddm-service-detail name=${this.view.service}></ddm-service-detail>`;
      case 'create':
        return html`<ddm-create></ddm-create>`;
      case 'users':
        return this.isAdmin ? html`<ddm-users></ddm-users>` : html`<p class="error">forbidden</p>`;
      case 'commands':
        return html`<ddm-commands></ddm-commands>`;
      case 'monitor':
        return html`<ddm-monitor-panel .admin=${this.isAdmin}></ddm-monitor-panel>`;
      case 'gitops':
        return this.isAdmin
          ? html`<ddm-gitops-panel .admin=${this.isAdmin}></ddm-gitops-panel>`
          : html`<p class="error">forbidden</p>`;
      case 'events':
        return html`<ddm-events-view></ddm-events-view>`;
      case 'executions':
        return html`<ddm-executions></ddm-executions>`;
      case 'audit':
        return this.isAdmin ? html`<ddm-audit></ddm-audit>` : html`<p class="error">forbidden</p>`;
      case 'token':
        return html`<ddm-token></ddm-token>`;
      case 'api':
        return html`<ddm-api-docs></ddm-api-docs>`;
      default:
        return html`<ddm-service-list></ddm-service-list>`;
    }
  }
}
