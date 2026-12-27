import { LitElement, html, css, PropertyValues } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { apiService, apiAction, apiCheckUnit, apiDeleteService, apiExecContainer, apiExecutions, apiBackupCheck, apiPutMeta, wsTicketUrl } from '../api';
import { sharedStyles } from '../styles';
import { icon, type IconName } from '../icons';
import { ddmConfirm, ddmPrompt } from '../dialog';
import './ddm-log-viewer';
import './ddm-journal-viewer';
import './ddm-compose-editor';
import './ddm-unit-editor';
import './ddm-backup-panel';
import './ddm-service-monitoring';
import './ddm-files';
import './ddm-cfiles';
import './ddm-git';

@customElement('ddm-service-detail')
export class DdmServiceDetail extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .tabs {
        display: flex; gap: 0.2em; flex-wrap: wrap;
        border-bottom: 1px solid rgba(255, 255, 255, 0.07);
        padding-bottom: 0.4em; margin-bottom: 0.6em;
      }
      .tabs button {
        background: transparent; color: var(--text-dim);
        border-color: transparent; border-radius: 999px;
        box-shadow: none; padding: 0.35em 0.9em;
      }
      .tabs button:hover { color: #fff; background: rgba(255,255,255,0.07); transform: none; }
      .tabs button.active {
        color: #fff;
        background: rgba(255, 255, 255, 0.09);
        border-color: var(--glass-border);
        box-shadow: inset 0 1px 0 var(--glass-hi);
      }
      .tabs button { display: inline-flex; align-items: center; gap: 0.35em; }
      .tabs button .ddm-icon { width: 0.9em; height: 0.9em; }
    `,
  ];

  @property() name = '';
  @state() private detail: any = null;
  @state() private tab = 'overview';
  @state() private unitReport: any = null;
  @state() private error = '';
  @state() private execTarget: string | null = null;
  @state() private execLabel = '';
  @state() private execCmd = 'sh';
  @state() private execOutput = '';
  @state() private execRunning = false;
  @state() private lastExec: any = null;
  @state() private backupCheck: any = null;
  private execWs?: WebSocket;
  private loadedFor = '';

  connectedCallback() {
    super.connectedCallback();
    this.refresh();
  }

  updated(changed: PropertyValues) {
    // `name` can change without remounting (hash nav #/service/a →
    // #/service/b reuses this element). Refetch and reset view state —
    // otherwise we'd render service A's data while actions target B.
    if (changed.has('name') && this.name && this.name !== this.loadedFor) {
      this.detail = null;
      this.error = '';
      this.tab = 'overview';
      this.execTarget = null;
      this.refresh();
    }
  }

  disconnectedCallback() {
    this.execWs?.close();
    super.disconnectedCallback();
  }

  private async editDescription() {
    const cur = this.detail?.meta?.description ?? '';
    const v = await ddmPrompt('service description', cur, {
      title: 'Edit description',
      placeholder: 'what is this service for?',
    });
    if (v === null || v === cur) return;
    try {
      await apiPutMeta(this.name, { ...(this.detail?.meta ?? {}), description: v });
      await this.refresh();
    } catch (e: any) {
      this.error = e.message;
    }
  }

  private openExec(c: any) {
    this.execTarget = c.id;
    this.execLabel = c.name;
    this.execOutput = '';
  }

  private async runExec() {
    if (!this.execTarget || !this.execCmd.trim()) return;
    this.execOutput = '';
    this.execRunning = true;
    try {
      const r: any = await apiExecContainer(this.name, this.execTarget, this.execCmd);
      const id = r.execution_id;
      this.execWs = new WebSocket(await wsTicketUrl(`/ws/executions/${id}`));
      this.execWs.onmessage = (ev) => {
        try {
          const m = JSON.parse(ev.data);
          const text = m.data?.text ?? '';
          if (m.type === 'log_output' || text) {
            this.execOutput += m.data?.stream === 'stderr' ? `[stderr] ${text}` : text;
          }
          if (m.type === 'execution_finished' || m.data?.success !== undefined) {
            this.execOutput += `\n— finished (success=${m.data?.success})\n`;
            this.execRunning = false;
          }
        } catch { /* ignore */ }
      };
      this.execWs.onclose = () => (this.execRunning = false);
    } catch (e: any) {
      this.execOutput = `error: ${e.message}`;
      this.execRunning = false;
    }
  }

  private async refresh() {
    const n = this.name;
    this.loadedFor = n;
    try {
      const detail = await apiService(n);
      const unitReport = await apiCheckUnit(n).catch(() => null);
      const execs: any[] = await apiExecutions().catch(() => []);
      const bk = await apiBackupCheck(n).catch(() => null);
      const mine = (execs ?? [])
        .filter((e) => e.service === n)
        .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)))[0] ?? null;
      if (this.name !== n) return; // navigated to another service mid-flight
      this.detail = detail;
      this.unitReport = unitReport;
      this.lastExec = mine;
      this.backupCheck = bk;
      this.error = '';
    } catch (e: any) {
      if (this.name !== n) return;
      this.error = e.message;
    }
  }

  private async act(action: string) {
    try {
      const r: any = await apiAction(this.name, action);
      location.hash = '#/service/' + this.name;
      if (r?.execution_id) {
        // actions are async executions — refresh once when the execution
        // finishes, not on a fixed timer that races container recreation
        this.tab = 'logs';
        this.watchExecution(r.execution_id);
      } else {
        setTimeout(() => this.refresh(), 1500);
      }
    } catch (e: any) {
      this.error = e.message;
    }
  }

  private async watchExecution(id: string) {
    const ws = new WebSocket(await wsTicketUrl(`/ws/executions/${id}`));
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.type === 'ExecutionFinished' || m.data?.success !== undefined) {
          ws.close();
          this.refresh();
        }
      } catch { /* ignore */ }
    };
    ws.onclose = () => this.refresh();
    // safety net if the socket never delivers a finish frame
    setTimeout(() => { try { ws.close(); } catch {} this.refresh(); }, 120000);
  }

  private async removeService() {
    if (!(await ddmConfirm(`Delete service ${this.name}? (containers will be stopped)`, { danger: true, title: 'Delete service' }))) return;
    try {
      await apiDeleteService(this.name, true);
      location.hash = '#/';
    } catch (e: any) {
      this.error = e.message;
    }
  }

  private actionIcon(action: string): IconName {
    if (action === 'update') return 'git-pull';
    if (action === 'pull') return 'download';
    if (action === 'up') return 'play';
    if (action === 'down') return 'stop';
    if (action === 'restart') return 'refresh';
    if (action === 'enable') return 'power';
    if (action === 'disable') return 'power-off';
    return 'play';
  }

  private tabIcon(id: string): IconName {
    if (id === 'logs') return 'file-text';
    if (id === 'journal') return 'book';
    if (id === 'compose') return 'code';
    if (id === 'files') return 'folder';
    if (id === 'git') return 'branch';
    if (id === 'unit') return 'settings';
    if (id === 'backup') return 'backup';
    if (id === 'monitoring') return 'activity';
    return 'layout';
  }

  private tabBtn(id: string, label: string) {
    return html`<button class="${this.tab === id ? 'active' : ''}"
      @click=${() => { this.tab = id; }}>${icon(this.tabIcon(id))}${label}</button>`;
  }

  render() {
    if (this.error) return html`<p class="error">${this.error}</p>`;
    if (!this.detail) return html`<p class="muted">loading…</p>`;
    const d = this.detail;
    return html`
      <div class="row">
        <h2><a href="#/" style="color:var(--link);text-decoration:none" title="back to services" aria-label="back to services">${icon('arrow-left')}</a> ${d.name}</h2>
        <span class="muted">${d.meta?.description || ''}</span>
        <button class="small secondary icon-btn" title="edit description" aria-label="edit description"
          @click=${() => this.editDescription()}>${icon('edit')}</button>
        <span style="flex:1"></span>
        <button class="danger small icon-btn" title="delete service" aria-label="delete service" @click=${this.removeService}>${icon('trash')}</button>
      </div>
      <div class="toolbar">
        ${['update', 'pull', 'up', 'down', 'restart', 'enable', 'disable'].map(
          (a) => html`<button class="small ${a === 'down' || a === 'disable' ? 'danger' : a === 'update' || a === 'up' ? '' : 'secondary'} icon-btn"
            title=${a} aria-label=${`${a} ${d.name}`} @click=${() => this.act(a)}>${icon(this.actionIcon(a))}</button>`,
        )}
      </div>
      <div class="tabs">
        ${this.tabBtn('overview', 'Overview')}
        ${this.tabBtn('logs', 'Logs')}
        ${this.tabBtn('journal', 'Journal')}
        ${this.tabBtn('compose', 'Compose')}
        ${this.tabBtn('files', 'Files')}
        ${this.tabBtn('git', 'Git')}
        ${this.tabBtn('unit', 'Unit')}
        ${this.tabBtn('backup', 'Backup')}
        ${this.tabBtn('monitoring', 'Monitoring')}
      </div>
      ${this.renderTab()}
    `;
  }

  private renderTab() {
    switch (this.tab) {
      case 'logs':
        return html`<ddm-log-viewer name=${this.name}></ddm-log-viewer>`;
      case 'journal':
        return html`<ddm-journal-viewer name=${this.name}></ddm-journal-viewer>`;
      case 'compose':
        return html`<ddm-compose-editor name=${this.name}></ddm-compose-editor>`;
      case 'files':
        return html`<ddm-files name=${this.name}></ddm-files>
          <ddm-cfiles name=${this.name}></ddm-cfiles>`;
      case 'git':
        return html`<ddm-git name=${this.name}></ddm-git>`;
      case 'unit':
        return html`<ddm-unit-editor name=${this.name}
          .report=${this.unitReport}></ddm-unit-editor>`;
      case 'backup':
        return html`<ddm-backup-panel name=${this.name}></ddm-backup-panel>`;
      case 'monitoring':
        return html`<ddm-service-monitoring name=${this.name}></ddm-service-monitoring>`;
      default:
        return this.renderOverview();
    }
  }

  private renderOverview() {
    const d = this.detail;
    const meta = d.meta ?? {};
    const bk = meta.backup ?? {};
    const mon = meta.monitoring ?? {};
    return html`
      <div class="card">
        <h3>Status</h3>
        <p>
          backup: ${bk.enabled === false ? html`<span class="badge warn">disabled</span>` : html`enabled${bk.schedule_enabled === false ? ' (manual only)' : ''}`}${this.backupCheck?.last_run ? html` <span class="muted">(last: ${this.backupCheck.last_run})</span>` : ''}
          · monitoring: ${!mon.health || mon.health.enabled === false ? html`<span class="muted">off</span>` : html`<span class="ok-text">on</span> <span class="muted">(${mon.health.kind ?? 'healthcheck'})</span>`}
          · containers: ${html`<b>${(d.containers || []).filter((c: any) => c.state === 'running').length}</b>`}/${(d.containers || []).length} running
        </p>
        ${this.lastExec
          ? html`<p class="muted">last action: <b>${this.lastExec.title}</b>
              — ${this.lastExec.success === true ? html`<span class="ok-text">ok</span>` : this.lastExec.success === false ? html`<span class="error">failed</span>` : html`<span class="muted">running</span>`}
              <span class="muted">(${new Date(this.lastExec.started_at).toLocaleString()}${this.lastExec.user ? `, ${this.lastExec.user}` : ''})
              · <a href="#/executions">all executions</a></span></p>`
          : html`<p class="muted">no recorded actions yet</p>`}
      </div>
      <div class="card">
        <h3>Containers</h3>
        <table>
          <thead><tr><th>container</th><th>service</th><th>state</th><th>status</th><th></th></tr></thead>
          <tbody>
            ${(d.containers || []).map(
              (c: any) => html`<tr>
                <td>${c.name}</td><td>${c.service}</td>
                <td><span class="${c.state === 'running' ? 'ok-text' : 'error'}">${c.state}</span></td>
                <td class="muted">${c.status}</td>
                <td><button class="small icon-btn" title="exec in ${c.name}" aria-label="exec in ${c.name}" @click=${() => this.openExec(c)}>${icon('terminal')}</button></td>
              </tr>`,
            )}
          </tbody>
        </table>
      </div>
      ${this.execTarget
        ? html`<div class="card">
            <h3>exec — ${this.execLabel}</h3>
            <div class="row">
              <input style="flex:1" placeholder="command (sh -c)" .value=${this.execCmd}
                @input=${(e: any) => (this.execCmd = e.target.value)}
                @keydown=${(e: any) => e.key === 'Enter' && this.runExec()}>
              <button class="small icon-btn" ?disabled=${this.execRunning} title="run command" aria-label="run command" @click=${this.runExec}>${icon('play')}</button>
              <button class="small secondary icon-btn" title="close" aria-label="close" @click=${() => (this.execTarget = null)}>${icon('x')}</button>
            </div>
            <pre class="log-view" style="min-height:6em">${this.execOutput}</pre>
          </div>`
        : ''}
      <div class="card">
        <h3>Systemd unit</h3>
        ${this.unitReport
          ? html`
              <p>
                exists: ${this.unitReport.exists ? 'yes' : 'no'} ·
                enabled: ${this.unitReport.enabled ?? '?'} ·
                active: ${this.unitReport.active ?? '?'} ·
                in sync: ${this.unitReport.in_sync ? 'yes' : 'no'}
              </p>
              ${this.unitReport.issues?.length
                ? html`<ul>${this.unitReport.issues.map(
                    (i: any) => html`<li class="error">[${i.code}] ${i.message}</li>`,
                  )}</ul>`
                : html`<p class="ok-text">no issues</p>`}
            `
          : html`<p class="muted">check unavailable</p>`}
      </div>
      <div class="card">
        <h3>Meta</h3>
        <pre class="muted">${JSON.stringify(d.meta, null, 2)}</pre>
      </div>
    `;
  }
}
