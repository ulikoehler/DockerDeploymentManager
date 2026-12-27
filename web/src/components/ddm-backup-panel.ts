import { LitElement, html } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
  apiBackup, apiPutBackup, apiBackupCheck, apiBackupProvision,
  apiBackupRun, apiSnapshots, apiBackupForget, apiBackupRestore,
  apiBackupGlobalGet, apiBackupGlobalPut, apiMe,
} from '../api';
import { sharedStyles } from '../styles';
import { icon } from '../icons';
import { ddmConfirm, ddmPrompt } from '../dialog';
import './ddm-code-editor';

@customElement('ddm-backup-panel')
export class DdmBackupPanel extends LitElement {
  static styles = [sharedStyles];

  @property() name = '';
  @state() private info: any = null;
  @state() private check: any = null;
  @state() private snapshots: any[] = [];
  @state() private snapQuery = '';
  @state() private msg = '';
  @state() private editing = false;
  @state() private cfgText = '';
  // structured form state
  @state() private fEnabled = true;
  @state() private fSchedule = true;
  @state() private fPaths = '';
  @state() private fExcludes = '';
  @state() private fDumpsJson = '[]';
  @state() private showAdvanced = false;
  // global backup settings (admin)
  @state() private isAdmin = false;
  @state() private gEditing = false;
  @state() private g: any = null;
  @state() private gMsg = '';
  @state() private gExtraEnv = '{}';

  connectedCallback() {
    super.connectedCallback();
    this.refresh();
    apiMe().then((m: any) => (this.isAdmin = (m?.roles ?? []).includes('admin'))).catch(() => {});
  }

  private get filteredSnapshots() {
    const q = this.snapQuery.trim().toLowerCase();
    if (!q) return this.snapshots;
    return this.snapshots.filter((s: any) =>
      `${s.short_id ?? ''} ${s.id ?? ''} ${s.time ?? ''}`.toLowerCase().includes(q),
    );
  }

  private async refresh() {
    try {
      this.info = await apiBackup(this.name);
      this.check = await apiBackupCheck(this.name).catch(() => null);
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async provision() {
    try {
      const steps: any = await apiBackupProvision(this.name);
      this.msg = steps.join('; ');
      this.refresh();
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async run() {
    try {
      const r: any = await apiBackupRun(this.name);
      this.msg = r?.execution_id
        ? `backup started — execution ${String(r.execution_id).slice(0, 8)} (see Executions)`
        : 'backup started';
      setTimeout(() => this.refresh(), 3000);
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async loadSnapshots() {
    try {
      const r: any = await apiSnapshots(this.name);
      this.snapshots = Array.isArray(r) ? r : [];
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async forget() {
    if (!(await ddmConfirm('run restic forget --prune?', { danger: true, title: 'Forget backups' }))) return;
    try {
      const r: any = await apiBackupForget(this.name);
      this.msg = r?.execution_id
        ? `forget started — execution ${String(r.execution_id).slice(0, 8)} (see Executions)`
        : 'forget started';
      setTimeout(() => this.refresh(), 3000);
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async restore(snapshot: string) {
    const target = await ddmPrompt('restore target dir (absolute path on host):', '/tmp/restore-' + this.name, { title: 'Restore snapshot' });
    if (target === null || !target) return;
    try {
      const r: any = await apiBackupRestore(this.name, snapshot, target);
      this.msg = r?.execution_id
        ? `restore ${snapshot} → ${target} started — execution ${String(r.execution_id).slice(0, 8)} (see Executions)`
        : `restore ${snapshot} → ${target} started`;
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private startEdit() {
    const c: any = this.info?.config ?? {};
    this.fEnabled = c.enabled !== false;
    this.fSchedule = c.schedule_enabled !== false;
    this.fPaths = (c.paths ?? []).join('\n');
    this.fExcludes = (c.excludes ?? []).join('\n');
    this.fDumpsJson = JSON.stringify(c.stdin_dumps ?? [], null, 2);
    this.editing = true;
  }

  private lines(v: string): string[] {
    return v.split('\n').map((s) => s.trim()).filter(Boolean);
  }

  private async saveCfg() {
    try {
      const cfg = {
        enabled: this.fEnabled,
        schedule_enabled: this.fSchedule,
        paths: this.lines(this.fPaths),
        excludes: this.lines(this.fExcludes),
        stdin_dumps: JSON.parse(this.fDumpsJson || '[]'),
      };
      await apiPutBackup(this.name, cfg);
      this.editing = false;
      this.msg = 'config saved';
      this.refresh();
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async openGlobal() {
    try {
      this.g = await apiBackupGlobalGet();
      this.gExtraEnv = JSON.stringify(this.g?.extra_env ?? {}, null, 2);
      this.gEditing = true;
    } catch (e: any) {
      this.gMsg = e.message;
    }
  }

  private async saveGlobal() {
    try {
      const ret = this.g?.retention ?? {};
      const num = (v: any) => (v === '' || v == null ? null : Number(v));
      let extraEnv: any = {};
      try {
        extraEnv = JSON.parse(this.gExtraEnv || '{}');
      } catch {
        throw new Error('extra_env is not valid JSON');
      }
      const patch = {
        enabled: !!this.g?.enabled,
        scheduler: this.g?.scheduler ?? 'systemd_timer',
        on_calendar: this.g?.on_calendar ?? '',
        excludes: Array.isArray(this.g?.excludes) ? this.g.excludes : [],
        retention: {
          keep_last: num(ret.keep_last),
          keep_daily: num(ret.keep_daily),
          keep_weekly: num(ret.keep_weekly),
          keep_monthly: num(ret.keep_monthly),
        },
        repository_base: this.g?.repository_base ?? '',
        repository_template: this.g?.repository_template ?? '',
        restic_binary: this.g?.restic_binary ?? 'auto',
        extra_env: extraEnv,
      };
      await apiBackupGlobalPut(patch);
      this.g = await apiBackupGlobalGet();
      this.gExtraEnv = JSON.stringify(this.g?.extra_env ?? {}, null, 2);
      this.gEditing = false;
      this.gMsg = 'global backup settings saved';
      this.refresh();
    } catch (e: any) {
      this.gMsg = e.message;
    }
  }

  render() {
    return html`
      <div class="card">
        <h3>Backup <span class="muted">${this.name}</span></h3>
        ${!this.info?.enabled_global
          ? html`<p class="badge warn">backup disabled globally (backup.enabled=false)</p>`
          : ''}
        <p class="muted">repository: ${this.info?.repository ?? '—'}</p>
        ${this.check
          ? html`
              <p>
                password: ${this.check.password_file ? '✓' : '✗'} ·
                script: ${this.check.script ? '✓' : '✗'} ·
                repo inited: ${this.check.repo_inited ? '✓' : '✗'} ·
                timer: ${this.check.timer_exists ? `${this.check.timer_active}` : '✗'} ·
                last run: ${this.check.last_run ?? 'never'}
              </p>
              ${this.check.issues?.length
                ? html`<ul>${this.check.issues.map(
                    (i: any) => html`<li class="error">[${i.code}] ${i.message}</li>`,
                  )}</ul>`
                : html`<p class="ok-text">no issues</p>`}
            `
          : ''}
        <div class="toolbar">
          <button class="small icon-btn" title="provision backup" aria-label="provision backup" @click=${this.provision}>${icon('wrench')}</button>
          <button class="small icon-btn" title="run backup now" aria-label="run backup now" @click=${this.run}>${icon('play')}</button>
          <button class="small secondary icon-btn" title="list snapshots" aria-label="list snapshots" @click=${this.loadSnapshots}>${icon('backup')}</button>
          <button class="small secondary icon-btn" title="forget and prune backups" aria-label="forget and prune backups" @click=${this.forget}>${icon('trash')}</button>
          <button class="small secondary icon-btn" title="edit backup config" aria-label="edit backup config" @click=${this.startEdit}>${icon('settings')}</button>
          <span class="muted">${this.msg}</span>
        </div>
        ${this.editing
          ? html`<div class="card">
              <h3>Backup configuration</h3>
              <div class="row" style="flex-wrap:wrap;gap:.8em">
                <label><input type="checkbox" .checked=${this.fEnabled}
                  @change=${(e: any) => (this.fEnabled = e.target.checked)}> enabled</label>
                <label><input type="checkbox" .checked=${this.fSchedule}
                  @change=${(e: any) => (this.fSchedule = e.target.checked)}> scheduled backups</label>
              </div>
              <div class="row" style="margin-top:.5em">
                <label class="muted" style="width:10em">paths <span class="muted">(one per line, relative to service dir; empty = compose file + backup.sh)</span></label>
                <textarea style="flex:1;min-height:4em;font-family:ui-monospace,monospace"
                  placeholder="docker-compose.yml&#10;backup.sh"
                  .value=${this.fPaths}
                  @input=${(e: any) => (this.fPaths = e.target.value)}></textarea>
              </div>
              <div class="row" style="margin-top:.4em">
                <label class="muted" style="width:10em">excludes</label>
                <textarea style="flex:1;min-height:3em;font-family:ui-monospace,monospace"
                  .value=${this.fExcludes}
                  @input=${(e: any) => (this.fExcludes = e.target.value)}></textarea>
              </div>
              <details style="margin-top:.5em" @toggle=${(e: any) => (this.showAdvanced = e.target.open)}>
                <summary class="muted">advanced: stdin dumps (JSON)</summary>
                <ddm-code-editor .value=${this.fDumpsJson} lang="json" height="10rem"
                  @change=${(e: any) => (this.fDumpsJson = e.detail.value)}></ddm-code-editor>
                <p class="muted">[{"name","program","args"?,"when"?}] — dump command output into the snapshot</p>
              </details>
              <div class="toolbar">
                <button class="icon-btn" title="save backup config" aria-label="save backup config" @click=${this.saveCfg}>${icon('save')}</button>
                <button class="secondary icon-btn" title="cancel" aria-label="cancel" @click=${() => (this.editing = false)}>${icon('x')}</button>
              </div>
            </div>`
          : ''}
        ${this.isAdmin
          ? html`<details style="margin-top:.8em" ?open=${this.gEditing}>
              <summary class="muted">global backup settings (all services)</summary>
              ${this.gEditing && this.g
                ? html`<div class="card" style="margin-top:.5em">
                    <div class="row" style="flex-wrap:wrap;gap:.8em">
                      <label><input type="checkbox" .checked=${!!this.g.enabled}
                        @change=${(e: any) => (this.g = { ...this.g, enabled: e.target.checked })}> backups enabled</label>
                      <label class="muted">scheduler
                        <select .value=${this.g.scheduler ?? 'systemd_timer'}
                          @change=${(e: any) => (this.g = { ...this.g, scheduler: e.target.value })}>
                          <option value="systemd_timer">systemd timer</option>
                          <option value="internal">internal</option>
                          <option value="none">none</option>
                        </select></label>
                    </div>
                    <div class="row" style="margin-top:.5em">
                      <label class="muted" style="width:10em">on_calendar</label>
                      <input style="flex:1" placeholder="*-*-* 03:00:00" .value=${this.g.on_calendar ?? ''}
                        @input=${(e: any) => (this.g = { ...this.g, on_calendar: e.target.value })}>
                    </div>
                    <div class="row" style="margin-top:.5em">
                      <label class="muted" style="width:10em">repository_base</label>
                      <div style="flex:1">
                        <input style="width:100%" placeholder="rest:http://user:pass@host:port/ — *** keeps, empty clears"
                          .value=${this.g.repository_base ?? ''}
                          @input=${(e: any) => (this.g = { ...this.g, repository_base: e.target.value })}>
                        ${this.g.repository_base_display
                          ? html`<p class="muted" style="margin:.2em 0 0">current: <code>${this.g.repository_base_display}</code></p>`
                          : ''}
                      </div>
                    </div>
                    <div class="row" style="margin-top:.5em">
                      <label class="muted" style="width:10em">repository_template</label>
                      <input style="flex:1" placeholder="s3:bucket/ddm/{service} — *** keeps, empty clears"
                        .value=${this.g.repository_template ?? ''}
                        @input=${(e: any) => (this.g = { ...this.g, repository_template: e.target.value })}>
                    </div>
                    <div class="row" style="margin-top:.5em">
                      <label class="muted" style="width:10em">restic_binary</label>
                      <input style="flex:1" placeholder="auto"
                        .value=${this.g.restic_binary ?? 'auto'}
                        @input=${(e: any) => (this.g = { ...this.g, restic_binary: e.target.value })}>
                    </div>
                    <div class="row" style="margin-top:.5em;flex-wrap:wrap;gap:.8em">
                      ${(['keep_last', 'keep_daily', 'keep_weekly', 'keep_monthly'] as const).map(
                        (k) => html`<label class="muted">${k.replace('keep_', 'keep ')}
                          <input type="number" min="0" style="width:4.5em"
                            .value=${this.g.retention?.[k] ?? ''}
                            @input=${(e: any) => (this.g = {
                              ...this.g,
                              retention: { ...this.g.retention, [k]: e.target.value === '' ? null : Number(e.target.value) },
                            })}></label>`,
                      )}
                    </div>
                    <div class="row" style="margin-top:.5em">
                      <label class="muted" style="width:10em">extra_env</label>
                      <ddm-code-editor style="flex:1" .value=${this.gExtraEnv} lang="json" height="6rem"
                        @change=${(e: any) => (this.gExtraEnv = e.detail.value)}></ddm-code-editor>
                    </div>
                    <p class="muted">{"AWS_ACCESS_KEY_ID":"***"} — values *** or empty keep the stored value, null removes the key</p>
                    <p class="muted">empty retention = keep everything; *** keeps stored secrets — re-provision services to apply repository changes</p>
                    <div class="toolbar">
                      <button class="icon-btn" title="save global backup settings" aria-label="save global backup settings" @click=${this.saveGlobal}>${icon('save')}</button>
                      <button class="secondary icon-btn" title="cancel" aria-label="cancel" @click=${() => { this.gEditing = false; this.gMsg = ''; }}>${icon('x')}</button>
                    </div>
                  </div>`
                : html`<div class="toolbar" style="margin-top:.4em">
                    <button class="small secondary icon-btn" title="edit global backup settings" aria-label="edit global backup settings" @click=${this.openGlobal}>${icon('settings')}</button>
                    <span class="muted">${this.gMsg}</span>
                  </div>`}
            </details>`
          : ''}
        ${this.snapshots.length
          ? html`<div class="row" style="margin:.4em 0">
              <input placeholder="filter snapshots…" style="flex:1;max-width:16em"
                .value=${this.snapQuery}
                @input=${(e: any) => (this.snapQuery = e.target.value)}>
              ${this.snapQuery.trim() ? html`<span class="muted">${this.filteredSnapshots.length}/${this.snapshots.length}</span>` : ''}
            </div>
            <table><thead><tr><th>snapshot</th><th>time</th><th></th></tr></thead>
              <tbody>${this.filteredSnapshots.map(
                (s: any) => html`<tr><td class="muted">${s.short_id || s.id}</td>
                  <td class="muted">${s.time}</td>
                  <td><button class="small secondary icon-btn"
                    title="restore ${s.short_id || s.id}" aria-label="restore ${s.short_id || s.id}"
                    @click=${() => this.restore(s.short_id || s.id)}>${icon('restore')}</button></td></tr>`,
              )}${!this.filteredSnapshots.length
                ? html`<tr><td colspan="3" class="muted">no snapshots match the filter</td></tr>`
                : ''}</tbody></table>`
          : ''}
      </div>
    `;
  }
}
