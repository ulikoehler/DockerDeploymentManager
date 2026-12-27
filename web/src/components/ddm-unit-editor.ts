import { LitElement, html, css } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { apiGetUnit, apiPutUnit, apiCheckUnit, apiRegenUnit } from '../api';
import { sharedStyles } from '../styles';
import { icon } from '../icons';
import { acquireDirty } from '../dirty';
import './ddm-code-editor';

@customElement('ddm-unit-editor')
export class DdmUnitEditor extends LitElement {
  static styles = [
    sharedStyles,
    css`textarea { width: 100%; min-height: 40vh; font-family: ui-monospace, monospace; }`,
  ];

  @property() name = '';
  @property({ attribute: false }) report: any = null;
  @state() private content = '';
  @state() private dirty = false;
  @state() private exists = false;
  @state() private msg = '';
  private dirtyRelease: (() => void) | null = null;

  private syncDirty() {
    if (this.dirty && !this.dirtyRelease) this.dirtyRelease = acquireDirty();
    else if (!this.dirty && this.dirtyRelease) {
      this.dirtyRelease();
      this.dirtyRelease = null;
    }
  }

  updated() {
    this.syncDirty();
  }

  disconnectedCallback() {
    this.dirtyRelease?.();
    this.dirtyRelease = null;
    super.disconnectedCallback();
  }
  @state() private check: any = null;

  connectedCallback() {
    super.connectedCallback();
    this.load();
  }

  private async load() {
    try {
      const r: any = await apiGetUnit(this.name);
      this.content = r.content || r.rendered_template || '';
      this.dirty = false;
      this.exists = r.exists;
      this.msg = '';
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async runCheck() {
    try {
      this.check = await apiCheckUnit(this.name);
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async save(restart: boolean) {
    try {
      await apiPutUnit(this.name, this.content, restart);
      this.dirty = false;
      this.msg = 'saved';
      this.exists = true;
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  private async regen() {
    try {
      await apiRegenUnit(this.name, true, false);
      this.msg = 'regenerated';
      this.load();
    } catch (e: any) {
      this.msg = e.message;
    }
  }

  render() {
    return html`
      <div class="toolbar">
        <button class="small secondary icon-btn" title="check unit" aria-label="check unit" @click=${this.runCheck}>${icon('check')}</button>
        <button class="small secondary icon-btn" title="regenerate unit" aria-label="regenerate unit" @click=${this.regen}>${icon('refresh')}</button>
        ${!this.exists ? html`<span class="badge warn">unit file missing</span>` : ''}
      </div>
      ${this.check?.issues?.length
        ? html`<ul>${this.check.issues.map(
            (i: any) => html`<li class="error">[${i.code}] ${i.message}</li>`,
          )}</ul>`
        : this.check
          ? html`<p class="ok-text">unit ok</p>`
          : ''}
      <ddm-code-editor .value=${this.content} lang="text" height="40vh"
        @change=${(e: any) => { this.content = e.detail.value; this.dirty = true; }}></ddm-code-editor>
      <div class="toolbar">
        <button class="icon-btn" title="save unit" aria-label="save unit" @click=${() => this.save(false)}>${icon('save')}</button>
        <button class="secondary icon-btn" title="save and restart" aria-label="save and restart" @click=${() => this.save(true)}>${icon('refresh')}</button>
        <span class="${this.msg.includes('ed') ? 'ok-text' : 'error'}">${this.msg}</span>
      </div>
    `;
  }
}
