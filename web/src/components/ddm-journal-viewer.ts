import { LitElement, html, css } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { unsafeHTML } from 'lit/directives/unsafe-html.js';
import { wsTicketUrl, apiJournal, apiJournalUnits, journalDownloadUrl, getToken } from '../api';
import { ansiToHtml } from '../ansi';
import { sharedStyles } from '../styles';
import { icon } from '../icons';

interface Line { unit: string; stream: string; text: string }

/// journalctl viewer for a service's systemd units: the compose unit
/// (`<name>.service`) and its backup units (`<prefix>-<name>.service` /
/// `.timer`). View = REST snapshot, stream = WS follow, download = full
/// journal as a text file.
@customElement('ddm-journal-viewer')
export class DdmJournalViewer extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .controls select, .controls input { width: auto; }
      pre.log-view { max-height: 70vh; }
    `,
  ];

  @property() name = '';
  @state() private units: string[] = [];
  @state() private unit = '';
  @state() private lines: Line[] = [];
  @state() private snapshot = '';
  @state() private follow = true;
  @state() private tail = 200;
  @state() private error = '';
  private ws?: WebSocket;
  private wantStream = true;
  private retryDelay = 1000;
  private retryTimer?: number;

  connectedCallback() {
    super.connectedCallback();
    void this.init();
  }

  disconnectedCallback() {
    this.wantStream = false;
    clearTimeout(this.retryTimer);
    this.ws?.close();
    super.disconnectedCallback();
  }

  private async init() {
    try {
      this.units = await apiJournalUnits(this.name);
      this.unit = this.units[0] ?? `${this.name}.service`;
    } catch (e: any) {
      this.error = e.message;
      this.units = [`${this.name}.service`];
      this.unit = this.units[0];
    }
    this.startFollow();
  }

  private async loadSnapshot() {
    this.error = '';
    try {
      this.snapshot = await apiJournal(this.name, { unit: this.unit, lines: this.tail });
    } catch (e: any) {
      this.error = e.message;
    }
  }

  private async download() {
    try {
      const res = await fetch(journalDownloadUrl(this.name, this.unit), {
        headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : {},
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${this.unit}.log`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e: any) {
      this.error = `download failed: ${e.message}`;
    }
  }

  private startFollow() {
    this.wantStream = true;
    this.retryDelay = 1000;
    this.lines = [];
    void this.connect();
  }

  private stop() {
    this.follow = false;
    this.wantStream = false;
    clearTimeout(this.retryTimer);
    this.ws?.close();
  }

  private async connect() {
    this.ws?.close();
    const url = await wsTicketUrl(`/ws/services/${this.name}/journal`, {
      unit: this.unit,
      tail: this.tail,
    });
    this.ws = new WebSocket(url);
    this.ws.onopen = () => { this.retryDelay = 1000; };
    this.ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.type === 'error') {
          this.error = m.message ?? 'journal stream error';
          return;
        }
        if (m.text !== undefined) {
          this.lines = [...this.lines.slice(-4000), m as Line];
          this.scrollBottom();
        }
      } catch { /* ignore */ }
    };
    this.ws.onclose = () => {
      if (!this.wantStream || !this.isConnected) return;
      this.retryTimer = setTimeout(() => {
        this.retryDelay = Math.min(this.retryDelay * 2, 30000);
        void this.connect();
      }, this.retryDelay) as unknown as number;
    };
  }

  private scrollBottom() {
    requestAnimationFrame(() => {
      const el = this.shadowRoot?.querySelector('pre');
      if (el && this.follow) el.scrollTop = el.scrollHeight;
    });
  }

  render() {
    return html`
      <div class="controls toolbar">
        <select .value=${this.unit}
          @change=${(e: any) => {
            this.unit = e.target.value;
            this.lines = [];
            this.snapshot = '';
            this.startFollow();
          }}>
          ${this.units.map((u) => html`<option value=${u}>${u}</option>`)}
        </select>
        <label class="muted">tail
          <input type="number" style="width:5em" .value=${String(this.tail)}
            @input=${(e: any) => (this.tail = +e.target.value || 0)}></label>
        <button class="small icon-btn" title="load journal snapshot" aria-label="load journal snapshot" @click=${this.loadSnapshot}>${icon('file-text')}</button>
        <button class="small secondary icon-btn" title="download journal" aria-label="download journal" @click=${this.download}>${icon('download')}</button>
        <button class="small secondary icon-btn" title="follow journal" aria-label="follow journal"
          @click=${() => { this.follow = true; this.startFollow(); }}>
          ${icon('play')}
        </button>
        <button class="small secondary icon-btn" title="stop following" aria-label="stop following" @click=${this.stop}>${icon('stop')}</button>
      </div>
      ${this.error ? html`<p class="error">${this.error}</p>` : ''}
      ${this.snapshot
        ? html`<details ?open=${!this.follow}>
            <summary class="muted">snapshot (last ${this.tail})</summary>
            <pre class="log-view" style="max-height:40vh">${this.snapshot}</pre>
          </details>`
        : ''}
      <pre class="log-view">${this.lines.map(
        (l) => html`<span class="${l.stream === 'stderr' ? 'log-stderr' : ''}">
          ${unsafeHTML(ansiToHtml(l.text))}</span>`,
      )}</pre>
    `;
  }
}
