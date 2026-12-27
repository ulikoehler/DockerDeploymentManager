import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { apiMonitorEvents, wsTicketUrl } from '../api';
import { sharedStyles } from '../styles';

@customElement('ddm-events-view')
export class DdmEventsView extends LitElement {
  static styles = [sharedStyles];

  @state() private events: any[] = [];
  @state() private query = '';
  private ws?: WebSocket;
  private timer?: number;

  connectedCallback() {
    super.connectedCallback();
    this.refresh();
    this.timer = window.setInterval(() => this.refresh(), 10000);
    void this.connectEvents();
  }
  private async connectEvents() {
    try {
      this.ws = new WebSocket(await wsTicketUrl('/ws/events'));
      this.ws.onmessage = () => this.refresh();
    } catch { /* transient — periodic refresh still covers */ }
  }

  disconnectedCallback() {
    this.ws?.close();
    window.clearInterval(this.timer);
    super.disconnectedCallback();
  }

  private async refresh() {
    this.events = await apiMonitorEvents(undefined, 200).catch(() => []);
  }

  private get filtered() {
    const q = this.query.trim().toLowerCase();
    if (!q) return this.events;
    return this.events.filter((e: any) =>
      `${e.service} ${e.kind} ${e.rule} ${e.state} ${e.message} ${e.detail ?? ''}`
        .toLowerCase()
        .includes(q),
    );
  }

  render() {
    const rows = this.filtered;
    return html`
      <h2>Events</h2>
      <div class="toolbar">
        <input placeholder="filter service/kind/rule/message…" .value=${this.query}
          @input=${(e: any) => (this.query = e.target.value)}>
        <span class="muted">${rows.length}/${this.events.length}</span>
      </div>
      <table>
        <thead><tr><th>time</th><th>service</th><th>kind</th><th>rule</th><th>state</th><th>message</th></tr></thead>
        <tbody>
          ${rows.map(
            (e: any) => html`<tr>
              <td class="muted">${new Date(e.at).toLocaleString()}</td>
              <td><a href="#/service/${e.service}" style="color:var(--link)">${e.service}</a></td>
              <td class="muted">${e.kind}</td>
              <td class="muted">${e.rule}</td>
              <td><span class="badge ${e.state === 'resolved' ? 'ok' : 'err'}">${e.state}</span></td>
              <td>${e.message}${e.detail ? html`<div class="muted">${e.detail}</div>` : ''}</td>
            </tr>`,
          )}
          ${!rows.length
            ? html`<tr><td colspan="6" class="muted">${this.events.length ? 'no events match the filter' : 'no events yet'}</td></tr>`
            : ''}
        </tbody>
      </table>
    `;
  }
}
