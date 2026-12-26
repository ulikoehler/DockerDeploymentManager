import { CONFIG, sleep } from '../lib/harness.mjs';

// Full WebAuthn round trip using Chrome's virtual authenticator. This
// exercises the browser base64url conversions plus both agent ceremonies —
// not just the presence of the buttons.
export default async function (h) {
  const { ctx, page } = h;
  const cdp = await page.createCDPSession();
  let authenticatorId = null;
  let registeredId = null;

  try {
    await cdp.send('WebAuthn.enable');
    const added = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });
    authenticatorId = added.authenticatorId;
  } catch (e) {
    ctx.fail('passkeys: virtual authenticator available', String(e).slice(0, 120));
    return;
  }

  try {
    await h.goto('/token');
    const start = await page.evaluate(async () => {
      const tok = window.__deep('ddm-token');
      if (!tok || !tok.shadowRoot) return { err: 'token component missing' };
      const input = [...tok.shadowRoot.querySelectorAll('input')]
        .find((i) => /passkey label/i.test(i.placeholder || ''));
      if (input) window.__setVal(input, 'e2e virtual key');
      const btn = [...tok.shadowRoot.querySelectorAll('button')]
        .find((b) => /register passkey/i.test(b.textContent) && !b.disabled);
      if (!btn) return { err: 'register button missing/disabled' };
      btn.click();
      await new Promise((r) => setTimeout(r, 3500));
      return { ok: true, text: tok.shadowRoot.textContent.slice(0, 300) };
    });
    ctx.check('passkeys: registration ceremony starts', start.ok === true, start.err || '');

    const keys = await h.api('/api/auth/passkeys');
    const list = keys.data?.passkeys || [];
    registeredId = list.find((p) => p.name === 'e2e virtual key')?.id || list[0]?.id || null;
    ctx.check('passkeys: virtual passkey registered', keys.status === 200 && !!registeredId,
      `status=${keys.status} keys=${list.length}`);

    if (registeredId) {
      // Sign out and use the passkey button on the document-level login form.
      await page.evaluate(() => sessionStorage.clear());
      await page.goto(`${CONFIG.url}/`, { waitUntil: 'networkidle0' });
      await page.waitForSelector('ddm-login input[name=name]', { timeout: 20000 });
      await page.type('ddm-login input[name=name]', CONFIG.user);
      await page.evaluate(() => {
        const b = [...document.querySelectorAll('ddm-login button')]
          .find((x) => /passkey/i.test(x.textContent));
        b.click();
      });
      try {
        await page.waitForFunction(() => sessionStorage.getItem('ddm_token'), { timeout: 12000 });
      } catch { /* checked below */ }
      const logged = await page.evaluate(() => !!sessionStorage.getItem('ddm_token'));
      ctx.check('passkeys: passkey login issues session', logged);
      const me = await h.api('/api/auth/me');
      ctx.check('passkeys: passkey session valid', me.status === 200 && me.data?.name === CONFIG.user,
        `status=${me.status} user=${me.data?.name}`);
    }
  } finally {
    // Keep users.yaml/idempotent test runs clean. Deletion is best-effort:
    // the check above is the behavior under test, not cleanup.
    if (registeredId) {
      const hasToken = await page.evaluate(() => !!sessionStorage.getItem('ddm_token')).catch(() => false);
      if (!hasToken) await h.login().catch(() => {});
      await h.api(`/api/auth/passkeys/${encodeURIComponent(registeredId)}`, { method: 'DELETE' }).catch(() => {});
    }
    if (authenticatorId) {
      await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }).catch(() => {});
    }
    await sleep(300);
  }
}
