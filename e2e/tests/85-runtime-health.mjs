// Runtime capability smoke check. Runs against whichever engine the server
// was configured with; set DDM_EXPECT_RUNTIME=docker|podman and optionally
// DDM_EXPECT_RUNTIME_MODE=rootful|rootless to assert the configured matrix.
import { CONFIG } from '../lib/harness.mjs';

export default async function (h) {
  const res = await fetch(`${CONFIG.url}/api/health`);
  const body = await res.json();
  const runtime = body.runtime || {};
  h.ctx.check('runtime health available', res.ok && runtime.available === true, JSON.stringify(runtime));

  const expected = process.env.DDM_EXPECT_RUNTIME;
  if (expected) {
    h.ctx.check(`runtime engine is ${expected}`, runtime.engine === expected, `got ${runtime.engine}`);
  }
  const mode = process.env.DDM_EXPECT_RUNTIME_MODE;
  if (mode) {
    h.ctx.check(`runtime mode is ${mode}`, runtime.mode === mode, `got ${runtime.mode}`);
  }
}
