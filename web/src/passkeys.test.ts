import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPasskeyCredential, passkeyErrorMessage } from './passkeys';

afterEach(() => vi.unstubAllGlobals());

describe('passkey registration', () => {
  it('converts browser options and returns the server credential format', async () => {
    const create = vi.fn().mockResolvedValue({
      id: 'key',
      rawId: new Uint8Array([255, 254]).buffer,
      type: 'public-key',
      response: {
        attestationObject: new Uint8Array([1, 2]).buffer,
        clientDataJSON: new Uint8Array([3, 4]).buffer,
        getTransports: () => ['internal'],
      },
      getClientExtensionResults: () => ({}),
    });
    vi.stubGlobal('navigator', { credentials: { create } });
    const options = { publicKey: { challenge: 'AQI', user: { id: 'AwQ' }, excludeCredentials: [{ id: '__4' }] } };

    const result = await createPasskeyCredential(options);

    expect([...create.mock.calls[0][0].publicKey.challenge]).toEqual([1, 2]);
    expect([...create.mock.calls[0][0].publicKey.user.id]).toEqual([3, 4]);
    expect([...create.mock.calls[0][0].publicKey.excludeCredentials[0].id]).toEqual([255, 254]);
    expect(options.publicKey.challenge).toBe('AQI');
    expect(result).toEqual({
      id: 'key', rawId: '__4', type: 'public-key', extensions: {},
      response: { attestationObject: 'AQI', clientDataJSON: 'AwQ', transports: ['internal'] },
    });
  });

  it('explains browser and server errors', () => {
    expect(passkeyErrorMessage(new DOMException('', 'SecurityError'), 'registration'))
      .toContain('security.webauthn.rp_id and origins');
    expect(passkeyErrorMessage(new DOMException('', 'NotAllowedError'), 'registration'))
      .toContain('cancelled or timed out');
    expect(passkeyErrorMessage(new Error('scoped tokens cannot register passkeys'), 'registration'))
      .toBe('scoped tokens cannot register passkeys');
    expect(passkeyErrorMessage(null, 'registration')).toContain('failed');
  });
});
