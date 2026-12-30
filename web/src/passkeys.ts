/** Browser-side WebAuthn plumbing: converts the server's base64url
 *  challenge options to ArrayBuffers and the resulting credentials back
 *  to the raw JSON shapes webauthn-rs expects. */

function b64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function clone<T>(x: T): T {
  return JSON.parse(JSON.stringify(x));
}

export function passkeySupported(): boolean {
  return !!navigator.credentials?.create && !!navigator.credentials?.get;
}

export function passkeyErrorMessage(error: unknown, action: 'registration' | 'authentication'): string {
  if (error instanceof Error) {
    if (error.name === 'SecurityError') {
      return 'Passkey security check failed. Use HTTPS (or localhost) and check security.webauthn.rp_id and origins in the server configuration.';
    }
    if (error.name === 'NotAllowedError') {
      return `Passkey ${action} was cancelled or timed out. Please try again.`;
    }
    if (error.message) return error.message;
  }
  return `Passkey ${action} failed. Please try again.`;
}

export async function createPasskeyCredential(options: any): Promise<any> {
  const outer = clone(options);
  const publicKey = outer.publicKey ?? outer.public_key;
  publicKey.challenge = b64urlToBytes(publicKey.challenge);
  publicKey.user.id = b64urlToBytes(publicKey.user.id);
  if (publicKey.excludeCredentials) {
    for (const c of publicKey.excludeCredentials) c.id = b64urlToBytes(c.id);
  }
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential;
  if (!cred) throw new Error('passkey registration cancelled');
  const response = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    response: {
      attestationObject: bytesToB64url(response.attestationObject),
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      transports: response.getTransports?.() ?? null,
    },
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
  };
}

export async function getPasskeyAssertion(options: any): Promise<any> {
  const outer = clone(options);
  const publicKey = outer.publicKey ?? outer.public_key;
  publicKey.challenge = b64urlToBytes(publicKey.challenge);
  if (publicKey.allowCredentials) {
    for (const c of publicKey.allowCredentials) c.id = b64urlToBytes(c.id);
  }
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential;
  if (!cred) throw new Error('passkey authentication cancelled');
  const response = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    response: {
      authenticatorData: bytesToB64url(response.authenticatorData),
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      signature: bytesToB64url(response.signature),
      userHandle: response.userHandle ? bytesToB64url(response.userHandle) : null,
    },
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
  };
}
