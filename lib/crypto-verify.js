// Read-only crypto helpers vendored from LogiDeal v0.2.8 (AGPL-3.0-only).
// Source: https://github.com/aftres/logideal (src/peer.js, src/wallet.js, src/adjudicator.js).
// No private keys, no filesystem, no network.
import { createHash, createPublicKey, verify as ed25519Verify } from 'node:crypto';
import { canonicalize } from './canonical.js';

export const AML_SYSTEM_PROMPT_VERSION = 'AML_V1';
export const AML_SYSTEM_PROMPT_SHA256 = '1e97997935b396eafb3f792a228dbeb05a05a1942ae0287ceb10fe0b4a3cb537';

const unb64 = (s) => Buffer.from(String(s), 'base64');

export function publicKeyFromB64(s) {
  return createPublicKey({ key: unb64(s), format: 'der', type: 'spki' });
}

export function walletIdOfPublicKeyB64(pubB64) {
  return createHash('sha256').update(unb64(pubB64)).digest('hex').slice(0, 16);
}

export function verifyCanonical(pubB64OrKey, payload, sig) {
  try {
    const key = typeof pubB64OrKey === 'string' ? publicKeyFromB64(pubB64OrKey) : pubB64OrKey;
    const digest = createHash('sha256').update(canonicalize(payload)).digest();
    return ed25519Verify(null, digest, key, unb64(sig));
  } catch {
    return false;
  }
}

export function verifyWithKey(publicKey, payload, sig) {
  try {
    const digest = createHash('sha256').update(JSON.stringify(payload)).digest();
    return ed25519Verify(null, digest, publicKey, Buffer.from(String(sig), 'base64'));
  } catch {
    return false;
  }
}
