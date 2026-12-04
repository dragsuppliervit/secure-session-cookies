import {
  computeJwkThumbprint,
  normalizeP256PublicJwk,
  type NormalizedP256Jwk,
} from '@hassp/protocol';

export interface NonExportableKeyBundle {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  jwk: NormalizedP256Jwk;
  thumbprint: string;
}

export async function generateNonExportableP256KeyPair(): Promise<NonExportableKeyBundle> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false, // privateKey is non-exportable
    ['sign', 'verify'],
  );
  const rawJwk = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey);
  const jwk = normalizeP256PublicJwk({
    kty: rawJwk.kty,
    crv: rawJwk.crv,
    x: rawJwk.x,
    y: rawJwk.y,
  });
  const thumbprint = await computeJwkThumbprint(jwk);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    jwk,
    thumbprint,
  };
}

export async function signP256P1363(
  privateKey: CryptoKey,
  messageBytes: Uint8Array,
): Promise<Uint8Array> {
  const copy = new Uint8Array(messageBytes.byteLength);
  copy.set(messageBytes);
  const sig = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    copy.buffer,
  );
  const out = new Uint8Array(sig);
  if (out.length !== 64) {
    throw new Error(`Expected 64-byte IEEE P1363 signature, got ${out.length}`);
  }
  return out;
}
