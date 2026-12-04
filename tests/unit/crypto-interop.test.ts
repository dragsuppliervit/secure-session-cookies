import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { normalizeP256PublicJwk } from '@hassp/protocol';
import { verifyP256SignatureNode } from '../../apps/server/src/modules/crypto/server-crypto.js';

describe('G02 Cross-Runtime Web Crypto <-> Node Crypto P-256 P1363 Interoperability', () => {
  it('verifies Web Crypto non-exportable P-256 ECDSA SHA-256 IEEE P1363 signatures on Node server', async () => {
    const pair = await globalThis.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    );
    expect(pair.privateKey.extractable).toBe(false);
    expect(pair.publicKey.extractable).toBe(true);

    const rawJwk = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey);
    const jwk = normalizeP256PublicJwk({
      kty: rawJwk.kty,
      crv: rawJwk.crv,
      x: rawJwk.x,
      y: rawJwk.y,
    });

    const msg = new TextEncoder().encode('HASSP1-cross-runtime-test-vector');
    const p1363Sig = new Uint8Array(
      await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, msg),
    );
    expect(p1363Sig).toHaveLength(64);

    // Valid P1363 signature verifies
    expect(verifyP256SignatureNode(jwk, msg, p1363Sig)).toBe(true);

    // Tampered message fails
    const tampered = new TextEncoder().encode('HASSP1-cross-runtime-test-vectoR');
    expect(verifyP256SignatureNode(jwk, tampered, p1363Sig)).toBe(false);

    // Tampered signature byte fails
    const badSig = new Uint8Array(p1363Sig);
    badSig[0] ^= 0xff;
    expect(verifyP256SignatureNode(jwk, msg, badSig)).toBe(false);
  });

  it('rejects DER-encoded ECDSA signatures when IEEE P1363 is required', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const rawJwk = publicKey.export({ format: 'jwk' }) as {
      kty: 'EC';
      crv: 'P-256';
      x: string;
      y: string;
    };
    const jwk = normalizeP256PublicJwk(rawJwk);
    const msg = Buffer.from('HASSP1-der-vs-p1363-negative');

    const derSig = crypto.sign('sha256', msg, { key: privateKey, dsaEncoding: 'der' });
    expect(derSig.length).not.toBe(64);
    expect(verifyP256SignatureNode(jwk, msg, derSig)).toBe(false);

    const p1363Sig = crypto.sign('sha256', msg, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    expect(p1363Sig.length).toBe(64);
    expect(verifyP256SignatureNode(jwk, msg, p1363Sig)).toBe(true);
  });
});
