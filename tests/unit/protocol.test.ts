import { describe, expect, it } from 'vitest';
import {
  PROTOCOL_VERSION,
  base64urlDecode,
  base64urlEncode,
  buildOperationChallengeBytes,
  buildProofHeaderValue,
  canonicalizeJsonBytes,
  computeJwkThumbprint,
  decimalAmountSchema,
  isCanonicalBase64url32,
  isValidHasspAccessToken,
  isValidHasspRecoveryToken,
  isValidOpaque32Token,
  parseProofHeader,
  sessionContextSchema,
  sha256Base64url,
  validateP256PublicJwk,
  type HasspProofPayload,
  type OperationChallengeMessage,
} from '@hassp/protocol';

describe('HASSP Protocol Unit Tests', () => {
  it('validates canonical base64url and rejects padding/non-canonical encodings', () => {
    const raw = new Uint8Array(32).fill(0xfb);
    const enc = base64urlEncode(raw);
    expect(enc).toContain('-');
    expect(enc).toHaveLength(43);
    expect(isCanonicalBase64url32(enc)).toBe(true);
    expect(base64urlDecode(enc)).toEqual(raw);

    // Reject padding, standard base64, whitespace, and non-zero trailing bits
    expect(() => base64urlDecode(`${enc}=`)).toThrow();
    expect(() => base64urlDecode(enc.replace(/-/g, '+'))).toThrow();
    expect(() => base64urlDecode(` ${enc}`)).toThrow();
    // Flip last char to introduce non-zero unused trailing bits
    const badTrailing = `${enc.slice(0, 42)}B`;
    expect(isCanonicalBase64url32(badTrailing)).toBe(false);
  });

  it('validates AT, RT, and opaque token formats strictly', () => {
    const rand = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    expect(isValidHasspAccessToken(`HASSP1.A.${rand}`)).toBe(true);
    expect(isValidHasspAccessToken(`HASSP1.R.${rand}`)).toBe(false);
    expect(isValidHasspAccessToken(`HASSP1.A.${rand}=`)).toBe(false);
    expect(isValidHasspRecoveryToken(`HASSP1.R.${rand}`)).toBe(true);
    expect(isValidHasspRecoveryToken(`HASSP1.A.${rand}`)).toBe(false);
    expect(isValidOpaque32Token(rand)).toBe(true);
    expect(isValidOpaque32Token('short')).toBe(false);
  });

  it('validates P-256 public JWKs and computes RFC 7638 thumbprints', async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    );
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const clean = await validateP256PublicJwk({
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
    });
    const thumb = await computeJwkThumbprint(clean);
    expect(isCanonicalBase64url32(thumb)).toBe(true);

    // Reject private key parameter 'd'
    await expect(
      validateP256PublicJwk({ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: 'abc' }),
    ).rejects.toThrow();

    // Reject off-curve point
    const badY = base64urlEncode(new Uint8Array(32).fill(1));
    await expect(
      validateP256PublicJwk({ kty: 'EC', crv: 'P-256', x: jwk.x, y: badY }),
    ).rejects.toThrow();
  });

  it('enforces strict RFC 8785 JCS proof header parsing and rejects duplicate keys / non-canonical JSON', async () => {
    const payload: HasspProofPayload = {
      v: PROTOCOL_VERSION,
      purpose: 'ACCESS',
      sid: crypto.randomUUID(),
      gen: 1,
      cid: crypto.randomUUID(),
      method: 'GET',
      origin: 'https://hassp.localhost:8443',
      target: '/api/v1/banking/hassp/account',
      bodyHash: await sha256Base64url(new Uint8Array(0)),
      iat: Math.floor(Date.now() / 1000),
      rid: crypto.randomUUID(),
    };

    const sig = new Uint8Array(64).fill(7);
    const header = buildProofHeaderValue(payload, sig);
    const parsed = parseProofHeader(header);
    expect(parsed.payload).toEqual(payload);
    expect(parsed.signatureBytes).toHaveLength(64);

    // Non-canonical whitespace or unsorted keys
    const nonCanonicalJson = `{ "v": 1, "purpose": "ACCESS", "sid": "${payload.sid}", "gen": 1, "cid": "${payload.cid}", "method": "GET", "origin": "${payload.origin}", "target": "${payload.target}", "bodyHash": "${payload.bodyHash}", "iat": ${payload.iat}, "rid": "${payload.rid}" }`;
    const badHeader = `${base64urlEncode(new TextEncoder().encode(nonCanonicalJson))}.${base64urlEncode(sig)}`;
    expect(() => parseProofHeader(badHeader)).toThrow(/canonical/);

    // Duplicate key in canonical order
    const dupJson = `{"bodyHash":"${payload.bodyHash}","cid":"${payload.cid}","gen":1,"gen":2,"iat":${payload.iat},"method":"GET","origin":"${payload.origin}","purpose":"ACCESS","rid":"${payload.rid}","sid":"${payload.sid}","target":"${payload.target}","v":1}`;
    const dupHeader = `${base64urlEncode(new TextEncoder().encode(dupJson))}.${base64urlEncode(sig)}`;
    expect(() => parseProofHeader(dupHeader)).toThrow();

    // Wrong signature size (63 bytes or 70 bytes DER)
    expect(() =>
      parseProofHeader(`${base64urlEncode(canonicalizeJsonBytes(payload))}.${base64urlEncode(new Uint8Array(63))}`),
    ).toThrow();

    // Overlong header (> 4096 bytes)
    expect(() => parseProofHeader(`${header}${'a'.repeat(4100)}`)).toThrow();
  });

  it('canonicalizes OperationChallengeMessage deterministically', async () => {
    const msg: OperationChallengeMessage = {
      v: 1,
      purpose: 'RECOVERY',
      loginId: null,
      challengeId: crypto.randomUUID(),
      challenge: base64urlEncode(new Uint8Array(32).fill(2)),
      workspaceId: crypto.randomUUID(),
      userId: crypto.randomUUID(),
      familyId: crypto.randomUUID(),
      sid: crypto.randomUUID(),
      gen: 2,
      cid: crypto.randomUUID(),
      deviceKeyThumb: base64urlEncode(new Uint8Array(32).fill(3)),
      newSessionKeyThumb: base64urlEncode(new Uint8Array(32).fill(4)),
      operationHash: null,
      webAuthnChallengeHash: base64urlEncode(new Uint8Array(32).fill(5)),
      origin: 'https://hassp.localhost:8443',
      expiresAt: 1796220030,
    };
    const bytes1 = buildOperationChallengeBytes(msg);
    const bytes2 = buildOperationChallengeBytes({ ...msg });
    expect(bytes1).toEqual(bytes2);
  });

  it('validates decimal amounts and allowlisted session contexts', () => {
    expect(decimalAmountSchema.safeParse('250.00').success).toBe(true);
    expect(decimalAmountSchema.safeParse('10000.00').success).toBe(true);
    expect(decimalAmountSchema.safeParse('10000.01').success).toBe(false);
    expect(decimalAmountSchema.safeParse('0.00').success).toBe(false);
    expect(decimalAmountSchema.safeParse('250').success).toBe(false);

    expect(
      sessionContextSchema.safeParse({
        lastRoute: '/bank/history',
        selectedTab: 'history',
        historyFilter: 'DEBIT',
      }).success,
    ).toBe(true);
    expect(
      sessionContextSchema.safeParse({
        lastRoute: 'https://evil.example',
      }).success,
    ).toBe(false);
  });
});
