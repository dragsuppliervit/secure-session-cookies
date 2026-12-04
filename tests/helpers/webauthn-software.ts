import crypto from 'node:crypto';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
  base64urlDecode,
  base64urlEncode,
  buildOperationChallengeBytes,
  canonicalizeJsonBytes,
  sha256Base64url,
  type HasspProofPayload,
  type NormalizedP256Jwk,
  type OperationChallengeMessage,
  type ProofPurpose,
} from '../../packages/hassp-protocol/src/index.js';
import { PROTOCOL_VERSION, buildProofHeaderValue } from '../../packages/hassp-protocol/src/index.js';

function encodeCborUint(major: number, n: number): Buffer {
  const prefix = major << 5;
  if (n < 24) return Buffer.from([prefix | n]);
  if (n < 256) return Buffer.from([prefix | 24, n]);
  const buf = Buffer.alloc(3);
  buf[0] = prefix | 25;
  buf.writeUInt16BE(n, 1);
  return buf;
}

function encodeCborInt(n: number): Buffer {
  if (n >= 0) return encodeCborUint(0, n);
  return encodeCborUint(1, -1 - n);
}

function encodeCborBytes(b: Buffer): Buffer {
  return Buffer.concat([encodeCborUint(2, b.length), b]);
}

function encodeCborText(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([encodeCborUint(3, b.length), b]);
}

function encodeCborMap(entries: Array<[Buffer, Buffer]>): Buffer {
  return Buffer.concat([
    encodeCborUint(5, entries.length),
    ...entries.flatMap(([k, v]) => [k, v]),
  ]);
}

export class SoftwareWebAuthnAuthenticator {
  public readonly credentialId: Buffer;
  public readonly privateKey: crypto.KeyObject;
  public readonly publicKey: crypto.KeyObject;
  public counter = 1;

  constructor() {
    this.credentialId = crypto.randomBytes(32);
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
  }

  private getCosePublicKeyBytes(): Buffer {
    const jwk = this.publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const xBytes = Buffer.from(base64urlDecode(jwk.x));
    const yBytes = Buffer.from(base64urlDecode(jwk.y));
    // COSE EC2 P-256 ES256 (-7) key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    return encodeCborMap([
      [encodeCborInt(1), encodeCborInt(2)],
      [encodeCborInt(3), encodeCborInt(-7)],
      [encodeCborInt(-1), encodeCborInt(1)],
      [encodeCborInt(-2), encodeCborBytes(xBytes)],
      [encodeCborInt(-3), encodeCborBytes(yBytes)],
    ]);
  }

  createRegistrationResponse(
    options: PublicKeyCredentialCreationOptionsJSON,
    opts?: { origin?: string; rpId?: string; uv?: boolean; up?: boolean; challengeOverride?: string },
  ): RegistrationResponseJSON {
    const rpId = opts?.rpId ?? options.rp.id ?? 'hassp.localhost';
    const origin = opts?.origin ?? 'https://hassp.localhost:8443';
    const uv = opts?.uv ?? true;
    const up = opts?.up ?? true;

    const clientData = {
      type: 'webauthn.create',
      challenge: opts?.challengeOverride ?? options.challenge,
      origin,
      crossOrigin: false,
    };
    const clientDataJSON = Buffer.from(JSON.stringify(clientData), 'utf8');

    const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
    const flags = (up ? 0x01 : 0) | (uv ? 0x04 : 0) | 0x40; // UP | UV | AT
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(this.counter, 0);
    const aaguid = Buffer.alloc(16, 0);
    const credLenBuf = Buffer.alloc(2);
    credLenBuf.writeUInt16BE(this.credentialId.length, 0);
    const coseKey = this.getCosePublicKeyBytes();

    const authData = Buffer.concat([
      rpIdHash,
      Buffer.from([flags]),
      counterBuf,
      aaguid,
      credLenBuf,
      this.credentialId,
      coseKey,
    ]);

    const attestationObject = encodeCborMap([
      [encodeCborText('fmt'), encodeCborText('none')],
      [encodeCborText('attStmt'), encodeCborMap([])],
      [encodeCborText('authData'), encodeCborBytes(authData)],
    ]);

    const credIdB64 = base64urlEncode(this.credentialId);
    return {
      id: credIdB64,
      rawId: credIdB64,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: base64urlEncode(clientDataJSON),
        attestationObject: base64urlEncode(attestationObject),
        transports: ['internal'],
      },
    };
  }

  createAuthenticationResponse(
    options: PublicKeyCredentialRequestOptionsJSON,
    opts?: { origin?: string; rpId?: string; uv?: boolean; up?: boolean; challengeOverride?: string },
  ): AuthenticationResponseJSON {
    this.counter += 1;
    const rpId = opts?.rpId ?? options.rpId ?? 'hassp.localhost';
    const origin = opts?.origin ?? 'https://hassp.localhost:8443';
    const uv = opts?.uv ?? true;
    const up = opts?.up ?? true;

    const clientData = {
      type: 'webauthn.get',
      challenge: opts?.challengeOverride ?? options.challenge,
      origin,
      crossOrigin: false,
    };
    const clientDataJSON = Buffer.from(JSON.stringify(clientData), 'utf8');
    const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();

    const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
    const flags = (up ? 0x01 : 0) | (uv ? 0x04 : 0);
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(this.counter, 0);
    const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), counterBuf]);

    const signedData = Buffer.concat([authData, clientDataHash]);
    const derSig = crypto.sign('sha256', signedData, { key: this.privateKey, dsaEncoding: 'der' });

    const credIdB64 = base64urlEncode(this.credentialId);
    return {
      id: credIdB64,
      rawId: credIdB64,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: base64urlEncode(clientDataJSON),
        authenticatorData: base64urlEncode(authData),
        signature: base64urlEncode(derSig),
      },
    };
  }
}

export interface NodeP256KeyPair {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  jwk: NormalizedP256Jwk;
}

export function generateNodeP256Pair(): NodeP256KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const raw = publicKey.export({ format: 'jwk' }) as {
    kty: 'EC';
    crv: 'P-256';
    x: string;
    y: string;
  };
  return {
    privateKey,
    publicKey,
    jwk: { kty: 'EC', crv: 'P-256', x: raw.x, y: raw.y },
  };
}

export function signNodeP1363(privateKey: crypto.KeyObject, bytes: Uint8Array): string {
  const sig = crypto.sign('sha256', Buffer.from(bytes), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return base64urlEncode(new Uint8Array(sig));
}

export function signOperationMessage(
  privateKey: crypto.KeyObject,
  msg: OperationChallengeMessage,
): string {
  return signNodeP1363(privateKey, buildOperationChallengeBytes(msg));
}

export async function signHttpRequestProof(opts: {
  privateKey: crypto.KeyObject;
  purpose: ProofPurpose;
  sid: string;
  gen: number;
  cid: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  origin: string;
  target: string;
  body?: unknown;
  iat: number;
  rid?: string;
}): Promise<{ header: string; bodyBytes: Buffer; rid: string }> {
  const bodyBytes =
    opts.body !== undefined ? Buffer.from(JSON.stringify(opts.body), 'utf8') : Buffer.alloc(0);
  const rid = opts.rid ?? crypto.randomUUID();
  const payload: HasspProofPayload = {
    v: PROTOCOL_VERSION,
    purpose: opts.purpose,
    sid: opts.sid,
    gen: opts.gen,
    cid: opts.cid,
    method: opts.method,
    origin: opts.origin,
    target: opts.target,
    bodyHash: await sha256Base64url(bodyBytes),
    iat: opts.iat,
    rid,
  };
  const sig = crypto.sign('sha256', Buffer.from(canonicalizeJsonBytes(payload)), {
    key: opts.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return {
    header: buildProofHeaderValue(payload, new Uint8Array(sig)),
    bodyBytes,
    rid,
  };
}
