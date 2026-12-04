import crypto from 'node:crypto';
import argon2 from 'argon2';
import {
  base64urlEncode,
  normalizeP256PublicJwk,
  type NormalizedP256Jwk,
} from '@hassp/protocol';
import type { AppConfig } from '../../config/env.js';

export function randomBytes32(): Buffer {
  return crypto.randomBytes(32);
}

export function randomToken32Base64url(): string {
  return base64urlEncode(randomBytes32());
}

export function randomHasspAccessToken(): string {
  return `HASSP1.A.${randomToken32Base64url()}`;
}

export function randomHasspRecoveryToken(): string {
  return `HASSP1.R.${randomToken32Base64url()}`;
}

export function sha256Buffer(input: string | Buffer | Uint8Array): Buffer {
  return crypto.createHash('sha256').update(input).digest();
}

export function sha256Base64urlNode(input: string | Buffer | Uint8Array): string {
  return base64urlEncode(sha256Buffer(input));
}

export function constantTimeEqual(a: Buffer | Uint8Array, b: Buffer | Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function fingerprintHex(hash: Buffer | Uint8Array): string {
  return Buffer.from(hash).subarray(0, 4).toString('hex');
}

export function verifyP256SignatureNode(
  jwkInput: NormalizedP256Jwk,
  messageBytes: Uint8Array,
  signatureBytes: Uint8Array,
): boolean {
  if (signatureBytes.length !== 64) {
    return false;
  }
  try {
    const normalized = normalizeP256PublicJwk(jwkInput);
    const keyObject = crypto.createPublicKey({
      key: {
        kty: normalized.kty,
        crv: normalized.crv,
        x: normalized.x,
        y: normalized.y,
      },
      format: 'jwk',
    });
    return crypto.verify(
      'sha256',
      Buffer.from(messageBytes),
      { key: keyObject, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signatureBytes),
    );
  } catch {
    return false;
  }
}

export async function hashPassword(password: string, config: AppConfig): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: config.ARGON2_MEMORY_KIB,
    timeCost: config.ARGON2_TIME_COST,
    parallelism: config.ARGON2_PARALLELISM,
  });
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

export function computeCoarseIpDigest(ip: string, secret: string): Buffer {
  // Coarse prefix for IPv4 (/24) or IPv6 (/48) so minor network changes are tracked cleanly
  const cleaned = ip.replace(/^::ffff:/, '');
  let coarse = cleaned;
  if (cleaned.includes('.')) {
    const parts = cleaned.split('.');
    if (parts.length === 4) {
      coarse = `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
    }
  } else if (cleaned.includes(':')) {
    const parts = cleaned.split(':').slice(0, 3);
    coarse = `${parts.join(':')}::/48`;
  }
  return crypto.createHmac('sha256', secret).update(`ip:${coarse}`).digest();
}

export function computeUaDigest(ua: string, secret: string): Buffer {
  return crypto.createHmac('sha256', secret).update(`ua:${ua.slice(0, 512)}`).digest();
}
