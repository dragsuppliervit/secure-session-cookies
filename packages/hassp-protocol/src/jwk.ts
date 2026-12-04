import { z } from 'zod';
import {
  base64urlEncode,
  isCanonicalBase64url32,
  sha256Bytes,
  utf8Encode,
} from './encoding.js';

export const p256PublicJwkSchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.string().refine(isCanonicalBase64url32, 'x must be 32-byte canonical base64url'),
    y: z.string().refine(isCanonicalBase64url32, 'y must be 32-byte canonical base64url'),
  })
  .strict();

export type NormalizedP256Jwk = z.infer<typeof p256PublicJwkSchema>;

export function normalizeP256PublicJwk(input: unknown): NormalizedP256Jwk {
  const parsed = p256PublicJwkSchema.parse(input);
  return {
    crv: parsed.crv,
    kty: parsed.kty,
    x: parsed.x,
    y: parsed.y,
  };
}

/**
 * Validates that the JWK represents a valid EC P-256 public point using Web Crypto.
 * Rejects off-curve points, malformed keys, or private components.
 */
export async function validateP256PublicJwk(input: unknown): Promise<NormalizedP256Jwk> {
  const normalized = normalizeP256PublicJwk(input);
  await globalThis.crypto.subtle.importKey(
    'jwk',
    {
      kty: normalized.kty,
      crv: normalized.crv,
      x: normalized.x,
      y: normalized.y,
      ext: true,
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
  return normalized;
}

/**
 * Computes RFC 7638 JWK SHA-256 thumbprint for P-256 EC keys.
 * Members in lexicographical order: crv, kty, x, y.
 */
export async function computeJwkThumbprintBytes(jwk: NormalizedP256Jwk): Promise<Uint8Array> {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  return sha256Bytes(utf8Encode(canonical));
}

export async function computeJwkThumbprint(jwk: NormalizedP256Jwk): Promise<string> {
  const bytes = await computeJwkThumbprintBytes(jwk);
  return base64urlEncode(bytes);
}
