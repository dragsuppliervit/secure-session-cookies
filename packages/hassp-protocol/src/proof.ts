import { z } from 'zod';
import { canonicalizeJsonBytes } from './canonical.js';
import {
  CHALLENGE_PURPOSES,
  MAX_PROOF_HEADER_BYTES,
  PROOF_PURPOSES,
  PROTOCOL_VERSION,
  UUID_V4_REGEX,
} from './constants.js';
import {
  base64urlDecode,
  base64urlEncode,
  isCanonicalBase64url32,
  utf8Decode,
  utf8Encode,
} from './encoding.js';

export const uuidV4Schema = z.string().regex(UUID_V4_REGEX, 'Must be canonical lowercase UUIDv4');

export const httpMethodSchema = z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

export const hasspProofPayloadSchema = z
  .object({
    v: z.literal(PROTOCOL_VERSION),
    purpose: z.enum(PROOF_PURPOSES),
    sid: uuidV4Schema,
    gen: z.number().int().positive().safe(),
    cid: uuidV4Schema,
    method: httpMethodSchema,
    origin: z.string().url().refine((u) => !u.endsWith('/'), 'Origin must not end with /'),
    target: z
      .string()
      .min(1)
      .max(1024)
      .refine((t) => t.startsWith('/') && !t.startsWith('//') && !t.includes('#'), 'Invalid target'),
    bodyHash: z
      .string()
      .refine(isCanonicalBase64url32, 'bodyHash must be 32-byte canonical base64url'),
    iat: z.number().int().nonnegative().safe(),
    rid: uuidV4Schema,
  })
  .strict();

export type HasspProofPayload = z.infer<typeof hasspProofPayloadSchema>;

export const operationChallengeMessageSchema = z
  .object({
    v: z.literal(PROTOCOL_VERSION),
    purpose: z.enum(CHALLENGE_PURPOSES),
    loginId: uuidV4Schema.nullable(),
    challengeId: uuidV4Schema,
    challenge: z
      .string()
      .refine(isCanonicalBase64url32, 'challenge must be 32-byte canonical base64url'),
    workspaceId: uuidV4Schema,
    userId: uuidV4Schema,
    familyId: uuidV4Schema.nullable(),
    sid: uuidV4Schema.nullable(),
    gen: z.number().int().positive().safe().nullable(),
    cid: uuidV4Schema.nullable(),
    deviceKeyThumb: z
      .string()
      .refine(isCanonicalBase64url32, 'deviceKeyThumb must be 32-byte canonical base64url'),
    newSessionKeyThumb: z
      .string()
      .refine(isCanonicalBase64url32, 'newSessionKeyThumb must be 32-byte canonical base64url')
      .nullable(),
    operationHash: z
      .string()
      .refine(isCanonicalBase64url32, 'operationHash must be 32-byte canonical base64url')
      .nullable(),
    webAuthnChallengeHash: z
      .string()
      .refine(isCanonicalBase64url32, 'webAuthnChallengeHash must be 32-byte canonical base64url')
      .nullable(),
    origin: z.string().url().refine((u) => !u.endsWith('/'), 'Origin must not end with /'),
    expiresAt: z.number().int().positive().safe(),
  })
  .strict();

export type OperationChallengeMessage = z.infer<typeof operationChallengeMessageSchema>;

export interface ParsedProofHeader {
  payload: HasspProofPayload;
  payloadBytes: Uint8Array;
  signatureBytes: Uint8Array;
  rawHeaderBytes: Uint8Array;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Parses and strictly validates X-HASSP-Proof header:
 * - Header length <= 4096 bytes
 * - Exactly one '.' separator
 * - Canonical base64url payload & signature
 * - Signature exactly 64 bytes (IEEE P1363 r||s)
 * - Decoded UTF-8 payload matches strict schema AND exact RFC 8785 JCS canonical bytes
 */
export function parseProofHeader(headerValue: string): ParsedProofHeader {
  const rawHeaderBytes = utf8Encode(headerValue);
  if (rawHeaderBytes.length === 0 || rawHeaderBytes.length > MAX_PROOF_HEADER_BYTES) {
    throw new Error('Proof header missing or exceeds max length');
  }
  const dotIdx = headerValue.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== headerValue.lastIndexOf('.')) {
    throw new Error('Malformed proof header structure');
  }
  const payloadB64 = headerValue.slice(0, dotIdx);
  const sigB64 = headerValue.slice(dotIdx + 1);
  if (!payloadB64 || !sigB64) {
    throw new Error('Empty proof component');
  }

  const payloadBytes = base64urlDecode(payloadB64);
  const signatureBytes = base64urlDecode(sigB64);
  if (signatureBytes.length !== 64) {
    throw new Error('Invalid ECDSA P1363 signature length');
  }

  const payloadStr = utf8Decode(payloadBytes);
  const parsedUnknown: unknown = JSON.parse(payloadStr);
  const payload = hasspProofPayloadSchema.parse(parsedUnknown);

  // Verify exact JCS canonical encoding (rejects duplicate keys, extra whitespace, key reordering)
  const expectedCanonicalBytes = canonicalizeJsonBytes(payload);
  if (!bytesEqual(payloadBytes, expectedCanonicalBytes)) {
    throw new Error('Proof payload is not RFC 8785 canonical JSON');
  }

  return {
    payload,
    payloadBytes,
    signatureBytes,
    rawHeaderBytes,
  };
}

export function buildProofHeaderValue(
  payload: HasspProofPayload,
  signatureBytes: Uint8Array,
): string {
  if (signatureBytes.length !== 64) {
    throw new Error('Signature must be 64-byte IEEE P1363');
  }
  const validated = hasspProofPayloadSchema.parse(payload);
  const payloadBytes = canonicalizeJsonBytes(validated);
  return `${base64urlEncode(payloadBytes)}.${base64urlEncode(signatureBytes)}`;
}

export function buildOperationChallengeBytes(msg: OperationChallengeMessage): Uint8Array {
  const validated = operationChallengeMessageSchema.parse(msg);
  return canonicalizeJsonBytes(validated);
}
