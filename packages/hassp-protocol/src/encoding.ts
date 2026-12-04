const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;
const BASE64URL_32_BYTES_REGEX = /^[A-Za-z0-9_-]{43}$/;

export function utf8Encode(input: string): Uint8Array {
  return textEncoder.encode(input);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function base64urlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Strictly decodes unpadded canonical base64url strings.
 * Rejects padding '=', standard base64 '+/', whitespace, and non-zero trailing bits.
 */
export function base64urlDecode(input: string): Uint8Array {
  if (!input || !BASE64URL_REGEX.test(input)) {
    throw new Error('Invalid base64url characters');
  }
  if (input.length % 4 === 1) {
    throw new Error('Invalid base64url length');
  }
  const padLen = (4 - (input.length % 4)) % 4;
  const standard = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  const binary = atob(standard);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  // Verify canonical encoding (ensures unused trailing bits are zero)
  if (base64urlEncode(bytes) !== input) {
    throw new Error('Non-canonical base64url encoding');
  }
  return bytes;
}

export function isCanonicalBase64url32(input: string): boolean {
  if (!BASE64URL_32_BYTES_REGEX.test(input)) {
    return false;
  }
  try {
    const decoded = base64urlDecode(input);
    return decoded.length === 32;
  } catch {
    return false;
  }
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

export async function sha256Base64url(data: Uint8Array): Promise<string> {
  const digest = await sha256Bytes(data);
  return base64urlEncode(digest);
}

export function isValidHasspAccessToken(token: string): boolean {
  if (!token.startsWith('HASSP1.A.')) return false;
  const body = token.slice('HASSP1.A.'.length);
  return isCanonicalBase64url32(body);
}

export function isValidHasspRecoveryToken(token: string): boolean {
  if (!token.startsWith('HASSP1.R.')) return false;
  const body = token.slice('HASSP1.R.'.length);
  return isCanonicalBase64url32(body);
}

export function isValidOpaque32Token(token: string): boolean {
  return isCanonicalBase64url32(token);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}
