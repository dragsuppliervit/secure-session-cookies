import canonicalizeModule from 'canonicalize';
import { utf8Encode } from './encoding.js';

const canonicalizeFn = canonicalizeModule as unknown as (input: unknown) => string | undefined;

export function canonicalizeJson(value: unknown): string {
  const serialized = canonicalizeFn(value);
  if (typeof serialized !== 'string') {
    throw new Error('Failed to canonicalize JSON value');
  }
  return serialized;
}

export function canonicalizeJsonBytes(value: unknown): Uint8Array {
  return utf8Encode(canonicalizeJson(value));
}
