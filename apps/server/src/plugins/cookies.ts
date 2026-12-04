import type { FastifyReply } from 'fastify';
import { COOKIES, ERROR_CODES } from '@hassp/protocol';
import { AppError } from './errors.js';

export interface StrictCookiesResult {
  cookies: Record<string, string>;
  duplicates: string[];
}

/**
 * Strictly parses raw Cookie header to detect ambiguous duplicate cookie names.
 * Rejects duplicate occurrences of any HASSP protocol cookie.
 */
export function parseCookieHeaderStrict(rawHeader: string | string[] | undefined): StrictCookiesResult {
  const cookies: Record<string, string> = {};
  const counts = new Map<string, number>();

  if (!rawHeader) {
    return { cookies, duplicates: [] };
  }

  const headerStrings = Array.isArray(rawHeader) ? rawHeader : [rawHeader];
  for (const headerStr of headerStrings) {
    const pairs = headerStr.split(';');
    for (const pair of pairs) {
      const idx = pair.indexOf('=');
      if (idx <= 0) continue;
      const name = pair.slice(0, idx).trim();
      const val = pair.slice(idx + 1).trim();
      if (!name) continue;
      counts.set(name, (counts.get(name) ?? 0) + 1);
      cookies[name] = decodeCookieValueSafe(val);
    }
  }

  const duplicates: string[] = [];
  for (const [name, count] of counts.entries()) {
    if (count > 1) {
      duplicates.push(name);
    }
  }

  return { cookies, duplicates };
}

function decodeCookieValueSafe(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

export function getSingleCookieOrThrow(
  rawCookieHeader: string | string[] | undefined,
  cookieName: string,
): string | undefined {
  const { cookies, duplicates } = parseCookieHeaderStrict(rawCookieHeader);
  if (duplicates.includes(cookieName)) {
    throw new AppError({
      statusCode: 400,
      code: ERROR_CODES.INVALID_REQUEST,
      message: 'Ambiguous duplicate security cookie',
      internalReason: `DUPLICATE_COOKIE:${cookieName}`,
    });
  }
  return cookies[cookieName];
}

export function assertNoDuplicateSecurityCookies(rawCookieHeader: string | string[] | undefined): void {
  const { duplicates } = parseCookieHeaderStrict(rawCookieHeader);
  const protectedNames = new Set<string>(Object.values(COOKIES));
  for (const dup of duplicates) {
    if (protectedNames.has(dup)) {
      throw new AppError({
        statusCode: 400,
        code: ERROR_CODES.INVALID_REQUEST,
        message: 'Ambiguous duplicate security cookie',
        internalReason: `DUPLICATE_COOKIE:${dup}`,
      });
    }
  }
}

export function setStrictHostCookie(
  reply: FastifyReply,
  name: string,
  value: string,
  maxAgeSeconds: number,
): void {
  reply.setCookie(name, value, {
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: Math.max(0, Math.floor(maxAgeSeconds)),
  });
}

export function clearStrictHostCookie(reply: FastifyReply, name: string): void {
  reply.setCookie(name, '', {
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 0,
  });
}
