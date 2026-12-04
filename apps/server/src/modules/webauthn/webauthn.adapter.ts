import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isCanonicalBase64url32 } from '@hassp/protocol';
import type { AppConfig } from '../../config/env.js';
import { constantTimeEqual, sha256Buffer } from '../crypto/server-crypto.js';

export interface StoredAuthenticatorRecord {
  id: string;
  credentialId: Buffer;
  publicKey: Buffer;
  signatureCounter: number;
  transports: string[];
  backupEligible: boolean;
  backupState: boolean;
}

export async function createWebAuthnRegistrationOptions(params: {
  config: AppConfig;
  username: string;
  displayName: string;
  userHandle: Buffer;
  challengeBytes: Uint8Array;
  excludeCredentialIds?: string[];
}): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return generateRegistrationOptions({
    rpName: params.config.WEBAUTHN_RP_NAME,
    rpID: params.config.WEBAUTHN_RP_ID,
    userName: params.username,
    userDisplayName: params.displayName,
    userID: new Uint8Array(params.userHandle),
    challenge: new Uint8Array(Array.from(params.challengeBytes)),
    timeout: params.config.CHALLENGE_TTL_SECONDS * 1000,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required',
    },
    excludeCredentials: (params.excludeCredentialIds ?? []).map((id) => ({ id })),
  });
}

export async function createWebAuthnAuthenticationOptions(params: {
  config: AppConfig;
  challengeBytes: Uint8Array;
  authenticators: StoredAuthenticatorRecord[];
}): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return generateAuthenticationOptions({
    rpID: params.config.WEBAUTHN_RP_ID,
    challenge: new Uint8Array(Array.from(params.challengeBytes)),
    timeout: params.config.CHALLENGE_TTL_SECONDS * 1000,
    userVerification: 'required',
    allowCredentials: params.authenticators.map((a) => ({
      id: a.credentialId.toString('base64url'),
      transports: a.transports as AuthenticatorTransport[],
    })),
  });
}

function makeExpectedChallengeMatcher(expectedHash: Buffer): (challenge: string) => boolean {
  return (challengeFromClientData: string) => {
    if (!isCanonicalBase64url32(challengeFromClientData)) {
      return false;
    }
    const actualHash = sha256Buffer(challengeFromClientData);
    return constantTimeEqual(actualHash, expectedHash);
  };
}

export async function verifyWebAuthnRegistration(params: {
  config: AppConfig;
  response: RegistrationResponseJSON;
  expectedWebAuthnChallengeHash: Buffer;
}) {
  const verification = await verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: makeExpectedChallengeMatcher(params.expectedWebAuthnChallengeHash),
    expectedOrigin: params.config.APP_ORIGIN,
    expectedRPID: params.config.WEBAUTHN_RP_ID,
    requireUserPresence: true,
    requireUserVerification: true,
  });
  return verification;
}

export async function verifyWebAuthnAuthentication(params: {
  config: AppConfig;
  response: AuthenticationResponseJSON;
  expectedWebAuthnChallengeHash: Buffer;
  authenticator: StoredAuthenticatorRecord;
}) {
  const verification = await verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: makeExpectedChallengeMatcher(params.expectedWebAuthnChallengeHash),
    expectedOrigin: params.config.APP_ORIGIN,
    expectedRPID: params.config.WEBAUTHN_RP_ID,
    requireUserVerification: true,
    credential: {
      id: params.authenticator.credentialId.toString('base64url'),
      publicKey: new Uint8Array(params.authenticator.publicKey),
      counter: params.authenticator.signatureCounter,
      transports: params.authenticator.transports as AuthenticatorTransport[],
    },
  });
  return verification;
}
