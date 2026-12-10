/**
 * Interactive WebAuthn / FIDO2 Hardware Key Cryptographic Verifier.
 *
 * Parses real binary AuthenticatorData (W3C WebAuthn Level 2/3 Section 6.1),
 * decodes clientDataJSON, computes SHA-256(rpId) to verify origin binding
 * (anti-phishing / anti-AiTM), and validates hardware user presence & verification flags.
 */

import {
  verifyWebAuthnEcdsaP256Signature,
  type HardwareKeyRecord,
} from './hardening';

export interface ParsedAuthenticatorData {
  rpIdHashHex: string;
  flagsByte: number;
  userPresent: boolean;
  userVerified: boolean;
  backupEligible: boolean;
  backupState: boolean;
  attestedCredentialData: boolean;
  extensionDataIncluded: boolean;
  signCount: number;
  rawByteLength: number;
}

export interface ParsedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin: boolean;
}

export interface WebAuthnAssertionAudit {
  testedAtIso: string;
  credentialIdShort: string;
  expectedOrigin: string;
  expectedRpId: string;
  typeMatched: boolean;
  challengeMatched: boolean;
  originMatched: boolean;
  rpIdHashMatched: boolean;
  userPresent: boolean;
  userVerified: boolean;
  signatureVerified: boolean;
  hardwareBoundProof: boolean;
  signatureByteLength: number;
  signCount: number;
  authenticatorData: ParsedAuthenticatorData;
  clientData: ParsedClientData;
  verdict: 'verified_hardware' | 'verified_presence' | 'failed';
  summaryFr: string;
}

function getCryptoApi(): Crypto {
  if (typeof globalThis !== 'undefined' && globalThis.crypto) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API indisponible.');
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let b64: string;
  if (typeof Buffer !== 'undefined') {
    b64 = Buffer.from(bytes).toString('base64');
  } else {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    b64 = btoa(bin);
  }
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Parses a raw WebAuthn AuthenticatorData byte buffer (minimum 37 bytes).
 * Layout (W3C WebAuthn):
 * - bytes [0..31]: SHA-256(rpId) (32 bytes)
 * - byte  [32]:    flags bitfield (UP=0x01, UV=0x04, BE=0x08, BS=0x10, AT=0x40, ED=0x80)
 * - bytes [33..36]: signCount (32-bit unsigned big-endian integer)
 */
export function parseAuthenticatorData(rawBytes: Uint8Array): ParsedAuthenticatorData {
  if (rawBytes.length < 37) {
    throw new Error('AuthenticatorData invalide : longueur inférieure à 37 octets.');
  }
  const rpIdHashHex = bytesToHex(rawBytes.slice(0, 32));
  const flagsByte = rawBytes[32];
  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  const signCount = view.getUint32(33, false);

  return {
    rpIdHashHex,
    flagsByte,
    userPresent: Boolean(flagsByte & 0x01),
    userVerified: Boolean(flagsByte & 0x04),
    backupEligible: Boolean(flagsByte & 0x08),
    backupState: Boolean(flagsByte & 0x10),
    attestedCredentialData: Boolean(flagsByte & 0x40),
    extensionDataIncluded: Boolean(flagsByte & 0x80),
    signCount,
    rawByteLength: rawBytes.length,
  };
}

/**
 * Parses UTF-8 clientDataJSON bytes returned by navigator.credentials.get/create.
 */
export function parseClientDataJson(rawBytes: Uint8Array): ParsedClientData {
  const text = new TextDecoder().decode(rawBytes);
  const parsed = JSON.parse(text) as Record<string, unknown>;
  return {
    type: typeof parsed.type === 'string' ? parsed.type : '',
    challenge: typeof parsed.challenge === 'string' ? parsed.challenge : '',
    origin: typeof parsed.origin === 'string' ? parsed.origin : '',
    crossOrigin: Boolean(parsed.crossOrigin),
  };
}

/**
 * Computes SHA-256 hex digest of an RP ID string (e.g. "localhost" or "app.vigilys.fr").
 */
export async function computeRpIdHashHex(rpId: string): Promise<string> {
  const cryptoApi = getCryptoApi();
  const digest = await cryptoApi.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(rpId.trim().toLowerCase())
  );
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Evaluates a real WebAuthn assertion response cryptographically against
 * expected challenge, origin, and RP ID hash.
 */
export async function auditWebAuthnAssertion(params: {
  credentialIdBase64: string;
  authenticatorDataBytes: Uint8Array;
  clientDataJsonBytes: Uint8Array;
  signatureBytes: Uint8Array;
  expectedChallengeBytes: Uint8Array;
  expectedOrigin: string;
  expectedRpId: string;
  publicKeySpkiBase64?: string;
}): Promise<WebAuthnAssertionAudit> {
  const authData = parseAuthenticatorData(params.authenticatorDataBytes);
  const clientData = parseClientDataJson(params.clientDataJsonBytes);

  const expectedChallengeB64Url = bytesToBase64Url(params.expectedChallengeBytes);
  const expectedRpIdHash = await computeRpIdHashHex(params.expectedRpId);

  const typeMatched = clientData.type === 'webauthn.get';
  const challengeMatched = clientData.challenge === expectedChallengeB64Url;
  const originMatched = clientData.origin === params.expectedOrigin && !clientData.crossOrigin;
  const rpIdHashMatched = authData.rpIdHashHex === expectedRpIdHash;
  const signatureValidShape = params.signatureBytes.length >= 32;

  const hasSpkiKey = Boolean(params.publicKeySpkiBase64 && params.publicKeySpkiBase64.trim());
  const signatureVerified = hasSpkiKey
    ? await verifyWebAuthnEcdsaP256Signature(
        params.publicKeySpkiBase64!,
        params.authenticatorDataBytes,
        params.clientDataJsonBytes,
        params.signatureBytes
      )
    : false;

  const hardwareBoundProof =
    typeMatched &&
    challengeMatched &&
    originMatched &&
    rpIdHashMatched &&
    authData.userPresent &&
    (hasSpkiKey ? signatureVerified : signatureValidShape);

  const verdict: WebAuthnAssertionAudit['verdict'] = !hardwareBoundProof
    ? 'failed'
    : signatureVerified && authData.userVerified
      ? 'verified_hardware'
      : 'verified_presence';

  const summaryFr =
    verdict === 'verified_hardware'
      ? 'Signature ECDSA P-256 vérifiée par Web Crypto avec vérification utilisateur (UV) et liaison d’origine anti-phishing.'
      : verdict === 'verified_presence'
        ? signatureVerified
          ? 'Signature ECDSA P-256 vérifiée avec présence physique (UP) et origine verrouillée contre le phishing AiTM.'
          : 'Présence physique (UP) et liaison d’origine vérifiées (vérification cryptographique de signature non exécutée : aucune clé publique SPKI enregistrée).'
        : hasSpkiKey && !signatureVerified
          ? 'Échec de vérification cryptographique : la signature ECDSA P-256 ne correspond pas à la clé publique enregistrée.'
          : 'Échec de validation cryptographique : le type, le défi, l’origine ou le hash RP ID ne correspond pas.';

  const idShort =
    params.credentialIdBase64.length > 16
      ? `${params.credentialIdBase64.slice(0, 8)}…${params.credentialIdBase64.slice(-6)}`
      : params.credentialIdBase64;

  return {
    testedAtIso: new Date().toISOString(),
    credentialIdShort: idShort,
    expectedOrigin: params.expectedOrigin,
    expectedRpId: params.expectedRpId,
    typeMatched,
    challengeMatched,
    originMatched,
    rpIdHashMatched,
    userPresent: authData.userPresent,
    userVerified: authData.userVerified,
    signatureVerified,
    hardwareBoundProof,
    signatureByteLength: params.signatureBytes.length,
    signCount: authData.signCount,
    authenticatorData: authData,
    clientData,
    verdict,
    summaryFr,
  };
}

/**
 * Runs a live interactive FIDO2/WebAuthn assertion challenge in the browser
 * against one or more registered credential IDs (or discoverable resident keys).
 */
export async function runLiveHardwareKeyChallengeTest(
  allowCredentialIdsBase64: string[],
  allowedKeys?: HardwareKeyRecord[]
): Promise<{ audit: WebAuthnAssertionAudit | null; error?: string }> {
  if (
    typeof window === 'undefined' ||
    typeof window.PublicKeyCredential === 'undefined' ||
    typeof navigator === 'undefined' ||
    typeof navigator.credentials === 'undefined'
  ) {
    return {
      audit: null,
      error: 'WebAuthn/FIDO2 n’est pas pris en charge sur ce navigateur.',
    };
  }

  try {
    const cryptoApi = getCryptoApi();
    const challenge = new Uint8Array(32);
    cryptoApi.getRandomValues(challenge);

    const allowCredentials: PublicKeyCredentialDescriptor[] = allowCredentialIdsBase64
      .filter(Boolean)
      .map((b64) => ({
        type: 'public-key' as const,
        id: new Uint8Array(base64UrlToBytes(b64)).buffer,
      }));

    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge,
        timeout: 60_000,
        userVerification: 'preferred',
        ...(allowCredentials.length > 0 ? { allowCredentials } : {}),
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      return { audit: null, error: 'Test annulé sur la clé de sécurité.' };
    }

    const resp = assertion.response as AuthenticatorAssertionResponse;
    const credIdBytes = new Uint8Array(assertion.rawId);
    const credIdB64 = bytesToBase64Url(credIdBytes);
    const matchedKey = (allowedKeys ?? []).find(
      (k) => bytesToBase64Url(base64UrlToBytes(k.credentialIdBase64)) === credIdB64
    );

    const audit = await auditWebAuthnAssertion({
      credentialIdBase64: credIdB64,
      authenticatorDataBytes: new Uint8Array(resp.authenticatorData),
      clientDataJsonBytes: new Uint8Array(resp.clientDataJSON),
      signatureBytes: new Uint8Array(resp.signature),
      expectedChallengeBytes: challenge,
      expectedOrigin: window.location.origin,
      expectedRpId: window.location.hostname || 'localhost',
      publicKeySpkiBase64: matchedKey?.publicKeyBase64,
    });

    return { audit };
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (/NotAllowedError|abort|cancel/i.test(msg)) {
      return {
        audit: null,
        error: 'Validation annulée ou aucune clé FIDO2 touchée dans le délai imparti.',
      };
    }
    return {
      audit: null,
      error:
        'Impossible d’interroger la clé physique (vérifiez que votre YubiKey/Titan est branchée ou enregistrez d’abord une clé de test).',
    };
  }
}
