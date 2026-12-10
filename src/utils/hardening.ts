/**
 * Maximum-hardening client cryptography, constant-time comparison,
 * brute-force protection, secure clipboard wipe, URL/input sanitization,
 * and optional WebAuthn FIDO2 local device verification.
 */

export const PBKDF2_ITERATIONS_V2 = 600_000;
export const PBKDF2_ITERATIONS_V1 = 120_000;
export const AUTO_LOCK_MS_DEFAULT = 5 * 60 * 1000; // 5 minutes
export const CLIPBOARD_WIPE_MS = 30_000; // 30 seconds

function getCryptoApi(): Crypto {
  if (typeof globalThis !== 'undefined' && globalThis.crypto) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API indisponible.');
}

/**
 * Cryptographically secure URL-safe identifier matching Firestore's ^[a-zA-Z0-9_-]+$
 */
export function secureRandomId(prefix: string): string {
  const cryptoApi = getCryptoApi();
  const bytes = new Uint8Array(12);
  cryptoApi.getRandomValues(bytes);
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let token = '';
  for (let i = 0; i < bytes.length; i++) {
    token += alphabet[bytes[i] % alphabet.length];
  }
  const safePrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 16) || 'id';
  return `${safePrefix}_${token}`;
}

/**
 * Constant-time string comparison to eliminate timing side-channels.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Strict URL allowlist check — blocks javascript:, data:, vbscript:, file: schemes.
 */
export function sanitizeExternalUrl(rawUrl: string): string | null {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Neutralize spreadsheet/CSV formula injection prefixes and control characters.
 */
export function sanitizePlainText(input: string, maxLength = 120): string {
  let clean = input.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  if (/^[=+\-@\t\r]/.test(clean)) {
    clean = clean.replace(/^[=+\-@\t\r]+/, '').trim();
  }
  return clean.slice(0, maxLength);
}

// ============================================================
// Brute-Force Protection (Progressive Lockout)
// ============================================================

export interface LockoutState {
  failedAttempts: number;
  lockedUntilMs: number;
}

export const MAX_ATTEMPTS_BEFORE_LOCKOUT = 5;

export function createInitialLockoutState(): LockoutState {
  return { failedAttempts: 0, lockedUntilMs: 0 };
}

export function isLockedOut(state: LockoutState, nowMs = Date.now()): boolean {
  return state.lockedUntilMs > nowMs;
}

export function getLockoutRemainingSeconds(state: LockoutState, nowMs = Date.now()): number {
  if (state.lockedUntilMs <= nowMs) return 0;
  return Math.ceil((state.lockedUntilMs - nowMs) / 1000);
}

export function recordFailedAttempt(state: LockoutState, nowMs = Date.now()): LockoutState {
  const nextAttempts = state.failedAttempts + 1;
  if (nextAttempts < MAX_ATTEMPTS_BEFORE_LOCKOUT) {
    return { failedAttempts: nextAttempts, lockedUntilMs: 0 };
  }
  // Exponential backoff: 30s, 60s, 120s, 240s, capped at 15 min
  const exponent = Math.min(5, nextAttempts - MAX_ATTEMPTS_BEFORE_LOCKOUT);
  const durationMs = Math.min(15 * 60 * 1000, 30_000 * Math.pow(2, exponent));
  return {
    failedAttempts: nextAttempts,
    lockedUntilMs: nowMs + durationMs,
  };
}

// ============================================================
// Clipboard Copy with Automatic 30s Secret Wipe
// ============================================================

let clipboardWipeTimer: ReturnType<typeof setTimeout> | null = null;

export async function copySecretWithAutoWipe(
  secret: string,
  wipeAfterMs = CLIPBOARD_WIPE_MS
): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.clipboard) return false;
  try {
    await navigator.clipboard.writeText(secret);
    if (clipboardWipeTimer) {
      clearTimeout(clipboardWipeTimer);
    }
    clipboardWipeTimer = setTimeout(() => {
      void (async () => {
        try {
          // Overwrite clipboard with empty string if document still has focus
          if (typeof document !== 'undefined' && document.hasFocus()) {
            await navigator.clipboard.writeText('');
          }
        } catch {
          // Browser may deny background clipboard access; fail silently
        }
      })();
    }, wipeAfterMs);
    return true;
  } catch {
    return false;
  }
}

// ============================================================
// WebAuthn / FIDO2 Local & Physical Hardware Security Keys (YubiKey / Titan)
// ============================================================

export type HardwareKeyAttachment = 'cross-platform' | 'platform' | 'any';

export interface HardwareKeyRecord {
  id: string;
  credentialIdBase64: string;
  label: string;
  attachment: HardwareKeyAttachment;
  transports: string[];
  algorithm: string;
  registeredAtIso: string;
  role?: 'primary' | 'backup' | 'mobile_nfc' | 'platform_enclave';
  lastTestedAtIso?: string;
  lastTestVerdict?: 'verified_hardware' | 'verified_presence' | 'failed';
  lastSignCount?: number;
}

export interface WebAuthnCapabilityReport {
  supported: boolean;
  secureContext: boolean;
  platformAuthenticatorAvailable: boolean;
  conditionalMediationAvailable: boolean;
  rpId: string;
  supportedAlgorithms: string[];
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  );
}

export async function inspectWebAuthnCapabilities(): Promise<WebAuthnCapabilityReport> {
  const supported = isWebAuthnSupported();
  const secureContext = typeof window !== 'undefined' ? Boolean(window.isSecureContext) : false;
  const rpId = typeof window !== 'undefined' ? window.location.hostname || 'localhost' : 'localhost';

  let platformAuthenticatorAvailable = false;
  let conditionalMediationAvailable = false;

  if (supported) {
    try {
      if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
        platformAuthenticatorAvailable =
          await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      }
    } catch {
      platformAuthenticatorAvailable = false;
    }
    try {
      const pkc = PublicKeyCredential as unknown as {
        isConditionalMediationAvailable?: () => Promise<boolean>;
      };
      if (typeof pkc.isConditionalMediationAvailable === 'function') {
        conditionalMediationAvailable = await pkc.isConditionalMediationAvailable();
      }
    } catch {
      conditionalMediationAvailable = false;
    }
  }

  return {
    supported,
    secureContext,
    platformAuthenticatorAvailable,
    conditionalMediationAvailable,
    rpId,
    supportedAlgorithms: ['ES256 (ECDSA P-256)', 'EdDSA (Ed25519)', 'RS256 (RSA-2048)'],
  };
}

export interface RegisterHardwareKeyOptions {
  excludeCredentialIdsBase64?: string[];
  role?: HardwareKeyRecord['role'];
}

export async function registerHardwareSecurityKey(
  userLabel: string,
  keyLabel: string,
  attachment: HardwareKeyAttachment = 'cross-platform',
  options?: RegisterHardwareKeyOptions
): Promise<{ record: HardwareKeyRecord | null; error?: string; errorCode?: string }> {
  if (!isWebAuthnSupported()) {
    return { record: null, error: 'WebAuthn/FIDO2 non pris en charge par ce navigateur.', errorCode: 'NotSupportedError' };
  }
  try {
    const cryptoApi = getCryptoApi();
    const challenge = new Uint8Array(32);
    const userId = new Uint8Array(16);
    cryptoApi.getRandomValues(challenge);
    cryptoApi.getRandomValues(userId);

    const authenticatorSelection: AuthenticatorSelectionCriteria = {
      userVerification: attachment === 'platform' ? 'required' : 'preferred',
      residentKey: 'preferred',
    };
    if (attachment === 'cross-platform' || attachment === 'platform') {
      authenticatorSelection.authenticatorAttachment = attachment;
    }

    const excludeCredentials: PublicKeyCredentialDescriptor[] = (
      options?.excludeCredentialIdsBase64 ?? []
    )
      .filter((id) => Boolean(id && id.trim()))
      .map((b64) => ({
        type: 'public-key' as const,
        id: new Uint8Array(fromBase64(b64)).buffer,
      }));

    const cred = (await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: 'Vigilys Sécurité' },
        user: {
          id: userId,
          name: userLabel || 'vigilys-user',
          displayName: userLabel || 'Vigilys',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 }, // ES256 (FIDO2 standard)
          { type: 'public-key', alg: -8 }, // EdDSA (YubiKey 5.2+ / Titan)
          { type: 'public-key', alg: -257 }, // RS256 fallback
        ],
        authenticatorSelection,
        ...(excludeCredentials.length > 0 ? { excludeCredentials } : {}),
        timeout: 60_000,
        attestation: 'none',
      },
    })) as PublicKeyCredential | null;

    if (!cred) {
      return { record: null, error: 'Enregistrement de la clé annulé.', errorCode: 'AbortError' };
    }

    const rawId = new Uint8Array(cred.rawId);
    const credentialIdBase64 = toBase64(rawId);
    const response = cred.response as AuthenticatorAttestationResponse & {
      getTransports?: () => string[];
      getPublicKeyAlgorithm?: () => number;
    };
    const transports =
      typeof response.getTransports === 'function'
        ? response.getTransports()
        : attachment === 'cross-platform'
          ? ['usb', 'nfc']
          : ['internal'];

    const algCode =
      typeof response.getPublicKeyAlgorithm === 'function'
        ? response.getPublicKeyAlgorithm()
        : -7;
    const algorithm = algCode === -8 ? 'EdDSA' : algCode === -257 ? 'RS256' : 'ES256';

    return {
      record: {
        id: secureRandomId('fido'),
        credentialIdBase64,
        label: sanitizePlainText(
          keyLabel || (attachment === 'cross-platform' ? 'Clé FIDO2 USB/NFC' : 'Biométrie appareil'),
          48
        ),
        attachment,
        transports: transports.slice(0, 6),
        algorithm,
        registeredAtIso: new Date().toISOString(),
        role: options?.role ?? (attachment === 'platform' ? 'platform_enclave' : 'primary'),
      },
    };
  } catch (err) {
    const errName = err instanceof Error ? err.name : '';
    const errMsg = err instanceof Error ? err.message : '';
    const combined = `${errName}: ${errMsg}`;
    if (/InvalidStateError|already registered/i.test(combined)) {
      return {
        record: null,
        errorCode: 'InvalidStateError',
        error:
          'Cette clé physique est déjà synchronisée dans Vigilys. Retirez-la puis insérez ou présentez votre clé additionnelle distincte.',
      };
    }
    if (/NotAllowedError|abort|cancel|timeout/i.test(combined)) {
      return {
        record: null,
        errorCode: 'NotAllowedError',
        error:
          'Validation sur la clé physique annulée ou délai dépassé. Insérez votre clé USB/NFC et touchez son capteur dès l’invite navigateur.',
      };
    }
    if (/SecurityError/i.test(combined)) {
      return {
        record: null,
        errorCode: 'SecurityError',
        error: 'Contexte sécurisé HTTPS requis pour synchroniser une clé WebAuthn/FIDO2.',
      };
    }
    return {
      record: null,
      errorCode: errName || 'UnknownError',
      error: 'Aucune clé physique FIDO2 détectée (insérez votre YubiKey / Titan USB ou NFC).',
    };
  }
}

export async function verifyHardwareSecurityKey(
  credentialIdsBase64: string[],
  userVerification: UserVerificationRequirement = 'preferred'
): Promise<{ verified: boolean; matchedCredentialId?: string; error?: string }> {
  if (!isWebAuthnSupported() || credentialIdsBase64.length === 0) {
    return { verified: false, error: 'Aucune clé FIDO2 enregistrée.' };
  }
  try {
    const cryptoApi = getCryptoApi();
    const challenge = new Uint8Array(32);
    cryptoApi.getRandomValues(challenge);

    const allowCredentials: PublicKeyCredentialDescriptor[] = credentialIdsBase64.map((b64) => ({
      type: 'public-key',
      id: new Uint8Array(fromBase64(b64)).buffer,
    }));

    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge,
        allowCredentials,
        userVerification,
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      return { verified: false, error: 'Authentification FIDO2 annulée.' };
    }
    const matched = toBase64(new Uint8Array(assertion.rawId));
    return { verified: true, matchedCredentialId: matched };
  } catch {
    return {
      verified: false,
      error: 'Échec de vérification de la clé physique FIDO2. Touchez votre clé USB/NFC.',
    };
  }
}

export async function registerLocalPasskey(userLabel: string): Promise<string | null> {
  const { record } = await registerHardwareSecurityKey(userLabel, 'Passkey appareil', 'platform');
  return record?.credentialIdBase64 ?? null;
}

export async function verifyLocalPasskey(credentialIdBase64: string): Promise<boolean> {
  const res = await verifyHardwareSecurityKey([credentialIdBase64], 'required');
  return res.verified;
}

// ============================================================
// SHA-256 Digest Helper (for zero-knowledge reuse detection)
// ============================================================

export async function sha256Hex(input: string): Promise<string> {
  const cryptoApi = getCryptoApi();
  const data = new TextEncoder().encode(input);
  const digest = await cryptoApi.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// ============================================================
// Hardened Salted PBKDF2-600k PIN Lock (4 to 6 digits)
// ============================================================

export function isValidPinFormat(pin: string): boolean {
  return /^\d{4,6}$/.test(pin);
}

function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '==='.slice((normalized.length + 3) % 4);
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(padded, 'base64'));
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export async function hashPin(pin: string): Promise<string> {
  if (!isValidPinFormat(pin)) {
    throw new Error('Le code PIN doit contenir 4 à 6 chiffres.');
  }
  const cryptoApi = getCryptoApi();
  const salt = new Uint8Array(16);
  cryptoApi.getRandomValues(salt);

  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    new TextEncoder().encode(`vigilys:pin:v1:${pin}`),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const bits = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: new Uint8Array(salt).buffer,
      iterations: PBKDF2_ITERATIONS_V2,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );

  return `pinv1.${pin.length}.${toBase64(salt)}.${toBase64(new Uint8Array(bits))}`;
}

export function getPinLengthFromHash(storedHash: string): number {
  const parts = storedHash.split('.');
  if (parts.length === 4 && parts[0] === 'pinv1') {
    const len = parseInt(parts[1], 10);
    if (len >= 4 && len <= 6) return len;
  }
  return 4;
}

export async function verifyPin(pin: string, storedHash: string): Promise<boolean> {
  if (!isValidPinFormat(pin) || !storedHash) return false;
  const parts = storedHash.split('.');
  if (parts.length !== 4 || parts[0] !== 'pinv1') return false;
  const [, , saltB64, expectedB64] = parts;

  try {
    const cryptoApi = getCryptoApi();
    const salt = fromBase64(saltB64);
    const keyMaterial = await cryptoApi.subtle.importKey(
      'raw',
      new TextEncoder().encode(`vigilys:pin:v1:${pin}`),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await cryptoApi.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: new Uint8Array(salt).buffer,
        iterations: PBKDF2_ITERATIONS_V2,
        hash: 'SHA-256',
      },
      keyMaterial,
      256
    );
    const actualB64 = toBase64(new Uint8Array(bits));
    return timingSafeEqual(actualB64, expectedB64);
  } catch {
    return false;
  }
}

