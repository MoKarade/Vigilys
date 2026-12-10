import type {
  BrokerRequest,
  ConnectedService,
  ExtensionRules,
  PasswordAnalysisResult,
  SecurityAlert,
  SecuritySummary,
  SocialPrivacyCheck,
  UserSecurityProfile,
  WeeklySnapshot,
} from '../types/security';
import {
  PBKDF2_ITERATIONS_V1,
  PBKDF2_ITERATIONS_V2,
  timingSafeEqual,
} from './hardening';

const COMMON_PASSWORDS = new Set([
  '123456',
  '12345678',
  '123456789',
  'password',
  'motdepasse',
  'azerty',
  'azerty123',
  'qwerty',
  'admin',
  'admin123',
  'bonjour',
  'soleil',
  'paris2024',
  'paris2025',
  'paris2026',
  'iloveyou',
  'letmein',
  'welcome',
  '000000',
  '111111',
]);

const FRENCH_DICEWARE_WORDS = [
  'albatros', 'ardoise', 'aurore', 'balcon', 'basalte', 'boussole', 'brume', 'cabane',
  'cadran', 'camelia', 'canyon', 'cascade', 'cedre', 'cerise', 'chalet', 'clairon',
  'colline', 'comete', 'corail', 'cristal', 'cyclone', 'dauphin', 'delta', 'diapason',
  'dune', 'eclipse', 'emeraude', 'equinoxe', 'erable', 'estuaire', 'falaise', 'fanfare',
  'faucon', 'fougère', 'fjord', 'galaxie', 'garnet', 'glacier', 'granit', 'gravure',
  'harmonie', 'horizon', 'ivoire', 'jasmin', 'lagune', 'lanterne', 'lavande', 'liseron',
  'lotus', 'lumiere', 'marbre', 'melodie', 'meridien', 'mistral', 'mosaïque', 'nebuleuse',
  'nuage', 'oasis', 'oceane', 'olivier', 'opale', 'orchidee', 'origami', 'palmier',
  'papyrus', 'pavillon', 'pelican', 'pivoine', 'platanes', 'polaire', 'portique', 'prisme',
  'quartz', 'rafale', 'rivage', 'roseraie', 'saphir', 'sequoia', 'silhouet', 'solstice',
  'sommet', 'tamise', 'tempête', 'terrasse', 'topaze', 'tournesol', 'trident', 'vallee',
  'velours', 'verger', 'vigie', 'violette', 'volcan', 'zephyr',
];

function getCrypto(): Crypto {
  if (typeof globalThis !== 'undefined' && globalThis.crypto) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API indisponible dans cet environnement.');
}

function randomInt(max: number): number {
  const cryptoApi = getCrypto();
  const array = new Uint32Array(1);
  const limit = Math.floor(0xffffffff / max) * max;
  let value = 0;
  do {
    cryptoApi.getRandomValues(array);
    value = array[0];
  } while (value >= limit);
  return value % max;
}

export function formatCrackTime(entropyBits: number): string {
  // Assume 10^10 offline fast-hash guesses/sec
  const guesses = Math.pow(2, Math.max(0, entropyBits - 1));
  const seconds = guesses / 1e10;
  if (seconds < 1) return 'Instantané (< 1 seconde)';
  if (seconds < 60) return `${Math.round(seconds)} secondes`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} heures`;
  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} jours`;
  const years = days / 365;
  if (years < 1000) return `${Math.round(years)} ans`;
  if (years < 1e6) return `${Math.round(years / 1000)} milliers d'années`;
  if (years < 1e9) return `${Math.round(years / 1e6)} millions d'années`;
  return 'Plusieurs milliards d\'années';
}

export function analyzePassword(password: string): PasswordAnalysisResult {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigits = /[0-9]/.test(password);
  const hasSymbols = /[^A-Za-z0-9]/.test(password);
  const lengthOk = password.length >= 12;

  const lower = password.toLowerCase();
  const isCommon =
    COMMON_PASSWORDS.has(lower) ||
    /(1234|abcd|azerty|qwerty|password|motdepasse)/i.test(password);
  const hasRepeats = /(.)\1{2,}/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 32;

  let entropyBits = password.length > 0 && poolSize > 0
    ? Math.round(password.length * Math.log2(poolSize) * 10) / 10
    : 0;

  const warnings: string[] = [];
  if (password.length === 0) {
    warnings.push('Saisissez un mot de passe pour lancer l\'analyse.');
  } else {
    if (password.length < 12) {
      warnings.push('Utilisez au moins 12 caractères (16 recommandés).');
    }
    if (!hasUpper || !hasLower) {
      warnings.push('Mélangez majuscules et minuscules.');
    }
    if (!hasDigits) {
      warnings.push('Ajoutez au moins un chiffre.');
    }
    if (!hasSymbols) {
      warnings.push('Ajoutez des caractères spéciaux (!@#$%&*).');
    }
    if (isCommon) {
      warnings.push('Contient une séquence fréquente ou présente dans les dictionnaires de fuites.');
      entropyBits = Math.min(entropyBits, 22);
    }
    if (hasRepeats) {
      warnings.push('Évitez les répétitions consécutives de caractères.');
      entropyBits = Math.max(0, Math.round((entropyBits - 10) * 10) / 10);
    }
  }

  let score = Math.min(100, Math.round((entropyBits / 90) * 100));
  if (isCommon) score = Math.min(score, 20);
  if (password.length === 0) score = 0;

  let tier: 'weak' | 'fair' | 'strong' = 'weak';
  let label = 'Critique';
  if (score >= 78 && lengthOk && !isCommon) {
    tier = 'strong';
    label = 'Robuste';
  } else if (score >= 48 && !isCommon) {
    tier = 'fair';
    label = 'Moyen';
  } else if (password.length > 0) {
    tier = 'weak';
    label = 'Vulnérable';
  } else {
    label = 'En attente';
  }

  return {
    score,
    tier,
    label,
    entropyBits,
    crackTimeLabel: password.length > 0 ? formatCrackTime(entropyBits) : '—',
    checks: {
      length: lengthOk,
      uppercase: hasUpper,
      lowercase: hasLower,
      digits: hasDigits,
      symbols: hasSymbols,
      noCommonPattern: !isCommon && !hasRepeats && password.length > 0,
    },
    warnings,
  };
}

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export function generateSecurePassword(opts: PasswordGeneratorOptions): string {
  const length = Math.max(8, Math.min(64, Math.floor(opts.length)));
  let upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let lower = 'abcdefghijklmnopqrstuvwxyz';
  let digits = '0123456789';
  const symbols = '!@#$%^&*()-_=+[]{}<>?';

  if (opts.excludeAmbiguous) {
    upper = upper.replace(/[IO]/g, '');
    lower = lower.replace(/[lo]/g, '');
    digits = digits.replace(/[01]/g, '');
  }

  const pools: string[] = [];
  if (opts.uppercase) pools.push(upper);
  if (opts.lowercase) pools.push(lower);
  if (opts.digits) pools.push(digits);
  if (opts.symbols) pools.push(symbols);
  if (pools.length === 0) pools.push(lower);

  const combined = pools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each selected pool
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[randomInt(pool.length)]);
    }
  }

  while (chars.length < length) {
    chars.push(combined[randomInt(combined.length)]);
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function generatePassphrase(wordCount = 5, separator = '-', includeNumber = true): string {
  const count = Math.max(3, Math.min(10, Math.floor(wordCount)));
  const selected: string[] = [];
  for (let i = 0; i < count; i++) {
    const word = FRENCH_DICEWARE_WORDS[randomInt(FRENCH_DICEWARE_WORDS.length)];
    selected.push(word.charAt(0).toUpperCase() + word.slice(1));
  }
  if (includeNumber) {
    selected.push(String(10 + randomInt(90)));
  }
  return selected.join(separator);
}

export async function sha1Hex(input: string): Promise<string> {
  const cryptoApi = getCrypto();
  const data = new TextEncoder().encode(input);
  const hashBuffer = await cryptoApi.subtle.digest('SHA-1', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

export interface PwnedCheckResult {
  breached: boolean;
  count: number;
  mode: 'k-anonymity-api' | 'local-dictionary';
  hashPrefix: string;
}

export async function checkPasswordPwned(password: string): Promise<PwnedCheckResult> {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3500);
    const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (response.ok) {
      const text = await response.text();
      const lines = text.split('\n');
      for (const line of lines) {
        const [hashSuffix, countStr] = line.trim().split(':');
        if (hashSuffix === suffix) {
          const count = parseInt(countStr || '0', 10);
          return { breached: count > 0, count, mode: 'k-anonymity-api', hashPrefix: prefix };
        }
      }
      return { breached: false, count: 0, mode: 'k-anonymity-api', hashPrefix: prefix };
    }
  } catch {
    // Graceful fallback when sandbox blocks outbound network
  }

  const knownWeak = COMMON_PASSWORDS.has(password.toLowerCase());
  return {
    breached: knownWeak,
    count: knownWeak ? 1 : 0,
    mode: 'local-dictionary',
    hashPrefix: prefix,
  };
}

// ============================================================
// Real RFC 6238 TOTP (HMAC-SHA1) Implementation
// ============================================================

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateBase32Secret(length = 20): string {
  let secret = '';
  for (let i = 0; i < length; i++) {
    secret += BASE32_ALPHABET[randomInt(BASE32_ALPHABET.length)];
  }
  return secret;
}

export function decodeBase32(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';
export type TotpDigits = 6 | 8;

export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export async function generateTotp(
  base32Secret: string,
  timestampMs: number = Date.now(),
  stepSeconds = 30,
  algorithm: TotpAlgorithm = 'SHA-1',
  digits: TotpDigits = 6
): Promise<string> {
  const cryptoApi = getCrypto();
  const keyBytes = decodeBase32(base32Secret);
  const safePeriod = stepSeconds > 0 ? stepSeconds : 30;
  const counter = Math.floor(timestampMs / 1000 / safePeriod);

  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const rawKey = new Uint8Array(keyBytes).buffer;
  const hmacKey = await cryptoApi.subtle.importKey(
    'raw',
    rawKey,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign']
  );

  const signature = new Uint8Array(await cryptoApi.subtle.sign('HMAC', hmacKey, counterBuf));
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);

  const mod = digits === 8 ? 100000000 : 1000000;
  const otp = binary % mod;
  return otp.toString().padStart(digits, '0');
}

export async function verifyTotp(
  base32Secret: string,
  token: string,
  timestampMs: number = Date.now(),
  windowSteps = 1,
  stepSeconds = 30,
  algorithm: TotpAlgorithm = 'SHA-1',
  digits: TotpDigits = 6
): Promise<boolean> {
  const cleanToken = token.replace(/\s+/g, '');
  const expectedLen = digits === 8 ? 8 : 6;
  if (!new RegExp(`^\\d{${expectedLen}}$`).test(cleanToken)) return false;

  const safePeriod = stepSeconds > 0 ? stepSeconds : 30;
  let matched = false;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = await generateTotp(
      base32Secret,
      timestampMs + delta * safePeriod * 1000,
      safePeriod,
      algorithm,
      digits
    );
    if (timingSafeEqual(candidate, cleanToken)) {
      matched = true;
    }
  }
  return matched;
}

export function buildOtpAuthUri(
  email: string,
  secret: string,
  issuer = 'Vigilys',
  options?: { algorithm?: TotpAlgorithm; digits?: TotpDigits; period?: number }
): string {
  const encodedIssuer = encodeURIComponent(issuer);
  const encodedAccount = encodeURIComponent(email);
  const algoParam = (options?.algorithm || 'SHA-1').replace('-', '');
  const digits = options?.digits === 8 ? 8 : 6;
  const period = options?.period && options.period > 0 ? options.period : 30;
  return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secret}&issuer=${encodedIssuer}&algorithm=${algoParam}&digits=${digits}&period=${period}`;
}

export function generateRecoveryCodes(count = 8): string[] {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    let part1 = '';
    let part2 = '';
    for (let j = 0; j < 4; j++) {
      part1 += alphabet[randomInt(alphabet.length)];
      part2 += alphabet[randomInt(alphabet.length)];
    }
    codes.push(`${part1}-${part2}`);
  }
  return codes;
}

// ============================================================
// Real Web Crypto End-to-End Encryption (AES-256-GCM + PBKDF2)
// ============================================================

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(
  passphrase: string,
  saltBytes: Uint8Array,
  iterations: number = PBKDF2_ITERATIONS_V2
): Promise<CryptoKey> {
  const cryptoApi = getCrypto();
  const baseKey = await cryptoApi.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: new Uint8Array(saltBytes).buffer,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const VAULT_VERIFIER_TOKEN_V2 = 'VIGILYS_VAULT_OK_V2';
const VAULT_VERIFIER_TOKEN_V1 = 'VIGILYS_VAULT_OK_V1';
const VAULT_AAD_BYTES = new TextEncoder().encode('vigilys:aes256gcm:v2');

export async function createVaultVerifier(passphrase: string): Promise<string> {
  const payload = await encryptVaultPayload(VAULT_VERIFIER_TOKEN_V2, passphrase);
  return `v2.${payload.salt}.${payload.iv}.${payload.ciphertext}`;
}

export async function verifyVaultPassphrase(
  passphrase: string,
  verifier: string
): Promise<boolean> {
  if (!verifier) return false;
  const parts = verifier.split('.');
  try {
    if (parts.length === 4 && parts[0] === 'v2') {
      const [, salt, iv, ciphertext] = parts;
      const plain = await decryptVaultPayload({ salt, iv, ciphertext }, passphrase);
      return timingSafeEqual(plain, VAULT_VERIFIER_TOKEN_V2);
    }
    if (parts.length === 3) {
      const [salt, iv, ciphertext] = parts;
      const plain = await decryptVaultPayload({ salt, iv, ciphertext }, passphrase);
      return timingSafeEqual(plain, VAULT_VERIFIER_TOKEN_V1);
    }
    return false;
  } catch {
    return false;
  }
}

export interface EncryptedBlob {
  iv: string;
  salt: string;
  ciphertext: string;
}

export async function encryptVaultPayload(
  plaintext: string,
  passphrase: string
): Promise<EncryptedBlob> {
  const cryptoApi = getCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  cryptoApi.getRandomValues(salt);
  cryptoApi.getRandomValues(iv);

  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS_V2);
  const encoded = new TextEncoder().encode(plaintext);
  const cipherBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: VAULT_AAD_BYTES },
    key,
    encoded
  );

  return {
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    ciphertext: `v2:${bytesToBase64(new Uint8Array(cipherBuffer))}`,
  };
}

export async function decryptVaultPayload(
  blob: EncryptedBlob,
  passphrase: string
): Promise<string> {
  const cryptoApi = getCrypto();
  const salt = base64ToBytes(blob.salt);
  const iv = base64ToBytes(blob.iv);

  const isV2 = blob.ciphertext.startsWith('v2:');
  const rawCipherB64 = isV2 ? blob.ciphertext.slice(3) : blob.ciphertext;
  const ciphertext = base64ToBytes(rawCipherB64);

  const key = await deriveAesKey(
    passphrase,
    salt,
    isV2 ? PBKDF2_ITERATIONS_V2 : PBKDF2_ITERATIONS_V1
  );
  const plainBuffer = await cryptoApi.subtle.decrypt(
    isV2
      ? {
          name: 'AES-GCM',
          iv: new Uint8Array(iv).buffer,
          additionalData: VAULT_AAD_BYTES,
        }
      : { name: 'AES-GCM', iv: new Uint8Array(iv).buffer },
    key,
    new Uint8Array(ciphertext).buffer
  );

  return new TextDecoder().decode(plainBuffer);
}

/**
 * Seals a Base32 TOTP secret using AES-256-GCM (PBKDF2 600k) into a compact string (<= 110 chars)
 * that fits safely inside Firestore's 128-character schema limit.
 */
export async function sealTotpSecret(base32Secret: string, passphrase: string): Promise<string> {
  const blob = await encryptVaultPayload(base32Secret, passphrase);
  return `enc.${blob.salt}.${blob.iv}.${blob.ciphertext.slice(3)}`;
}

export async function unsealTotpSecret(stored: string, passphrase: string): Promise<string | null> {
  if (!stored.startsWith('enc.')) return stored;
  const parts = stored.split('.');
  if (parts.length !== 4) return null;
  try {
    const [, salt, iv, cipher] = parts;
    return await decryptVaultPayload({ salt, iv, ciphertext: `v2:${cipher}` }, passphrase);
  } catch {
    return null;
  }
}

// ============================================================
// Security Scoring & Generators (GDPR, Extension MV3, Weekly Report)
// ============================================================

export function computeSecuritySummary(
  profile: UserSecurityProfile,
  brokers: BrokerRequest[],
  services: ConnectedService[],
  alerts: SecurityAlert[],
  socialAudits: SocialPrivacyCheck[],
  googleServices: Array<{ status: string; privacyScore: number }> = [],
  vaultItemsCount = 0
): SecuritySummary {
  const connectedGoogle = googleServices.filter((g) => g.status === 'connected');
  const googleConnectedCount = connectedGoogle.length;

  const googleScore =
    googleConnectedCount === 0
      ? null
      : Math.round(
          connectedGoogle.reduce((acc, g) => acc + g.privacyScore, 0) / googleConnectedCount
        );

  const totalBrokers = brokers.length;
  const removedBrokers = brokers.filter((b) => b.status === 'removed').length;
  const inProgressBrokers = brokers.filter(
    (b) => b.status === 'requested' || b.status === 'verifying'
  ).length;
  const exposedBrokers = brokers.filter((b) => b.status === 'exposed').length;

  const brokersScore =
    totalBrokers === 0
      ? null
      : Math.round(((removedBrokers + inProgressBrokers * 0.55) / totalBrokers) * 100);

  const totalServices = services.length;
  const servicesWith2FA = services.filter((s) => s.twoFactorEnabled).length;
  const weakOrReusedPasswords = services.filter(
    (s) => s.passwordStrength !== 'strong' || s.passwordReused
  ).length;

  const passwordPoints = services.reduce((acc, svc) => {
    let pts = svc.passwordStrength === 'strong' ? 85 : svc.passwordStrength === 'fair' ? 55 : 20;
    if (!svc.passwordReused) pts += 15;
    else pts -= 15;
    return acc + Math.max(0, Math.min(100, pts));
  }, 0);
  const passwordsScore =
    totalServices === 0 ? null : Math.round(passwordPoints / totalServices);

  const activeAlerts = alerts.filter((a) => a.status !== 'resolved').length;
  const criticalAlerts = alerts.filter(
    (a) => a.status !== 'resolved' && (a.severity === 'critical' || a.severity === 'high')
  ).length;
  const hasBreachSurface =
    profile.monitoredIdentifiers.length > 0 || alerts.length > 0 || googleConnectedCount > 0;
  const breachesScore = !hasBreachSurface
    ? null
    : Math.max(0, 100 - criticalAlerts * 22 - (activeAlerts - criticalAlerts) * 8);

  const totalSocialChecks = socialAudits.length;
  const hardenedSocialChecks = socialAudits.filter((c) => c.hardened).length;
  const socialScore =
    totalSocialChecks === 0
      ? null
      : Math.round((hardenedSocialChecks / totalSocialChecks) * 100);

  const enabledRulesCount = Object.values(profile.extensionRules).filter(Boolean).length;
  const hasProtectionConfig =
    profile.twoFactorEnabled ||
    profile.extensionEnabled ||
    Boolean(profile.vaultVerifier) ||
    vaultItemsCount > 0 ||
    totalServices > 0;

  let protectionScore: number | null = null;
  if (hasProtectionConfig) {
    const extScore = profile.extensionEnabled ? Math.round((enabledRulesCount / 6) * 40) : 0;
    const vaultBonus = Boolean(profile.vaultVerifier) || vaultItemsCount > 0 ? 15 : 0;
    const twoFaScore =
      (profile.twoFactorEnabled ? 30 : 0) +
      (totalServices > 0 ? Math.round((servicesWith2FA / totalServices) * 15) : 15);
    protectionScore = Math.min(100, extScore + twoFaScore + vaultBonus);
  }

  const activePillars = [
    googleScore,
    brokersScore,
    passwordsScore,
    breachesScore,
    socialScore,
    protectionScore,
  ].filter((v): v is number => v !== null);

  const globalScore =
    activePillars.length === 0
      ? null
      : Math.round(activePillars.reduce((acc, v) => acc + v, 0) / activePillars.length);

  const connectedSourcesCount =
    googleConnectedCount +
    totalServices +
    totalBrokers +
    totalSocialChecks +
    profile.monitoredIdentifiers.length +
    vaultItemsCount +
    (profile.twoFactorEnabled ? 1 : 0) +
    (profile.extensionEnabled ? 1 : 0);

  const totalTrackersBlocked = services.reduce((acc, s) => acc + s.trackersBlocked, 0);

  return {
    globalScore,
    connectedSourcesCount,
    googleConnectedCount,
    pillars: {
      google: googleScore,
      brokers: brokersScore,
      passwords: passwordsScore,
      breaches: breachesScore,
      social: socialScore,
      protection: protectionScore,
    },
    exposedBrokers,
    removedBrokers,
    activeAlerts,
    criticalAlerts,
    weakOrReusedPasswords,
    servicesWith2FA,
    totalServices,
    hardenedSocialChecks,
    totalSocialChecks,
    totalTrackersBlocked,
  };
}

export function generateGdprErasureLetter(
  broker: BrokerRequest,
  fullName: string,
  email: string
): string {
  const today = new Date().toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: 'long',
    year: 'numeric',
  });
  const display = fullName.trim() || 'Titulaire du compte';
  const contact = email.trim() || '[Votre adresse email]';
  return `Objet : Demande d'effacement de données personnelles (Article 17 du RGPD) — ${broker.name}

Madame, Monsieur le Délégué à la Protection des Données (${broker.name}),

Date : ${today}

Conformément à l'article 17 du Règlement Général sur la Protection des Données (UE 2016/679), je demande l'effacement complet de mes données personnelles détenues dans vos bases (${broker.exposedFields.join(', ')}).

Identité :
- Nom : ${display}
- Email : ${contact}

Merci de confirmer cet effacement dans le délai légal d'un mois.

Cordialement,
${display}`;
}

/** @deprecated Kept for ToolsView compatibility until Wave 3 cleanup. */
export function generateExtensionPackage(
  rules: ExtensionRules,
  blocklist: string[],
  allowlist: string[]
): { manifestJson: string; rulesJson: string } {
  const manifest = {
    manifest_version: 3,
    name: 'Vigilys Anti-Traqueurs',
    version: '1.0.0',
    description:
      'Bloque les traqueurs publicitaires, scripts d\'empreinte numérique et cookies tiers selon votre profil Vigilys.',
    permissions: ['declarativeNetRequest', 'declarativeNetRequestFeedback', 'storage'],
    host_permissions: ['<all_urls>'],
    declarative_net_request: {
      rule_resources: [
        {
          id: 'vigilys_ruleset',
          enabled: true,
          path: 'rules.json',
        },
      ],
    },
  };

  const dnrRules: Array<Record<string, unknown>> = [];
  let nextId = 1;

  const categoryDomains: Array<{ enabled: boolean; domains: string[] }> = [
    {
      enabled: rules.ads,
      domains: ['doubleclick.net', 'googlesyndication.com', 'adnxs.com', 'criteo.com', 'taboola.com', 'outbrain.com'],
    },
    {
      enabled: rules.analytics,
      domains: ['google-analytics.com', 'hotjar.com', 'mixpanel.com', 'segment.io', 'amplitude.com'],
    },
    {
      enabled: rules.fingerprinting,
      domains: ['fpjs.io', 'fingerprintjs.com', 'perimeterx.net'],
    },
    {
      enabled: rules.social,
      domains: ['connect.facebook.net', 'pixel.facebook.com', 'ads-twitter.com', 'analytics.tiktok.com'],
    },
    {
      enabled: rules.cryptominers,
      domains: ['coinhive.com', 'coin-hive.com', 'cryptoloot.pro'],
    },
  ];

  for (const group of categoryDomains) {
    if (!group.enabled) continue;
    for (const domain of group.domains) {
      if (allowlist.includes(domain)) continue;
      dnrRules.push({
        id: nextId++,
        priority: 1,
        action: { type: 'block' },
        condition: { urlFilter: `||${domain}^`, resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame'] },
      });
    }
  }

  for (const custom of blocklist) {
    const clean = custom.trim();
    if (!clean || allowlist.includes(clean)) continue;
    dnrRules.push({
      id: nextId++,
      priority: 2,
      action: { type: 'block' },
      condition: { urlFilter: `||${clean}^`, resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame'] },
    });
  }

  for (const allowed of allowlist) {
    const clean = allowed.trim();
    if (!clean) continue;
    dnrRules.push({
      id: nextId++,
      priority: 10,
      action: { type: 'allow' },
      condition: { requestDomains: [clean] },
    });
  }

  return {
    manifestJson: JSON.stringify(manifest, null, 2),
    rulesJson: JSON.stringify(dnrRules, null, 2),
  };
}

export function generateWeeklyReportMarkdown(
  week: WeeklySnapshot,
  summary: SecuritySummary,
  profile: UserSecurityProfile,
  activeAlerts: SecurityAlert[]
): string {
  return `# Rapport Vigilys
Période : ${week.dateRange}
Compte : ${profile.email || 'Local'}
Score réel : ${summary.globalScore !== null ? `${summary.globalScore}/100` : 'Aucune source connectée'}
Sources connectées : ${summary.connectedSourcesCount}
Services Google : ${summary.googleConnectedCount}/5
Alertes actives : ${activeAlerts.length}
`;
}

export function createScoreSnapshot(
  score: number,
  label: string,
  date: Date = new Date()
): {
  timestampIso: string;
  dateLabel: string;
  fullDate: string;
  score: number;
  label: string;
} {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const dateLabel = date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  const fullDate = `${date.toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  })} · ${dateLabel}`;

  return {
    timestampIso: date.toISOString(),
    dateLabel,
    fullDate,
    score: clamped,
    label,
  };
}

export function filterRealScoreHistory<T extends { timestampIso: string }>(
  snapshots: T[],
  rangeDays: 7 | 14 | 30,
  now: Date = new Date()
): T[] {
  const cutoffMs = now.getTime() - rangeDays * 86_400_000;
  return snapshots.filter((s) => {
    const t = Date.parse(s.timestampIso);
    return Number.isFinite(t) && t >= cutoffMs;
  });
}


