/**
 * Universal Multi-App 2FA Authenticator (RFC 6238 TOTP — SHA-1, SHA-256, SHA-512, 6/8 digits, 15/30/60s).
 * Includes full Google Authenticator Migration Protobuf decoder/encoder (`otpauth-migration://offline?data=...`),
 * bulk `otpauth://` import/export compatible with Aegis, 2FAS, Bitwarden, 1Password, Raivo, KeePassXC, Ente Auth,
 * and a 42+ app market catalog.
 */

import { secureRandomId } from './hardening';
import {
  buildOtpAuthUri,
  decodeBase32,
  encodeBase32,
  generateBase32Secret,
  generateTotp,
  verifyTotp,
  type TotpAlgorithm,
  type TotpDigits,
} from './security';

export type TotpPeriod = 15 | 30 | 60;

export interface TotpAccount {
  id: string;
  issuer: string;
  accountName: string;
  secret: string;
  algorithm?: TotpAlgorithm;
  digits?: TotpDigits;
  period?: TotpPeriod;
  createdAt: string;
}

export interface Rfc6238ProofResult {
  vectorPassed: boolean;
  sha256VectorPassed: boolean;
  expectedCode: string;
  computedCode: string;
  liveRoundTripPassed: boolean;
  liveSampleCode: string;
}

export type Market2FACategory =
  | 'Cloud & Tech'
  | 'Finance & Banques'
  | 'Crypto'
  | 'Réseaux sociaux'
  | 'Gaming'
  | 'Productivité';

export interface Market2FAPreset {
  issuer: string;
  category: Market2FACategory;
  setupUrl: string;
  algorithm?: TotpAlgorithm;
  digits?: TotpDigits;
  period?: TotpPeriod;
}

export const UNIVERSAL_2FA_PRESETS: Market2FAPreset[] = [
  // Cloud & Tech
  { issuer: 'Google', category: 'Cloud & Tech', setupUrl: 'https://myaccount.google.com/two-step-verification/authenticator' },
  { issuer: 'Apple', category: 'Cloud & Tech', setupUrl: 'https://account.apple.com/account/manage/section/security' },
  { issuer: 'Microsoft', category: 'Cloud & Tech', setupUrl: 'https://account.microsoft.com/security' },
  { issuer: 'GitHub', category: 'Cloud & Tech', setupUrl: 'https://github.com/settings/security' },
  { issuer: 'GitLab', category: 'Cloud & Tech', setupUrl: 'https://gitlab.com/-/profile/two_factor_auth' },
  { issuer: 'AWS', category: 'Cloud & Tech', setupUrl: 'https://console.aws.amazon.com/iam/home#/security_credentials' },
  { issuer: 'Cloudflare', category: 'Cloud & Tech', setupUrl: 'https://dash.cloudflare.com/profile/authentication' },
  { issuer: 'OVHcloud', category: 'Cloud & Tech', setupUrl: 'https://www.ovh.com/manager/#/dedicated/useraccount/security' },
  { issuer: 'Vercel', category: 'Cloud & Tech', setupUrl: 'https://vercel.com/account/authentication' },
  { issuer: 'DigitalOcean', category: 'Cloud & Tech', setupUrl: 'https://cloud.digitalocean.com/account/security' },
  { issuer: 'Proton', category: 'Cloud & Tech', setupUrl: 'https://account.proton.me/u/0/mail/account-password' },
  { issuer: 'Amazon', category: 'Cloud & Tech', setupUrl: 'https://www.amazon.fr/a/settings/approval' },

  // Finance & Banques
  { issuer: 'PayPal', category: 'Finance & Banques', setupUrl: 'https://www.paypal.com/myaccount/security/' },
  { issuer: 'Stripe', category: 'Finance & Banques', setupUrl: 'https://dashboard.stripe.com/settings/user' },
  { issuer: 'Revolut', category: 'Finance & Banques', setupUrl: 'https://app.revolut.com/settings' },
  { issuer: 'Wise', category: 'Finance & Banques', setupUrl: 'https://wise.com/user/account' },
  { issuer: 'BoursoBank', category: 'Finance & Banques', setupUrl: 'https://clients.boursobank.com/' },
  { issuer: 'BNP Paribas', category: 'Finance & Banques', setupUrl: 'https://mabanque.bnpparibas/' },
  { issuer: 'Crédit Agricole', category: 'Finance & Banques', setupUrl: 'https://www.credit-agricole.fr/' },
  { issuer: 'Qonto', category: 'Finance & Banques', setupUrl: 'https://app.qonto.com/settings/security' },

  // Crypto
  { issuer: 'Binance', category: 'Crypto', setupUrl: 'https://www.binance.com/fr/my/security' },
  { issuer: 'Coinbase', category: 'Crypto', setupUrl: 'https://www.coinbase.com/settings/security_settings' },
  { issuer: 'Kraken', category: 'Crypto', setupUrl: 'https://www.kraken.com/u/security/2fa' },
  { issuer: 'Ledger', category: 'Crypto', setupUrl: 'https://www.ledger.com/' },
  { issuer: 'Bitpanda', category: 'Crypto', setupUrl: 'https://web.bitpanda.com/my-account/security' },

  // Réseaux sociaux
  { issuer: 'Instagram', category: 'Réseaux sociaux', setupUrl: 'https://accountscenter.instagram.com/password_and_security/' },
  { issuer: 'Facebook', category: 'Réseaux sociaux', setupUrl: 'https://accountscenter.facebook.com/password_and_security/' },
  { issuer: 'X (Twitter)', category: 'Réseaux sociaux', setupUrl: 'https://x.com/settings/account/login_verification' },
  { issuer: 'LinkedIn', category: 'Réseaux sociaux', setupUrl: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security' },
  { issuer: 'TikTok', category: 'Réseaux sociaux', setupUrl: 'https://www.tiktok.com/setting' },
  { issuer: 'Snapchat', category: 'Réseaux sociaux', setupUrl: 'https://accounts.snapchat.com/v2/welcome' },
  { issuer: 'Reddit', category: 'Réseaux sociaux', setupUrl: 'https://www.reddit.com/settings/privacy' },
  { issuer: 'Discord', category: 'Réseaux sociaux', setupUrl: 'https://discord.com/channels/@me' },

  // Gaming
  { issuer: 'Steam', category: 'Gaming', setupUrl: 'https://store.steampowered.com/twofactor/manage' },
  { issuer: 'PlayStation', category: 'Gaming', setupUrl: 'https://id.sonyentertainmentnetwork.com/id/management_ca/' },
  { issuer: 'Nintendo', category: 'Gaming', setupUrl: 'https://accounts.nintendo.com/security' },
  { issuer: 'Epic Games', category: 'Gaming', setupUrl: 'https://www.epicgames.com/account/password' },
  { issuer: 'Twitch', category: 'Gaming', setupUrl: 'https://www.twitch.tv/settings/security' },

  // Productivité & Sécurité
  { issuer: 'Notion', category: 'Productivité', setupUrl: 'https://www.notion.so/my-account' },
  { issuer: 'Slack', category: 'Productivité', setupUrl: 'https://slack.com/account/settings' },
  { issuer: 'Figma', category: 'Productivité', setupUrl: 'https://www.figma.com/settings' },
  { issuer: 'Dropbox', category: 'Productivité', setupUrl: 'https://www.dropbox.com/account/security' },
  { issuer: 'Bitwarden', category: 'Productivité', setupUrl: 'https://vault.bitwarden.com/#/settings/security/two-factor' },
  { issuer: '1Password', category: 'Productivité', setupUrl: 'https://my.1password.com/profile' },
];

export const COMPATIBLE_AUTHENTICATOR_APPS = [
  'Google Authenticator',
  'Apple Mots de passe',
  'Microsoft Authenticator',
  'Aegis',
  '2FAS',
  'Bitwarden',
  '1Password',
  'Ente Auth',
  'Proton Authenticator',
  'KeePassXC',
  'Raivo OTP',
  'Yubico Authenticator',
] as const;

export function normalizeBase32Secret(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z2-7]/g, '');
}

function normalizeAlgorithm(raw?: string | null): TotpAlgorithm {
  const clean = (raw || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (clean === 'SHA256') return 'SHA-256';
  if (clean === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

function normalizeDigits(raw?: string | number | null): TotpDigits {
  const n = typeof raw === 'number' ? raw : parseInt(String(raw || '6'), 10);
  return n === 8 ? 8 : 6;
}

function normalizePeriod(raw?: string | number | null): TotpPeriod {
  const n = typeof raw === 'number' ? raw : parseInt(String(raw || '30'), 10);
  if (n === 15) return 15;
  if (n === 60) return 60;
  return 30;
}

export interface ParsedOtpInput {
  issuer: string;
  accountName: string;
  secret: string;
  algorithm: TotpAlgorithm;
  digits: TotpDigits;
  period: TotpPeriod;
}

/**
 * Parses either a full `otpauth://totp/...` URI from any website/app OR a raw Base32 setup key.
 */
export function parseOtpAuthInput(
  raw: string,
  fallbackIssuer = 'Service',
  fallbackAccount = 'compte'
): ParsedOtpInput | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const url = new URL(trimmed);
      if (url.hostname.toLowerCase() !== 'totp') return null;
      const secret = normalizeBase32Secret(url.searchParams.get('secret') || '');
      if (secret.length < 16) return null;

      const label = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
      const [labelIssuer, labelAccount] = label.includes(':')
        ? label.split(':', 2).map((s) => s.trim())
        : ['', label.trim()];

      const issuer = (url.searchParams.get('issuer') || labelIssuer || fallbackIssuer).slice(0, 60);
      const accountName = (labelAccount || fallbackAccount).slice(0, 100);
      const algorithm = normalizeAlgorithm(url.searchParams.get('algorithm'));
      const digits = normalizeDigits(url.searchParams.get('digits'));
      const period = normalizePeriod(url.searchParams.get('period'));
      return { issuer, accountName, secret, algorithm, digits, period };
    } catch {
      return null;
    }
  }

  const secret = normalizeBase32Secret(trimmed);
  if (secret.length < 16) return null;
  return {
    issuer: fallbackIssuer.trim().slice(0, 60) || 'Service',
    accountName: fallbackAccount.trim().slice(0, 100) || 'compte',
    secret,
    algorithm: 'SHA-1',
    digits: 6,
    period: 30,
  };
}

// ============================================================
// Google Authenticator Migration Protobuf Codec
// Format: otpauth-migration://offline?data=<base64-protobuf>
// ============================================================

function base64ToUint8Array(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function uint8ArrayToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function readVarint(buf: Uint8Array, offset: number): { value: number; nextOffset: number } | null {
  let value = 0;
  let shift = 0;
  let idx = offset;
  while (idx < buf.length && shift < 35) {
    const byte = buf[idx++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: value >>> 0, nextOffset: idx };
    }
    shift += 7;
  }
  return null;
}

function writeVarint(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return out;
}

function decodeOtpParametersMessage(buf: Uint8Array): ParsedOtpInput | null {
  let offset = 0;
  let secretBytes: Uint8Array | null = null;
  let name = '';
  let issuer = '';
  let algorithm: TotpAlgorithm = 'SHA-1';
  let digits: TotpDigits = 6;
  let otpType = 2; // 2 = TOTP, 1 = HOTP

  const decoder = new TextDecoder();

  while (offset < buf.length) {
    const tagRes = readVarint(buf, offset);
    if (!tagRes) break;
    offset = tagRes.nextOffset;
    const fieldNumber = tagRes.value >>> 3;
    const wireType = tagRes.value & 0x07;

    if (wireType === 2) {
      const lenRes = readVarint(buf, offset);
      if (!lenRes) break;
      offset = lenRes.nextOffset;
      const slice = buf.slice(offset, offset + lenRes.value);
      offset += lenRes.value;

      if (fieldNumber === 1) secretBytes = slice;
      else if (fieldNumber === 2) name = decoder.decode(slice);
      else if (fieldNumber === 3) issuer = decoder.decode(slice);
    } else if (wireType === 0) {
      const valRes = readVarint(buf, offset);
      if (!valRes) break;
      offset = valRes.nextOffset;

      if (fieldNumber === 4) {
        if (valRes.value === 2) algorithm = 'SHA-256';
        else if (valRes.value === 3) algorithm = 'SHA-512';
        else algorithm = 'SHA-1';
      } else if (fieldNumber === 5) {
        digits = valRes.value === 2 ? 8 : 6;
      } else if (fieldNumber === 6) {
        otpType = valRes.value;
      }
    } else if (wireType === 5) {
      offset += 4;
    } else if (wireType === 1) {
      offset += 8;
    } else {
      break;
    }
  }

  // Only import TOTP entries (otpType === 2 or omitted)
  if (!secretBytes || secretBytes.length < 8 || otpType === 1) return null;

  const secret = encodeBase32(secretBytes);
  if (secret.length < 16) return null;

  let finalIssuer = issuer.trim();
  let finalAccount = name.trim();
  if (!finalIssuer && finalAccount.includes(':')) {
    const [pIssuer, pAcc] = finalAccount.split(':', 2);
    finalIssuer = pIssuer.trim();
    finalAccount = pAcc.trim();
  }

  return {
    issuer: (finalIssuer || 'Service').slice(0, 60),
    accountName: (finalAccount || 'compte').slice(0, 100),
    secret,
    algorithm,
    digits,
    period: 30,
  };
}

/**
 * Decodes a Google Authenticator `otpauth-migration://offline?data=...` export URI into standard TOTP accounts.
 */
export function decodeGoogleAuthMigrationUri(uri: string): ParsedOtpInput[] {
  const trimmed = uri.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth-migration://')) return [];

  try {
    const url = new URL(trimmed);
    const dataParam = url.searchParams.get('data');
    if (!dataParam) return [];

    const payload = base64ToUint8Array(dataParam);
    const accounts: ParsedOtpInput[] = [];
    let offset = 0;

    while (offset < payload.length) {
      const tagRes = readVarint(payload, offset);
      if (!tagRes) break;
      offset = tagRes.nextOffset;
      const fieldNumber = tagRes.value >>> 3;
      const wireType = tagRes.value & 0x07;

      if (wireType === 2) {
        const lenRes = readVarint(payload, offset);
        if (!lenRes) break;
        offset = lenRes.nextOffset;
        const slice = payload.slice(offset, offset + lenRes.value);
        offset += lenRes.value;

        if (fieldNumber === 1) {
          const parsed = decodeOtpParametersMessage(slice);
          if (parsed) accounts.push(parsed);
        }
      } else if (wireType === 0) {
        const valRes = readVarint(payload, offset);
        if (!valRes) break;
        offset = valRes.nextOffset;
      } else if (wireType === 5) {
        offset += 4;
      } else if (wireType === 1) {
        offset += 8;
      } else {
        break;
      }
    }

    return accounts;
  } catch {
    return [];
  }
}

/**
 * Encodes a list of Vigilys TOTP accounts into a standard Google Authenticator `otpauth-migration://offline?data=...` URI.
 */
export function encodeGoogleAuthMigrationUri(accounts: TotpAccount[]): string {
  const encoder = new TextEncoder();
  const payloadBytes: number[] = [];

  for (const acc of accounts) {
    const entryBytes: number[] = [];
    const secretBytes = decodeBase32(acc.secret);
    if (secretBytes.length === 0) continue;

    // field 1: secret (bytes)
    entryBytes.push((1 << 3) | 2, ...writeVarint(secretBytes.length), ...secretBytes);

    // field 2: name (string)
    const nameBytes = encoder.encode(`${acc.issuer}:${acc.accountName}`);
    entryBytes.push((2 << 3) | 2, ...writeVarint(nameBytes.length), ...nameBytes);

    // field 3: issuer (string)
    const issuerBytes = encoder.encode(acc.issuer);
    entryBytes.push((3 << 3) | 2, ...writeVarint(issuerBytes.length), ...issuerBytes);

    // field 4: algorithm (1=SHA1, 2=SHA256, 3=SHA512)
    const algoVal = acc.algorithm === 'SHA-256' ? 2 : acc.algorithm === 'SHA-512' ? 3 : 1;
    entryBytes.push((4 << 3) | 0, ...writeVarint(algoVal));

    // field 5: digits (1=6 digits, 2=8 digits)
    const digitsVal = acc.digits === 8 ? 2 : 1;
    entryBytes.push((5 << 3) | 0, ...writeVarint(digitsVal));

    // field 6: type (2=TOTP)
    entryBytes.push((6 << 3) | 0, ...writeVarint(2));

    // Wrap inside MigrationPayload field 1 (repeated OtpParameters)
    payloadBytes.push((1 << 3) | 2, ...writeVarint(entryBytes.length), ...entryBytes);
  }

  // version = 1 (field 2), batch_size = 1 (field 3), batch_index = 0 (field 4)
  payloadBytes.push((2 << 3) | 0, 1);
  payloadBytes.push((3 << 3) | 0, 1);

  const b64 = uint8ArrayToBase64(new Uint8Array(payloadBytes));
  return `otpauth-migration://offline?data=${encodeURIComponent(b64)}`;
}

/**
 * Parses bulk import text containing `otpauth-migration://...` URIs, multiple `otpauth://totp/...` lines,
 * or raw Base32 keys (compatible with Aegis, 2FAS, Bitwarden, 1Password, Raivo, Ente Auth, Google Auth).
 */
export function parseBulkOtpInput(raw: string): ParsedOtpInput[] {
  const results: ParsedOtpInput[] = [];
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  for (const line of lines) {
    if (line.toLowerCase().startsWith('otpauth-migration://')) {
      results.push(...decodeGoogleAuthMigrationUri(line));
    } else if (line.toLowerCase().startsWith('otpauth://')) {
      const parsed = parseOtpAuthInput(line);
      if (parsed) results.push(parsed);
    }
  }
  return results;
}

export function exportBulkOtpUris(accounts: TotpAccount[]): string {
  return accounts.map((acc) => getAccountOtpUri(acc)).join('\n');
}

export function createTotpAccount(
  issuer: string,
  accountName: string,
  providedSecretOrUri?: string,
  options?: { algorithm?: TotpAlgorithm; digits?: TotpDigits; period?: TotpPeriod }
): TotpAccount {
  const isOtpAuthUri = Boolean(
    providedSecretOrUri && providedSecretOrUri.trim().toLowerCase().startsWith('otpauth://')
  );
  const parsed = providedSecretOrUri
    ? parseOtpAuthInput(providedSecretOrUri, issuer, accountName)
    : null;

  return {
    id: secureRandomId('totp'),
    issuer: parsed?.issuer || issuer.trim().slice(0, 60) || 'Service',
    accountName: parsed?.accountName || accountName.trim().slice(0, 100) || 'mon-compte',
    secret: parsed?.secret || generateBase32Secret(20),
    algorithm: (isOtpAuthUri ? parsed?.algorithm : options?.algorithm) || parsed?.algorithm || 'SHA-1',
    digits: (isOtpAuthUri ? parsed?.digits : options?.digits) || parsed?.digits || 6,
    period: (isOtpAuthUri ? parsed?.period : options?.period) || parsed?.period || 30,
    createdAt: new Date().toLocaleDateString('fr-FR'),
  };
}

export function getAccountOtpUri(acc: TotpAccount): string {
  return buildOtpAuthUri(acc.accountName, acc.secret, acc.issuer, {
    algorithm: acc.algorithm || 'SHA-1',
    digits: acc.digits || 6,
    period: acc.period || 30,
  });
}

/**
 * Runs official IETF RFC 6238 Appendix B test vectors (SHA-1 & SHA-256 at t=59s)
 * plus a live TOTP generation + constant-time verification round-trip.
 */
export async function runRfc6238CompatibilityProof(
  liveSecret?: string
): Promise<Rfc6238ProofResult> {
  // RFC 6238 Appendix B: SHA-1 20-byte key "12345678901234567890" at t=59s -> 94287082 (6 digits: 287082)
  const rfcSecretSha1 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const computedCode = await generateTotp(rfcSecretSha1, 59_000, 30, 'SHA-1', 6);
  const expectedCode = '287082';
  const vectorPassed = computedCode === expectedCode;

  // RFC 6238 Appendix B: SHA-256 32-byte key "12345678901234567890123456789012" at t=59s -> 46119246
  const rfcSecretSha256 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA';
  const computedSha256 = await generateTotp(rfcSecretSha256, 59_000, 30, 'SHA-256', 8);
  const sha256VectorPassed = computedSha256 === '46119246';

  const secret =
    liveSecret && normalizeBase32Secret(liveSecret).length >= 16
      ? normalizeBase32Secret(liveSecret)
      : generateBase32Secret(20);
  const now = Date.now();
  const liveSampleCode = await generateTotp(secret, now, 30, 'SHA-1', 6);
  const liveRoundTripPassed = await verifyTotp(secret, liveSampleCode, now, 1, 30, 'SHA-1', 6);

  return {
    vectorPassed,
    sha256VectorPassed,
    expectedCode,
    computedCode,
    liveRoundTripPassed,
    liveSampleCode,
  };
}
