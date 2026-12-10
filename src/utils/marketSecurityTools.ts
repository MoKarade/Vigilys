/**
 * Market-Best Security Tools (Inspired by 1Password, Proton Pass, Qualys SSL Labs,
 * SecurityHeaders.com, and Bitwarden):
 * - 1Password-style 128-bit Local Secret Key (VG-XXXXXX-...)
 * - Proton Pass-style Anti-Tracking Scoped Email Alias Generator
 * - RTX 4090 / Cluster GPU Crack-Time Estimator
 * - Client-Side Binary File AES-256-GCM Encryptor / Decryptor (.vigilys.enc)
 * - Website Security Headers & TLS Grade Auditor (A+ to F) + SSRF Public IP Validator
 */

import { encryptVaultPayload, decryptVaultPayload } from './security';

// ============================================================================
// 1. 1Password-style 128-bit Local Secret Key
// ============================================================================

const SECRET_KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 chars (5 bits/char)

export function generateLocalSecretKey(): string {
  const bytes = new Uint8Array(26); // 26 * 5 = 130 bits entropy
  globalThis.crypto.getRandomValues(bytes);
  let chars = '';
  for (let i = 0; i < bytes.length; i++) {
    chars += SECRET_KEY_ALPHABET[bytes[i] % SECRET_KEY_ALPHABET.length];
  }
  return `VG-${chars.slice(0, 6)}-${chars.slice(6, 12)}-${chars.slice(12, 18)}-${chars.slice(18, 26)}`;
}

export function validateLocalSecretKey(key: string): boolean {
  return /^VG-[A-HJ-NP-Z2-9]{6}-[A-HJ-NP-Z2-9]{6}-[A-HJ-NP-Z2-9]{6}-[A-HJ-NP-Z2-9]{8}$/.test(
    key.trim().toUpperCase()
  );
}

// ============================================================================
// 2. Proton Pass-style Anti-Tracking Scoped Email Alias Generator
// ============================================================================

export interface ScopedEmailAlias {
  alias: string;
  serviceSlug: string;
  token: string;
  baseEmail: string;
  trackingProtectionNote: string;
}

export function generateScopedEmailAlias(
  baseEmail: string,
  serviceName: string
): ScopedEmailAlias | null {
  const cleanEmail = baseEmail.trim().toLowerCase();
  const atIdx = cleanEmail.indexOf('@');
  if (atIdx < 1 || atIdx === cleanEmail.length - 1) return null;

  const localPart = cleanEmail.slice(0, atIdx).split('+')[0];
  const domainPart = cleanEmail.slice(atIdx + 1);
  if (!localPart || !domainPart.includes('.')) return null;

  const serviceSlug =
    serviceName
      .trim()
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]/g, '')
      .slice(0, 14) || 'service';

  const rand = new Uint8Array(2);
  globalThis.crypto.getRandomValues(rand);
  const token = Array.from(rand)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return {
    alias: `${localPart}+vg.${serviceSlug}.${token}@${domainPart}`,
    serviceSlug,
    token,
    baseEmail: `${localPart}@${domainPart}`,
    trackingProtectionNote:
      'Si vous recevez du spam sur cet alias, vous savez immédiatement quel service a revendu ou perdu votre email.',
  };
}

// ============================================================================
// 3. Realistic GPU Cluster Crack-Time Estimator (100 GH/s offline hash cluster)
// ============================================================================

export function estimateCrackTimeFr(entropyBits: number): {
  offlineFastHash: string;
  offlinePbkdf2: string;
  rating: 'faible' | 'moyen' | 'fort' | 'incassable';
} {
  const bits = Math.max(0, entropyBits);
  const combinations = Math.pow(2, Math.min(bits, 200));

  const formatDuration = (seconds: number): string => {
    if (!Number.isFinite(seconds) || seconds > 3.15e16) return 'Milliards d’années';
    if (seconds < 1) return 'Instantané';
    if (seconds < 60) return `${Math.round(seconds)} secondes`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} heures`;
    if (seconds < 31536000) return `${Math.round(seconds / 86400)} jours`;
    const years = seconds / 31536000;
    if (years < 1000) return `${Math.round(years)} ans`;
    if (years < 1e6) return `${Math.round(years / 1000)}k ans`;
    if (years < 1e9) return `${Math.round(years / 1e6)}M ans`;
    return 'Milliards d’années';
  };

  // Average crack time = 50% of search space
  const fastSeconds = (combinations * 0.5) / 1e11; // 100 GH/s fast SHA-1 GPU rig
  const slowSeconds = (combinations * 0.5) / 5e5; // 500k H/s PBKDF2-600k / Argon2 cluster

  const rating =
    bits >= 90 ? 'incassable' : bits >= 65 ? 'fort' : bits >= 45 ? 'moyen' : 'faible';

  return {
    offlineFastHash: formatDuration(fastSeconds),
    offlinePbkdf2: formatDuration(slowSeconds),
    rating,
  };
}

// ============================================================================
// 4. Client-Side Binary File AES-256-GCM Encryptor / Decryptor (.vigilys.enc)
// ============================================================================

export interface EncryptedFileEnvelope {
  magic: 'VIGILYS_FILE_V1';
  cipher: 'AES-256-GCM';
  fileName: string;
  mimeType: string;
  originalSizeBytes: number;
  encryptedAtIso: string;
  iv: string;
  salt: string;
  ciphertext: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function encryptBinaryFileBuffer(
  buffer: ArrayBuffer,
  fileName: string,
  mimeType: string,
  passphrase: string
): Promise<EncryptedFileEnvelope> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Mot de passe de 8 caractères minimum requis.');
  }
  const rawBytes = new Uint8Array(buffer);
  const b64Payload = bytesToBase64(rawBytes);
  const blob = await encryptVaultPayload(b64Payload, passphrase);
  return {
    magic: 'VIGILYS_FILE_V1',
    cipher: 'AES-256-GCM',
    fileName: fileName.slice(0, 140),
    mimeType: mimeType || 'application/octet-stream',
    originalSizeBytes: rawBytes.byteLength,
    encryptedAtIso: new Date().toISOString(),
    iv: blob.iv,
    salt: blob.salt,
    ciphertext: blob.ciphertext,
  };
}

export async function decryptBinaryFileBuffer(
  envelopeText: string,
  passphrase: string
): Promise<{
  bytes: Uint8Array;
  fileName: string;
  mimeType: string;
}> {
  const parsed = JSON.parse(envelopeText) as Partial<EncryptedFileEnvelope>;
  if (
    parsed.magic !== 'VIGILYS_FILE_V1' ||
    !parsed.iv ||
    !parsed.salt ||
    !parsed.ciphertext
  ) {
    throw new Error('Ce fichier n’est pas une archive chiffrée Vigilys valide.');
  }
  const b64Payload = await decryptVaultPayload(
    { iv: parsed.iv, salt: parsed.salt, ciphertext: parsed.ciphertext },
    passphrase
  );
  return {
    bytes: base64ToBytes(b64Payload),
    fileName: parsed.fileName || 'fichier-dechiffre',
    mimeType: parsed.mimeType || 'application/octet-stream',
  };
}

// ============================================================================
// 5. SSRF-Safe Public IP Validator + Website Security Headers Grader (A+ to F)
// ============================================================================

export function isDisallowedPublicIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // Handle IPv4-mapped IPv6 ::ffff:x.x.x.x
  if (ip.startsWith('::ffff:')) {
    return isDisallowedPublicIp(ip.slice(7));
  }

  // IPv6 private / loopback / link-local / multicast
  if (ip.includes(':')) {
    if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1') return true;
    if (/^(fc|fd|fe8|fe9|fea|feb|ff)/i.test(ip)) return true;
    return false;
  }

  // IPv4 strict check
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata 169.254.169.254
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
  if (a >= 224) return true; // Multicast & Reserved
  return false;
}

export type SecurityHeaderGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface SecurityHeaderCheckItem {
  header: string;
  label: string;
  present: boolean;
  strong: boolean;
  valuePreview: string;
  weight: number;
  advice: string;
}

export interface SiteSecurityAuditReport {
  url: string;
  hostname: string;
  httpStatus: number;
  grade: SecurityHeaderGrade;
  score: number;
  httpsEnforced: boolean;
  dnssecValid: boolean;
  hasCaa: boolean;
  checks: SecurityHeaderCheckItem[];
  checkedAtIso: string;
}

export function gradeWebsiteSecurityHeaders(input: {
  url: string;
  hostname: string;
  httpStatus: number;
  httpsEnforced: boolean;
  headers: Record<string, string>;
  dnssecValid: boolean;
  hasCaa: boolean;
}): SiteSecurityAuditReport {
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers)) {
    h[k.toLowerCase()] = String(v || '');
  }

  const hsts = h['strict-transport-security'] || '';
  const csp = h['content-security-policy'] || '';
  const xcto = h['x-content-type-options'] || '';
  const referrer = h['referrer-policy'] || '';
  const permissions = h['permissions-policy'] || '';
  const xfo = h['x-frame-options'] || '';
  const coop = h['cross-origin-opener-policy'] || '';

  const checks: SecurityHeaderCheckItem[] = [
    {
      header: 'Strict-Transport-Security',
      label: 'HSTS (HTTPS forcé)',
      present: Boolean(hsts),
      strong: /max-age=\d{7,}/i.test(hsts),
      valuePreview: hsts ? hsts.slice(0, 70) : 'Absent',
      weight: 22,
      advice: 'Empêche les attaques de rétrogradation HTTP (SSL Stripping).',
    },
    {
      header: 'Content-Security-Policy',
      label: 'CSP (Anti-XSS / Injection)',
      present: Boolean(csp),
      strong: Boolean(csp) && !/unsafe-eval/i.test(csp),
      valuePreview: csp ? csp.slice(0, 70) : 'Absent',
      weight: 24,
      advice: 'Bloque l’exécution de scripts injectés et le vol de session.',
    },
    {
      header: 'X-Content-Type-Options',
      label: 'Anti-MIME Sniffing',
      present: /nosniff/i.test(xcto),
      strong: /nosniff/i.test(xcto),
      valuePreview: xcto || 'Absent',
      weight: 10,
      advice: 'Empêche le navigateur d’interpréter un fichier inoffensif en script.',
    },
    {
      header: 'Referrer-Policy',
      label: 'Confidentialité Referrer',
      present: Boolean(referrer),
      strong: /no-referrer|strict-origin/i.test(referrer),
      valuePreview: referrer || 'Absent',
      weight: 10,
      advice: 'Évite de fuiter l’URL complète vers des sites tiers.',
    },
    {
      header: 'Permissions-Policy',
      label: 'Restriction capteurs (Caméra/GPS)',
      present: Boolean(permissions),
      strong: Boolean(permissions),
      valuePreview: permissions ? permissions.slice(0, 70) : 'Absent',
      weight: 10,
      advice: 'Verrouille l’accès à la caméra, micro et géolocalisation.',
    },
    {
      header: 'X-Frame-Options / Frame-Ancestors',
      label: 'Anti-Clickjacking',
      present: Boolean(xfo) || /frame-ancestors/i.test(csp),
      strong: Boolean(xfo) || /frame-ancestors/i.test(csp),
      valuePreview: xfo || (/frame-ancestors/i.test(csp) ? 'Via CSP frame-ancestors' : 'Absent'),
      weight: 10,
      advice: 'Protège contre le piégeage de clics dans une iframe invisible.',
    },
    {
      header: 'Cross-Origin-Opener-Policy',
      label: 'Isolation processus (COOP)',
      present: Boolean(coop),
      strong: /same-origin/i.test(coop),
      valuePreview: coop || 'Absent',
      weight: 6,
      advice: 'Isole la mémoire de l’onglet contre les attaques inter-origines.',
    },
    {
      header: 'DNSSEC & CAA',
      label: 'Intégrité DNS & Certificats TLS',
      present: input.dnssecValid || input.hasCaa,
      strong: input.dnssecValid && input.hasCaa,
      valuePreview: `${input.dnssecValid ? 'DNSSEC OK' : 'DNSSEC Off'} · ${input.hasCaa ? 'CAA OK' : 'CAA Absent'}`,
      weight: 8,
      advice: 'Empêche le détournement DNS et l’émission non autorisée de certificats TLS.',
    },
  ];

  let score = 0;
  for (const c of checks) {
    if (c.strong) score += c.weight;
    else if (c.present) score += Math.round(c.weight * 0.65);
  }
  if (!input.httpsEnforced) {
    score = Math.min(score, 30);
  }
  score = Math.max(0, Math.min(100, score));

  const grade: SecurityHeaderGrade =
    !input.httpsEnforced
      ? 'F'
      : score >= 92
        ? 'A+'
        : score >= 80
          ? 'A'
          : score >= 65
            ? 'B'
            : score >= 48
              ? 'C'
              : score >= 30
                ? 'D'
                : 'F';

  return {
    url: input.url,
    hostname: input.hostname,
    httpStatus: input.httpStatus,
    grade,
    score,
    httpsEnforced: input.httpsEnforced,
    dnssecValid: input.dnssecValid,
    hasCaa: input.hasCaa,
    checks,
    checkedAtIso: new Date().toISOString(),
  };
}
