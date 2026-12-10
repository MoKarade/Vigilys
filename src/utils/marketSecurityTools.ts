/**
 * Market-Best Security Tools (Inspired by 1Password, Proton Pass, Qualys SSL Labs,
 * SecurityHeaders.com, and Bitwarden):
 * - 1Password-style 128-bit Local Secret Key (VG-XXXXXX-...)
 * - Proton Pass-style Anti-Tracking Scoped Email Alias Generator
 * - RTX 4090 / Cluster GPU Crack-Time Estimator
 * - Client-Side Binary File AES-256-GCM Encryptor / Decryptor (.vigilys.enc)
 * - Website Security Headers & TLS Grade Auditor (A+ to F) + SSRF Public IP Validator
 */

import { decryptVaultPayload } from './security';
import { PBKDF2_ITERATIONS_V2 } from './hardening';
import { base64ToBytes, bytesToBase64, bytesToHex } from './encoding';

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
  const token = bytesToHex(rand);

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
  magic: 'VIGILYS_FILE_V1' | 'VIGILYS_FILE_V2';
  cipher: 'AES-256-GCM';
  fileName: string;
  mimeType: string;
  originalSizeBytes: number;
  encryptedAtIso: string;
  iv: string;
  salt: string;
  ciphertext: string;
}

function buildFileAadV2(fileName: string, mimeType: string): ArrayBuffer {
  const encoded = new TextEncoder().encode(
    JSON.stringify(['VIGILYS_FILE_V2', fileName, mimeType])
  );
  return new Uint8Array(encoded).buffer;
}

async function deriveFileAesKeyV2(passphrase: string, saltBytes: Uint8Array): Promise<CryptoKey> {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.subtle) {
    throw new Error('Web Crypto API indisponible.');
  }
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
      iterations: PBKDF2_ITERATIONS_V2,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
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
  const cryptoApi = globalThis.crypto;
  const safeFileName = (fileName || 'fichier').slice(0, 140);
  const safeMimeType = mimeType || 'application/octet-stream';

  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  cryptoApi.getRandomValues(salt);
  cryptoApi.getRandomValues(iv);

  const key = await deriveFileAesKeyV2(passphrase, salt);
  const rawBytes = new Uint8Array(buffer);
  const aadBuffer = buildFileAadV2(safeFileName, safeMimeType);

  const cipherBuffer = await cryptoApi.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(iv).buffer,
      additionalData: aadBuffer,
    },
    key,
    new Uint8Array(rawBytes).buffer
  );

  return {
    magic: 'VIGILYS_FILE_V2',
    cipher: 'AES-256-GCM',
    fileName: safeFileName,
    mimeType: safeMimeType,
    originalSizeBytes: rawBytes.byteLength,
    encryptedAtIso: new Date().toISOString(),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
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
    (parsed.magic !== 'VIGILYS_FILE_V1' && parsed.magic !== 'VIGILYS_FILE_V2') ||
    !parsed.iv ||
    !parsed.salt ||
    !parsed.ciphertext
  ) {
    throw new Error('Ce fichier n’est pas une archive chiffrée Vigilys valide.');
  }

  if (parsed.magic === 'VIGILYS_FILE_V2') {
    if (typeof parsed.fileName !== 'string' || typeof parsed.mimeType !== 'string') {
      throw new Error('Métadonnées manquantes ou corrompues dans l’archive chiffrée Vigilys.');
    }
    const cryptoApi = globalThis.crypto;
    const salt = base64ToBytes(parsed.salt);
    const iv = base64ToBytes(parsed.iv);
    const ciphertext = base64ToBytes(parsed.ciphertext);
    const key = await deriveFileAesKeyV2(passphrase, salt);
    const aadBuffer = buildFileAadV2(parsed.fileName, parsed.mimeType);

    const plainBuffer = await cryptoApi.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: new Uint8Array(iv).buffer,
        additionalData: aadBuffer,
      },
      key,
      new Uint8Array(ciphertext).buffer
    );

    return {
      bytes: new Uint8Array(plainBuffer),
      fileName: parsed.fileName,
      mimeType: parsed.mimeType,
    };
  }

  // Backward-compatible V1 decryption (no AAD binding on fileName/mimeType)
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

function parseCanonicalIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function isDisallowedIpv4Int(v4: number): boolean {
  const firstOctet = (v4 >>> 24) & 0xff;
  const secondOctet = (v4 >>> 16) & 0xff;

  if (firstOctet === 0) return true; // 0.0.0.0/8 ("This" network)
  if (firstOctet === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (firstOctet === 100 && secondOctet >= 64 && secondOctet <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (firstOctet === 127) return true; // 127.0.0.0/8 (Loopback)
  if (firstOctet === 169 && secondOctet === 254) return true; // 169.254.0.0/16 (Link-local / Cloud metadata)
  if (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (firstOctet === 192 && secondOctet === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (firstOctet === 198 && (secondOctet === 18 || secondOctet === 19)) return true; // 198.18.0.0/15 (Benchmarking)
  if (firstOctet >= 224) return true; // 224.0.0.0/4+ (Multicast, Reserved, Broadcast)
  return false;
}

function parseCanonicalIpv6(ip: string): bigint | null {
  if (!ip.includes(':') || ip.includes('%')) return null;

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segmentStr: string, allowTrailingIpv4: boolean): number[] | null => {
    if (!segmentStr) return [];
    const tokens = segmentStr.split(':');
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (allowTrailingIpv4 && i === tokens.length - 1 && token.includes('.')) {
        const v4 = parseCanonicalIpv4(token);
        if (v4 === null) return null;
        hextets.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(token)) return null;
        hextets.push(parseInt(token, 16));
      }
    }
    return hextets;
  };

  let fullHextets: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0], false);
    const right = parseSegmentList(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    fullHextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = parseSegmentList(ip, true);
    if (!parsed || parsed.length !== 8) return null;
    fullHextets = parsed;
  }

  let value = 0n;
  for (const h of fullHextets) {
    value = (value << 16n) | BigInt(h);
  }
  return value;
}

export function isDisallowedPublicIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  if (ip.includes(':')) {
    const v6 = parseCanonicalIpv6(ip);
    if (v6 === null) return true; // Fail closed on malformed IPv6 or zone IDs

    const top96 = v6 >> 32n;
    // ::/96 (Unspecified ::, Loopback ::1, IPv4-compatible ::x.x.x.x)
    if (top96 === 0n) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6 in dotted, hex, or expanded form)
    if (top96 === 0xffffn) return true;
    // 64:ff9b::/96 (NAT64 well-known prefix) & 64:ff9b:1::/48 (NAT64 local-use)
    if (top96 === 0x0064ff9b0000000000000000n) return true;
    if ((v6 >> 80n) === 0x0064ff9b0001n) return true;
    // 2001:0::/32 (Teredo tunneling)
    if ((v6 >> 96n) === 0x20010000n) return true;
    // 2002::/16 (6to4 tunneling)
    if ((v6 >> 112n) === 0x2002n) return true;
    // fc00::/7 (Unique Local Addresses)
    if ((v6 >> 121n) === 0x7en) return true;
    // fe80::/10 (Link-local)
    if ((v6 >> 118n) === 0x3fan) return true;
    // fec0::/10 (Deprecated site-local)
    if ((v6 >> 118n) === 0x3fbn) return true;
    // ff00::/8 (Multicast)
    if ((v6 >> 120n) === 0xffn) return true;

    return false;
  }

  const v4 = parseCanonicalIpv4(ip);
  if (v4 === null) return true;
  return isDisallowedIpv4Int(v4);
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
