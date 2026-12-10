/**
 * Zero-Knowledge Local Password Manager CSV Auditor.
 *
 * Supports exports from:
 * - Google Password Manager / Chrome (name,url,username,password)
 * - Apple iCloud Passwords (Title,URL,Username,Password)
 * - Bitwarden (name,login_uri,login_username,login_password)
 * - 1Password (Title,Website,Username,Password)
 * - Firefox Lockwise (url,username,password)
 * - Proton Pass / Dashlane / KeePass
 *
 * SECURITY GUARANTEE:
 * Raw passwords are inspected strictly in transient memory (RAM) for entropy,
 * SHA-256 duplicate grouping, and optional HIBP k-anonymity (5-char SHA-1 prefix).
 * Returned objects NEVER contain raw passwords or password hashes.
 */

import type { ConnectedService, PasswordStrengthTier } from '../types/security';
import { sanitizePlainText, sha256Hex } from './hardening';
import { analyzePassword, checkPasswordPwned } from './security';

export const MAX_CSV_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
export const MAX_IMPORT_ACCOUNTS = 50; // Bounded to Firestore query/quota cap

export type PasswordManagerSource =
  | 'Google Passwords'
  | 'Apple iCloud'
  | 'Bitwarden'
  | '1Password'
  | 'Firefox'
  | 'Gestionnaire CSV';

export interface ZeroKnowledgeImportSummary {
  source: PasswordManagerSource;
  totalParsed: number;
  importedCount: number;
  weakCount: number;
  reusedCount: number;
  breachedCount: number;
  hibpCheckedCount: number;
  services: Array<Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>>;
  breachLabels: Array<{ name: string; accountEmail: string; count: number }>;
}

/**
 * RFC-4180 compliant CSV parser (handles quoted fields, escaped quotes, CRLF/LF).
 */
export function parseCsvRows(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  const clean = csvText.replace(/^\uFEFF/, ''); // Strip UTF-8 BOM

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const next = clean[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

function detectSource(headers: string[]): PasswordManagerSource {
  const set = new Set(headers);
  if (set.has('login_password') || set.has('login_uri')) return 'Bitwarden';
  if (set.has('otpauth') && set.has('title') && set.has('url')) return 'Apple iCloud';
  if (set.has('httprealm') || set.has('formactionorigin')) return 'Firefox';
  if (set.has('website') && set.has('title')) return '1Password';
  if (set.has('name') && set.has('url') && set.has('username') && set.has('password')) {
    return 'Google Passwords';
  }
  return 'Gestionnaire CSV';
}

function extractDomainName(rawUrl: string): string {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed) return '';
    const parsed = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    const host = parsed.hostname.replace(/^www\./i, '');
    const main = host.split('.')[0] || host;
    return main.charAt(0).toUpperCase() + main.slice(1);
  } catch {
    return '';
  }
}

function findColumn(headers: string[], candidates: string[]): number {
  for (const c of candidates) {
    const idx = headers.indexOf(c);
    if (idx !== -1) return idx;
  }
  return -1;
}

export interface AuditCsvOptions {
  /** Whether to query HIBP k-anonymity API for unique passwords (max 12 lookups to stay fast) */
  checkHibp?: boolean;
  /** Maximum accounts returned */
  maxAccounts?: number;
}

/**
 * Inspects a password manager CSV export strictly in-memory and returns
 * sanitized security metadata with ZERO raw passwords retained.
 */
export async function auditPasswordManagerCsv(
  csvText: string,
  options: AuditCsvOptions = {}
): Promise<ZeroKnowledgeImportSummary> {
  if (new TextEncoder().encode(csvText).length > MAX_CSV_BYTES) {
    throw new Error('Fichier trop volumineux (2 Mo max).');
  }

  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    throw new Error('Fichier CSV vide ou invalide.');
  }

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const source = detectSource(headers);

  const nameIdx = findColumn(headers, ['name', 'title', 'service', 'site', 'account']);
  const urlIdx = findColumn(headers, ['url', 'login_uri', 'website', 'origin', 'hostname']);
  const userIdx = findColumn(headers, ['username', 'login_username', 'email', 'login', 'user']);
  const passIdx = findColumn(headers, ['password', 'login_password', 'pass', 'mot_de_passe']);

  if (passIdx === -1) {
    throw new Error('Colonne mot de passe introuvable dans ce CSV.');
  }

  const maxAccounts = Math.min(MAX_IMPORT_ACCOUNTS, options.maxAccounts ?? MAX_IMPORT_ACCOUNTS);
  const dataRows = rows.slice(1);

  // Transient in-memory structures (discarded when function returns)
  interface TransientRow {
    name: string;
    accountEmail: string;
    tier: PasswordStrengthTier;
    score: number;
    digest: string;
    rawPassword: string;
  }

  const parsed: TransientRow[] = [];
  const digestCounts = new Map<string, number>();

  for (const r of dataRows) {
    const rawPassword = r[passIdx] ?? '';
    if (!rawPassword) continue;

    const rawName = nameIdx !== -1 ? r[nameIdx] ?? '' : '';
    const rawUrl = urlIdx !== -1 ? r[urlIdx] ?? '' : '';
    const rawUser = userIdx !== -1 ? r[userIdx] ?? '' : '';

    const derivedName = sanitizePlainText(rawName || extractDomainName(rawUrl) || 'Compte', 80);
    const derivedUser = sanitizePlainText(rawUser || 'Identifiant', 160);
    const analysis = analyzePassword(rawPassword);
    const digest = await sha256Hex(rawPassword);

    digestCounts.set(digest, (digestCounts.get(digest) ?? 0) + 1);

    parsed.push({
      name: derivedName,
      accountEmail: derivedUser,
      tier: analysis.tier,
      score: analysis.score,
      digest,
      rawPassword,
    });

    if (parsed.length >= maxAccounts) break;
  }

  if (parsed.length === 0) {
    throw new Error('Aucun compte exploitable trouvé dans ce CSV.');
  }

  // Optional k-anonymity HIBP check on unique passwords (bounded to 12 unique lookups for speed)
  const hibpHits = new Map<string, number>();
  let hibpCheckedCount = 0;

  if (options.checkHibp !== false) {
    const seenDigests = new Set<string>();
    const toCheck: Array<{ digest: string; rawPassword: string }> = [];
    for (const item of parsed) {
      if (!seenDigests.has(item.digest) && toCheck.length < 12) {
        seenDigests.add(item.digest);
        toCheck.push({ digest: item.digest, rawPassword: item.rawPassword });
      }
    }

    const results = await Promise.all(
      toCheck.map(async (entry) => {
        try {
          const res = await checkPasswordPwned(entry.rawPassword);
          return { digest: entry.digest, count: res.breached ? res.count : 0 };
        } catch {
          return { digest: entry.digest, count: 0 };
        }
      })
    );

    hibpCheckedCount = results.length;
    for (const r of results) {
      if (r.count > 0) {
        hibpHits.set(r.digest, r.count);
      }
    }
  }

  // Build strictly sanitized output — ZERO raw passwords or digests survive past this loop
  let weakCount = 0;
  let reusedCount = 0;
  let breachedCount = 0;
  const breachLabels: Array<{ name: string; accountEmail: string; count: number }> = [];

  const services: Array<Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>> = parsed.map(
    (item) => {
      const reused = (digestCounts.get(item.digest) ?? 0) > 1;
      const leakCount = hibpHits.get(item.digest) ?? 0;

      if (item.tier !== 'strong') weakCount++;
      if (reused) reusedCount++;
      if (leakCount > 0) {
        breachedCount++;
        breachLabels.push({
          name: item.name,
          accountEmail: item.accountEmail,
          count: leakCount,
        });
      }

      let privacyScore = item.tier === 'strong' ? 78 : item.tier === 'fair' ? 52 : 24;
      if (reused) privacyScore = Math.max(10, privacyScore - 18);
      if (leakCount > 0) privacyScore = Math.max(5, privacyScore - 30);

      // Zero transient reference immediately
      item.rawPassword = '';

      return {
        name: item.name,
        category: source,
        accountEmail: item.accountEmail,
        passwordStrength: leakCount > 0 ? 'weak' : item.tier,
        passwordReused: reused,
        twoFactorEnabled: false,
        privacyScore,
        breachCount: leakCount > 0 ? 1 : 0,
        trackersBlocked: 0,
      };
    }
  );

  return {
    source,
    totalParsed: dataRows.length,
    importedCount: services.length,
    weakCount,
    reusedCount,
    breachedCount,
    hibpCheckedCount,
    services,
    breachLabels,
  };
}
