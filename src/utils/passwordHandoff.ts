/**
 * Google Password Manager CSV Handoff, Browser Credential Management API integration,
 * and Cryptographic + Live HIBP Proof of Password Regeneration.
 */

import type { RotatedPasswordEntry } from './forensics';
import { analyzePassword, checkPasswordPwned } from './security';

export interface PasswordProofReport {
  passwordLength: number;
  entropyBits: number;
  score: number;
  allClassesPresent: boolean;
  hibpCheckedLive: boolean;
  hibpBreachCount: number;
  verifiedSafe: boolean;
  verifiedAt: string;
}

const KNOWN_SERVICE_URLS: Record<string, { loginUrl: string; changeUrl: string }> = {
  google: {
    loginUrl: 'https://accounts.google.com',
    changeUrl: 'https://myaccount.google.com/signinoptions/password',
  },
  gmail: {
    loginUrl: 'https://accounts.google.com',
    changeUrl: 'https://myaccount.google.com/signinoptions/password',
  },
  github: {
    loginUrl: 'https://github.com/login',
    changeUrl: 'https://github.com/settings/security',
  },
  proton: {
    loginUrl: 'https://account.proton.me/login',
    changeUrl: 'https://account.proton.me/u/0/mail/account-password',
  },
  instagram: {
    loginUrl: 'https://www.instagram.com/accounts/login/',
    changeUrl: 'https://accountscenter.instagram.com/password_and_security/',
  },
  amazon: {
    loginUrl: 'https://www.amazon.fr/ap/signin',
    changeUrl: 'https://www.amazon.fr/gp/css/homepage.html',
  },
  linkedin: {
    loginUrl: 'https://www.linkedin.com/login',
    changeUrl: 'https://www.linkedin.com/mypreferences/d/categories/account',
  },
  apple: {
    loginUrl: 'https://account.apple.com',
    changeUrl: 'https://account.apple.com/account/manage',
  },
  discord: {
    loginUrl: 'https://discord.com/login',
    changeUrl: 'https://discord.com/channels/@me',
  },
  microsoft: {
    loginUrl: 'https://login.live.com',
    changeUrl: 'https://account.microsoft.com/security',
  },
};

export function getServiceUrls(serviceName: string): { loginUrl: string; changeUrl: string } {
  const key = serviceName.trim().toLowerCase();
  for (const [known, urls] of Object.entries(KNOWN_SERVICE_URLS)) {
    if (key.includes(known)) return urls;
  }
  const slug = key.replace(/[^a-z0-9]/g, '') || 'service';
  return {
    loginUrl: `https://${slug}.com`,
    changeUrl: 'https://passwords.google.com/options',
  };
}

function escapeCsvCell(value: string, neutralizeFormula = true): string {
  let clean = value.replace(/\r?\n/g, ' ');
  if (neutralizeFormula && (/^[=+\-@\t\r]/.test(clean) || /^ +[=+\-@]/.test(clean))) {
    clean = `'${clean}`;
  }
  return `"${clean.replace(/"/g, '""')}"`;
}

/**
 * Generates an official Google Password Manager / Chrome-compatible CSV file:
 * columns: name,url,username,password,note
 * Ready for direct 1-step import at passwords.google.com/options.
 */
export function buildGooglePasswordsCsv(entries: readonly RotatedPasswordEntry[]): string {
  const header = 'name,url,username,password,note';
  const rows = entries.map((entry) => {
    const { loginUrl } = getServiceUrls(entry.serviceName);
    return [
      escapeCsvCell(entry.serviceName, true),
      escapeCsvCell(loginUrl, true),
      escapeCsvCell(entry.accountEmail || '', true),
      // Passwords must NOT be mutated with a leading quote so Google imports the exact key
      escapeCsvCell(entry.newPassword, false),
      escapeCsvCell(`Regenere par Vigilys (${entry.entropyBits} bits)`, true),
    ].join(',');
  });
  return [header, ...rows].join('\n');
}

/**
 * Cryptographically verifies a freshly generated password:
 * checks entropy, character classes, and performs a live SHA-1 k-Anonymity HIBP check.
 */
export async function verifyRegeneratedPasswordProof(
  password: string
): Promise<PasswordProofReport> {
  const analysis = analyzePassword(password);
  const allClassesPresent =
    analysis.checks.length &&
    analysis.checks.uppercase &&
    analysis.checks.lowercase &&
    analysis.checks.digits &&
    analysis.checks.symbols;

  const pwned = await checkPasswordPwned(password);
  const verifiedSafe =
    password.length >= 16 &&
    analysis.entropyBits >= 80 &&
    allClassesPresent &&
    !pwned.breached;

  return {
    passwordLength: password.length,
    entropyBits: Math.round(analysis.entropyBits),
    score: analysis.score,
    allClassesPresent,
    hibpCheckedLive: pwned.mode === 'k-anonymity-api',
    hibpBreachCount: pwned.count,
    verifiedSafe,
    verifiedAt: new Date().toLocaleTimeString('fr-FR', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }),
  };
}

/**
 * Invokes the W3C Credential Management API (Chrome / Google Password Manager native save dialog)
 * so Chrome/Google Passwords offers to save the regenerated credential without manual typing.
 */
export async function saveToBrowserPasswordManager(
  username: string,
  password: string,
  name: string
): Promise<{ supported: boolean; saved: boolean }> {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return { supported: false, saved: false };
  }
  const win = window as unknown as {
    PasswordCredential?: new (data: {
      id: string;
      password: string;
      name?: string;
    }) => Credential;
  };
  if (!win.PasswordCredential || !navigator.credentials || !navigator.credentials.store) {
    return { supported: false, saved: false };
  }
  try {
    const cred = new win.PasswordCredential({
      id: username || name,
      password,
      name,
    });
    await navigator.credentials.store(cred);
    return { supported: true, saved: true };
  } catch {
    return { supported: true, saved: false };
  }
}
