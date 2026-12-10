/**
 * Shared directory of official platform security, 2FA, password, and OAuth/session revocation URLs.
 */

export interface PlatformDirectoryEntry {
  id: string;
  label: string;
  aliases: readonly string[];
  securityUrl: string;
  revocationUrl: string;
  passwordChangeUrl: string;
  twoFactorUrl: string;
}

export const PLATFORM_DIRECTORY: Record<string, PlatformDirectoryEntry> = {
  google: {
    id: 'google',
    label: 'Google',
    aliases: ['google', 'gmail', 'youtube', 'google workspace', 'google drive'],
    securityUrl: 'https://myaccount.google.com/security',
    revocationUrl: 'https://myaccount.google.com/permissions',
    passwordChangeUrl: 'https://myaccount.google.com/signinoptions/password',
    twoFactorUrl: 'https://myaccount.google.com/two-step-verification/authenticator',
  },
  apple: {
    id: 'apple',
    label: 'Apple / iCloud',
    aliases: ['apple', 'icloud', 'apple icloud', 'apple id'],
    securityUrl: 'https://account.apple.com/account/manage',
    revocationUrl: 'https://account.apple.com/account/manage',
    passwordChangeUrl: 'https://account.apple.com/account/manage',
    twoFactorUrl: 'https://account.apple.com/account/manage',
  },
  github: {
    id: 'github',
    label: 'GitHub',
    aliases: ['github'],
    securityUrl: 'https://github.com/settings/security',
    revocationUrl: 'https://github.com/settings/applications',
    passwordChangeUrl: 'https://github.com/settings/security',
    twoFactorUrl: 'https://github.com/settings/security',
  },
  instagram: {
    id: 'instagram',
    label: 'Instagram',
    aliases: ['instagram'],
    securityUrl: 'https://accountscenter.instagram.com/password_and_security/',
    revocationUrl: 'https://accountscenter.instagram.com/info_and_permissions/',
    passwordChangeUrl: 'https://accountscenter.instagram.com/password_and_security/password/change/',
    twoFactorUrl: 'https://accountscenter.instagram.com/password_and_security/two_factor/',
  },
  facebook: {
    id: 'facebook',
    label: 'Facebook / Meta',
    aliases: ['facebook', 'meta'],
    securityUrl: 'https://accountscenter.facebook.com/password_and_security/',
    revocationUrl: 'https://www.facebook.com/settings/?tab=applications',
    passwordChangeUrl: 'https://accountscenter.facebook.com/password_and_security/password/change/',
    twoFactorUrl: 'https://accountscenter.facebook.com/password_and_security/two_factor/',
  },
  linkedin: {
    id: 'linkedin',
    label: 'LinkedIn',
    aliases: ['linkedin'],
    securityUrl: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security',
    revocationUrl: 'https://www.linkedin.com/mypreferences/d/data-privacy-permitted-services',
    passwordChangeUrl: 'https://www.linkedin.com/mypreferences/d/categories/account',
    twoFactorUrl: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security',
  },
  x: {
    id: 'x',
    label: 'X (Twitter)',
    aliases: ['x', 'twitter', 'x.com'],
    securityUrl: 'https://x.com/settings/security',
    revocationUrl: 'https://x.com/settings/connected_apps',
    passwordChangeUrl: 'https://x.com/settings/password',
    twoFactorUrl: 'https://x.com/settings/account/login_verification',
  },
  microsoft: {
    id: 'microsoft',
    label: 'Microsoft',
    aliases: ['microsoft', 'outlook', 'hotmail', 'live', 'office 365'],
    securityUrl: 'https://account.microsoft.com/security',
    revocationUrl: 'https://account.microsoft.com/privacy/app-access',
    passwordChangeUrl: 'https://account.microsoft.com/security',
    twoFactorUrl: 'https://account.microsoft.com/security',
  },
  amazon: {
    id: 'amazon',
    label: 'Amazon',
    aliases: ['amazon', 'amazon.fr', 'amazon.com'],
    securityUrl: 'https://www.amazon.fr/a/settings/approval',
    revocationUrl: 'https://www.amazon.fr/ap/adam',
    passwordChangeUrl: 'https://www.amazon.fr/ap/cnep',
    twoFactorUrl: 'https://www.amazon.fr/a/settings/approval',
  },
  paypal: {
    id: 'paypal',
    label: 'PayPal',
    aliases: ['paypal'],
    securityUrl: 'https://www.paypal.com/myaccount/security/',
    revocationUrl: 'https://www.paypal.com/myaccount/privacy/permissions',
    passwordChangeUrl: 'https://www.paypal.com/myaccount/security/',
    twoFactorUrl: 'https://www.paypal.com/myaccount/security/',
  },
  netflix: {
    id: 'netflix',
    label: 'Netflix',
    aliases: ['netflix'],
    securityUrl: 'https://www.netflix.com/account/security',
    revocationUrl: 'https://www.netflix.com/ManageDevices',
    passwordChangeUrl: 'https://www.netflix.com/password',
    twoFactorUrl: 'https://www.netflix.com/account/security',
  },
  dropbox: {
    id: 'dropbox',
    label: 'Dropbox',
    aliases: ['dropbox'],
    securityUrl: 'https://www.dropbox.com/account/security',
    revocationUrl: 'https://www.dropbox.com/account/connected_apps',
    passwordChangeUrl: 'https://www.dropbox.com/account/security',
    twoFactorUrl: 'https://www.dropbox.com/account/security',
  },
  proton: {
    id: 'proton',
    label: 'Proton',
    aliases: ['proton', 'protonmail', 'proton pass'],
    securityUrl: 'https://account.proton.me/u/0/mail/account-password',
    revocationUrl: 'https://account.proton.me/u/0/mail/security',
    passwordChangeUrl: 'https://account.proton.me/u/0/mail/account-password',
    twoFactorUrl: 'https://account.proton.me/u/0/mail/account-password',
  },
  discord: {
    id: 'discord',
    label: 'Discord',
    aliases: ['discord'],
    securityUrl: 'https://discord.com/channels/@me',
    revocationUrl: 'https://discord.com/channels/@me',
    passwordChangeUrl: 'https://discord.com/channels/@me',
    twoFactorUrl: 'https://discord.com/channels/@me',
  },
  whatsapp: {
    id: 'whatsapp',
    label: 'WhatsApp',
    aliases: ['whatsapp'],
    securityUrl: 'https://faq.whatsapp.com/1278661612895630/',
    revocationUrl: 'https://faq.whatsapp.com/1278661612895630/',
    passwordChangeUrl: 'https://faq.whatsapp.com/1278661612895630/',
    twoFactorUrl: 'https://faq.whatsapp.com/1278661612895630/',
  },
};

export const OFFICIAL_SECURITY_URLS: Record<string, string> = Object.fromEntries(
  Object.values(PLATFORM_DIRECTORY).map((entry) => [entry.id, entry.securityUrl])
);

export const OFFICIAL_REVOCATION_URLS: Record<string, string> = Object.fromEntries(
  Object.values(PLATFORM_DIRECTORY).map((entry) => [entry.id, entry.revocationUrl])
);

export function findPlatformEntry(serviceName: string): PlatformDirectoryEntry | null {
  const normalized = serviceName.trim().toLowerCase();
  if (!normalized) return null;

  if (PLATFORM_DIRECTORY[normalized]) {
    return PLATFORM_DIRECTORY[normalized];
  }

  // Prefer exact alias match first (avoids 'x' matching 'netflix' or 'dropbox')
  for (const entry of Object.values(PLATFORM_DIRECTORY)) {
    if (entry.aliases.includes(normalized)) {
      return entry;
    }
  }

  // Word-boundary match for longer aliases or multi-word service names
  for (const entry of Object.values(PLATFORM_DIRECTORY)) {
    for (const alias of entry.aliases) {
      if (alias.length <= 2) {
        const boundary = new RegExp(`(?:^|[^a-z0-9])${alias}(?:$|[^a-z0-9])`, 'i');
        if (boundary.test(normalized)) return entry;
      } else if (normalized.includes(alias)) {
        return entry;
      }
    }
  }

  return null;
}

export function getOfficialPlatformSecurityUrl(serviceName: string): string | null {
  return findPlatformEntry(serviceName)?.securityUrl ?? null;
}

export function getOfficialPlatformRevocationUrl(serviceName: string): string | null {
  return findPlatformEntry(serviceName)?.revocationUrl ?? null;
}
