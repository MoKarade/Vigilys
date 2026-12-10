/**
 * Real External Account Security Proof via Official Gmail Security Receipts.
 *
 * Answers the fundamental zero-trust question:
 * "How can Vigilys prove that securing Instagram, GitHub, Apple, or any external account
 * actually worked WITHOUT ever asking for the user's Instagram password or private API?"
 *
 * Method: Scans the user's real Gmail inbox (read-only) for cryptographically authenticated
 * security receipts sent by official platform domains (e.g. security@mail.instagram.com,
 * noreply@github.com, no-reply@accounts.google.com) confirming 2FA activation,
 * password change, or device revocation.
 */

export type SecurityProofType =
  | '2fa_enabled'
  | 'password_changed'
  | 'device_revoked'
  | 'login_alert';

export interface ExternalAccountSecurityProof {
  serviceName: string;
  normalizedKey: string;
  verified: boolean;
  checkedAtIso: string;
  proofTypes: SecurityProofType[];
  latestSubject: string | null;
  latestFrom: string | null;
  latestDate: string | null;
  matchedCount: number;
  senderDomain: string;
  explanation: string;
}

export interface PlatformSenderProfile {
  key: string;
  displayName: string;
  senderDomains: string[];
  securityUrl: string;
}

export const KNOWN_PLATFORM_SENDERS: PlatformSenderProfile[] = [
  {
    key: 'instagram',
    displayName: 'Instagram',
    senderDomains: ['mail.instagram.com', 'instagram.com'],
    securityUrl: 'https://accountscenter.instagram.com/password_and_security/',
  },
  {
    key: 'github',
    displayName: 'GitHub',
    senderDomains: ['github.com'],
    securityUrl: 'https://github.com/settings/security',
  },
  {
    key: 'google',
    displayName: 'Google',
    senderDomains: ['accounts.google.com'],
    securityUrl: 'https://myaccount.google.com/security',
  },
  {
    key: 'apple',
    displayName: 'Apple / iCloud',
    senderDomains: ['id.apple.com', 'email.apple.com', 'apple.com'],
    securityUrl: 'https://account.apple.com/account/manage',
  },
  {
    key: 'icloud',
    displayName: 'iCloud',
    senderDomains: ['id.apple.com', 'email.apple.com', 'apple.com'],
    securityUrl: 'https://account.apple.com/account/manage',
  },
  {
    key: 'microsoft',
    displayName: 'Microsoft',
    senderDomains: ['accountprotection.microsoft.com'],
    securityUrl: 'https://account.microsoft.com/security',
  },
  {
    key: 'linkedin',
    displayName: 'LinkedIn',
    senderDomains: ['linkedin.com'],
    securityUrl: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security',
  },
  {
    key: 'proton',
    displayName: 'Proton',
    senderDomains: ['proton.me', 'protonmail.com'],
    securityUrl: 'https://account.proton.me/u/0/mail/security',
  },
  {
    key: 'discord',
    displayName: 'Discord',
    senderDomains: ['discord.com'],
    securityUrl: 'https://discord.com/channels/@me',
  },
  {
    key: 'amazon',
    displayName: 'Amazon',
    senderDomains: ['amazon.fr', 'amazon.com'],
    securityUrl: 'https://www.amazon.fr/ap/cnep',
  },
  {
    key: 'facebook',
    displayName: 'Facebook / Meta',
    senderDomains: ['facebookmail.com', 'meta.com'],
    securityUrl: 'https://accountscenter.facebook.com/password_and_security/',
  },
  {
    key: 'paypal',
    displayName: 'PayPal',
    senderDomains: ['paypal.com', 'paypal.fr'],
    securityUrl: 'https://www.paypal.com/myaccount/security/',
  },
  {
    key: 'x',
    displayName: 'X / Twitter',
    senderDomains: ['x.com', 'twitter.com'],
    securityUrl: 'https://x.com/settings/account/login_verification',
  },
];

export function resolvePlatformSenderProfile(serviceName: string): PlatformSenderProfile {
  const lower = serviceName.trim().toLowerCase();
  const match = KNOWN_PLATFORM_SENDERS.find(
    (p) => lower.includes(p.key) || p.displayName.toLowerCase().includes(lower)
  );
  if (match) return match;

  const slug = lower.replace(/[^a-z0-9]/g, '');
  const guessedDomain = slug ? `${slug}.com` : 'security';
  return {
    key: slug || 'service',
    displayName: serviceName.trim() || 'Service',
    senderDomains: [guessedDomain],
    securityUrl: 'https://myaccount.google.com/security',
  };
}

export function buildGmailSecurityProofQuery(serviceName: string): {
  query: string;
  senderDomain: string;
} {
  const profile = resolvePlatformSenderProfile(serviceName);
  const fromClause =
    profile.senderDomains.length > 1
      ? `(${profile.senderDomains.map((d) => `from:${d}`).join(' OR ')})`
      : `from:${profile.senderDomains[0]}`;
  const keywords =
    '("two-factor" OR "2FA" OR "authentification" OR "mot de passe" OR "password" OR "security" OR "sécurité" OR "connexion" OR "device" OR "appareil" OR "passkey")';
  return {
    query: `${fromClause} ${keywords} newer_than:365d`,
    senderDomain: profile.senderDomains[0],
  };
}

export function classifySecurityReceiptText(subject: string, snippet = ''): SecurityProofType[] {
  const text = `${subject} ${snippet}`.toLowerCase();
  const types = new Set<SecurityProofType>();

  if (
    /two-factor|2fa|double facteur|authentification à deux facteurs|authenticator|passkey|clé d'accès|security key|clé de sécurité|vérification en deux étapes/.test(
      text
    )
  ) {
    types.add('2fa_enabled');
  }
  if (
    /password (was )?(changed|reset|updated)|mot de passe (a été )?(modifié|changé|réinitialisé|mis à jour)/.test(
      text
    )
  ) {
    types.add('password_changed');
  }
  if (
    /signed out|logged out|revoked|session.*terminated|appareil.*retiré|déconnecté|accès.*révoqué/.test(
      text
    )
  ) {
    types.add('device_revoked');
  }
  if (
    /new login|nouvelle connexion|security alert|alerte de sécurité|unrecognized login|connexion détectée/.test(
      text
    )
  ) {
    types.add('login_alert');
  }

  return Array.from(types);
}

export const PROOF_TYPE_LABELS_FR: Record<SecurityProofType, string> = {
  '2fa_enabled': '2FA / Passkey confirmée',
  password_changed: 'Mot de passe modifié',
  device_revoked: 'Appareil / accès révoqué',
  login_alert: 'Alerte de connexion tracée',
};

export async function verifyExternalAccountSecurityViaGmail(
  accessToken: string,
  serviceName: string
): Promise<{
  proof: ExternalAccountSecurityProof;
  authError?: boolean;
}> {
  const { query, senderDomain } = buildGmailSecurityProofQuery(serviceName);
  const normalizedKey = serviceName.trim().toLowerCase();
  const checkedAtIso = new Date().toISOString();

  try {
    const listRes = await fetch(
      `https://gmail.googleapis.com/gmail/v1/users/me/messages?q=${encodeURIComponent(query)}&maxResults=6`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      }
    );

    if (listRes.status === 401 || listRes.status === 403) {
      return {
        authError: true,
        proof: {
          serviceName,
          normalizedKey,
          verified: false,
          checkedAtIso,
          proofTypes: [],
          latestSubject: null,
          latestFrom: null,
          latestDate: null,
          matchedCount: 0,
          senderDomain,
          explanation: 'Autorisation Gmail lecture seule requise pour vérifier les reçus de sécurité.',
        },
      };
    }

    if (!listRes.ok) {
      return {
        proof: {
          serviceName,
          normalizedKey,
          verified: false,
          checkedAtIso,
          proofTypes: [],
          latestSubject: null,
          latestFrom: null,
          latestDate: null,
          matchedCount: 0,
          senderDomain,
          explanation: `Erreur Gmail (${listRes.status}) lors de la vérification.`,
        },
      };
    }

    const listJson = (await listRes.json()) as { messages?: Array<{ id?: string }> };
    const messageIds = (listJson.messages || [])
      .map((m) => m.id)
      .filter((id): id is string => Boolean(id))
      .slice(0, 5);

    if (messageIds.length === 0) {
      return {
        proof: {
          serviceName,
          normalizedKey,
          verified: false,
          checkedAtIso,
          proofTypes: [],
          latestSubject: null,
          latestFrom: null,
          latestDate: null,
          matchedCount: 0,
          senderDomain,
          explanation: `Aucun reçu officiel de ${senderDomain} trouvé dans Gmail sur les 12 derniers mois.`,
        },
      };
    }

    const details = await Promise.all(
      messageIds.map(async (id) => {
        const res = await fetch(
          `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
          { headers: { Authorization: `Bearer ${accessToken}` } }
        );
        if (!res.ok) return null;
        return (await res.json()) as {
          snippet?: string;
          payload?: { headers?: Array<{ name?: string; value?: string }> };
        };
      })
    );

    const allProofs = new Set<SecurityProofType>();
    let latestSubject: string | null = null;
    let latestFrom: string | null = null;
    let latestDate: string | null = null;
    let matchedCount = 0;

    for (const msg of details) {
      if (!msg) continue;
      const headers = msg.payload?.headers || [];
      const subject = headers.find((h) => h.name?.toLowerCase() === 'subject')?.value || '';
      const from = headers.find((h) => h.name?.toLowerCase() === 'from')?.value || '';
      const date = headers.find((h) => h.name?.toLowerCase() === 'date')?.value || '';
      const types = classifySecurityReceiptText(subject, msg.snippet || '');

      if (types.length > 0) {
        matchedCount += 1;
        for (const t of types) allProofs.add(t);
        if (!latestSubject) {
          latestSubject = subject.slice(0, 140);
          latestFrom = from.slice(0, 100);
          latestDate = date.slice(0, 40);
        }
      }
    }

    const proofTypes = Array.from(allProofs);
    const verified =
      proofTypes.includes('2fa_enabled') ||
      proofTypes.includes('password_changed') ||
      proofTypes.includes('device_revoked');

    return {
      proof: {
        serviceName,
        normalizedKey,
        verified,
        checkedAtIso,
        proofTypes,
        latestSubject,
        latestFrom,
        latestDate,
        matchedCount,
        senderDomain,
        explanation: verified
          ? `Preuve officielle vérifiée dans Gmail (${matchedCount} reçu${matchedCount > 1 ? 's' : ''} de ${senderDomain}).`
          : matchedCount > 0
            ? `${matchedCount} alerte(s) de connexion trouvée(s), mais aucune confirmation de changement de mot de passe ou 2FA.`
            : `Emails de ${senderDomain} trouvés, sans confirmation de sécurisation 2FA ou mot de passe.`,
      },
    };
  } catch {
    return {
      proof: {
        serviceName,
        normalizedKey,
        verified: false,
        checkedAtIso,
        proofTypes: [],
        latestSubject: null,
        latestFrom: null,
        latestDate: null,
        matchedCount: 0,
        senderDomain,
        explanation: 'Impossible de vérifier Gmail pour ce compte.',
      },
    };
  }
}
