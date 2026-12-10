import type { BrokerRequest, ConnectedService, SecurityAlert } from '../types/security';
import type { GdprDispatchRecord, GdprEmailStage } from './gdprAutomation';
import { secureRandomId } from './hardening';
import { PLATFORM_DIRECTORY } from './platformDirectory';

export interface GmailAutoPilotDiscovery {
  newAlerts: SecurityAlert[];
  discoveredServices: Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>[];
  verified2faServices: string[];
  scannedMessages: number;
  authError: boolean;
}

const KNOWN_DOMAIN_MAP: Array<{ domain: string; name: string; category: string }> = [
  { domain: 'github.com', name: 'GitHub', category: 'Dev' },
  { domain: 'apple.com', name: 'Apple iCloud', category: 'Cloud' },
  { domain: 'icloud.com', name: 'Apple iCloud', category: 'Cloud' },
  { domain: 'microsoft.com', name: 'Microsoft', category: 'Compte' },
  { domain: 'live.com', name: 'Microsoft', category: 'Compte' },
  { domain: 'amazon.', name: 'Amazon', category: 'Achats' },
  { domain: 'paypal.', name: 'PayPal', category: 'Finance' },
  { domain: 'instagram.com', name: 'Instagram', category: 'Social' },
  { domain: 'facebookmail.com', name: 'Facebook', category: 'Social' },
  { domain: 'linkedin.com', name: 'LinkedIn', category: 'Social' },
  { domain: 'x.com', name: 'X', category: 'Social' },
  { domain: 'twitter.com', name: 'X', category: 'Social' },
  { domain: 'netflix.com', name: 'Netflix', category: 'Loisirs' },
  { domain: 'dropbox.com', name: 'Dropbox', category: 'Cloud' },
  { domain: 'proton.me', name: 'Proton', category: 'Messagerie' },
  { domain: 'protonmail.com', name: 'Proton', category: 'Messagerie' },
  { domain: 'stripe.com', name: 'Stripe', category: 'Finance' },
  { domain: 'cloudflare.com', name: 'Cloudflare', category: 'Infra' },
];

const SECURITY_ALERT_PATTERNS = [
  /new sign[- ]?in|nouvelle connexion|unrecognized|appareil inconnu|suspicious activity|activité suspecte/i,
  /password (was )?changed|mot de passe modifié|réinitialisation/i,
  /two[- ]factor.*disabled|2fa.*désactiv|verification.*turned off/i,
  /security alert|alerte de sécurité|tentative de connexion/i,
];

const MARKETING_NOISE_PATTERNS = [
  /newsletter|promotion|promo|unsubscribe|se désabonner|offre spéciale|webinar|soldes/i,
];

const TWO_FA_PROOF_PATTERNS = [
  /two[- ]factor.*(enabled|activated)|2fa.*(activée|confirmée)|authentification à deux facteurs.*activée/i,
  /passkey added|clé de sécurité ajoutée|clé d’accès ajoutée/i,
];

export function classifySecurityAlertEmail(
  subject: string,
  snippet: string,
  from: string
): { isSecurityAlert: boolean; severity: SecurityAlert['severity']; reason: string } {
  const combined = `${subject} ${snippet}`;
  if (MARKETING_NOISE_PATTERNS.some((rx) => rx.test(combined))) {
    return { isSecurityAlert: false, severity: 'low', reason: '' };
  }
  if (/two[- ]factor.*disabled|2fa.*désactiv|verification.*turned off|password (was )?changed|mot de passe modifié/i.test(combined)) {
    return {
      isSecurityAlert: true,
      severity: 'high',
      reason: `Changement critique détecté depuis ${from || 'messagerie'}.`,
    };
  }
  if (SECURITY_ALERT_PATTERNS.some((rx) => rx.test(combined))) {
    return {
      isSecurityAlert: true,
      severity: 'medium',
      reason: `Activité de connexion détectée depuis ${from || 'messagerie'}.`,
    };
  }
  return { isSecurityAlert: false, severity: 'low', reason: '' };
}

export function discoverAccountFromEmail(
  from: string,
  subject: string,
  snippet: string
): { serviceName: string; category: string; twoFactorConfirmed: boolean } | null {
  const lowerFrom = from.toLowerCase();
  const combined = `${subject} ${snippet}`;
  const twoFactorConfirmed = TWO_FA_PROOF_PATTERNS.some((rx) => rx.test(combined));

  for (const entry of KNOWN_DOMAIN_MAP) {
    if (lowerFrom.includes(entry.domain)) {
      return {
        serviceName: entry.name,
        category: entry.category,
        twoFactorConfirmed,
      };
    }
  }

  for (const entry of Object.values(PLATFORM_DIRECTORY)) {
    if (entry.id === 'google') continue;
    if (entry.aliases.some((alias) => alias.length > 2 && lowerFrom.includes(`@${alias}`))) {
      return {
        serviceName: entry.label,
        category: 'Compte',
        twoFactorConfirmed,
      };
    }
  }
  return null;
}

export function computeOverdueGdprDispatches(
  brokers: BrokerRequest[],
  dispatches: Record<string, GdprDispatchRecord>,
  nowMs: number = Date.now()
): Array<{ broker: BrokerRequest; nextStage: GdprEmailStage; daysElapsed: number }> {
  const due: Array<{ broker: BrokerRequest; nextStage: GdprEmailStage; daysElapsed: number }> = [];
  const DAY_MS = 86_400_000;

  for (const broker of brokers) {
    if (broker.status === 'removed') continue;
    const rec = dispatches[broker.id];
    if (!rec?.sentAtIso) continue;
    if (rec.replyStatus === 'confirmed_deleted') continue;

    const sentMs = Date.parse(rec.sentAtIso);
    if (!Number.isFinite(sentMs)) continue;
    const daysElapsed = Math.floor((nowMs - sentMs) / DAY_MS);

    if (rec.stage === 'initial' && daysElapsed >= 30) {
      due.push({ broker, nextStage: 'followup', daysElapsed });
    } else if (rec.stage === 'followup' && daysElapsed >= 60) {
      due.push({ broker, nextStage: 'cnil_notice', daysElapsed });
    }
  }

  return due;
}

export async function scanGmailAutoPilot(
  accessToken: string,
  existingServices: ConnectedService[],
  existingAlertIds: Set<string>,
  ownerId: string,
  userEmail: string
): Promise<GmailAutoPilotDiscovery> {
  const empty: GmailAutoPilotDiscovery = {
    newAlerts: [],
    discoveredServices: [],
    verified2faServices: [],
    scannedMessages: 0,
    authError: false,
  };

  try {
    const q = encodeURIComponent(
      '("security alert" OR "alerte de sécurité" OR "nouvelle connexion" OR "new sign-in" OR "two-factor" OR "2FA" OR "mot de passe modifié") newer_than:30d'
    );
    const listRes = await fetch(
      `https://gmail.googleapis.com/gmail/v1/users/me/messages?q=${q}&maxResults=15`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
        signal: AbortSignal.timeout(12000),
      }
    );
    if (listRes.status === 401 || listRes.status === 403) {
      return { ...empty, authError: true };
    }
    if (!listRes.ok) return empty;

    const listJson = (await listRes.json()) as { messages?: Array<{ id: string }> };
    const msgs = Array.isArray(listJson.messages) ? listJson.messages.slice(0, 12) : [];
    if (msgs.length === 0) return empty;

    const existingNames = new Set(existingServices.map((s) => s.name.toLowerCase()));
    const newServiceNames = new Set<string>();
    const verified2faSet = new Set<string>();
    const discoveredServices: Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>[] = [];
    const newAlerts: SecurityAlert[] = [];

    const details = await Promise.all(
      msgs.map(async (m) => {
        try {
          const r = await fetch(
            `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(m.id)}?format=metadata&metadataHeaders=From&metadataHeaders=Subject`,
            {
              headers: { Authorization: `Bearer ${accessToken}` },
              signal: AbortSignal.timeout(10000),
            }
          );
          if (!r.ok) return null;
          return (await r.json()) as {
            id: string;
            snippet?: string;
            payload?: { headers?: Array<{ name?: string; value?: string }> };
          };
        } catch {
          return null;
        }
      })
    );

    const nowDate = new Date().toLocaleDateString('fr-FR', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    });

    for (const msg of details) {
      if (!msg) continue;
      empty.scannedMessages += 1;
      const headers = msg.payload?.headers || [];
      const from = headers.find((h) => h.name?.toLowerCase() === 'from')?.value || '';
      const subject = headers.find((h) => h.name?.toLowerCase() === 'subject')?.value || '';
      const snippet = msg.snippet || '';

      const discovered = discoverAccountFromEmail(from, subject, snippet);
      if (discovered) {
        const lower = discovered.serviceName.toLowerCase();
        if (discovered.twoFactorConfirmed) {
          verified2faSet.add(discovered.serviceName);
        }
        if (!existingNames.has(lower) && !newServiceNames.has(lower)) {
          newServiceNames.add(lower);
          discoveredServices.push({
            name: discovered.serviceName,
            category: discovered.category,
            accountEmail: userEmail || 'Compte détecté',
            passwordStrength: 'fair',
            passwordReused: false,
            twoFactorEnabled: discovered.twoFactorConfirmed,
            privacyScore: discovered.twoFactorConfirmed ? 82 : 65,
            breachCount: 0,
            trackersBlocked: 0,
          });
        }
      }

      const alertCheck = classifySecurityAlertEmail(subject, snippet, from);
      const alertId = `real_gmail_${msg.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || secureRandomId('gm')}`;
      if (alertCheck.isSecurityAlert && !existingAlertIds.has(alertId)) {
        existingAlertIds.add(alertId);
        newAlerts.push({
          id: alertId,
          ownerId,
          title: (subject || 'Alerte de sécurité détectée dans Gmail').slice(0, 130),
          source: 'Auto-pilote Gmail',
          identifier: discovered?.serviceName || userEmail || 'Messagerie',
          severity: alertCheck.severity,
          category: 'breach',
          exposedData: ['Notification sécurité'],
          status: 'active',
          detectedAt: nowDate,
          remediation: 'Vérifiez si vous êtes à l’origine de cette action sur le compte concerné.',
        });
      }
    }

    return {
      newAlerts,
      discoveredServices,
      verified2faServices: Array.from(verified2faSet),
      scannedMessages: empty.scannedMessages,
      authError: false,
    };
  } catch {
    return empty;
  }
}
