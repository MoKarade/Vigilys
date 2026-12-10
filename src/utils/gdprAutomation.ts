/**
 * Real Automated RGPD Article 17 Erasure Engine (Gmail API Send + Inbox Confirmation Tracking + Escalation).
 * - Uses verified DPO / Privacy emails for known data brokers (or user-provided custom DPO email).
 * - Sanitizes all MIME headers strictly against CRLF / header injection.
 * - Never sends emails silently: UI MUST display explicit user confirmation before invoking send.
 * - Tracks real Gmail replies to move brokers through exposed -> requested -> verifying -> removed.
 */

import type { BrokerRequest, BrokerStatus } from '../types/security';

export interface BrokerDpoContact {
  name: string;
  dpoEmail: string;
  domain: string;
  portalUrl?: string;
}

export const VERIFIED_BROKER_DPO_CONTACTS: Record<string, BrokerDpoContact> = {
  acxiom: {
    name: 'Acxiom',
    dpoEmail: 'euprivacy@acxiom.com',
    domain: 'acxiom.com',
    portalUrl: 'https://www.acxiom.com/about-us/privacy/',
  },
  criteo: {
    name: 'Criteo',
    dpoEmail: 'dpo@criteo.com',
    domain: 'criteo.com',
    portalUrl: 'https://www.criteo.com/privacy/',
  },
  spokeo: {
    name: 'Spokeo',
    dpoEmail: 'privacy@spokeo.com',
    domain: 'spokeo.com',
    portalUrl: 'https://www.spokeo.com/optout',
  },
  'oracle bluekai': {
    name: 'Oracle BlueKai',
    dpoEmail: 'privacy_ww@oracle.com',
    domain: 'oracle.com',
    portalUrl: 'https://www.oracle.com/legal/privacy/',
  },
  oracle: {
    name: 'Oracle Data Cloud',
    dpoEmail: 'privacy_ww@oracle.com',
    domain: 'oracle.com',
  },
  liveramp: {
    name: 'LiveRamp',
    dpoEmail: 'dpo@liveramp.com',
    domain: 'liveramp.com',
    portalUrl: 'https://liveramp.com/privacy/',
  },
  whitepages: {
    name: 'Whitepages',
    dpoEmail: 'privacy@whitepages.com',
    domain: 'whitepages.com',
  },
  beenverified: {
    name: 'BeenVerified',
    dpoEmail: 'privacy@beenverified.com',
    domain: 'beenverified.com',
  },
  lexisnexis: {
    name: 'LexisNexis',
    dpoEmail: 'privacy.information@lexisnexis.com',
    domain: 'lexisnexis.com',
  },
  experian: {
    name: 'Experian',
    dpoEmail: 'dpo@experian.com',
    domain: 'experian.com',
  },
  equifax: {
    name: 'Equifax',
    dpoEmail: 'dpo@equifax.com',
    domain: 'equifax.com',
  },
  epsilon: {
    name: 'Epsilon',
    dpoEmail: 'privacy@epsilon.com',
    domain: 'epsilon.com',
  },
  zoominfo: {
    name: 'ZoomInfo',
    dpoEmail: 'privacy@zoominfo.com',
    domain: 'zoominfo.com',
  },
};

export type GdprEmailStage = 'initial' | 'followup' | 'cnil_notice';

export interface GdprDispatchRecord {
  brokerId: string;
  brokerName: string;
  dpoEmail: string;
  stage: GdprEmailStage;
  gmailMessageId?: string;
  gmailThreadId?: string;
  sentAtIso: string;
  lastCheckedReplyIso?: string;
  replySnippet?: string;
  replyStatus?: 'none' | 'acknowledged' | 'verification_needed' | 'confirmed_deleted';
  followUpCount: number;
}

export function resolveBrokerDpoContact(
  brokerName: string,
  customDpoEmail?: string
): BrokerDpoContact | null {
  const cleanCustom = (customDpoEmail || '').trim().toLowerCase();
  if (cleanCustom && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$/.test(cleanCustom)) {
    const domain = cleanCustom.split('@')[1] || '';
    return {
      name: brokerName,
      dpoEmail: cleanCustom,
      domain,
    };
  }
  const key = brokerName.trim().toLowerCase();
  if (VERIFIED_BROKER_DPO_CONTACTS[key]) {
    return VERIFIED_BROKER_DPO_CONTACTS[key];
  }
  for (const [k, contact] of Object.entries(VERIFIED_BROKER_DPO_CONTACTS)) {
    if (key.includes(k) || k.includes(key)) {
      return contact;
    }
  }
  return null;
}

/**
 * Strips CR, LF, and control characters from header fields to prevent SMTP/MIME header injection.
 */
export function sanitizeMimeHeaderValue(input: string, maxLen = 200): string {
  return input.replace(/[\r\n\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

function encodeBase64UrlUtf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 =
    typeof btoa === 'function' ? btoa(binary) : Buffer.from(bytes).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encodeMimeSubjectUtf8(subject: string): string {
  const safe = sanitizeMimeHeaderValue(subject, 180);
  const bytes = new TextEncoder().encode(safe);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 =
    typeof btoa === 'function' ? btoa(binary) : Buffer.from(bytes).toString('base64');
  return `=?UTF-8?B?${b64}?=`;
}

export function buildGdprEmailDraft(params: {
  broker: BrokerRequest;
  dpoEmail: string;
  userName: string;
  userEmail: string;
  stage: GdprEmailStage;
  previousSentDate?: string;
}): { to: string; subject: string; body: string; rawMimeBase64Url: string } {
  const to = sanitizeMimeHeaderValue(params.dpoEmail, 160);
  const safeUserEmail = sanitizeMimeHeaderValue(params.userEmail, 160);
  const safeUserName = sanitizeMimeHeaderValue(params.userName || safeUserEmail, 100);
  const safeBroker = sanitizeMimeHeaderValue(params.broker.name, 80);
  const fieldsList = params.broker.exposedFields.length
    ? params.broker.exposedFields.join(', ')
    : 'données d’identification, profil marketing et identifiants associés';
  const todayFr = new Date().toLocaleDateString('fr-FR');

  let subject = '';
  let body = '';

  if (params.stage === 'initial') {
    subject = `Demande d'effacement RGPD (Article 17) & opposition (Article 21) — ${safeUserEmail}`;
    body = [
      `À l'attention du Délégué à la Protection des Données (DPO) — ${safeBroker},`,
      '',
      `Conformément aux articles 17 (droit à l'effacement) et 21 (droit d'opposition) du Règlement Général sur la Protection des Données (UE 2016/679), je vous demande par la présente :`,
      `1. La suppression définitive et intégrale de toutes les données personnelles me concernant dans vos bases, sauvegardes actives et listes de courtage (${fieldsList}).`,
      `2. L'arrêt immédiat de tout profilage, vente, partage ou transfert vers des partenaires tiers, ainsi que la notification de cet effacement à tout destinataire (Article 19 RGPD).`,
      `3. Une confirmation écrite d'effacement complet sous le délai légal d'un mois (Article 12.3 RGPD).`,
      '',
      `Identité concernée :`,
      `- Nom : ${safeUserName}`,
      `- Adresse e-mail : ${safeUserEmail}`,
      `- Date de la demande : ${todayFr}`,
      '',
      `Cordialement,`,
      `${safeUserName}`,
    ].join('\n');
  } else if (params.stage === 'followup') {
    subject = `RELANCE FORMELLE — Demande d'effacement RGPD Art. 17 sans confirmation (${safeUserEmail})`;
    body = [
      `À l'attention du Délégué à la Protection des Données (DPO) — ${safeBroker},`,
      '',
      `Sauf erreur de ma part, je n'ai pas encore reçu de confirmation écrite de suppression définitive suite à ma demande d'effacement RGPD (Article 17) transmise le ${params.previousSentDate || todayFr}.`,
      '',
      `Je vous rappelle que le RGPD impose un traitement sans délai injustifié et au plus tard dans un délai d'un mois. Merci de procéder immédiatement à l'effacement complet des données liées à ${safeUserEmail} et de me confirmer cette suppression par retour d'e-mail.`,
      '',
      `À défaut de réponse et d'effacement confirmé, je me verrai contraint(e) de saisir l'autorité de contrôle compétente (CNIL — Article 77 RGPD).`,
      '',
      `Cordialement,`,
      `${safeUserName}`,
    ].join('\n');
  } else {
    subject = `MISE EN DEMEURE AVANT SAISINE CNIL (Art. 17 & 77 RGPD) — ${safeUserEmail}`;
    body = [
      `À l'attention du DPO et du service juridique — ${safeBroker},`,
      '',
      `Malgré ma demande initiale et ma relance concernant l'effacement intégral des données personnelles associées à ${safeUserEmail}, aucune attestation de suppression complète ne m'a été fournie.`,
      '',
      `Je vous mets formellement en demeure de confirmer l'effacement total de mes données sous 7 jours ouvrés. Passé ce délai, le présent dossier horodaté sera transmis à la CNIL au titre de l'article 77 du RGPD.`,
      '',
      `Cordialement,`,
      `${safeUserName}`,
    ].join('\n');
  }

  const mimeLines = [
    `To: ${to}`,
    `Subject: ${encodeMimeSubjectUtf8(subject)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    body,
  ].join('\r\n');

  return {
    to,
    subject,
    body,
    rawMimeBase64Url: encodeBase64UrlUtf8(mimeLines),
  };
}

/**
 * Classifies a real broker email reply snippet to detect full deletion confirmation vs pending verification.
 */
export function classifyGdprReplySnippet(
  subject: string,
  snippet: string
): 'confirmed_deleted' | 'verification_needed' | 'acknowledged' {
  const combined = `${subject} ${snippet}`.toLowerCase();

  if (
    /(has been deleted|have been deleted|successfully removed|data removed|erasure complete|suppression effectu|données supprimées|données ont été effacées|effacement confirmé|effacement effectué|opt-out confirmed|removed from our database|your request has been completed|votre demande a été traitée)/i.test(
      combined
    )
  ) {
    return 'confirmed_deleted';
  }

  if (
    /(verify your identity|confirm your email|click the link|vérifier votre identité|pièce d'identité|additional information|confirmer votre adresse)/i.test(
      combined
    )
  ) {
    return 'verification_needed';
  }

  return 'acknowledged';
}

export function mapReplyStatusToBrokerStatus(
  current: BrokerStatus,
  replyStatus: 'none' | 'acknowledged' | 'verification_needed' | 'confirmed_deleted'
): BrokerStatus {
  if (replyStatus === 'confirmed_deleted') return 'removed';
  if (replyStatus === 'acknowledged' || replyStatus === 'verification_needed') return 'verifying';
  return current;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 12_000
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Sends a real GDPR email via the user's connected Gmail API (requires gmail.send OAuth token).
 */
export async function sendGdprEmailViaGmail(
  accessToken: string,
  rawMimeBase64Url: string
): Promise<{ ok: boolean; id?: string; threadId?: string; status: number; error?: string }> {
  try {
    const res = await fetchWithTimeout('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ raw: rawMimeBase64Url }),
    });
    const text = await res.text();
    let parsed: { id?: string; threadId?: string; error?: { message?: string } } = {};
    try {
      parsed = JSON.parse(text);
    } catch {
      // ignore non-json
    }
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error:
          res.status === 403
            ? 'Autorisation Gmail Envoi manquante — reconnectez Google pour valider l’envoi.'
            : parsed.error?.message || `Erreur Gmail (${res.status})`,
      };
    }
    return {
      ok: true,
      status: res.status,
      id: parsed.id,
      threadId: parsed.threadId,
    };
  } catch {
    return { ok: false, status: 0, error: 'Impossible de joindre Gmail API.' };
  }
}

/**
 * Scans the user's real Gmail inbox for replies from a broker's domain/DPO and classifies erasure progress.
 */
export async function checkBrokerGmailReplies(
  accessToken: string,
  brokerDomain: string
): Promise<{
  checked: boolean;
  authError?: boolean;
  replyStatus: 'none' | 'acknowledged' | 'verification_needed' | 'confirmed_deleted';
  snippet?: string;
}> {
  const cleanDomain = brokerDomain.trim().toLowerCase().replace(/[^a-z0-9.-]/g, '');
  if (!cleanDomain) return { checked: false, replyStatus: 'none' };

  try {
    const query = encodeURIComponent(`from:${cleanDomain} (GDPR OR RGPD OR privacy OR erasure OR opt-out OR suppression)`);
    const listRes = await fetchWithTimeout(
      `https://gmail.googleapis.com/gmail/v1/users/me/messages?q=${query}&maxResults=5`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      }
    );
    if (listRes.status === 401 || listRes.status === 403) {
      return { checked: false, authError: true, replyStatus: 'none' };
    }
    if (!listRes.ok) {
      return { checked: false, replyStatus: 'none' };
    }
    const listData = (await listRes.json()) as { messages?: Array<{ id: string }> };
    const msgs = listData.messages || [];
    if (msgs.length === 0) {
      return { checked: true, replyStatus: 'none' };
    }

    // Inspect up to 3 most recent matching messages
    let bestStatus: 'none' | 'acknowledged' | 'verification_needed' | 'confirmed_deleted' = 'none';
    let bestSnippet = '';

    for (const m of msgs.slice(0, 3)) {
      const msgRes = await fetchWithTimeout(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(m.id)}?format=metadata&metadataHeaders=Subject`,
        {
          headers: { Authorization: `Bearer ${accessToken}` },
        }
      );
      if (!msgRes.ok) continue;
      const detail = (await msgRes.json()) as {
        snippet?: string;
        payload?: { headers?: Array<{ name: string; value: string }> };
      };
      const subject =
        detail.payload?.headers?.find((h) => h.name.toLowerCase() === 'subject')?.value || '';
      const snippet = detail.snippet || '';
      const classified = classifyGdprReplySnippet(subject, snippet);
      if (classified === 'confirmed_deleted') {
        return { checked: true, replyStatus: 'confirmed_deleted', snippet: snippet.slice(0, 180) };
      }
      if (bestStatus === 'none' || classified === 'verification_needed') {
        bestStatus = classified;
        bestSnippet = snippet.slice(0, 180);
      }
    }

    return { checked: true, replyStatus: bestStatus, snippet: bestSnippet || undefined };
  } catch {
    return { checked: false, replyStatus: 'none' };
  }
}
