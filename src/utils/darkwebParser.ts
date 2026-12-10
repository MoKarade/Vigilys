/**
 * Pure Dark Web Deep Research timeline parser, citation sanitizer,
 * and Gemini Decision 1 calibrated triage types & helpers.
 * Safe to import from both Node (server.ts) and browser components.
 */

export type DarkWebMentionSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface DarkWebTimelineMention {
  id: string;
  date: string; // ISO YYYY-MM-DD or YYYY-MM or descriptive date
  sortKey: number;
  email: string;
  domain: string;
  sourceName: string;
  channel: 'darkweb_forum' | 'stealer_log' | 'paste_site' | 'data_breach' | 'broker_leak' | 'dns_exposure';
  title: string;
  summary: string;
  exposedData: string[];
  severity: DarkWebMentionSeverity;
  citationUrl?: string;
  citationTitle?: string;
  verifiedPublic: boolean;
}

export interface DarkWebResearchStep {
  index: number;
  type: 'thought' | 'search' | 'url' | 'code' | 'output';
  label: string;
  detail: string;
}

export interface DarkWebResearchReport {
  interactionId: string;
  status: 'in_progress' | 'completed' | 'failed';
  startedAtIso: string;
  completedAtIso?: string;
  emailsScanned: string[];
  steps: DarkWebResearchStep[];
  mentions: DarkWebTimelineMention[];
  executiveSummary: string;
  rawMarkdown: string;
  citations: Array<{ title: string; url: string }>;
  error?: string;
}

export interface DecisionTriageVerdict {
  itemId: string;
  requiresImmediateAction: boolean;
  immediateActionProb: number; // [0.01, 0.99]
  immediateActionConfidence: number;
  threatCategory: string;
  threatCategoryLabel: string;
  threatCategoryConfidence: number;
  threatCategoryProbabilities: Record<string, number>;
  severityScore: number; // 0..4 rubric expected value
  severityNormalized: number; // 0..100
  severityLabel: string;
  severityConfidence: number;
  totalOutputTokens: number;
  evaluatedAt: string;
}

export interface PhishingDecisionVerdict {
  isPhishing: boolean;
  phishingProb: number;
  phishingConfidence: number;
  attackVector: string;
  attackVectorLabel: string;
  attackVectorConfidence: number;
  dangerScore: number; // 0..4
  dangerNormalized: number; // 0..100
  dangerLabel: string;
  dangerConfidence: number;
  totalOutputTokens: number;
}

const VALID_CHANNELS = new Set([
  'darkweb_forum',
  'stealer_log',
  'paste_site',
  'data_breach',
  'broker_leak',
  'dns_exposure',
]);

const VALID_SEVERITIES = new Set<DarkWebMentionSeverity>([
  'critical',
  'high',
  'medium',
  'low',
]);

export function sanitizeCitationUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1000) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return undefined;
    }
    return parsed.toString();
  } catch {
    return undefined;
  }
}

export function parseDateToSortKey(dateStr: string): number {
  const clean = dateStr.trim();
  const isoMatch = clean.match(/(\d{4})-(\d{2})(?:-(\d{2}))?/);
  if (isoMatch) {
    const y = Number(isoMatch[1]);
    const m = Math.max(1, Math.min(12, Number(isoMatch[2])));
    const d = isoMatch[3] ? Math.max(1, Math.min(31, Number(isoMatch[3]))) : 1;
    return Date.UTC(y, m - 1, d);
  }
  const yearMatch = clean.match(/\b(20\d{2}|19\d{2})\b/);
  if (yearMatch) {
    return Date.UTC(Number(yearMatch[1]), 0, 1);
  }
  return 0;
}

function cleanShortString(val: unknown, maxLen: number, fallback = ''): string {
  if (typeof val !== 'string') return fallback;
  return val.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen) || fallback;
}

/**
 * Safely extracts structured JSON findings from Deep Research agent markdown output.
 * Handles ```json ... ``` fenced blocks, trailing commas, and bare JSON objects.
 */
export function extractDarkWebJsonFromOutput(
  fullOutput: string,
  fallbackEmails: string[] = []
): {
  executiveSummary: string;
  mentions: DarkWebTimelineMention[];
  citations: Array<{ title: string; url: string }>;
} {
  let parsed: Record<string, unknown> | null = null;
  const fencedMatches = [...fullOutput.matchAll(/```json\s*([\s\S]*?)\s*```/gi)];
  const candidates: string[] = [];

  for (let i = fencedMatches.length - 1; i >= 0; i--) {
    if (fencedMatches[i][1]) candidates.push(fencedMatches[i][1]);
  }
  const bareMatch = fullOutput.match(/(\{[\s\S]*"mentions"[\s\S]*\})/);
  if (bareMatch?.[1]) {
    candidates.push(bareMatch[1]);
  }

  for (const rawCandidate of candidates) {
    try {
      parsed = JSON.parse(rawCandidate) as Record<string, unknown>;
      break;
    } catch {
      // Lenient cleanup for trailing commas
      try {
        const cleaned = rawCandidate.replace(/,\s*([}\]])/g, '$1');
        parsed = JSON.parse(cleaned) as Record<string, unknown>;
        break;
      } catch {
        // continue
      }
    }
  }

  const citationsMap = new Map<string, { title: string; url: string }>();

  // Also capture markdown links [title](https://...) from fullOutput
  const mdLinkRegex = /\[([^\]]{2,120})\]\((https?:\/\/[^\s)]+)\)/g;
  let linkMatch: RegExpExecArray | null;
  while ((linkMatch = mdLinkRegex.exec(fullOutput)) !== null) {
    const safeUrl = sanitizeCitationUrl(linkMatch[2]);
    if (safeUrl && !citationsMap.has(safeUrl)) {
      citationsMap.set(safeUrl, {
        title: cleanShortString(linkMatch[1], 100, safeUrl),
        url: safeUrl,
      });
    }
  }

  const mentions: DarkWebTimelineMention[] = [];
  const rawMentions = Array.isArray(parsed?.mentions) ? parsed.mentions : [];
  const defaultEmail = fallbackEmails[0] || 'Domaine audité';

  rawMentions.slice(0, 40).forEach((entry, idx) => {
    if (!entry || typeof entry !== 'object') return;
    const obj = entry as Record<string, unknown>;
    const title = cleanShortString(obj.title, 140);
    if (!title) return;

    const email = cleanShortString(obj.email, 160, defaultEmail).toLowerCase();
    const domain =
      cleanShortString(obj.domain, 120) ||
      (email.includes('@') ? email.split('@')[1] || '' : email);
    const date = cleanShortString(obj.date, 40, 'Date non précisée');
    const rawChannel = cleanShortString(obj.channel, 40, 'data_breach');
    const channel = (VALID_CHANNELS.has(rawChannel)
      ? rawChannel
      : 'data_breach') as DarkWebTimelineMention['channel'];
    const rawSeverity = cleanShortString(obj.severity, 20, 'medium').toLowerCase() as DarkWebMentionSeverity;
    const severity: DarkWebMentionSeverity = VALID_SEVERITIES.has(rawSeverity)
      ? rawSeverity
      : 'medium';

    const exposedData = Array.isArray(obj.exposedData)
      ? obj.exposedData
          .map((d) => cleanShortString(d, 60))
          .filter(Boolean)
          .slice(0, 8)
      : ['Métadonnées'];

    const citationUrl = sanitizeCitationUrl(obj.citationUrl);
    const citationTitle = cleanShortString(obj.citationTitle, 100);
    if (citationUrl && !citationsMap.has(citationUrl)) {
      citationsMap.set(citationUrl, {
        title: citationTitle || cleanShortString(obj.sourceName, 80, citationUrl),
        url: citationUrl,
      });
    }

    mentions.push({
      id: `dw_${idx}_${Math.abs(hashSimple(`${date}:${email}:${title}`))}`,
      date,
      sortKey: parseDateToSortKey(date),
      email,
      domain,
      sourceName: cleanShortString(obj.sourceName, 80, 'Source publique'),
      channel,
      title,
      summary: cleanShortString(obj.summary, 420, title),
      exposedData: exposedData.length > 0 ? exposedData : ['Identifiant'],
      severity,
      citationUrl,
      citationTitle: citationTitle || undefined,
      verifiedPublic: Boolean(citationUrl || obj.verifiedPublic),
    });
  });

  if (Array.isArray(parsed?.citations)) {
    for (const c of parsed.citations.slice(0, 25)) {
      if (!c || typeof c !== 'object') continue;
      const obj = c as Record<string, unknown>;
      const safeUrl = sanitizeCitationUrl(obj.url);
      if (safeUrl && !citationsMap.has(safeUrl)) {
        citationsMap.set(safeUrl, {
          title: cleanShortString(obj.title, 100, safeUrl),
          url: safeUrl,
        });
      }
    }
  }

  // Sort timeline newest first
  mentions.sort((a, b) => b.sortKey - a.sortKey);

  const executiveSummary = cleanShortString(
    parsed?.executiveSummary,
    600,
    stripJsonCodeBlocks(fullOutput).slice(0, 420)
  );

  return {
    executiveSummary,
    mentions,
    citations: Array.from(citationsMap.values()).slice(0, 20),
  };
}

export function stripJsonCodeBlocks(markdown: string): string {
  return markdown.replace(/```json[\s\S]*?```/gi, '').trim();
}

function hashSimple(str: string): number {
  let h = 5381;
  for (let i = 0; i < str.length; i++) {
    h = (h * 33) ^ str.charCodeAt(i);
  }
  return h >>> 0;
}

export const THREAT_CATEGORY_LABELS_FR: Record<string, string> = {
  credential_dump: 'Fuite d’identifiants',
  infostealer_log: 'Journal Infostealer',
  data_broker_scrape: 'Courtier / Scraping',
  domain_spoofing: 'Usurpation domaine',
  third_party_breach: 'Fuite service tiers',
  other: 'Autre exposition',
};

export const PHISHING_VECTOR_LABELS_FR: Record<string, string> = {
  credential_harvesting: 'Vol d’identifiants',
  brand_impersonation: 'Usurpation de marque',
  financial_scam: 'Arnaque financière',
  malware_delivery: 'Piège malveillant',
  benign_legitimate: 'Contenu légitime',
  other: 'Suspect / Autre',
};

export const CHANNEL_LABELS_FR: Record<DarkWebTimelineMention['channel'], string> = {
  darkweb_forum: 'Forum Dark Web',
  stealer_log: 'Stealer Log',
  paste_site: 'Paste / Dump',
  data_breach: 'Fuite de base',
  broker_leak: 'Courtier de données',
  dns_exposure: 'Exposition DNS',
};
