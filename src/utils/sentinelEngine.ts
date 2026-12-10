import type { SecurityAlert } from '../types/security';

export const DEFAULT_HUBPERSO_DOMAINS: readonly string[] = [
  'hubperso.com',
  'securite.hubperso.com',
  'finance.hubperso.com',
  'batchchef.hubperso.com',
  'meteo.hubperso.com',
  'prisme.hubperso.com',
  'drive.hubperso.com',
  'driveai.hubperso.com',
  'carai.hubperso.com',
  'emploi.hubperso.com',
  'memoryai.hubperso.com',
  'univers.hubperso.com',
  'hub.hubperso.com',
  'ia.hubperso.com',
  'atelier.hubperso.com',
  'api.hubperso.com',
  'www.hubperso.com',
];

export interface SentinelDomainCheckResult {
  hostname: string;
  httpsOk: boolean;
  httpStatus: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  tlsDaysRemaining: number | null;
  tlsIssuer: string;
  dnsA: string[];
  dnsCname: string[];
  dnssecValid: boolean;
  hasCaa: boolean;
  hasSpf: boolean;
  hasDmarc: boolean;
  checkedAtIso: string;
  error?: string;
}

export interface SentinelEmailCheckResult {
  email: string;
  breachCount: number;
  breachNames: string[];
  checkedAtIso: string;
}

export interface SentinelSnapshot {
  runAtIso: string;
  trigger: 'cron' | 'manual';
  domains: SentinelDomainCheckResult[];
  emails: SentinelEmailCheckResult[];
  newAlertsCount: number;
  summaryFr: string;
}

export interface SentinelConfig {
  ownerId: string;
  monitoredDomains: string[];
  monitoredEmails: string[];
  autoTriageEnabled: boolean;
  pushEnabled: boolean;
}

export interface SentinelDiffItem {
  id: string;
  kind: 'new_breach' | 'https_down' | 'tls_expiring' | 'grade_drop' | 'dns_drift';
  target: string;
  title: string;
  detail: string;
  severity: 'critical' | 'high' | 'medium';
  category: SecurityAlert['category'];
  exposedData: string[];
  remediation: string;
}

const GRADE_RANK: Record<SentinelDomainCheckResult['grade'], number> = {
  'A+': 6,
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
};

function shortDeterministicHash(input: string): string {
  // FNV-1a 64-bit hex digest (deterministic, no Node crypto dependency for browser/server sharing)
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c ^ (i & 0xff);
    h2 = Math.imul(h2, 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
}

export function normalizeSentinelDomain(raw: string): string | null {
  let clean = raw.trim().toLowerCase();
  if (!clean) return null;
  clean = clean.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
  if (
    !clean ||
    clean === 'localhost' ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.localhost') ||
    !clean.includes('.') ||
    /^[\d.]+$/.test(clean) ||
    !/^[a-z0-9.-]{3,120}$/.test(clean)
  ) {
    return null;
  }
  return clean;
}

export function diffSentinelSnapshots(
  previous: SentinelSnapshot | null,
  current: SentinelSnapshot
): SentinelDiffItem[] {
  const diffs: SentinelDiffItem[] = [];
  const prevDomains = new Map((previous?.domains || []).map((d) => [d.hostname.toLowerCase(), d]));
  const prevEmails = new Map((previous?.emails || []).map((e) => [e.email.toLowerCase(), e]));

  for (const emailItem of current.emails) {
    const key = emailItem.email.toLowerCase();
    const prev = prevEmails.get(key);
    const prevSet = new Set((prev?.breachNames || []).map((n) => n.toLowerCase()));
    const freshBreaches = emailItem.breachNames.filter((n) => !prevSet.has(n.toLowerCase()));

    if (freshBreaches.length > 0) {
      diffs.push({
        id: `sent_br_${shortDeterministicHash(`${key}|${freshBreaches.slice().sort().join(',')}`)}`,
        kind: 'new_breach',
        target: emailItem.email,
        title: `Nouvelle fuite détectée · ${emailItem.email}`,
        detail: `${freshBreaches.length} nouvelle(s) base(s) compromise(s) : ${freshBreaches.slice(0, 4).join(', ')}`,
        severity: freshBreaches.length >= 2 ? 'critical' : 'high',
        category: 'breach',
        exposedData: freshBreaches.slice(0, 5),
        remediation: `Changez le mot de passe des comptes liés à ${emailItem.email} et activez la double authentification.`,
      });
    }
  }

  for (const dom of current.domains) {
    const key = dom.hostname.toLowerCase();
    const prev = prevDomains.get(key);

    if (!dom.httpsOk) {
      diffs.push({
        id: `sent_down_${shortDeterministicHash(`${key}|https_down`)}`,
        kind: 'https_down',
        target: dom.hostname,
        title: `Site inaccessible en HTTPS · ${dom.hostname}`,
        detail: dom.error || `Statut HTTP ${dom.httpStatus || 0} ou délai dépassé lors du contrôle 24/7.`,
        severity: 'critical',
        category: 'tracker',
        exposedData: ['HTTPS / TLS'],
        remediation: `Vérifiez l’état de l’hébergement et du certificat TLS pour ${dom.hostname}.`,
      });
      continue;
    }

    if (dom.tlsDaysRemaining !== null && dom.tlsDaysRemaining <= 14) {
      diffs.push({
        id: `sent_tls_${shortDeterministicHash(`${key}|tls_${dom.tlsDaysRemaining <= 3 ? 'crit' : 'warn'}`)}`,
        kind: 'tls_expiring',
        target: dom.hostname,
        title: `Certificat TLS bientôt expiré · ${dom.hostname}`,
        detail: `Le certificat HTTPS expire dans ${dom.tlsDaysRemaining} jour(s) (${dom.tlsIssuer || 'émetteur inconnu'}).`,
        severity: dom.tlsDaysRemaining <= 5 ? 'critical' : 'high',
        category: 'tracker',
        exposedData: [`TLS (${dom.tlsDaysRemaining}j)`],
        remediation: `Renouvelez le certificat SSL/TLS de ${dom.hostname} ou vérifiez le challenge ACME.`,
      });
    }

    const prevRank = prev ? GRADE_RANK[prev.grade] : null;
    const curRank = GRADE_RANK[dom.grade];
    if ((prevRank !== null && curRank < prevRank && curRank <= GRADE_RANK.C) || (!prev && dom.grade === 'F')) {
      diffs.push({
        id: `sent_grade_${shortDeterministicHash(`${key}|grade_${dom.grade}`)}`,
        kind: 'grade_drop',
        target: dom.hostname,
        title: `Baisse de posture HTTP/TLS · ${dom.hostname} (${dom.grade})`,
        detail: prev
          ? `La note de sécurité est passée de ${prev.grade} (${prev.score}/100) à ${dom.grade} (${dom.score}/100).`
          : `Note critique ${dom.grade} (${dom.score}/100) relevée lors du contrôle initial.`,
        severity: dom.grade === 'F' ? 'high' : 'medium',
        category: 'tracker',
        exposedData: [`Note ${dom.grade}`],
        remediation: `Ajoutez les en-têtes HSTS, CSP et X-Content-Type-Options sur ${dom.hostname}.`,
      });
    }

    if (prev) {
      const prevA = prev.dnsA.slice().sort().join(',');
      const curA = dom.dnsA.slice().sort().join(',');
      const prevCname = prev.dnsCname.slice().sort().join(',');
      const curCname = dom.dnsCname.slice().sort().join(',');
      if ((prevA || curA) && prevA !== curA && curA) {
        diffs.push({
          id: `sent_dns_${shortDeterministicHash(`${key}|a_${curA}`)}`,
          kind: 'dns_drift',
          target: dom.hostname,
          title: `Changement DNS détecté · ${dom.hostname}`,
          detail: `Enregistrements A modifiés (${prevA || 'aucun'} → ${curA}).`,
          severity: 'high',
          category: 'tracker',
          exposedData: ['DNS A'],
          remediation: `Vérifiez dans Cloudflare que cette modification DNS sur ${dom.hostname} est bien voulue.`,
        });
      } else if ((prevCname || curCname) && prevCname !== curCname && curCname) {
        diffs.push({
          id: `sent_cname_${shortDeterministicHash(`${key}|cname_${curCname}`)}`,
          kind: 'dns_drift',
          target: dom.hostname,
          title: `Changement CNAME détecté · ${dom.hostname}`,
          detail: `Cible CNAME modifiée (${prevCname || 'aucun'} → ${curCname}).`,
          severity: 'high',
          category: 'tracker',
          exposedData: ['DNS CNAME'],
          remediation: `Vérifiez dans Cloudflare que le CNAME de ${dom.hostname} n’a pas été détourné.`,
        });
      }
    }
  }

  return diffs;
}

export function buildSentinelAlerts(
  diffs: SentinelDiffItem[],
  ownerId: string,
  runAtIso: string
): SecurityAlert[] {
  const detectedAt = new Date(runAtIso).toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
  return diffs.slice(0, 15).map((diff) => ({
    id: diff.id,
    ownerId,
    title: diff.title.slice(0, 140),
    source: 'Sentinelle 24/7',
    identifier: diff.target.slice(0, 160),
    severity: diff.severity,
    category: diff.category,
    exposedData: diff.exposedData.slice(0, 10),
    status: 'active',
    detectedAt,
    remediation: diff.remediation.slice(0, 300),
  }));
}

export function buildSentinelSummaryFr(
  domains: SentinelDomainCheckResult[],
  emails: SentinelEmailCheckResult[],
  diffsCount: number
): string {
  const okDomains = domains.filter((d) => d.httpsOk).length;
  const breachedEmails = emails.filter((e) => e.breachCount > 0).length;
  if (diffsCount === 0) {
    return `${okDomains}/${domains.length} sites HTTPS sains · ${emails.length} email(s) surveillé(s) (${breachedEmails} déjà référencé(s)) · aucun changement critique.`;
  }
  return `${diffsCount} alerte(s) nouvelle(s) relevée(s) sur ${domains.length} sites et ${emails.length} email(s).`;
}
