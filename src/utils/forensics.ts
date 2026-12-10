/**
 * Deep Breach Forensics (Qui / Quand / Pourquoi / Chronologie / Données exposées / Actions),
 * Live Email Domain DNS Security Inspection (SPF / DMARC via DoH),
 * Broker Exposure Mapping, and Automated Password Rotation Generator.
 */

import type {
  BrokerRequest,
  ConnectedService,
  NavSection,
  SecurityAlert,
  ToolTab,
  UserSecurityProfile,
} from '../types/security';
import { BROKER_DIRECTORY_SUGGESTIONS } from '../data/seedData';
import { analyzePassword, generateSecurePassword } from './security';

export interface BreachForensicDossier {
  who: string;
  when: string;
  why: string;
  vector: string;
  technicalClass: string;
  affectedScope: string;
  severityScore: number;
  exposedData: string[];
  exposedFieldsDetailed: Array<{
    field: string;
    risk: 'Critique' | 'Élevé' | 'Modéré';
  }>;
  impact: 'Critique' | 'Élevé' | 'Modéré' | 'Faible';
  timeline: Array<{
    step: string;
    detail: string;
  }>;
  remediationSteps: string[];
  quickAction: {
    label: string;
    section: NavSection;
    tool?: ToolTab;
  } | null;
}

export interface EmailDomainAuditResult {
  identifier: string;
  domain: string;
  hasSpf: boolean;
  hasDmarc: boolean;
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing';
  dnsCheckedLive: boolean;
  riskScore: number; // 0 = safe, 100 = high exposure
  findings: Array<{
    title: string;
    why: string;
    exposedData: string[];
    severity: 'critical' | 'high' | 'medium' | 'low';
  }>;
}

export interface BrokerExposureMatch {
  name: string;
  category: string;
  region: string;
  exposedFields: string[];
  whyCollected: string;
  matchedSource: string;
}

export interface RotatedPasswordEntry {
  serviceId: string;
  serviceName: string;
  accountEmail: string;
  newPassword: string;
  entropyBits: number;
}

function classifyFieldRisk(field: string): 'Critique' | 'Élevé' | 'Modéré' {
  const lower = field.toLowerCase();
  if (
    lower.includes('mot de passe') ||
    lower.includes('accès') ||
    lower.includes('sha-1') ||
    lower.includes('clé') ||
    lower.includes('token')
  ) {
    return 'Critique';
  }
  if (
    lower.includes('email') ||
    lower.includes('téléphone') ||
    lower.includes('usurpation') ||
    lower.includes('fichier') ||
    lower.includes('session')
  ) {
    return 'Élevé';
  }
  return 'Modéré';
}

/**
 * Generates a rich, structured forensic breakdown (Who / When / Why / Timeline / Data / Quick Action)
 * for any real SecurityAlert without requiring extra database schema columns.
 */
export function buildAlertForensics(alert: SecurityAlert): BreachForensicDossier {
  const impactMap: Record<SecurityAlert['severity'], BreachForensicDossier['impact']> = {
    critical: 'Critique',
    high: 'Élevé',
    medium: 'Modéré',
    low: 'Faible',
  };

  const severityScoreMap: Record<SecurityAlert['severity'], number> = {
    critical: 95,
    high: 76,
    medium: 52,
    low: 28,
  };

  const baseData = alert.exposedData.length > 0 ? alert.exposedData : ['Identifiant'];
  const scope = alert.identifier || alert.source || 'Compte connecté';
  const detectedWhen = alert.detectedAt || 'Détection récente';

  if (alert.category === 'password') {
    const exposedData = [...new Set([...baseData, 'Mot de passe', 'Accès compte'])];
    return {
      who: alert.source || 'Have I Been Pwned',
      when: detectedWhen,
      why: 'Ce mot de passe figure dans des bases de fuites publiques vérifiées localement par empreinte SHA-1 (k-anonymity, sans jamais transmettre le mot de passe). Des robots automatisés testent en continu ces combinaisons sur les services bancaires, emails et cloud.',
      vector: 'Fuite de base de données / Credential stuffing',
      technicalClass: 'Exposition d’identifiants · SHA-1 k-Anonymity',
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData,
      exposedFieldsDetailed: exposedData.map((field) => ({
        field,
        risk: classifyFieldRisk(field),
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: 'Compromission externe', detail: 'Mot de passe publié dans une fuite référencée.' },
        { step: 'Vérification locale', detail: `Empreinte détectée (${scope}) sans exposition en clair.` },
        { step: 'Alerte Vigilys', detail: `Signalement enregistré le ${detectedWhen}.` },
        { step: 'Remédiation', detail: 'Remplacer la clé et activer la 2FA TOTP.' },
      ],
      remediationSteps: [
        'Régénérer immédiatement un mot de passe unique (20+ caractères)',
        'Activer la double authentification (2FA TOTP) sur le compte concerné',
        'Révoquer les sessions et appareils connectés inconnus',
      ],
      quickAction: {
        label: 'Régénérer dans Clés',
        section: 'tools',
        tool: 'passwords',
      },
    };
  }

  if (alert.category === 'broker') {
    return {
      who: alert.source || 'Courtier de données',
      when: detectedWhen,
      why: 'Collecte commerciale de profil par recoupement de cookies publicitaires, annuaires publics et échanges partenaires marketing tiers (RTB).',
      vector: 'Agrégation & revente publicitaire (RTB)',
      technicalClass: 'Courtage de données · RGPD Art. 17',
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData: baseData,
      exposedFieldsDetailed: baseData.map((field) => ({
        field,
        risk: classifyFieldRisk(field),
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: 'Collecte tierce', detail: `Recoupement détecté autour de ${scope}.` },
        { step: 'Indexation courtier', detail: `Champs exposés : ${baseData.join(', ')}.` },
        { step: 'Détection Vigilys', detail: `Identifié lors de l’audit du ${detectedWhen}.` },
        { step: 'Droit à l’effacement', detail: 'Envoyer la demande RGPD Art. 17 (délai légal 30 jours).' },
      ],
      remediationSteps: [
        'Envoyer la demande d’effacement RGPD Art. 17',
        'Activer les 6 boucliers anti-traqueurs pour couper la ré-indexation',
      ],
      quickAction: {
        label: 'Gérer les courtiers',
        section: 'tools',
        tool: 'privacy',
      },
    };
  }

  if (alert.category === 'social') {
    return {
      who: alert.source || 'Service connecté',
      when: detectedWhen,
      why: 'Partages publics ou autorisations trop permissives exposant des documents, liens ou métadonnées au-delà de votre cercle privé.',
      vector: 'Exposition par configuration / partage ouvert',
      technicalClass: 'Contrôle d’accès · Visibilité publique',
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData: baseData,
      exposedFieldsDetailed: baseData.map((field) => ({
        field,
        risk: classifyFieldRisk(field),
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: 'Partage détecté', detail: `Accès ouvert relevé sur ${alert.source}.` },
        { step: 'Audit automatique', detail: `Inspection en lecture seule effectuée le ${detectedWhen}.` },
        { step: 'Exposition potentielle', detail: `Éléments concernés : ${baseData.join(', ')}.` },
        { step: 'Durcissement', detail: 'Limiter le partage aux personnes explicitement invitées.' },
      ],
      remediationSteps: [
        'Restreindre les partages publics aux personnes invitées',
        'Révoquer les applications tierces inutilisées',
      ],
      quickAction: {
        label: 'Durcir dans Vie privée',
        section: 'tools',
        tool: 'privacy',
      },
    };
  }

  // Default: breach / dark web / Gmail security finding
  const isGmail = alert.source.toLowerCase().includes('gmail');
  const isDns =
    alert.source.toLowerCase().includes('dark web') ||
    alert.source.toLowerCase().includes('domaine');

  return {
    who: alert.source || 'Surveillance Dark Web',
    when: detectedWhen,
    why: isGmail
      ? 'Google a enregistré des alertes de sécurité ou tentatives de connexion inhabituelles dans votre boîte Gmail.'
      : isDns
        ? 'Exposition potentielle détectée lors de l’inspection DNS en direct des protections anti-usurpation (SPF/DMARC) sur votre domaine email.'
        : 'Identifiant détecté dans un incident de sécurité ou une fuite tierce nécessitant une rotation rapide de vos accès.',
    vector: isGmail
      ? 'Tentative d’accès non autorisé / Phishing'
      : isDns
        ? 'Usurpation d’identité / Spoofing email'
        : 'Compromission tierce / Revente de données',
    technicalClass: isGmail
      ? 'Activité suspecte · Compte Google'
      : isDns
        ? 'Posture domaine · SPF / DMARC'
        : 'Fuite d’identifiant · Dark Web',
    affectedScope: scope,
    severityScore: severityScoreMap[alert.severity],
    exposedData: baseData,
    exposedFieldsDetailed: baseData.map((field) => ({
      field,
      risk: classifyFieldRisk(field),
    })),
    impact: impactMap[alert.severity],
    timeline: [
      {
        step: isGmail ? 'Signal Google' : isDns ? 'Audit DNS en direct' : 'Surface détectée',
        detail: `Analyse effectuée sur ${scope}.`,
      },
      {
        step: 'Qualification du risque',
        detail: `Gravité évaluée à ${severityScoreMap[alert.severity]}/100 (${impactMap[alert.severity]}).`,
      },
      {
        step: 'Alerte temps réel',
        detail: `Remontée dans Vigilys le ${detectedWhen}.`,
      },
      {
        step: 'Protection recommandée',
        detail: alert.remediation || 'Vérifier les accès récents et renforcer la 2FA.',
      },
    ],
    remediationSteps: [
      alert.remediation || 'Vérifier les accès récents et renforcer le mot de passe',
      'Activer la 2FA TOTP sur tous les comptes associés à cet email',
      'Surveiller les prochaines tentatives via les scans automatiques',
    ],
    quickAction: {
      label: 'Sécuriser avec 2FA',
      section: 'tools',
      tool: 'twofactor',
    },
  };
}

/**
 * Pure parser for SPF / DMARC TXT DNS records.
 */
export function evaluateDnsRecords(
  identifier: string,
  domain: string,
  spfRecords: string[],
  dmarcRecords: string[],
  dnsCheckedLive: boolean
): EmailDomainAuditResult {
  const hasSpf = spfRecords.some((r) => /v=spf1/i.test(r));
  const dmarcTxt = dmarcRecords.find((r) => /v=DMARC1/i.test(r)) || '';
  const hasDmarc = Boolean(dmarcTxt);

  let dmarcPolicy: EmailDomainAuditResult['dmarcPolicy'] = 'missing';
  if (hasDmarc) {
    if (/p=reject/i.test(dmarcTxt)) dmarcPolicy = 'reject';
    else if (/p=quarantine/i.test(dmarcTxt)) dmarcPolicy = 'quarantine';
    else dmarcPolicy = 'none';
  }

  const findings: EmailDomainAuditResult['findings'] = [];
  let riskScore = 10;

  if (dnsCheckedLive && !hasDmarc) {
    riskScore += 40;
    findings.push({
      title: `Domaine ${domain} sans protection DMARC`,
      why: 'Sans enregistrement DMARC, un attaquant peut usurper plus facilement votre domaine pour du phishing ciblé.',
      exposedData: ['Adresse email', 'Usurpation expéditeur'],
      severity: 'high',
    });
  } else if (dnsCheckedLive && dmarcPolicy === 'none') {
    riskScore += 18;
    findings.push({
      title: `DMARC permissif (p=none) sur ${domain}`,
      why: 'La politique DMARC observe sans bloquer les emails usurpés.',
      exposedData: ['Adresse email'],
      severity: 'medium',
    });
  }

  if (dnsCheckedLive && !hasSpf) {
    riskScore += 25;
    findings.push({
      title: `Absence de filtre SPF sur ${domain}`,
      why: 'Aucun serveur d’envoi officiel déclaré dans le DNS du domaine.',
      exposedData: ['Domaine email'],
      severity: 'medium',
    });
  }

  return {
    identifier,
    domain,
    hasSpf,
    hasDmarc,
    dmarcPolicy,
    dnsCheckedLive,
    riskScore: Math.min(100, riskScore),
    findings,
  };
}

async function queryDohTxt(hostname: string): Promise<{ ok: boolean; records: string[] }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3200);
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=TXT`,
      {
        headers: { Accept: 'application/dns-json' },
        signal: controller.signal,
      }
    );
    if (!res.ok) return { ok: false, records: [] };
    const data = (await res.json()) as { Answer?: Array<{ data?: string }> };
    const records = (data.Answer || [])
      .map((a) => (a.data || '').replace(/^"|"$/g, ''))
      .filter(Boolean);
    return { ok: true, records };
  } catch {
    return { ok: false, records: [] };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Live Email Domain DNS Inspection (SPF / DMARC via DoH) strictly for user-shared email identifiers.
 */
export async function inspectEmailDomainSecurity(
  identifier: string
): Promise<EmailDomainAuditResult> {
  const clean = identifier.trim().toLowerCase();
  const domain = clean.includes('@') ? clean.split('@')[1] || '' : clean;

  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) {
    return {
      identifier: clean,
      domain: domain || 'inconnu',
      hasSpf: false,
      hasDmarc: false,
      dmarcPolicy: 'missing',
      dnsCheckedLive: false,
      riskScore: 0,
      findings: [],
    };
  }

  const [spfRes, dmarcRes] = await Promise.all([
    queryDohTxt(domain),
    queryDohTxt(`_dmarc.${domain}`),
  ]);

  const dnsCheckedLive = spfRes.ok || dmarcRes.ok;
  return evaluateDnsRecords(clean, domain, spfRes.records, dmarcRes.records, dnsCheckedLive);
}

/**
 * Curated local data-broker directory suggestions based on user-shared sources
 * (emails, services, Google Workspace) — NOT a live dark-web or broker database scan.
 * Returns [] when the user hasn't shared any source yet.
 */
export function buildBrokerDeepScan(
  profile: UserSecurityProfile,
  services: ConnectedService[],
  existingBrokers: BrokerRequest[],
  googleConnectedCount: number
): BrokerExposureMatch[] {
  const hasAnySource =
    profile.monitoredIdentifiers.length > 0 ||
    services.length > 0 ||
    googleConnectedCount > 0;

  if (!hasAnySource) return [];

  const existingNames = new Set(existingBrokers.map((b) => b.name.toLowerCase()));
  const primaryEmail =
    profile.monitoredIdentifiers[0] ||
    profile.email ||
    services[0]?.accountEmail ||
    'Source déclarée';
  const hasSocial = services.some((s) =>
    ['instagram', 'linkedin', 'facebook', 'x', 'tiktok'].includes(s.name.toLowerCase())
  );

  const reasonsByBroker: Record<string, string> = {
    Acxiom: 'Suggestion du répertoire · recoupement marketing d’adresses email et profils consommateurs',
    Criteo: 'Suggestion du répertoire · reciblage publicitaire inter-sites via cookies et identifiants',
    Spokeo: 'Suggestion du répertoire · agrégation d’annuaires publics et profils sociaux',
    'Oracle BlueKai': 'Suggestion du répertoire · profilage comportemental via empreinte navigateur et email haché',
    LiveRamp: 'Suggestion du répertoire · correspondance d’identité publicitaire sur email',
  };

  const matches: BrokerExposureMatch[] = [];

  for (const candidate of BROKER_DIRECTORY_SUGGESTIONS) {
    if (existingNames.has(candidate.name.toLowerCase())) continue;

    if (candidate.name === 'Spokeo' && !hasSocial && services.length < 2) continue;
    if (
      candidate.name === 'Oracle BlueKai' &&
      !hasSocial &&
      googleConnectedCount === 0 &&
      services.length < 2
    ) {
      continue;
    }

    matches.push({
      name: candidate.name,
      category: candidate.category,
      region: candidate.region,
      exposedFields: candidate.exposedFields,
      whyCollected: reasonsByBroker[candidate.name] || 'Courtage de données publicitaires',
      matchedSource: primaryEmail,
    });
  }

  return matches;
}

/**
 * Generates fresh 20-character CSPRNG passwords for every weak or reused connected service.
 * Kept strictly ephemeral in RAM so the user can copy them before applying them to their accounts.
 */
export function generatePasswordRotationBatch(
  services: ConnectedService[]
): RotatedPasswordEntry[] {
  const targets = services.filter((s) => s.passwordStrength !== 'strong' || s.passwordReused);
  return targets.map((svc) => {
    const newPassword = generateSecurePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    const analysis = analyzePassword(newPassword);
    return {
      serviceId: svc.id,
      serviceName: svc.name,
      accountEmail: svc.accountEmail,
      newPassword,
      entropyBits: Math.round(analysis.entropyBits),
    };
  });
}
