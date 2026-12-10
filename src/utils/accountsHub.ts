import type { ConnectedService } from '../types/security';
import type { GoogleServiceAuditItem } from './googleWorkspace';

export type AccountFilterMode = 'all' | 'attention' | 'no2fa' | 'secured';

export interface ServiceHealthAssessment {
  score: number;
  tier: 'strong' | 'watch' | 'risk';
  statusLabel: string;
  nextStepLabel: string;
  needsPasswordUpgrade: boolean;
  needs2FA: boolean;
  officialSecurityUrl: string | null;
}

export interface AccountsPortfolioSummary {
  totalServices: number;
  securedCount: number;
  needsAttentionCount: number;
  without2FACount: number;
  weakOrReusedCount: number;
  averageHealthScore: number | null;
  googleConnectedCount: number;
  googleTotalCount: number;
  monitoredEmailsCount: number;
}

const OFFICIAL_SECURITY_URLS: Record<string, string> = {
  'apple icloud': 'https://account.apple.com/account/manage',
  apple: 'https://account.apple.com/account/manage',
  icloud: 'https://account.apple.com/account/manage',
  proton: 'https://account.proton.me/u/0/mail/account-password',
  microsoft: 'https://account.microsoft.com/security',
  github: 'https://github.com/settings/security',
  instagram: 'https://accountscenter.instagram.com/password_and_security/',
  linkedin: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security',
  google: 'https://myaccount.google.com/security',
  amazon: 'https://www.amazon.fr/a/settings/approval',
  paypal: 'https://www.paypal.com/myaccount/security/',
  discord: 'https://discord.com/channels/@me',
  whatsapp: 'https://faq.whatsapp.com/1278661612895630/',
};

export function getOfficialSecurityUrl(serviceName: string): string | null {
  const normalized = serviceName.trim().toLowerCase();
  if (OFFICIAL_SECURITY_URLS[normalized]) {
    return OFFICIAL_SECURITY_URLS[normalized];
  }
  for (const [key, url] of Object.entries(OFFICIAL_SECURITY_URLS)) {
    if (normalized.includes(key)) {
      return url;
    }
  }
  return null;
}

export function computeServiceHealth(service: ConnectedService): ServiceHealthAssessment {
  let score = 10;

  if (service.passwordStrength === 'strong') score += 50;
  else if (service.passwordStrength === 'fair') score += 28;
  else score += 8;

  if (service.passwordReused) score -= 22;
  if (service.twoFactorEnabled) score += 40;
  if (service.breachCount > 0) score -= Math.min(35, service.breachCount * 18);

  score = Math.max(0, Math.min(100, score));

  const needsPasswordUpgrade =
    service.passwordStrength !== 'strong' || service.passwordReused;
  const needs2FA = !service.twoFactorEnabled;

  const tier: ServiceHealthAssessment['tier'] =
    score >= 82 && !needsPasswordUpgrade && !needs2FA
      ? 'strong'
      : score >= 52
        ? 'watch'
        : 'risk';

  const statusLabel =
    tier === 'strong'
      ? 'Protégé'
      : tier === 'watch'
        ? 'À renforcer'
        : 'Exposé';

  const nextStepLabel = service.passwordReused
    ? 'Remplacer le mot de passe réutilisé'
    : needsPasswordUpgrade && needs2FA
      ? 'Renforcer le mot de passe + activer 2FA'
      : needs2FA
        ? 'Activer la double authentification (2FA)'
        : needsPasswordUpgrade
          ? 'Passer à un mot de passe fort unique'
          : 'Protection optimale active';

  return {
    score,
    tier,
    statusLabel,
    nextStepLabel,
    needsPasswordUpgrade,
    needs2FA,
    officialSecurityUrl: getOfficialSecurityUrl(service.name),
  };
}

export function summarizeAccountsPortfolio(
  services: ConnectedService[],
  googleServices: GoogleServiceAuditItem[],
  monitoredEmailsCount: number
): AccountsPortfolioSummary {
  const googleConnectedCount = googleServices.filter((g) => g.status === 'connected').length;

  if (services.length === 0) {
    return {
      totalServices: 0,
      securedCount: 0,
      needsAttentionCount: 0,
      without2FACount: 0,
      weakOrReusedCount: 0,
      averageHealthScore: null,
      googleConnectedCount,
      googleTotalCount: Math.max(5, googleServices.length),
      monitoredEmailsCount,
    };
  }

  let scoreSum = 0;
  let securedCount = 0;
  let without2FACount = 0;
  let weakOrReusedCount = 0;

  for (const svc of services) {
    const assessment = computeServiceHealth(svc);
    scoreSum += assessment.score;
    if (assessment.tier === 'strong') securedCount += 1;
    if (assessment.needs2FA) without2FACount += 1;
    if (assessment.needsPasswordUpgrade) weakOrReusedCount += 1;
  }

  return {
    totalServices: services.length,
    securedCount,
    needsAttentionCount: services.length - securedCount,
    without2FACount,
    weakOrReusedCount,
    averageHealthScore: Math.round(scoreSum / services.length),
    googleConnectedCount,
    googleTotalCount: Math.max(5, googleServices.length),
    monitoredEmailsCount,
  };
}

export function filterAndSortServices(
  services: ConnectedService[],
  filter: AccountFilterMode,
  query: string
): Array<{ service: ConnectedService; health: ServiceHealthAssessment }> {
  const normalizedQuery = query.trim().toLowerCase();

  return services
    .map((service) => ({
      service,
      health: computeServiceHealth(service),
    }))
    .filter(({ service, health }) => {
      if (filter === 'attention' && health.tier === 'strong') return false;
      if (filter === 'no2fa' && !health.needs2FA) return false;
      if (filter === 'secured' && health.tier !== 'strong') return false;

      if (normalizedQuery) {
        const hay = `${service.name} ${service.category} ${service.accountEmail}`.toLowerCase();
        if (!hay.includes(normalizedQuery)) return false;
      }
      return true;
    })
    .sort((a, b) => {
      // Surface weakest / most urgent accounts first
      if (a.health.score !== b.health.score) {
        return a.health.score - b.health.score;
      }
      return a.service.name.localeCompare(b.service.name, 'fr');
    });
}
