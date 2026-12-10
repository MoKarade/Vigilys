export type NavSection = 'overview' | 'connect' | 'control' | 'tools' | 'journal';

export type ToolTab =
  | 'passwords'
  | 'twofactor'
  | 'vault'
  | 'phishing'
  | 'network'
  | 'files'
  | 'privacy'
  | 'audit';

export type ThemeMode = 'dark';

export interface ExtensionRules {
  ads: boolean;
  fingerprinting: boolean;
  analytics: boolean;
  cookies: boolean;
  cryptominers: boolean;
  social: boolean;
}

export interface UserSecurityProfile {
  ownerId: string;
  displayName: string;
  email: string;
  theme: ThemeMode;
  twoFactorEnabled: boolean;
  twoFactorSecret: string;
  recoveryCodesCount: number;
  weeklyDigestEnabled: boolean;
  realtimeAlertsEnabled: boolean;
  vaultVerifier: string;
  extensionEnabled: boolean;
  extensionRules: ExtensionRules;
  extensionAllowlist: string[];
  extensionBlocklist: string[];
  monitoredIdentifiers: string[];
}

export type BrokerStatus = 'exposed' | 'requested' | 'verifying' | 'removed';

export interface BrokerRequest {
  id: string;
  ownerId: string;
  name: string;
  category: string;
  region: string;
  status: BrokerStatus;
  exposedFields: string[];
  legalBasis: string;
  lastChecked: string;
}

export type PasswordStrengthTier = 'weak' | 'fair' | 'strong';

export interface ConnectedService {
  id: string;
  ownerId: string;
  name: string;
  category: string;
  accountEmail: string;
  passwordStrength: PasswordStrengthTier;
  passwordReused: boolean;
  twoFactorEnabled: boolean;
  privacyScore: number;
  breachCount: number;
  trackersBlocked: number;
  lastAudited: string;
}

export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low';
export type AlertCategory = 'breach' | 'broker' | 'password' | 'social' | 'tracker';
export type AlertStatus = 'active' | 'acknowledged' | 'resolved';

export interface SecurityAlert {
  id: string;
  ownerId: string;
  title: string;
  source: string;
  identifier: string;
  severity: AlertSeverity;
  category: AlertCategory;
  exposedData: string[];
  status: AlertStatus;
  detectedAt: string;
  remediation: string;
}

export interface SocialPrivacyCheck {
  id: string;
  ownerId: string;
  platform: string;
  settingName: string;
  riskLevel: 'high' | 'medium' | 'low';
  currentState: string;
  recommendedState: string;
  hardened: boolean;
}

export type VaultItemCategory = 'note' | 'identity' | 'recovery' | 'document';

export interface EncryptedVaultItem {
  id: string;
  ownerId: string;
  title: string;
  category: VaultItemCategory;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  cipher: 'AES-256-GCM';
  iv: string;
  salt: string;
  ciphertext: string;
  createdAtIso: string;
}

export interface ScoreSnapshot {
  timestampIso: string;
  dateLabel: string;
  fullDate: string;
  score: number;
  label: string;
}

export interface WeeklySnapshot {
  weekId: string;
  label: string;
  dateRange: string;
  score: number;
  brokersRemoved: number;
  trackersBlocked: number;
  breachesResolved: number;
  passwordsHardened: number;
}

export interface PasswordAnalysisResult {
  score: number;
  tier: PasswordStrengthTier;
  label: string;
  entropyBits: number;
  crackTimeLabel: string;
  checks: {
    length: boolean;
    uppercase: boolean;
    lowercase: boolean;
    digits: boolean;
    symbols: boolean;
    noCommonPattern: boolean;
  };
  warnings: string[];
}

export interface SecuritySummary {
  globalScore: number | null;
  connectedSourcesCount: number;
  googleConnectedCount: number;
  pillars: {
    google: number | null;
    brokers: number | null;
    passwords: number | null;
    breaches: number | null;
    social: number | null;
    protection: number | null;
  };
  exposedBrokers: number;
  removedBrokers: number;
  activeAlerts: number;
  criticalAlerts: number;
  weakOrReusedPasswords: number;
  servicesWith2FA: number;
  totalServices: number;
  hardenedSocialChecks: number;
  totalSocialChecks: number;
  totalTrackersBlocked: number;
}
