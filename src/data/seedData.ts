import type {
  BrokerRequest,
  ConnectedService,
  SecurityAlert,
  SocialPrivacyCheck,
  UserSecurityProfile,
} from '../types/security';

export const LOCAL_OWNER_ID = 'local_device';
export const DEMO_OWNER_ID = LOCAL_OWNER_ID;

export const HUMAN_SHIELD_IMAGE = '/src/assets/images/human_shield_emblem_1796835567442.jpg';
export const HUMAN_SANCTUARY_IMAGE = '/src/assets/images/human_sanctuary_light_1796835566721.jpg';

// Zero fake data: workspace starts completely clean until the user connects or shares real data.
export const INITIAL_PROFILE: UserSecurityProfile = {
  ownerId: LOCAL_OWNER_ID,
  displayName: '',
  email: '',
  theme: 'dark',
  twoFactorEnabled: false,
  twoFactorSecret: '',
  recoveryCodesCount: 0,
  weeklyDigestEnabled: false,
  realtimeAlertsEnabled: true,
  vaultVerifier: '',
  extensionEnabled: false,
  extensionRules: {
    ads: false,
    fingerprinting: false,
    analytics: false,
    cookies: false,
    cryptominers: false,
    social: false,
  },
  extensionAllowlist: [],
  extensionBlocklist: [],
  monitoredIdentifiers: [],
};

export const INITIAL_BROKERS: BrokerRequest[] = [];
export const INITIAL_SERVICES: ConnectedService[] = [];
export const INITIAL_ALERTS: SecurityAlert[] = [];
export const INITIAL_SOCIAL_AUDITS: SocialPrivacyCheck[] = [];

// Opt-in checklists only added when the user explicitly selects a platform they use.
export interface SocialAuditTemplate {
  platform: string;
  checks: Array<{
    settingName: string;
    riskLevel: 'high' | 'medium' | 'low';
    currentState: string;
    recommendedState: string;
  }>;
}

export const SOCIAL_PLATFORM_TEMPLATES: SocialAuditTemplate[] = [
  {
    platform: 'Google',
    checks: [
      {
        settingName: 'Activité Web & Applis',
        riskLevel: 'medium',
        currentState: 'Activée',
        recommendedState: 'Auto-suppression 3 mois',
      },
      {
        settingName: 'Annonces personnalisées',
        riskLevel: 'medium',
        currentState: 'Activée',
        recommendedState: 'Désactivée',
      },
    ],
  },
  {
    platform: 'Instagram',
    checks: [
      {
        settingName: 'Activité hors Meta',
        riskLevel: 'high',
        currentState: 'Active',
        recommendedState: 'Déconnectée',
      },
      {
        settingName: 'Géolocalisation',
        riskLevel: 'medium',
        currentState: 'Active',
        recommendedState: 'Désactivée',
      },
    ],
  },
  {
    platform: 'LinkedIn',
    checks: [
      {
        settingName: 'Indexation publique',
        riskLevel: 'high',
        currentState: 'Public',
        recommendedState: 'Membres uniquement',
      },
      {
        settingName: 'Ciblage partenaires',
        riskLevel: 'medium',
        currentState: 'Autorisé',
        recommendedState: 'Désactivé',
      },
    ],
  },
  {
    platform: 'X',
    checks: [
      {
        settingName: 'Partage localisation',
        riskLevel: 'high',
        currentState: 'Activé',
        recommendedState: 'Bloqué',
      },
    ],
  },
  {
    platform: 'Facebook',
    checks: [
      {
        settingName: 'Apps tierces',
        riskLevel: 'medium',
        currentState: 'À vérifier',
        recommendedState: 'Révoquées',
      },
    ],
  },
];

export const BROKER_DIRECTORY_SUGGESTIONS: Array<{
  name: string;
  category: string;
  region: string;
  exposedFields: string[];
}> = [
  { name: 'Acxiom', category: 'Publicité', region: 'UE / US', exposedFields: ['Email', 'Profil'] },
  { name: 'Criteo', category: 'Reciblage', region: 'UE', exposedFields: ['Cookies', 'Navigation'] },
  { name: 'Spokeo', category: 'Annuaire', region: 'US', exposedFields: ['Nom', 'Téléphone'] },
  { name: 'Oracle BlueKai', category: 'Comportement', region: 'UE / US', exposedFields: ['Email haché', 'Appareils'] },
  { name: 'LiveRamp', category: 'Identité', region: 'UE / US', exposedFields: ['Email', 'Mobile ID'] },
];
