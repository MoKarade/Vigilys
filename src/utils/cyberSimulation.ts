import type {
  BrokerRequest,
  ConnectedService,
  EncryptedVaultItem,
  NavSection,
  SecurityAlert,
  SocialPrivacyCheck,
  UserSecurityProfile,
} from '../types/security';
import type { GoogleServiceAuditItem } from './googleWorkspace';

export type AttackScenarioId =
  | 'credential_stuffing'
  | 'spear_phishing'
  | 'aitm_session_hijack'
  | 'tracker_profiling'
  | 'osint_data_harvest'
  | 'cloud_exfiltration';

export type DefenseVerdict = 'blocked' | 'partial' | 'breached' | 'unconnected';

export type RemediationActionId =
  | 'harden_passwords'
  | 'enable_services_2fa'
  | 'enable_account_2fa'
  | 'enable_extension_all'
  | 'remove_exposed_brokers'
  | 'harden_social_all'
  | 'resolve_active_alerts'
  | 'connect_google'
  | 'open_connect'
  | 'open_vault'
  | 'open_twofactor';

export interface AttackPhaseResult {
  id: string;
  phaseLabel: string;
  defenseLayer: string;
  verdict: DefenseVerdict;
  metric: string;
  mitreId?: string;
  attackerVector?: string;
  defenseEvidence?: string;
  affectedItems: string[];
  remediationAction?: RemediationActionId;
  remediationLabel?: string;
}

export interface AttackScenarioDefinition {
  id: AttackScenarioId;
  title: string;
  shortLabel: string;
  mitreTactic: string;
  summary: string;
  severity: 'critical' | 'high' | 'medium';
}

export interface AttackSimulationResult {
  scenario: AttackScenarioDefinition;
  resilienceScore: number | null;
  overallVerdict: DefenseVerdict;
  estimatedTimeToCompromiseFr: string;
  blockedCount: number;
  partialCount: number;
  breachedCount: number;
  unconnectedCount: number;
  phases: AttackPhaseResult[];
}

export interface DefenseSnapshot {
  profile: UserSecurityProfile;
  brokers: BrokerRequest[];
  services: ConnectedService[];
  alerts: SecurityAlert[];
  socialAudits: SocialPrivacyCheck[];
  vaultItems: EncryptedVaultItem[];
  googleServices: GoogleServiceAuditItem[];
  googleWorkspaceConnected: boolean;
  hardwareKeysCount?: number;
  requireHardwareKeyWithPin?: boolean;
  driveBackupEnabled?: boolean;
}

export const ATTACK_SCENARIOS: AttackScenarioDefinition[] = [
  {
    id: 'credential_stuffing',
    title: 'Bourrage d’identifiants (Credential Stuffing)',
    shortLabel: 'Accès',
    mitreTactic: 'TA0006 · Credential Access',
    summary: 'Rejeu automatisé de couples email/mot de passe issus de fuites publiques sur vos comptes.',
    severity: 'critical',
  },
  {
    id: 'spear_phishing',
    title: 'Harponnage ciblé (Spear Phishing)',
    shortLabel: 'Phishing',
    mitreTactic: 'TA0001 · Initial Access',
    summary: 'Usurpation de marque, lien piégé et tentative de collecte d’identifiants par ingénierie sociale.',
    severity: 'critical',
  },
  {
    id: 'aitm_session_hijack',
    title: 'Interception AiTM & Vol de session (Evilginx)',
    shortLabel: 'AiTM / FIDO2',
    mitreTactic: 'TA0009 · Collection & Hijack',
    summary: 'Proxy inverse interceptant mots de passe et codes OTP 6 chiffres — seule une clé FIDO2 liée à l’origine bloque l’attaque.',
    severity: 'critical',
  },
  {
    id: 'tracker_profiling',
    title: 'Pistage publicitaire & Empreinte (Fingerprinting)',
    shortLabel: 'Traqueurs',
    mitreTactic: 'TA0043 · Reconnaissance',
    summary: 'Corrélation inter-sites via cookies tiers, empreinte Canvas/WebGL et pixels sociaux.',
    severity: 'high',
  },
  {
    id: 'osint_data_harvest',
    title: 'Collecte OSINT & Doxxing Courtiers',
    shortLabel: 'Données',
    mitreTactic: 'TA0043 · Gather Victim Info',
    summary: 'Agrégation de vos fiches courtiers, profils sociaux publics et anciennes fuites.',
    severity: 'high',
  },
  {
    id: 'cloud_exfiltration',
    title: 'Exfiltration Cloud & Infostealer local',
    shortLabel: 'Cloud & Coffre',
    mitreTactic: 'TA0010 · Exfiltration',
    summary: 'Tentative d’extraction du coffre local, des fichiers partagés Drive et des secrets en mémoire.',
    severity: 'high',
  },
];

function computePhaseScore(phases: AttackPhaseResult[]): {
  resilienceScore: number | null;
  overallVerdict: DefenseVerdict;
  estimatedTimeToCompromiseFr: string;
  blockedCount: number;
  partialCount: number;
  breachedCount: number;
  unconnectedCount: number;
} {
  const blockedCount = phases.filter((p) => p.verdict === 'blocked').length;
  const partialCount = phases.filter((p) => p.verdict === 'partial').length;
  const breachedCount = phases.filter((p) => p.verdict === 'breached').length;
  const unconnectedCount = phases.filter((p) => p.verdict === 'unconnected').length;

  const evaluatedCount = phases.length - unconnectedCount;
  if (evaluatedCount === 0) {
    return {
      resilienceScore: null,
      overallVerdict: 'unconnected',
      estimatedTimeToCompromiseFr: 'Connectez vos comptes pour mesurer',
      blockedCount,
      partialCount,
      breachedCount,
      unconnectedCount,
    };
  }

  const rawPoints = blockedCount * 100 + partialCount * 55;
  const resilienceScore = Math.round(rawPoints / evaluatedCount);

  let overallVerdict: DefenseVerdict = 'blocked';
  if (breachedCount > 0) {
    overallVerdict = resilienceScore >= 50 ? 'partial' : 'breached';
  } else if (partialCount > 0) {
    overallVerdict = 'partial';
  }

  const estimatedTimeToCompromiseFr =
    overallVerdict === 'blocked' && resilienceScore >= 95
      ? 'Protections actives · risque faible'
      : resilienceScore >= 75
        ? 'Résistance élevée · vérifications mineures'
        : resilienceScore >= 50
          ? 'Risque modéré · actions recommandées'
          : 'Exposition critique · action recommandée';

  return {
    resilienceScore,
    overallVerdict,
    estimatedTimeToCompromiseFr,
    blockedCount,
    partialCount,
    breachedCount,
    unconnectedCount,
  };
}

export function evaluateAttackScenario(
  scenarioId: AttackScenarioId,
  snapshot: DefenseSnapshot
): AttackSimulationResult {
  const scenario = ATTACK_SCENARIOS.find((s) => s.id === scenarioId) || ATTACK_SCENARIOS[0];
  const {
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    googleServices,
    googleWorkspaceConnected,
    hardwareKeysCount = 0,
    requireHardwareKeyWithPin = false,
    driveBackupEnabled = false,
  } = snapshot;

  const activeAlerts = alerts.filter((a) => a.status !== 'resolved');
  const weakServices = services.filter(
    (s) => s.passwordStrength === 'weak' || s.passwordStrength === 'fair'
  );
  const reusedServices = services.filter((s) => s.passwordReused);
  const no2FAServices = services.filter((s) => !s.twoFactorEnabled);
  const exposedBrokers = brokers.filter((b) => b.status === 'exposed');
  const unhardenedSocial = socialAudits.filter((s) => !s.hardened);
  const activeRuleCount = Object.values(profile.extensionRules).filter(Boolean).length;
  const totalRuleCount = Object.keys(profile.extensionRules).length;
  const hasMonitored = profile.monitoredIdentifiers.length > 0 || googleWorkspaceConnected;

  let phases: AttackPhaseResult[] = [];

  if (scenarioId === 'credential_stuffing') {
    phases = [
      {
        id: 'cs_1',
        phaseLabel: 'Fuites',
        defenseLayer: 'Veille',
        mitreId: 'T1589.001',
        attackerVector: 'Extraction de combo-lists publiques associées à vos adresses emails.',
        defenseEvidence: !hasMonitored
          ? 'Aucun identifiant surveillé dans Vigilys.'
          : activeAlerts.length === 0
            ? '0 fuite active non résolue détectée sur vos adresses.'
            : `${activeAlerts.length} alerte(s) active(s) exploitable(s) par rejeu.`,
        verdict: !hasMonitored
          ? 'unconnected'
          : activeAlerts.length === 0
            ? 'blocked'
            : activeAlerts.length === 1
              ? 'partial'
              : 'breached',
        metric: !hasMonitored ? '—' : `${activeAlerts.length}`,
        affectedItems: activeAlerts.map((a) => a.source),
        remediationAction: !hasMonitored
          ? 'connect_google'
          : activeAlerts.length > 0
            ? 'resolve_active_alerts'
            : undefined,
        remediationLabel: !hasMonitored ? 'Connecter' : 'Résoudre',
      },
      {
        id: 'cs_2',
        phaseLabel: 'Mots de passe',
        defenseLayer: 'Comptes',
        mitreId: 'T1110.004',
        attackerVector: 'Test automatisé des mots de passe réutilisés ou faibles sur vos comptes.',
        defenseEvidence:
          services.length === 0
            ? 'Aucun compte ajouté pour mesurer la réutilisation.'
            : reusedServices.length === 0 && weakServices.length === 0
              ? `100% des ${services.length} comptes ont une clé unique et forte.`
              : `${reusedServices.length} réutilisé(s), ${weakServices.length} faible(s).`,
        verdict:
          services.length === 0
            ? 'unconnected'
            : reusedServices.length === 0 && weakServices.length === 0
              ? 'blocked'
              : reusedServices.length > 0
                ? 'breached'
                : 'partial',
        metric:
          services.length === 0
            ? '—'
            : `${services.length - new Set([...reusedServices, ...weakServices]).size}/${services.length}`,
        affectedItems: Array.from(new Set([...reusedServices, ...weakServices].map((s) => s.name))),
        remediationAction:
          services.length === 0
            ? 'open_connect'
            : reusedServices.length > 0 || weakServices.length > 0
              ? 'harden_passwords'
              : undefined,
        remediationLabel: services.length === 0 ? 'Ajouter' : 'Renforcer',
      },
      {
        id: 'cs_3',
        phaseLabel: '2FA Comptes',
        defenseLayer: 'Double facteur',
        mitreId: 'T1078',
        attackerVector: 'Tentative de prise de contrôle directe après validation du mot de passe.',
        defenseEvidence:
          services.length === 0
            ? 'Ajoutez vos comptes pour auditer leur couverture 2FA.'
            : no2FAServices.length === 0
              ? 'Défi TOTP / Passkey exigé sur 100% des comptes.'
              : `${no2FAServices.length} compte(s) sans barrière 2FA.`,
        verdict:
          services.length === 0
            ? 'unconnected'
            : no2FAServices.length === 0
              ? 'blocked'
              : no2FAServices.length <= 2
                ? 'partial'
                : 'breached',
        metric:
          services.length === 0 ? '—' : `${services.length - no2FAServices.length}/${services.length}`,
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction:
          services.length === 0
            ? 'open_connect'
            : no2FAServices.length > 0
              ? 'enable_services_2fa'
              : undefined,
        remediationLabel: services.length === 0 ? 'Ajouter' : 'Activer 2FA',
      },
      {
        id: 'cs_4',
        phaseLabel: '2FA Vigilys',
        defenseLayer: 'TOTP / FIDO2',
        mitreId: 'T1556',
        attackerVector: 'Tentative d’accès à votre centre de contrôle Vigilys.',
        defenseEvidence: profile.twoFactorEnabled
          ? hardwareKeysCount > 0
            ? '2FA RFC 6238 + clé matérielle FIDO2 actives.'
            : '2FA RFC 6238 active sur votre espace.'
          : '2FA Vigilys désactivée — surface exposée.',
        verdict: profile.twoFactorEnabled ? 'blocked' : 'breached',
        metric: profile.twoFactorEnabled ? (hardwareKeysCount > 0 ? 'FIDO2' : 'TOTP') : 'Off',
        affectedItems: profile.twoFactorEnabled ? [] : ['TOTP'],
        remediationAction: !profile.twoFactorEnabled ? 'open_twofactor' : undefined,
        remediationLabel: 'Activer',
      },
    ];
  } else if (scenarioId === 'aitm_session_hijack') {
    const hasHardwareKey = hardwareKeysCount > 0;
    const dualLockActive = hasHardwareKey && requireHardwareKeyWithPin;
    const vaultInitialized = Boolean(profile.vaultVerifier) || vaultItems.length > 0;
    phases = [
      {
        id: 'aitm_1',
        phaseLabel: 'Clé physique FIDO2',
        defenseLayer: 'Anti-phishing origine',
        mitreId: 'T1557',
        attackerVector: 'Proxy inverse Evilginx sur un domaine sosie tentant de relayer votre authentification.',
        defenseEvidence: hasHardwareKey
          ? `Clé WebAuthn/FIDO2 liée cryptographiquement au domaine (${hardwareKeysCount} enregistrée).`
          : 'Aucune clé physique FIDO2 enregistrée : un code OTP 6 chiffres peut être relayé par AiTM.',
        verdict: hasHardwareKey ? 'blocked' : profile.twoFactorEnabled ? 'partial' : 'breached',
        metric: hasHardwareKey ? `${hardwareKeysCount} FIDO2` : profile.twoFactorEnabled ? 'TOTP seul' : 'Off',
        affectedItems: hasHardwareKey ? [] : ['Clé FIDO2 absente'],
        remediationAction: !hasHardwareKey ? 'open_vault' : undefined,
        remediationLabel: 'Ajouter FIDO2',
      },
      {
        id: 'aitm_2',
        phaseLabel: 'Double Verrou PIN+Clé',
        defenseLayer: 'Verrou local',
        mitreId: 'T1539',
        attackerVector: 'Tentative de réouverture de la session locale après vol d’accès physique ou de poste.',
        defenseEvidence: dualLockActive
          ? 'Verrouillage double facteur (Code PIN PBKDF2-600k + Clé FIDO2) exigé.'
          : hasHardwareKey
            ? 'Clé FIDO2 présente mais le mode obligatoire PIN + Clé est désactivé.'
            : 'Activez PIN + Clé FIDO2 dans Coffre pour exiger 2 facteurs locaux.',
        verdict: dualLockActive ? 'blocked' : hasHardwareKey ? 'partial' : 'breached',
        metric: dualLockActive ? 'PIN+FIDO2' : hasHardwareKey ? '1 facteur' : 'Off',
        affectedItems: dualLockActive ? [] : ['Double verrou'],
        remediationAction: !dualLockActive ? 'open_vault' : undefined,
        remediationLabel: 'Configurer',
      },
      {
        id: 'aitm_3',
        phaseLabel: 'Couverture 2FA Comptes',
        defenseLayer: 'Services tiers',
        mitreId: 'T1111',
        attackerVector: 'Rejeu de jeton ou connexion parallèle sur vos services tiers (Instagram, GitHub, Mail).',
        defenseEvidence:
          services.length === 0
            ? 'Aucun service connecté.'
            : no2FAServices.length === 0
              ? `2FA activée sur les ${services.length} comptes.`
              : `${no2FAServices.length} compte(s) sans 2FA.`,
        verdict:
          services.length === 0
            ? 'unconnected'
            : no2FAServices.length === 0
              ? 'blocked'
              : 'breached',
        metric: services.length === 0 ? '—' : `${services.length - no2FAServices.length}/${services.length}`,
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction: services.length === 0 ? 'open_connect' : no2FAServices.length > 0 ? 'enable_services_2fa' : undefined,
        remediationLabel: services.length === 0 ? 'Ajouter' : 'Activer 2FA',
      },
      {
        id: 'aitm_4',
        phaseLabel: 'Isolation Coffre E2EE',
        defenseLayer: 'AES-256-GCM',
        mitreId: 'T1555',
        attackerVector: 'Inspection mémoire / stockage local à la recherche de secrets en clair.',
        defenseEvidence: vaultInitialized
          ? 'Coffre chiffré AES-256-GCM (PBKDF2 600k) · zéro secret en clair.'
          : 'Coffre chiffré non encore initialisé.',
        verdict: vaultInitialized ? 'blocked' : 'partial',
        metric: vaultInitialized ? 'AES-256' : 'Off',
        affectedItems: [],
        remediationAction: !vaultInitialized ? 'open_vault' : undefined,
        remediationLabel: 'Créer',
      },
    ];
  } else if (scenarioId === 'spear_phishing') {
    const gmailAudit = googleServices.find((g) => g.id === 'gmail');
    phases = [
      {
        id: 'sp_1',
        phaseLabel: 'Réseaux',
        defenseLayer: 'Social',
        mitreId: 'T1593.001',
        attackerVector: 'Reconnaissance sur vos profils sociaux publics pour personnaliser un leurre.',
        defenseEvidence:
          socialAudits.length === 0
            ? 'Aucun profil social audité.'
            : unhardenedSocial.length === 0
              ? 'Tous les réglages de visibilité sociale sont verrouillés.'
              : `${unhardenedSocial.length} paramètre(s) public(s) exposé(s).`,
        verdict:
          socialAudits.length === 0
            ? 'unconnected'
            : unhardenedSocial.length === 0
              ? 'blocked'
              : unhardenedSocial.length <= 2
                ? 'partial'
                : 'breached',
        metric:
          socialAudits.length === 0
            ? '—'
            : `${socialAudits.length - unhardenedSocial.length}/${socialAudits.length}`,
        affectedItems: unhardenedSocial.map((s) => s.platform),
        remediationAction:
          socialAudits.length === 0
            ? undefined
            : unhardenedSocial.length > 0
              ? 'harden_social_all'
              : undefined,
        remediationLabel: 'Verrouiller',
      },
      {
        id: 'sp_2',
        phaseLabel: 'Gmail',
        defenseLayer: 'Messagerie',
        mitreId: 'T1566.002',
        attackerVector: 'Envoi d’un email d’urgence usurpant une marque ou banque.',
        defenseEvidence:
          googleWorkspaceConnected && gmailAudit?.status === 'connected'
            ? `Boîte Gmail auditée (${gmailAudit.exposedCount} alerte(s) sécurité).`
            : 'Connectez Gmail pour surveiller les alertes de sécurité en direct.',
        verdict:
          googleWorkspaceConnected && gmailAudit?.status === 'connected'
            ? gmailAudit.exposedCount > 5
              ? 'partial'
              : 'blocked'
            : 'unconnected',
        metric:
          googleWorkspaceConnected && gmailAudit?.status === 'connected'
            ? `${gmailAudit.privacyScore}%`
            : '—',
        affectedItems: googleWorkspaceConnected ? [] : ['Gmail'],
        remediationAction: !googleWorkspaceConnected ? 'connect_google' : undefined,
        remediationLabel: 'Connecter',
      },
      {
        id: 'sp_3',
        phaseLabel: 'Filtres Web',
        defenseLayer: 'Bouclier',
        mitreId: 'T1204.001',
        attackerVector: 'Redirection vers une page piégée contenant traqueurs et scripts tiers.',
        defenseEvidence:
          profile.extensionEnabled && activeRuleCount >= 5
            ? `${activeRuleCount}/${totalRuleCount} règles anti-traqueurs MV3 actives.`
            : 'Bouclier navigateur incomplet ou désactivé.',
        verdict:
          profile.extensionEnabled && activeRuleCount >= 5
            ? 'blocked'
            : profile.extensionEnabled
              ? 'partial'
              : 'breached',
        metric: `${activeRuleCount}/${totalRuleCount}`,
        affectedItems: [],
        remediationAction:
          !profile.extensionEnabled || activeRuleCount < totalRuleCount
            ? 'enable_extension_all'
            : undefined,
        remediationLabel: 'Activer',
      },
      {
        id: 'sp_4',
        phaseLabel: 'Session 2FA',
        defenseLayer: 'Accès',
        mitreId: 'T1078',
        attackerVector: 'Exploitation des identifiants capturés sur une fausse page de connexion.',
        defenseEvidence:
          profile.twoFactorEnabled && (services.length === 0 || no2FAServices.length === 0)
            ? 'Double authentification active — mot de passe seul insuffisant.'
            : 'Un ou plusieurs comptes vulnérables si le mot de passe est saisi.',
        verdict:
          profile.twoFactorEnabled && (services.length === 0 || no2FAServices.length === 0)
            ? 'blocked'
            : profile.twoFactorEnabled
              ? 'partial'
              : 'breached',
        metric: profile.twoFactorEnabled ? 'TOTP' : 'Off',
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction:
          !profile.twoFactorEnabled
            ? 'open_twofactor'
            : no2FAServices.length > 0
              ? 'enable_services_2fa'
              : undefined,
        remediationLabel: 'Protéger',
      },
    ];
  } else if (scenarioId === 'tracker_profiling') {
    phases = [
      {
        id: 'tp_1',
        phaseLabel: 'Pubs & Stats',
        defenseLayer: 'Navigation',
        mitreId: 'T1592',
        attackerVector: 'Injection de balises publicitaires et scripts d’analyse comportementale.',
        defenseEvidence:
          profile.extensionEnabled && profile.extensionRules.ads && profile.extensionRules.analytics
            ? 'Blocage publicitaire et analytique actif.'
            : 'Scripts publicitaires ou analytiques autorisés.',
        verdict:
          profile.extensionEnabled && profile.extensionRules.ads && profile.extensionRules.analytics
            ? 'blocked'
            : profile.extensionEnabled
              ? 'partial'
              : 'breached',
        metric: profile.extensionEnabled && profile.extensionRules.ads ? 'On' : 'Off',
        affectedItems: [],
        remediationAction:
          !profile.extensionEnabled || !profile.extensionRules.ads || !profile.extensionRules.analytics
            ? 'enable_extension_all'
            : undefined,
        remediationLabel: 'Activer',
      },
      {
        id: 'tp_2',
        phaseLabel: 'Empreinte',
        defenseLayer: 'Canvas / WebGL',
        mitreId: 'T1592.004',
        attackerVector: 'Calcul d’une empreinte matérielle unique (Canvas, WebGL, GPU, AudioContext).',
        defenseEvidence:
          profile.extensionEnabled && profile.extensionRules.fingerprinting
            ? 'Protection anti-fingerprinting activée.'
            : 'Empreinte navigateur exposée au pistage silencieux.',
        verdict:
          profile.extensionEnabled && profile.extensionRules.fingerprinting ? 'blocked' : 'breached',
        metric: profile.extensionEnabled && profile.extensionRules.fingerprinting ? 'On' : 'Off',
        affectedItems: [],
        remediationAction:
          !profile.extensionEnabled || !profile.extensionRules.fingerprinting
            ? 'enable_extension_all'
            : undefined,
        remediationLabel: 'Activer',
      },
      {
        id: 'tp_3',
        phaseLabel: 'Cookies',
        defenseLayer: 'Tiers & Pixels',
        mitreId: 'T1539',
        attackerVector: 'Suivi inter-domaines via cookies tiers et pixels sociaux invisibles.',
        defenseEvidence:
          profile.extensionEnabled && profile.extensionRules.cookies && profile.extensionRules.social
            ? 'Cookies tiers et pixels sociaux bloqués.'
            : 'Pistage inter-sites partiellement actif.',
        verdict:
          profile.extensionEnabled && profile.extensionRules.cookies && profile.extensionRules.social
            ? 'blocked'
            : profile.extensionEnabled && (profile.extensionRules.cookies || profile.extensionRules.social)
              ? 'partial'
              : 'breached',
        metric: profile.extensionEnabled && profile.extensionRules.cookies ? 'On' : 'Off',
        affectedItems: [],
        remediationAction:
          !profile.extensionEnabled || !profile.extensionRules.cookies || !profile.extensionRules.social
            ? 'enable_extension_all'
            : undefined,
        remediationLabel: 'Activer',
      },
      {
        id: 'tp_4',
        phaseLabel: 'Courtiers',
        defenseLayer: 'RGPD Art. 17',
        mitreId: 'T1589',
        attackerVector: 'Revente de votre profil comportemental auprès de data brokers.',
        defenseEvidence:
          brokers.length === 0
            ? 'Lancez un scan courtiers dans Vie privée.'
            : exposedBrokers.length === 0
              ? 'Aucun courtier en état exposé.'
              : `${exposedBrokers.length} courtier(s) détiennent encore votre profil.`,
        verdict:
          brokers.length === 0
            ? 'unconnected'
            : exposedBrokers.length === 0
              ? 'blocked'
              : 'breached',
        metric:
          brokers.length === 0 ? '—' : `${brokers.length - exposedBrokers.length}/${brokers.length}`,
        affectedItems: exposedBrokers.map((b) => b.name),
        remediationAction: exposedBrokers.length > 0 ? 'remove_exposed_brokers' : undefined,
        remediationLabel: 'Purger',
      },
    ];
  } else if (scenarioId === 'osint_data_harvest') {
    phases = [
      {
        id: 'os_1',
        phaseLabel: 'Courtiers',
        defenseLayer: 'RGPD Art. 17',
        mitreId: 'T1589.002',
        attackerVector: 'Achat ou scraping de fiches d’identité (adresse, téléphone, email) chez les courtiers.',
        defenseEvidence:
          brokers.length === 0
            ? 'Aucun courtier scanné.'
            : exposedBrokers.length === 0
              ? 'Toutes les fiches détectées sont en cours d’effacement ou supprimées.'
              : `${exposedBrokers.length} fiche(s) encore exposée(s).`,
        verdict:
          brokers.length === 0
            ? 'unconnected'
            : exposedBrokers.length === 0
              ? 'blocked'
              : 'breached',
        metric:
          brokers.length === 0 ? '—' : `${brokers.length - exposedBrokers.length}/${brokers.length}`,
        affectedItems: exposedBrokers.map((b) => b.name),
        remediationAction: exposedBrokers.length > 0 ? 'remove_exposed_brokers' : undefined,
        remediationLabel: 'Purger',
      },
      {
        id: 'os_2',
        phaseLabel: 'Social',
        defenseLayer: 'Visibilité',
        mitreId: 'T1593.001',
        attackerVector: 'Indexation par moteur de recherche de vos comptes sociaux publics.',
        defenseEvidence:
          socialAudits.length === 0
            ? 'Aucun réseau social audité.'
            : unhardenedSocial.length === 0
              ? '100% des paramètres sociaux vérifiés et durcis.'
              : `${unhardenedSocial.length} réglage(s) à verrouiller.`,
        verdict:
          socialAudits.length === 0
            ? 'unconnected'
            : unhardenedSocial.length === 0
              ? 'blocked'
              : 'breached',
        metric:
          socialAudits.length === 0
            ? '—'
            : `${socialAudits.length - unhardenedSocial.length}/${socialAudits.length}`,
        affectedItems: unhardenedSocial.map((s) => s.platform),
        remediationAction: unhardenedSocial.length > 0 ? 'harden_social_all' : undefined,
        remediationLabel: 'Verrouiller',
      },
      {
        id: 'os_3',
        phaseLabel: 'Alertes',
        defenseLayer: 'Fuites Dark Web',
        mitreId: 'T1589.001',
        attackerVector: 'Croisement d’anciennes bases compromises pour reconstituer votre identité.',
        defenseEvidence: !hasMonitored
          ? 'Ajoutez votre email pour activer la veille.'
          : activeAlerts.length === 0
            ? 'Aucune alerte active non traitée.'
            : `${activeAlerts.length} alerte(s) ouverte(s).`,
        verdict: !hasMonitored
          ? 'unconnected'
          : activeAlerts.length === 0
            ? 'blocked'
            : 'breached',
        metric: !hasMonitored ? '—' : `${activeAlerts.length}`,
        affectedItems: activeAlerts.map((a) => a.source),
        remediationAction: activeAlerts.length > 0 ? 'resolve_active_alerts' : undefined,
        remediationLabel: 'Résoudre',
      },
      {
        id: 'os_4',
        phaseLabel: 'Identifiants',
        defenseLayer: 'Veille continue',
        mitreId: 'T1589',
        attackerVector: 'Exposition silencieuse d’une adresse email non surveillée.',
        defenseEvidence:
          profile.monitoredIdentifiers.length > 0
            ? `${profile.monitoredIdentifiers.length} adresse(s) sous surveillance active.`
            : 'Aucune adresse email enregistrée en surveillance.',
        verdict: profile.monitoredIdentifiers.length > 0 ? 'blocked' : 'unconnected',
        metric: `${profile.monitoredIdentifiers.length}`,
        affectedItems: [],
        remediationAction: profile.monitoredIdentifiers.length === 0 ? 'open_connect' : undefined,
        remediationLabel: 'Ajouter',
      },
    ];
  } else {
    const driveAudit = googleServices.find((g) => g.id === 'drive');
    const vaultInitialized = Boolean(profile.vaultVerifier) || vaultItems.length > 0;
    phases = [
      {
        id: 'ce_1',
        phaseLabel: 'Coffre E2EE',
        defenseLayer: 'AES-256-GCM',
        mitreId: 'T1555',
        attackerVector: 'Infostealer tentant de lire les secrets stockés localement.',
        defenseEvidence: vaultInitialized
          ? `Coffre chiffré AES-256-GCM actif (${vaultItems.length} élément(s)).`
          : 'Coffre chiffré non initialisé.',
        verdict: vaultInitialized ? 'blocked' : 'partial',
        metric: vaultInitialized ? `${vaultItems.length}` : 'Off',
        affectedItems: [],
        remediationAction: !vaultInitialized ? 'open_vault' : undefined,
        remediationLabel: 'Créer',
      },
      {
        id: 'ce_2',
        phaseLabel: 'Drive & Backup',
        defenseLayer: 'Partages & Chiffrement',
        mitreId: 'T1530',
        attackerVector: 'Accès à des liens de partage publics Drive ou perte de données sans sauvegarde chiffrée.',
        defenseEvidence:
          googleWorkspaceConnected && driveAudit?.status === 'connected'
            ? `Score Drive ${driveAudit.privacyScore}% · Sauvegarde chiffrée ${driveBackupEnabled ? 'active' : 'manuelle'}.`
            : 'Connectez Google Drive pour auditer vos partages et activer la sauvegarde chiffrée.',
        verdict:
          googleWorkspaceConnected && driveAudit?.status === 'connected'
            ? driveAudit.privacyScore >= 75
              ? 'blocked'
              : 'partial'
            : 'unconnected',
        metric:
          googleWorkspaceConnected && driveAudit?.status === 'connected'
            ? `${driveAudit.privacyScore}%`
            : '—',
        affectedItems: [],
        remediationAction: !googleWorkspaceConnected ? 'connect_google' : undefined,
        remediationLabel: 'Connecter',
      },
      {
        id: 'ce_3',
        phaseLabel: '2FA & FIDO2',
        defenseLayer: 'TOTP / Clé physique',
        mitreId: 'T1078',
        attackerVector: 'Tentative de synchronisation clandestine depuis un appareil tiers.',
        defenseEvidence: profile.twoFactorEnabled
          ? hardwareKeysCount > 0
            ? '2FA + clé matérielle FIDO2 actives.'
            : '2FA TOTP active.'
          : '2FA désactivée.',
        verdict: profile.twoFactorEnabled ? 'blocked' : 'breached',
        metric: profile.twoFactorEnabled ? (hardwareKeysCount > 0 ? 'FIDO2' : 'Actif') : 'Off',
        affectedItems: [],
        remediationAction: !profile.twoFactorEnabled ? 'open_twofactor' : undefined,
        remediationLabel: 'Activer',
      },
      {
        id: 'ce_4',
        phaseLabel: 'Comptes',
        defenseLayer: 'Isolation',
        mitreId: 'T1098',
        attackerVector: 'Mouvement latéral d’un compte cloud compromis vers vos autres services.',
        defenseEvidence:
          services.length === 0
            ? 'Aucun compte connecté.'
            : weakServices.length === 0 && reusedServices.length === 0 && no2FAServices.length === 0
              ? 'Isolation complète : mots de passe uniques + 2FA sur tous les comptes.'
              : 'Mouvement latéral possible via mots de passe faibles ou comptes sans 2FA.',
        verdict:
          services.length === 0
            ? 'unconnected'
            : weakServices.length === 0 && reusedServices.length === 0 && no2FAServices.length === 0
              ? 'blocked'
              : 'partial',
        metric: services.length === 0 ? '—' : `${services.length}`,
        affectedItems: [],
        remediationAction:
          services.length === 0
            ? 'open_connect'
            : weakServices.length > 0 || reusedServices.length > 0
              ? 'harden_passwords'
              : no2FAServices.length > 0
                ? 'enable_services_2fa'
                : undefined,
        remediationLabel: services.length === 0 ? 'Ajouter' : 'Sécuriser',
      },
    ];
  }

  const metrics = computePhaseScore(phases);
  return {
    scenario,
    ...metrics,
    phases,
  };
}

export type ValidationStatus = 'passed' | 'warning' | 'failed' | 'unconnected';

export interface SecurityValidationControl {
  id: string;
  title: string;
  pillar: string;
  status: ValidationStatus;
  metric: string;
  autoFixable: boolean;
  remediationAction?: RemediationActionId;
  remediationLabel?: string;
  targetSection: NavSection;
}

export interface SecurityValidationReport {
  overallStatus: 'valide' | 'partiel' | 'critique' | 'attente';
  validationScore: number | null;
  passedCount: number;
  warningCount: number;
  failedCount: number;
  unconnectedCount: number;
  totalCount: number;
  controls: SecurityValidationControl[];
}

export function evaluateSecurityValidation(snapshot: DefenseSnapshot): SecurityValidationReport {
  const {
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    googleServices,
    googleWorkspaceConnected,
  } = snapshot;

  const connectedGoogleCount = googleServices.filter((g) => g.status === 'connected').length;
  const weakOrReusedCount = services.filter(
    (s) => s.passwordStrength !== 'strong' || s.passwordReused
  ).length;
  const servicesWith2FACount = services.filter((s) => s.twoFactorEnabled).length;
  const exposedBrokersCount = brokers.filter((b) => b.status === 'exposed').length;
  const activeAlertsCount = alerts.filter((a) => a.status !== 'resolved').length;
  const unhardenedSocialCount = socialAudits.filter((s) => !s.hardened).length;
  const activeExtensionRules = Object.values(profile.extensionRules).filter(Boolean).length;
  const totalExtensionRules = Object.keys(profile.extensionRules).length;
  const vaultReady = Boolean(profile.vaultVerifier) || vaultItems.length > 0;
  const hasMonitored = profile.monitoredIdentifiers.length > 0 || googleWorkspaceConnected;

  const controls: SecurityValidationControl[] = [
    {
      id: 'val_google',
      title: 'Google',
      pillar: 'Cloud',
      status:
        googleWorkspaceConnected && connectedGoogleCount === 5
          ? 'passed'
          : connectedGoogleCount > 0
            ? 'warning'
            : 'unconnected',
      metric: `${connectedGoogleCount}/5`,
      autoFixable: false,
      remediationAction: connectedGoogleCount < 5 ? 'connect_google' : undefined,
      remediationLabel: 'Connecter',
      targetSection: 'connect',
    },
    {
      id: 'val_passwords',
      title: 'Mots de passe',
      pillar: 'Comptes',
      status:
        services.length === 0
          ? 'unconnected'
          : weakOrReusedCount === 0
            ? 'passed'
            : 'failed',
      metric:
        services.length === 0 ? '—' : `${services.length - weakOrReusedCount}/${services.length}`,
      autoFixable: services.length > 0 && weakOrReusedCount > 0,
      remediationAction: weakOrReusedCount > 0 ? 'harden_passwords' : undefined,
      remediationLabel: 'Renforcer',
      targetSection: 'tools',
    },
    {
      id: 'val_services_2fa',
      title: '2FA Comptes',
      pillar: 'Accès',
      status:
        services.length === 0
          ? 'unconnected'
          : servicesWith2FACount === services.length
            ? 'passed'
            : 'warning',
      metric: services.length === 0 ? '—' : `${servicesWith2FACount}/${services.length}`,
      autoFixable: services.length > 0 && servicesWith2FACount < services.length,
      remediationAction: servicesWith2FACount < services.length ? 'enable_services_2fa' : undefined,
      remediationLabel: 'Activer',
      targetSection: 'connect',
    },
    {
      id: 'val_breaches',
      title: 'Alertes',
      pillar: 'Veille',
      status: !hasMonitored ? 'unconnected' : activeAlertsCount === 0 ? 'passed' : 'failed',
      metric: !hasMonitored ? '—' : `${activeAlertsCount}`,
      autoFixable: activeAlertsCount > 0,
      remediationAction: activeAlertsCount > 0 ? 'resolve_active_alerts' : undefined,
      remediationLabel: 'Résoudre',
      targetSection: 'journal',
    },
    {
      id: 'val_extension',
      title: 'Bouclier Web',
      pillar: 'Navigation',
      status:
        profile.extensionEnabled && activeExtensionRules === totalExtensionRules
          ? 'passed'
          : profile.extensionEnabled
            ? 'warning'
            : 'unconnected',
      metric: `${activeExtensionRules}/${totalExtensionRules}`,
      autoFixable: !profile.extensionEnabled || activeExtensionRules < totalExtensionRules,
      remediationAction:
        !profile.extensionEnabled || activeExtensionRules < totalExtensionRules
          ? 'enable_extension_all'
          : undefined,
      remediationLabel: 'Activer',
      targetSection: 'tools',
    },
    {
      id: 'val_account_vault',
      title: '2FA & Coffre',
      pillar: 'Local',
      status:
        profile.twoFactorEnabled && vaultReady
          ? 'passed'
          : profile.twoFactorEnabled || vaultReady
            ? 'warning'
            : 'unconnected',
      metric: `${(profile.twoFactorEnabled ? 1 : 0) + (vaultReady ? 1 : 0)}/2`,
      autoFixable: false,
      remediationAction: !profile.twoFactorEnabled
        ? 'open_twofactor'
        : !vaultReady
          ? 'open_vault'
          : undefined,
      remediationLabel: !profile.twoFactorEnabled ? '2FA' : 'Coffre',
      targetSection: 'tools',
    },
    ...(brokers.length > 0
      ? [
          {
            id: 'val_brokers',
            title: 'Courtiers',
            pillar: 'RGPD',
            status: (exposedBrokersCount === 0 ? 'passed' : 'failed') as ValidationStatus,
            metric: `${brokers.length - exposedBrokersCount}/${brokers.length}`,
            autoFixable: exposedBrokersCount > 0,
            remediationAction: (exposedBrokersCount > 0
              ? 'remove_exposed_brokers'
              : undefined) as RemediationActionId | undefined,
            remediationLabel: 'Purger',
            targetSection: 'tools' as NavSection,
          },
        ]
      : []),
    ...(socialAudits.length > 0
      ? [
          {
            id: 'val_social',
            title: 'Social',
            pillar: 'Vie privée',
            status: (unhardenedSocialCount === 0 ? 'passed' : 'warning') as ValidationStatus,
            metric: `${socialAudits.length - unhardenedSocialCount}/${socialAudits.length}`,
            autoFixable: unhardenedSocialCount > 0,
            remediationAction: (unhardenedSocialCount > 0
              ? 'harden_social_all'
              : undefined) as RemediationActionId | undefined,
            remediationLabel: 'Verrouiller',
            targetSection: 'tools' as NavSection,
          },
        ]
      : []),
  ];

  const passedCount = controls.filter((c) => c.status === 'passed').length;
  const warningCount = controls.filter((c) => c.status === 'warning').length;
  const failedCount = controls.filter((c) => c.status === 'failed').length;
  const unconnectedCount = controls.filter((c) => c.status === 'unconnected').length;
  const totalCount = controls.length;
  const evaluatedCount = totalCount - unconnectedCount;

  const validationScore =
    evaluatedCount === 0
      ? null
      : Math.round((passedCount * 100 + warningCount * 50) / evaluatedCount);

  const overallStatus: 'valide' | 'partiel' | 'critique' | 'attente' =
    evaluatedCount === 0
      ? 'attente'
      : failedCount === 0 && warningCount === 0
        ? 'valide'
        : failedCount === 0
          ? 'partiel'
          : 'critique';

  return {
    overallStatus,
    validationScore,
    passedCount,
    warningCount,
    failedCount,
    unconnectedCount,
    totalCount,
    controls,
  };
}
