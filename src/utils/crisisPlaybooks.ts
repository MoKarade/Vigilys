/**
 * Real-Life Crisis Response Playbooks, Deterministic Next-Priority Engine,
 * and SHA-256 Informative Incident Report Builder.
 */

import type { NavSection, SecuritySummary, ToolTab } from '../types/security';

export type CrisisScenarioId =
  | 'stolen_device'
  | 'phishing_clicked'
  | 'account_takeover'
  | 'untrusted_travel'
  | 'lockout_recovery';

export type CrisisStepActionKind =
  | 'radio_silence'
  | 'enable_travel_mode'
  | 'open_control'
  | 'open_phishing'
  | 'open_keys'
  | 'open_vault'
  | 'open_vpn'
  | 'open_darkweb'
  | 'external_link';

export interface CrisisPlaybookStep {
  id: string;
  windowLabel: string; // e.g. "0–2 min"
  title: string;
  guidance: string;
  actionLabel: string;
  actionKind: CrisisStepActionKind;
  externalUrl?: string;
}

export interface CrisisPlaybook {
  id: CrisisScenarioId;
  shortTitle: string;
  title: string;
  urgencyLabel: string;
  reassurance: string;
  steps: CrisisPlaybookStep[];
}

export const CRISIS_PLAYBOOKS: CrisisPlaybook[] = [
  {
    id: 'stolen_device',
    shortTitle: 'Téléphone / PC volé',
    title: 'Téléphone ou ordinateur volé / perdu',
    urgencyLabel: 'Critique · Agir dans les 5 minutes',
    reassurance:
      'Respirez : en coupant vos sessions maintenant, vous empêchez tout accès à vos mails, photos et banques.',
    steps: [
      {
        id: 'stolen_silence',
        windowLabel: '0–1 min',
        title: 'Couper vos sessions sur cet appareil',
        guidance: 'Ferme votre session Google ici pour empêcher toute ouverture sur un téléphone ou PC perdu.',
        actionLabel: 'Activer Silence Radio',
        actionKind: 'radio_silence',
      },
      {
        id: 'stolen_find_google',
        windowLabel: '1–3 min',
        title: 'Verrouiller ou effacer à distance (Google / Apple)',
        guidance: 'Déclenchez le mode Perdu ou l’effacement à distance sur le portail officiel.',
        actionLabel: 'Localiser mon appareil',
        actionKind: 'external_link',
        externalUrl: 'https://myaccount.google.com/find-your-phone',
      },
      {
        id: 'stolen_revoke',
        windowLabel: '3–5 min',
        title: 'Suivi manuel : révoquer l’appareil sur vos comptes',
        guidance: 'Ouvrez les portails officiels (Google, Apple, GitHub) pour expulser l’appareil et notez-le dans votre suivi.',
        actionLabel: 'Ouvrir Suivi des accès',
        actionKind: 'open_control',
      },
      {
        id: 'stolen_passwords',
        windowLabel: '5–10 min',
        title: 'Changer le mot de passe principal (Google / Banque)',
        guidance: 'Créez un nouveau mot de passe solide et unique pour couper l’accès aux anciens appareils.',
        actionLabel: 'Générer mot de passe',
        actionKind: 'open_keys',
      },
    ],
  },
  {
    id: 'phishing_clicked',
    shortTitle: 'Lien / SMS suspect',
    title: 'J’ai cliqué sur un lien ou saisi un code suspect',
    urgencyLabel: 'Élevé · Contenir avant réutilisation',
    reassurance:
      'Un simple clic sur un lien sans rien saisir est rarement grave ; si vous avez entré un mot de passe ou un code, changez-le tout de suite.',
    steps: [
      {
        id: 'phish_inspect',
        windowLabel: '0–2 min',
        title: 'Vérifier le lien ou le SMS reçu',
        guidance: 'Collez le lien ou le message dans Vigilys pour savoir tout de suite si c’est une arnaque.',
        actionLabel: 'Inspecter le lien',
        actionKind: 'open_phishing',
      },
      {
        id: 'phish_rotate',
        windowLabel: '2–5 min',
        title: 'Remplacer immédiatement le mot de passe saisi',
        guidance: 'Créez un nouveau mot de passe unique et activez la vérification par code sur le compte touché.',
        actionLabel: 'Régénérer un mot de passe',
        actionKind: 'open_keys',
      },
      {
        id: 'phish_sessions',
        windowLabel: '5–8 min',
        title: 'Vérifier les appareils connectés et transferts Gmail',
        guidance: 'Assurez-vous qu’aucune session inconnue ni règle de transfert cachée n’a été ajoutée.',
        actionLabel: 'Contrôler mes accès',
        actionKind: 'open_control',
      },
      {
        id: 'phish_darkweb',
        windowLabel: '8–10 min',
        title: 'Contrôler les fuites publiques liées à votre email',
        guidance: 'Vérifiez si votre adresse ou d’anciens mots de passe circulent déjà en ligne.',
        actionLabel: 'Ouvrir audit Dark Web',
        actionKind: 'open_darkweb',
      },
    ],
  },
  {
    id: 'account_takeover',
    shortTitle: 'Compte piraté',
    title: 'Intrusion en cours (Gmail, Instagram, Banque)',
    urgencyLabel: 'Critique · Reprendre le contrôle',
    reassurance:
      'Suivez ces 4 étapes dans l’ordre pour expulser l’intrus et constituer une preuve horodatée pour votre banque ou la police.',
    steps: [
      {
        id: 'takeover_silence',
        windowLabel: '0–1 min',
        title: 'Couper vos accès ouverts sur cet appareil',
        guidance: 'Ferme tout de suite votre connexion Google sur cet appareil pour vous mettre à l’abri.',
        actionLabel: 'Activer Silence Radio',
        actionKind: 'radio_silence',
      },
      {
        id: 'takeover_control',
        windowLabel: '1–4 min',
        title: 'Vérifier vos comptes autorisés et courriels',
        guidance: 'Regardez la liste de vos applications reliées à Google et retirez celles que vous ne reconnaissez pas.',
        actionLabel: 'Vérifier mes accès',
        actionKind: 'open_control',
      },
      {
        id: 'takeover_rotate',
        windowLabel: '4–7 min',
        title: 'Créer un nouveau mot de passe solide + code de sécurité',
        guidance: 'Remplacez le mot de passe risqué par un nouveau mot de passe unique jamais piraté.',
        actionLabel: 'Changer mon mot de passe',
        actionKind: 'open_keys',
      },
      {
        id: 'takeover_official',
        windowLabel: '7–15 min',
        title: 'Signaler officiellement (Cybermalveillance / Perceval)',
        guidance: 'Téléchargez le rapport horodaté ci-dessous puis signalez l’incident sur le portail officiel.',
        actionLabel: 'Ouvrir Cybermalveillance.gouv.fr',
        actionKind: 'external_link',
        externalUrl: 'https://www.cybermalveillance.gouv.fr/',
      },
    ],
  },
  {
    id: 'untrusted_travel',
    shortTitle: 'Voyage / Wi-Fi public',
    title: 'Déplacement, hôtel, aéroport ou passage de frontière',
    urgencyLabel: 'Préventif · Blindage terrain',
    reassurance:
      'Activez le Mode Voyage et préparez votre configuration WireGuard personnelle avant de vous connecter à un Wi-Fi inconnu.',
    steps: [
      {
        id: 'travel_mode',
        windowLabel: '0–1 min',
        title: 'Activer le Mode Voyage',
        guidance: 'Masque temporairement vos secrets sensibles en cas de contrôle physique de l’appareil.',
        actionLabel: 'Ouvrir Coffre / Mode Voyage',
        actionKind: 'open_vault',
      },
      {
        id: 'travel_vpn',
        windowLabel: '1–3 min',
        title: 'Configurer votre propre VPN WireGuard',
        guidance: 'Générez une configuration WireGuard à importer sur votre serveur ou routeur personnel.',
        actionLabel: 'Ouvrir Configurateur VPN',
        actionKind: 'open_vpn',
      },
      {
        id: 'travel_control',
        windowLabel: '3–5 min',
        title: 'Vérifier les capteurs navigateur (GPS, Caméra, Micro)',
        guidance: 'Vérifiez qu’aucun site n’a conservé un accès silencieux à votre position ou micro.',
        actionLabel: 'Vérifier capteurs',
        actionKind: 'open_control',
      },
    ],
  },
  {
    id: 'lockout_recovery',
    shortTitle: 'Perte 2FA / Accès',
    title: 'Perte d’accès, téléphone cassé ou récupération coffre',
    urgencyLabel: 'Continuité · Reprise d’accès',
    reassurance:
      'Grâce à votre sauvegarde chiffrée Google Drive, votre fiche papier et vos parts Shamir 2-sur-3, vous ne perdez jamais vos données.',
    steps: [
      {
        id: 'recovery_vault',
        windowLabel: 'Étape 1',
        title: 'Reconstituer votre secret via Shamir (2 parts sur 3)',
        guidance: 'Réunissez 2 de vos 3 parts de secours dans Coffre pour retrouver votre phrase maîtresse.',
        actionLabel: 'Ouvrir Coffre & Shamir',
        actionKind: 'open_vault',
      },
      {
        id: 'recovery_drive',
        windowLabel: 'Étape 2',
        title: 'Restaurer votre dernière archive chiffrée Google Drive',
        guidance: 'Déchiffrez localement votre archive depuis le dossier Vigilys Backups en un clic.',
        actionLabel: 'Restaurer depuis Drive',
        actionKind: 'open_vault',
      },
      {
        id: 'recovery_control',
        windowLabel: 'Étape 3',
        title: 'Suivi manuel : retirer l’ancien appareil',
        guidance: 'Supprimez l’ancien appareil depuis vos comptes officiels et mettez à jour votre suivi.',
        actionLabel: 'Mettre à jour mon suivi',
        actionKind: 'open_control',
      },
    ],
  },
];

export interface PriorityActionRecommendation {
  id: string;
  urgency: 'critical' | 'recommended' | 'calm';
  kicker: string;
  title: string;
  detail: string;
  ctaLabel: string;
  targetSection: NavSection;
  targetTool?: ToolTab;
  openCrisisModal?: boolean;
}

/**
 * Deterministic real-data engine returning THE single calmest, highest-impact
 * next action for the user right now (no guesswork, no cognitive overload).
 */
export function computeNextPriorityAction(input: {
  summary: SecuritySummary;
  radioSilenceActive: boolean;
  hardwareKeysCount: number;
  driveBackupEnabled: boolean;
  driveBackupDue: boolean;
  pinEnabled: boolean;
}): PriorityActionRecommendation {
  if (input.radioSilenceActive) {
    return {
      id: 'radio_silence_active',
      urgency: 'critical',
      kicker: 'Mode urgence actif',
      title: 'Vos connexions externes sont coupées',
      detail: 'Vérifiez vos appareils autorisés avant de réactiver la synchronisation automatique.',
      ctaLabel: 'Vérifier mes accès',
      targetSection: 'control',
    };
  }

  if (input.summary.criticalAlerts > 0) {
    return {
      id: 'critical_alerts',
      urgency: 'critical',
      kicker: 'À faire maintenant',
      title: `${input.summary.criticalAlerts} alerte${input.summary.criticalAlerts > 1 ? 's' : ''} importante${input.summary.criticalAlerts > 1 ? 's' : ''} à vérifier`,
      detail: 'Un de vos comptes ou sites demande votre attention pour éviter tout accès non voulu.',
      ctaLabel: 'Voir ce qui se passe',
      targetSection: 'journal',
    };
  }

  if (input.summary.weakOrReusedPasswords > 0) {
    return {
      id: 'weak_passwords',
      urgency: 'critical',
      kicker: 'À améliorer en priorité',
      title: `${input.summary.weakOrReusedPasswords} mot${input.summary.weakOrReusedPasswords > 1 ? 's' : ''} de passe trop fragile${input.summary.weakOrReusedPasswords > 1 ? 's' : ''}`,
      detail: 'Si un seul site se fait pirater et que vous utilisez le même mot de passe ailleurs, tous vos autres comptes sont exposés.',
      ctaLabel: 'Voir les comptes touchés',
      targetSection: 'connect',
    };
  }

  if (input.summary.exposedBrokers > 0) {
    return {
      id: 'exposed_brokers',
      urgency: 'recommended',
      kicker: 'Vie privée',
      title: `${input.summary.exposedBrokers} site${input.summary.exposedBrokers > 1 ? 's' : ''} revend${input.summary.exposedBrokers > 1 ? 'ent' : ''} encore vos coordonnées`,
      detail: 'Moins vos coordonnées circulent, moins vous recevez de pourriels et de faux messages ciblés.',
      ctaLabel: 'Demander la suppression',
      targetSection: 'tools',
      targetTool: 'privacy',
    };
  }

  if (input.summary.connectedSourcesCount === 0) {
    return {
      id: 'connect_first_source',
      urgency: 'recommended',
      kicker: 'Pour commencer',
      title: 'Reliez votre compte Google ou ajoutez un compte',
      detail: 'En connectant vos comptes, Vigilys surveille automatiquement les fuites et les alertes pour vous.',
      ctaLabel: 'Ajouter un compte',
      targetSection: 'connect',
    };
  }

  if (input.hardwareKeysCount === 0 && !input.pinEnabled) {
    return {
      id: 'setup_hardware_pin',
      urgency: 'recommended',
      kicker: 'Protection du coffre',
      title: 'Ajoutez un code PIN pour verrouiller Vigilys',
      detail: 'Empêche quelqu’un d’ouvrir votre coffre si votre téléphone ou ordinateur reste sans surveillance.',
      ctaLabel: 'Choisir un code PIN',
      targetSection: 'tools',
      targetTool: 'vault',
    };
  }

  if (!input.driveBackupEnabled || input.driveBackupDue) {
    return {
      id: 'setup_drive_backup',
      urgency: 'recommended',
      kicker: 'Sauvegarde de secours',
      title: input.driveBackupDue
        ? 'Votre sauvegarde chiffrée Google Drive est prête'
        : 'Activez votre sauvegarde de secours chiffrée',
      detail: 'Vous permet de retrouver tous vos codes et notes même si vous perdez ou cassez cet appareil.',
      ctaLabel: 'Configurer la sauvegarde',
      targetSection: 'tools',
      targetTool: 'vault',
    };
  }

  return {
    id: 'posture_ready',
    urgency: 'calm',
    kicker: 'Tout va bien',
    title: 'Vos principales protections sont en place',
    detail: 'Vigilys continue de surveiller vos sites et alertes. Le guide d’urgence reste disponible ici en cas de souci.',
    ctaLabel: 'Voir le guide d’urgence',
    targetSection: 'overview',
    openCrisisModal: true,
  };
}

export interface IncidentLogEntry {
  timestampIso: string;
  action: string;
}

/**
 * Generates a structured, timestamped French incident checklist report
 * with an informative SHA-256 integrity hash (local verification only, not a qualified legal signature).
 */
export async function buildSignedIncidentReport(params: {
  playbook: CrisisPlaybook;
  userEmail: string;
  displayName: string;
  userNotes: string;
  completedStepIds: string[];
  actionLog: IncidentLogEntry[];
  generatedAtIso?: string;
}): Promise<{ reportText: string; sha256Hex: string }> {
  const iso = params.generatedAtIso || new Date().toISOString();
  const dateFr = new Date(iso).toLocaleString('fr-FR', {
    dateStyle: 'full',
    timeStyle: 'medium',
  });

  const completedLines = params.playbook.steps.map((s) => {
    const done = params.completedStepIds.includes(s.id);
    return `[${done ? 'X' : ' '}] (${s.windowLabel}) ${s.title}`;
  });

  const timelineLines =
    params.actionLog.length > 0
      ? params.actionLog.map(
          (entry) => `- ${new Date(entry.timestampIso).toLocaleTimeString('fr-FR')} (UTC ${entry.timestampIso}) : ${entry.action}`
        )
      : ['- Aucune action horodatée enregistrée dans la session.'];

  const body = `====================================================================
VIGILYS — RAPPORT D'INCIDENT HORODATÉ (AIDE-MÉMOIRE DÉCLARATIF)
====================================================================

Date d’émission (UTC)   : ${iso}
Date locale             : ${dateFr}
Scénario d’incident     : ${params.playbook.title}
Niveau d’urgence        : ${params.playbook.urgencyLabel}
Déclarant               : ${params.displayName || 'Non renseigné'} (${params.userEmail || 'Profil local'})

--------------------------------------------------------------------
1. FAITS CONSTATÉS PAR L’UTILISATEUR
--------------------------------------------------------------------
${params.userNotes.trim() || 'Aucune précision complémentaire saisie.'}

--------------------------------------------------------------------
2. MESURES DE CONFINEMENT APPLIQUÉES (${params.completedStepIds.length}/${params.playbook.steps.length})
--------------------------------------------------------------------
${completedLines.join('\n')}

--------------------------------------------------------------------
3. CHRONOLOGIE HORODATÉE DES ACTIONS
--------------------------------------------------------------------
${timelineLines.join('\n')}
`;

  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(body));
  const sha256Hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const reportText = `${body}
--------------------------------------------------------------------
4. EMPREINTE SHA-256 INFORMATIVE
--------------------------------------------------------------------
SHA-256 : ${sha256Hex}
Vérification locale : toute modification de ce texte modifie cette empreinte SHA-256 informative (sans valeur de signature légale qualifiée).
`;

  return { reportText, sha256Hex };
}
