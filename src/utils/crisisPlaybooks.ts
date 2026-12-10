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
        title: 'Activer le Mode Silence Radio Vigilys',
        guidance: 'Ferme votre session locale Google/Firebase et purge les secrets en mémoire sur cet appareil.',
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
        guidance: 'Générez un nouveau mot de passe prouvé 0 fuite pour invalider les sessions résiduelles.',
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
        title: 'Analyser l’URL ou le SMS suspect',
        guidance: 'Vérifiez immédiatement s’il s’agit d’un domaine piégé ou d’une usurpation homographe.',
        actionLabel: 'Inspecter le lien',
        actionKind: 'open_phishing',
      },
      {
        id: 'phish_rotate',
        windowLabel: '2–5 min',
        title: 'Remplacer immédiatement le mot de passe saisi',
        guidance: 'Générez une nouvelle clé unique (20+ caractères) et activez la 2FA sur le compte ciblé.',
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
        title: 'Isoler votre session locale en urgence',
        guidance: 'Déclenchez le Mode Silence Radio pour fermer la session locale et purger la mémoire.',
        actionLabel: 'Activer Silence Radio',
        actionKind: 'radio_silence',
      },
      {
        id: 'takeover_control',
        windowLabel: '1–4 min',
        title: 'Suivi manuel des apps tierces & preuve Gmail',
        guidance: 'Coupez les autorisations suspectes sur les portails officiels et vérifiez vos reçus Gmail.',
        actionLabel: 'Suivi & Preuves Gmail',
        actionKind: 'open_control',
      },
      {
        id: 'takeover_rotate',
        windowLabel: '4–7 min',
        title: 'Créer une nouvelle clé unique + activer 2FA / FIDO2',
        guidance: 'Remplacez le mot de passe compromis par une clé aléatoire prouvée sans fuite.',
        actionLabel: 'Ouvrir Clés CSPRNG',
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
      kicker: 'Confinement actif',
      title: 'Mode Silence Radio enclenché',
      detail: 'Vos connexions externes sont coupées. Vérifiez vos accès avant de rétablir la synchronisation.',
      ctaLabel: 'Vérifier mes accès',
      targetSection: 'control',
    };
  }

  if (input.summary.criticalAlerts > 0) {
    return {
      id: 'critical_alerts',
      urgency: 'critical',
      kicker: 'Action prioritaire',
      title: `${input.summary.criticalAlerts} alerte${input.summary.criticalAlerts > 1 ? 's' : ''} critique${input.summary.criticalAlerts > 1 ? 's' : ''} à traiter`,
      detail: 'Consultez la chronologie Dark Web et appliquez le correctif guidé pour refermer l’exposition.',
      ctaLabel: 'Traiter maintenant',
      targetSection: 'journal',
    };
  }

  if (input.summary.weakOrReusedPasswords > 0) {
    return {
      id: 'weak_passwords',
      urgency: 'critical',
      kicker: 'Priorité n°1 · Mots de passe',
      title: `${input.summary.weakOrReusedPasswords} mot${input.summary.weakOrReusedPasswords > 1 ? 's' : ''} de passe faible${input.summary.weakOrReusedPasswords > 1 ? 's' : ''} ou réutilisé${input.summary.weakOrReusedPasswords > 1 ? 's' : ''}`,
      detail: 'Générez de nouveaux mots de passe localement puis mettez-les à jour sur chaque compte concerné.',
      ctaLabel: 'Renforcer mes clés',
      targetSection: 'connect',
    };
  }

  if (input.summary.exposedBrokers > 0) {
    return {
      id: 'exposed_brokers',
      urgency: 'recommended',
      kicker: 'Effacement RGPD',
      title: `${input.summary.exposedBrokers} courtier${input.summary.exposedBrokers > 1 ? 's' : ''} détiennent encore vos données`,
      detail: 'Lancez l’envoi automatique de vos demandes légales d’effacement (Art. 17) depuis Gmail.',
      ctaLabel: 'Effacer mes données',
      targetSection: 'tools',
      targetTool: 'privacy',
    };
  }

  if (input.summary.connectedSourcesCount === 0) {
    return {
      id: 'connect_first_source',
      urgency: 'recommended',
      kicker: 'Première étape · 30 secondes',
      title: 'Connectez votre première source ou importez vos mots de passe',
      detail: 'Vigilys calcule votre posture uniquement à partir de vos vraies données, jamais d’estimations.',
      ctaLabel: 'Connecter mes sources',
      targetSection: 'connect',
    };
  }

  if (input.hardwareKeysCount === 0 && !input.pinEnabled) {
    return {
      id: 'setup_hardware_pin',
      urgency: 'recommended',
      kicker: 'Verrouillage anti-vol',
      title: 'Protégez Vigilys par Code PIN + Clé physique FIDO2',
      detail: 'Empêche toute ouverture de votre coffre même si votre ordinateur reste déverrouillé.',
      ctaLabel: 'Activer dans le Coffre',
      targetSection: 'tools',
      targetTool: 'vault',
    };
  }

  if (!input.driveBackupEnabled || input.driveBackupDue) {
    return {
      id: 'setup_drive_backup',
      urgency: 'recommended',
      kicker: 'Résilience hors-ligne',
      title: input.driveBackupDue
        ? 'Sauvegarde chiffrée Google Drive prête à lancer'
        : 'Planifiez votre sauvegarde chiffrée + Kit de secours 2-sur-3',
      detail: 'Garantit la récupération complète de vos accès même en cas de perte ou casse de votre appareil.',
      ctaLabel: 'Configurer la résilience',
      targetSection: 'tools',
      targetTool: 'vault',
    };
  }

  return {
    id: 'posture_ready',
    urgency: 'calm',
    kicker: 'Posture solide',
    title: 'Votre espace est prêt face aux imprévus',
    detail: 'Toutes vos protections principales sont actives. Gardez le Plan d’Urgence à portée de clic en cas d’incident.',
    ctaLabel: 'Voir le Plan d’Urgence',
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
