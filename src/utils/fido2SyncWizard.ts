/**
 * Pure state machine, redundancy evaluator, label generator, and error mapper
 * for the step-by-step FIDO2 / WebAuthn additional hardware key synchronization
 * and cryptographic test wizard.
 */

import type { HardwareKeyAttachment, HardwareKeyRecord } from './hardening';

export type HardwareKeyRole = 'primary' | 'backup' | 'mobile_nfc' | 'platform_enclave';

export type Fido2WizardStep = 1 | 2 | 3 | 4;

export interface Fido2RolePreset {
  id: HardwareKeyRole;
  titleFr: string;
  subtitleFr: string;
  defaultAttachment: HardwareKeyAttachment;
  baseLabel: string;
  storageTipFr: string;
}

export const FIDO2_ROLE_PRESETS: Fido2RolePreset[] = [
  {
    id: 'backup',
    titleFr: 'Clé de secours',
    subtitleFr: 'USB-A / USB-C conservée en lieu sûr',
    defaultAttachment: 'cross-platform',
    baseLabel: 'Clé FIDO2 Secours',
    storageTipFr:
      'Rangez cette clé dans un coffre domestique ou chez un proche de confiance, séparément de votre clé quotidienne.',
  },
  {
    id: 'primary',
    titleFr: 'Clé quotidienne USB',
    subtitleFr: 'YubiKey, Google Titan ou Nitrokey',
    defaultAttachment: 'cross-platform',
    baseLabel: 'YubiKey 5C',
    storageTipFr:
      'Gardez cette clé sur votre trousseau pour déverrouiller Vigilys et signer vos connexions au quotidien.',
  },
  {
    id: 'mobile_nfc',
    titleFr: 'Clé mobile NFC',
    subtitleFr: 'Sans contact pour smartphone et tablette',
    defaultAttachment: 'cross-platform',
    baseLabel: 'Clé NFC Mobile',
    storageTipFr:
      'Activez le NFC sur votre téléphone et approchez la clé au dos de l’appareil lors de la validation.',
  },
  {
    id: 'platform_enclave',
    titleFr: 'Enclave appareil',
    subtitleFr: 'Touch ID, Face ID ou Windows Hello',
    defaultAttachment: 'platform',
    baseLabel: 'Enclave Appareil',
    storageTipFr:
      'La clé privée reste scellée dans la puce sécurisée (Secure Enclave / TPM) de cet appareil.',
  },
];

export type Fido2RedundancyLevel = 'none' | 'single' | 'redundant' | 'hardened';

export interface Fido2RedundancyStatus {
  level: Fido2RedundancyLevel;
  totalKeys: number;
  verifiedCount: number;
  hasCrossPlatform: boolean;
  hasPlatform: boolean;
  distinctTransports: string[];
  scorePercent: number;
  headlineFr: string;
  guidanceFr: string;
}

/**
 * Evaluates real redundancy and resilience of the user's synchronized FIDO2 keyring.
 */
export function evaluateFido2Redundancy(keys: HardwareKeyRecord[]): Fido2RedundancyStatus {
  const totalKeys = keys.length;
  const verifiedCount = keys.filter(
    (k) => k.lastTestVerdict === 'verified_hardware' || k.lastTestVerdict === 'verified_presence'
  ).length;

  const hasCrossPlatform = keys.some((k) => k.attachment === 'cross-platform');
  const hasPlatform = keys.some((k) => k.attachment === 'platform');

  const transportSet = new Set<string>();
  for (const key of keys) {
    for (const t of key.transports || []) {
      const clean = t.trim().toLowerCase();
      if (clean) transportSet.add(clean);
    }
  }
  const distinctTransports = Array.from(transportSet).sort();

  if (totalKeys === 0) {
    return {
      level: 'none',
      totalKeys: 0,
      verifiedCount: 0,
      hasCrossPlatform: false,
      hasPlatform: false,
      distinctTransports: [],
      scorePercent: 0,
      headlineFr: 'Aucune clé matérielle synchronisée',
      guidanceFr:
        'Synchronisez une première clé FIDO2, puis ajoutez une clé de secours pour éliminer tout risque de perte d’accès.',
    };
  }

  if (totalKeys === 1) {
    return {
      level: 'single',
      totalKeys: 1,
      verifiedCount,
      hasCrossPlatform,
      hasPlatform,
      distinctTransports,
      scorePercent: verifiedCount >= 1 ? 65 : 50,
      headlineFr: 'Point unique de défaillance (1 clé)',
      guidanceFr:
        'En cas de perte ou de vol de cette clé, vous risquez un blocage. Synchronisez une clé additionnelle de secours.',
    };
  }

  const allTested = verifiedCount >= 2;
  if (allTested && (hasCrossPlatform || distinctTransports.length >= 2)) {
    return {
      level: 'hardened',
      totalKeys,
      verifiedCount,
      hasCrossPlatform,
      hasPlatform,
      distinctTransports,
      scorePercent: 100,
      headlineFr: `Redondance matérielle certifiée (${totalKeys} clés)`,
      guidanceFr:
        'Vos clés matérielles distinctes sont synchronisées et testées cryptographiquement. Conservez la clé de secours hors ligne.',
    };
  }

  return {
    level: 'redundant',
    totalKeys,
    verifiedCount,
    hasCrossPlatform,
    hasPlatform,
    distinctTransports,
    scorePercent: verifiedCount >= 1 ? 85 : 75,
    headlineFr: `Redondance active (${totalKeys} clés)`,
    guidanceFr:
      verifiedCount < totalKeys
        ? 'Testez chaque clé avec un défi 256 bits pour certifier sa signature matérielle avant de la ranger.'
        : 'Redondance opérationnelle sur plusieurs clés distinctes.',
  };
}

/**
 * Generates a natural, non-colliding French default label for an additional FIDO2 key.
 */
export function suggestAdditionalKeyLabel(
  existingKeys: HardwareKeyRecord[],
  role: HardwareKeyRole
): string {
  const preset = FIDO2_ROLE_PRESETS.find((p) => p.id === role) ?? FIDO2_ROLE_PRESETS[0];
  const existingNames = new Set(existingKeys.map((k) => k.label.trim().toLowerCase()));

  if (!existingNames.has(preset.baseLabel.toLowerCase())) {
    return preset.baseLabel;
  }

  for (let i = 2; i <= 15; i++) {
    const candidate = `${preset.baseLabel} #${i}`;
    if (!existingNames.has(candidate.toLowerCase())) {
      return candidate;
    }
  }
  return `${preset.baseLabel} (${existingKeys.length + 1})`;
}

/**
 * Extracts unique non-empty credential IDs from existing keys for WebAuthn `excludeCredentials`.
 */
export function buildExcludeCredentialIds(existingKeys: HardwareKeyRecord[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const k of existingKeys) {
    const id = (k.credentialIdBase64 || '').trim();
    if (id && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Translates raw WebAuthn DOMException names and messages into actionable French guidance.
 */
export function mapWebAuthnRegistrationErrorFr(errorNameOrMessage: string): string {
  const msg = errorNameOrMessage || '';
  if (/InvalidStateError|already registered|excludeCredentials/i.test(msg)) {
    return 'Cette clé physique est déjà synchronisée dans Vigilys. Retirez-la puis insérez ou présentez votre clé additionnelle distincte.';
  }
  if (/NotAllowedError|abort|cancel|timeout/i.test(msg)) {
    return 'Synchronisation annulée ou délai expiré. Insérez la clé USB/NFC, puis touchez son capteur métallique dès que le navigateur vous le demande.';
  }
  if (/SecurityError|origin|RP ID/i.test(msg)) {
    return 'Contexte HTTPS requis : WebAuthn exige une origine sécurisée (HTTPS ou localhost).';
  }
  if (/NotSupportedError|algorithm/i.test(msg)) {
    return 'Cette clé ne prend pas en charge les algorithmes requis (ES256/EdDSA/RS256) ou le mode sélectionné. Essayez l’autre mode de transport.';
  }
  return 'Impossible de communiquer avec la clé matérielle. Vérifiez le port USB/NFC ou essayez le mode Enclave appareil.';
}

/**
 * Returns a short, privacy-safe fingerprint preview of a credential ID.
 */
export function formatKeyShortFingerprint(credentialIdBase64: string): string {
  const clean = (credentialIdBase64 || '').trim();
  if (clean.length <= 14) return clean || '—';
  return `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

/**
 * Pure step-gate guard determining whether the wizard can advance from `step`.
 */
export function canAdvanceWizardStep(params: {
  step: Fido2WizardStep;
  keyLabel: string;
  webAuthnSupported: boolean;
  enrolledKey: HardwareKeyRecord | null;
  testPassed: boolean;
}): boolean {
  switch (params.step) {
    case 1:
      return params.webAuthnSupported && params.keyLabel.trim().length >= 2;
    case 2:
      return params.enrolledKey !== null;
    case 3:
      return params.enrolledKey !== null && params.testPassed;
    case 4:
      return true;
    default:
      return false;
  }
}

export function getRoleLabelFr(role?: HardwareKeyRole): string {
  switch (role) {
    case 'primary':
      return 'Quotidienne';
    case 'backup':
      return 'Secours';
    case 'mobile_nfc':
      return 'Mobile NFC';
    case 'platform_enclave':
      return 'Enclave';
    default:
      return 'FIDO2';
  }
}
