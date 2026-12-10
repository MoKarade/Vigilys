import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_PROFILE } from '../data/seedData';
import { DEFAULT_GOOGLE_SERVICES } from './googleWorkspace';
import {
  ATTACK_SCENARIOS,
  evaluateAttackScenario,
  evaluateSecurityValidation,
  type DefenseSnapshot,
} from './cyberSimulation';

function buildEmptySnapshot(): DefenseSnapshot {
  return {
    profile: { ...INITIAL_PROFILE, extensionRules: { ...INITIAL_PROFILE.extensionRules } },
    brokers: [],
    services: [],
    alerts: [],
    socialAudits: [],
    vaultItems: [],
    googleServices: DEFAULT_GOOGLE_SERVICES.map((g) => ({ ...g })),
    googleWorkspaceConnected: false,
  };
}

function buildFullyHardenedSnapshot(): DefenseSnapshot {
  const base = buildEmptySnapshot();
  return {
    profile: {
      ...base.profile,
      monitoredIdentifiers: ['moi@exemple.fr'],
      twoFactorEnabled: true,
      vaultVerifier: 'verified_hash_real',
      extensionEnabled: true,
      extensionRules: {
        ads: true,
        fingerprinting: true,
        analytics: true,
        cookies: true,
        cryptominers: true,
        social: true,
      },
    },
    brokers: [
      {
        id: 'brk_1',
        ownerId: 'u1',
        name: 'Acxiom',
        category: 'Pub',
        region: 'UE',
        status: 'removed',
        exposedFields: ['Email'],
        legalBasis: 'RGPD Art. 17',
        lastChecked: '09/12/2026',
      },
    ],
    services: [
      {
        id: 'svc_1',
        ownerId: 'u1',
        name: 'Proton',
        category: 'Mail',
        accountEmail: 'moi@exemple.fr',
        passwordStrength: 'strong',
        passwordReused: false,
        twoFactorEnabled: true,
        privacyScore: 95,
        breachCount: 0,
        trackersBlocked: 0,
        lastAudited: '09/12/2026',
      },
    ],
    alerts: [],
    socialAudits: [
      {
        id: 'soc_1',
        ownerId: 'u1',
        platform: 'LinkedIn',
        settingName: 'Indexation publique',
        riskLevel: 'high',
        currentState: 'Membres uniquement',
        recommendedState: 'Membres uniquement',
        hardened: true,
      },
    ],
    vaultItems: [
      {
        id: 'vlt_1',
        ownerId: 'u1',
        title: 'Passeport',
        category: 'identity',
        fileName: 'passeport.pdf',
        mimeType: 'application/pdf',
        sizeBytes: 1024,
        cipher: 'AES-256-GCM',
        iv: 'iv',
        salt: 'salt',
        ciphertext: 'cipher',
        createdAtIso: '2026-12-09T08:00:00.000Z',
      },
    ],
    googleServices: base.googleServices.map((g) => ({
      ...g,
      status: 'connected',
      privacyScore: 90,
      exposedCount: 0,
    })),
    googleWorkspaceConnected: true,
    hardwareKeysCount: 1,
    requireHardwareKeyWithPin: true,
    driveBackupEnabled: true,
  };
}

test('evaluateSecurityValidation returns attente with null score when nothing is connected', () => {
  const report = evaluateSecurityValidation(buildEmptySnapshot());
  assert.equal(report.overallStatus, 'attente');
  assert.equal(report.validationScore, null);
  assert.equal(report.passedCount, 0);
});

test('evaluateAttackScenario marks unconnected phases honestly when empty', () => {
  const result = evaluateAttackScenario('osint_data_harvest', buildEmptySnapshot());
  assert.equal(result.overallVerdict, 'unconnected');
  assert.equal(result.resilienceScore, null);
  assert.equal(result.unconnectedCount, 4);
});

test('evaluateAttackScenario blocks all 6 scenarios when real connected defenses + FIDO2 key are hardened', () => {
  const hardened = buildFullyHardenedSnapshot();
  for (const scenario of ATTACK_SCENARIOS) {
    const result = evaluateAttackScenario(scenario.id, hardened);
    assert.equal(result.overallVerdict, 'blocked', `Scenario ${scenario.id} should be blocked`);
    assert.equal(result.resilienceScore, 100);
    assert.equal(result.breachedCount, 0);
  }

  // Without a hardware FIDO2 key, AiTM session hijack must NOT be 100% blocked
  const withoutFido2 = { ...hardened, hardwareKeysCount: 0, requireHardwareKeyWithPin: false };
  const aitmNoKey = evaluateAttackScenario('aitm_session_hijack', withoutFido2);
  assert.notEqual(aitmNoKey.overallVerdict, 'blocked');

  const report = evaluateSecurityValidation(hardened);
  assert.equal(report.overallStatus, 'valide');
  assert.equal(report.validationScore, 100);
  assert.equal(report.failedCount, 0);
});
