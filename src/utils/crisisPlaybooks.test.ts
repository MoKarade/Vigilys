import test from 'node:test';
import assert from 'node:assert/strict';
import type { SecuritySummary } from '../types/security';
import {
  buildSignedIncidentReport,
  computeNextPriorityAction,
  CRISIS_PLAYBOOKS,
} from './crisisPlaybooks';

function makeSummary(overrides: Partial<SecuritySummary> = {}): SecuritySummary {
  return {
    globalScore: 92,
    connectedSourcesCount: 3,
    googleConnectedCount: 3,
    pillars: {
      google: 95,
      brokers: 90,
      passwords: 95,
      breaches: 100,
      social: 95,
      protection: 95,
    },
    exposedBrokers: 0,
    removedBrokers: 4,
    activeAlerts: 0,
    criticalAlerts: 0,
    weakOrReusedPasswords: 0,
    servicesWith2FA: 4,
    totalServices: 4,
    hardenedSocialChecks: 4,
    totalSocialChecks: 4,
    totalTrackersBlocked: 120,
    ...overrides,
  };
}

test('computeNextPriorityAction prioritizes critical threats before resilience and returns calm state when fully hardened', () => {
  const silence = computeNextPriorityAction({
    summary: makeSummary(),
    radioSilenceActive: true,
    hardwareKeysCount: 1,
    driveBackupEnabled: true,
    driveBackupDue: false,
    pinEnabled: true,
  });
  assert.equal(silence.id, 'radio_silence_active');
  assert.equal(silence.urgency, 'critical');

  const weakPw = computeNextPriorityAction({
    summary: makeSummary({ weakOrReusedPasswords: 4 }),
    radioSilenceActive: false,
    hardwareKeysCount: 1,
    driveBackupEnabled: true,
    driveBackupDue: false,
    pinEnabled: true,
  });
  assert.equal(weakPw.id, 'weak_passwords');
  assert.equal(weakPw.targetSection, 'connect');

  const calm = computeNextPriorityAction({
    summary: makeSummary(),
    radioSilenceActive: false,
    hardwareKeysCount: 1,
    driveBackupEnabled: true,
    driveBackupDue: false,
    pinEnabled: true,
  });
  assert.equal(calm.id, 'posture_ready');
  assert.equal(calm.urgency, 'calm');
  assert.equal(calm.openCrisisModal, true);
});

test('buildSignedIncidentReport generates timestamped French legal report with 64-hex SHA-256 integrity seal', async () => {
  const playbook = CRISIS_PLAYBOOKS[0];
  const { reportText, sha256Hex } = await buildSignedIncidentReport({
    playbook,
    userEmail: 'marc@example.com',
    displayName: 'Marc',
    userNotes: 'Téléphone volé dans le métro ligne 1 à 18h15.',
    completedStepIds: [playbook.steps[0].id],
    actionLog: [
      { timestampIso: '2026-12-09T18:20:00.000Z', action: 'Mode Silence Radio activé' },
    ],
    generatedAtIso: '2026-12-09T18:22:00.000Z',
  });

  assert.equal(sha256Hex.length, 64);
  assert.match(sha256Hex, /^[0-9a-f]{64}$/);
  assert.ok(reportText.includes('Téléphone volé dans le métro ligne 1'));
  assert.ok(reportText.includes('EMPREINTE SHA-256 INFORMATIVE'));
  assert.ok(reportText.includes(`SHA-256 : ${sha256Hex}`));
  assert.ok(reportText.includes('[X]'));
});
