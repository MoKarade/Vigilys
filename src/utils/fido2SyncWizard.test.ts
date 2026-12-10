import test from 'node:test';
import assert from 'node:assert/strict';
import type { HardwareKeyRecord } from './hardening';
import {
  buildExcludeCredentialIds,
  canAdvanceWizardStep,
  evaluateFido2Redundancy,
  formatKeyShortFingerprint,
  mapWebAuthnRegistrationErrorFr,
  suggestAdditionalKeyLabel,
} from './fido2SyncWizard';

const SAMPLE_KEY_1: HardwareKeyRecord = {
  id: 'fido_01',
  credentialIdBase64: 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=',
  label: 'YubiKey 5C',
  attachment: 'cross-platform',
  transports: ['usb', 'nfc'],
  algorithm: 'ES256',
  registeredAtIso: '2026-12-10T10:00:00.000Z',
  role: 'primary',
  lastTestedAtIso: '2026-12-10T10:01:00.000Z',
  lastTestVerdict: 'verified_hardware',
  lastSignCount: 1,
};

const SAMPLE_KEY_2: HardwareKeyRecord = {
  id: 'fido_02',
  credentialIdBase64: 'MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=',
  label: 'Clé FIDO2 Secours',
  attachment: 'cross-platform',
  transports: ['usb'],
  algorithm: 'EdDSA',
  registeredAtIso: '2026-12-10T10:05:00.000Z',
  role: 'backup',
  lastTestedAtIso: '2026-12-10T10:06:00.000Z',
  lastTestVerdict: 'verified_presence',
  lastSignCount: 2,
};

test('evaluateFido2Redundancy distinguishes none, single point of failure, redundant, and hardened states', () => {
  const none = evaluateFido2Redundancy([]);
  assert.equal(none.level, 'none');
  assert.equal(none.scorePercent, 0);

  const single = evaluateFido2Redundancy([SAMPLE_KEY_1]);
  assert.equal(single.level, 'single');
  assert.equal(single.totalKeys, 1);
  assert.equal(single.verifiedCount, 1);
  assert.equal(single.scorePercent, 65);

  const untestedBackup: HardwareKeyRecord = {
    ...SAMPLE_KEY_2,
    lastTestedAtIso: undefined,
    lastTestVerdict: undefined,
  };
  const redundant = evaluateFido2Redundancy([SAMPLE_KEY_1, untestedBackup]);
  assert.equal(redundant.level, 'redundant');
  assert.equal(redundant.verifiedCount, 1);

  const hardened = evaluateFido2Redundancy([SAMPLE_KEY_1, SAMPLE_KEY_2]);
  assert.equal(hardened.level, 'hardened');
  assert.equal(hardened.scorePercent, 100);
  assert.deepEqual(hardened.distinctTransports, ['nfc', 'usb']);
});

test('suggestAdditionalKeyLabel avoids duplicates with existing keys', () => {
  assert.equal(suggestAdditionalKeyLabel([], 'backup'), 'Clé FIDO2 Secours');
  assert.equal(suggestAdditionalKeyLabel([SAMPLE_KEY_1], 'primary'), 'YubiKey 5C #2');
  assert.equal(
    suggestAdditionalKeyLabel([SAMPLE_KEY_1, SAMPLE_KEY_2], 'backup'),
    'Clé FIDO2 Secours #2'
  );
  assert.equal(
    suggestAdditionalKeyLabel([SAMPLE_KEY_1, SAMPLE_KEY_2], 'platform_enclave'),
    'Enclave Appareil'
  );
});

test('buildExcludeCredentialIds returns unique non-empty credential IDs', () => {
  const dupKey = { ...SAMPLE_KEY_1, id: 'fido_dup' };
  const emptyKey = { ...SAMPLE_KEY_2, credentialIdBase64: '   ' };
  const ids = buildExcludeCredentialIds([SAMPLE_KEY_1, dupKey, SAMPLE_KEY_2, emptyKey]);
  assert.deepEqual(ids, [SAMPLE_KEY_1.credentialIdBase64, SAMPLE_KEY_2.credentialIdBase64]);
});

test('mapWebAuthnRegistrationErrorFr translates InvalidStateError anti-duplicate and NotAllowedError clearly', () => {
  const dupMsg = mapWebAuthnRegistrationErrorFr('InvalidStateError: authenticator already registered');
  assert.match(dupMsg, /déjà synchronisée/i);

  const cancelMsg = mapWebAuthnRegistrationErrorFr('NotAllowedError: user canceled');
  assert.match(cancelMsg, /annulée|expiré/i);

  const secMsg = mapWebAuthnRegistrationErrorFr('SecurityError: insecure origin');
  assert.match(secMsg, /HTTPS/i);
});

test('canAdvanceWizardStep enforces valid label, enrolled key, and verified test gates', () => {
  assert.equal(
    canAdvanceWizardStep({
      step: 1,
      keyLabel: 'A',
      webAuthnSupported: true,
      enrolledKey: null,
      testPassed: false,
    }),
    false
  );
  assert.equal(
    canAdvanceWizardStep({
      step: 1,
      keyLabel: 'YubiKey Secours',
      webAuthnSupported: true,
      enrolledKey: null,
      testPassed: false,
    }),
    true
  );
  assert.equal(
    canAdvanceWizardStep({
      step: 2,
      keyLabel: 'YubiKey Secours',
      webAuthnSupported: true,
      enrolledKey: null,
      testPassed: false,
    }),
    false
  );
  assert.equal(
    canAdvanceWizardStep({
      step: 3,
      keyLabel: 'YubiKey Secours',
      webAuthnSupported: true,
      enrolledKey: SAMPLE_KEY_2,
      testPassed: false,
    }),
    false
  );
  assert.equal(
    canAdvanceWizardStep({
      step: 3,
      keyLabel: 'YubiKey Secours',
      webAuthnSupported: true,
      enrolledKey: SAMPLE_KEY_2,
      testPassed: true,
    }),
    true
  );
});

test('formatKeyShortFingerprint masks middle characters cleanly', () => {
  assert.equal(
    formatKeyShortFingerprint('YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo='),
    'YWJjZG…d4eXo='
  );
  assert.equal(formatKeyShortFingerprint('short'), 'short');
});
