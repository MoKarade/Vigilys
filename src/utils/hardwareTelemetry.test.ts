import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_PROFILE } from '../data/seedData';
import { runFullCryptographicAudit } from './cryptoAudit';
import { DEFAULT_DRIVE_BACKUP_CONFIG } from './driveBackup';
import {
  appendAuditHistoryPoint,
  classifyHardwareReadiness,
  computeCategoryIntegrityScores,
  probeHardwareSecurityStatus,
} from './hardwareTelemetry';

test('classifyHardwareReadiness distinguishes optimal, partial, and degraded hardware states', () => {
  const optimal = classifyHardwareReadiness({
    webCryptoAvailable: true,
    secureContext: true,
    csprngEntropyBits: 7.2,
    webAuthnSupported: true,
    platformAuthenticatorAvailable: false,
    registeredHardwareKeysCount: 1,
    dualFactorHardwareActive: true,
  });
  assert.equal(optimal.tier, 'optimal');

  const partial = classifyHardwareReadiness({
    webCryptoAvailable: true,
    secureContext: true,
    csprngEntropyBits: 7.1,
    webAuthnSupported: true,
    platformAuthenticatorAvailable: false,
    registeredHardwareKeysCount: 0,
    dualFactorHardwareActive: false,
  });
  assert.equal(partial.tier, 'partial');

  const degraded = classifyHardwareReadiness({
    webCryptoAvailable: true,
    secureContext: false,
    csprngEntropyBits: 7.1,
    webAuthnSupported: true,
    platformAuthenticatorAvailable: true,
    registeredHardwareKeysCount: 1,
    dualFactorHardwareActive: true,
  });
  assert.equal(degraded.tier, 'degraded');
});

test('probeHardwareSecurityStatus measures real Web Crypto latency and CSPRNG Shannon entropy', async () => {
  const snap = await probeHardwareSecurityStatus({
    hardwareKeys: [
      {
        id: 'fido_1',
        credentialIdBase64: 'YWJj',
        label: 'YubiKey 5C',
        attachment: 'cross-platform',
        transports: ['usb'],
        algorithm: 'ES256',
        registeredAtIso: '2026-12-10T00:00:00.000Z',
      },
    ],
    pinEnabled: true,
    requireHardwareKeyWithPin: true,
    radioSilenceActive: false,
    overrides: {
      secureContext: true,
      online: true,
      cpuConcurrency: 8,
      webAuthnReport: {
        supported: true,
        secureContext: true,
        platformAuthenticatorAvailable: true,
        conditionalMediationAvailable: false,
        rpId: 'localhost',
        supportedAlgorithms: ['ES256'],
      },
    },
  });

  assert.equal(snap.webCryptoAvailable, true);
  assert.ok(snap.cryptoLatencyMs > 0);
  assert.ok(snap.csprngEntropyBits >= 6.5);
  assert.equal(snap.tier, 'optimal');
  assert.equal(snap.dualFactorHardwareActive, true);
  assert.equal(snap.cpuConcurrency, 8);
});

test('computeCategoryIntegrityScores aggregates all 4 encrypted categories and appendAuditHistoryPoint bounds history', async () => {
  const cert = await runFullCryptographicAudit({
    profile: { ...INITIAL_PROFILE, vaultVerifier: 'v2.s.i.c', twoFactorEnabled: true },
    vaultItems: [],
    pinEnabled: true,
    passkeyRegistered: true,
    hardwareKeys: [],
    requireHardwareKeyWithPin: false,
    driveBackupConfig: { ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: true },
    googleWorkspaceConnected: true,
    radioSilenceActive: false,
    isCloudConnected: false,
    servicesTotal: 2,
    servicesWith2FA: 2,
    runtimeOverrides: {
      secureContext: true,
      protocol: 'https:',
      cspEnforced: true,
      webAuthnAvailable: true,
      sessionTokenProbe: async () => ({ ok: true, segments: 6, detail: 'OK' }),
      localStorageEntries: [],
    },
  });

  const categories = computeCategoryIntegrityScores(cert.flows);
  assert.equal(categories.length, 4);
  assert.deepEqual(
    categories.map((c) => c.category),
    ['storage', 'transport', 'identity', 'recovery']
  );
  for (const cat of categories) {
    assert.equal(cat.total, 2);
    assert.equal(cat.scorePercent, 100);
  }

  let history = appendAuditHistoryPoint([], cert, 3);
  assert.equal(history.length, 1);
  // Duplicate certificateId is deduplicated
  history = appendAuditHistoryPoint(history, cert, 3);
  assert.equal(history.length, 1);
  assert.equal(history[0].integrityPercent, 100);
});
