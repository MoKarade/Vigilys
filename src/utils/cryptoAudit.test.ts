import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_PROFILE } from '../data/seedData';
import { DEFAULT_DRIVE_BACKUP_CONFIG } from './driveBackup';
import {
  buildCryptographicAuditReportText,
  computeShannonEntropyBitsPerByte,
  runFullCryptographicAudit,
  verifyAuditCertificate,
  type CryptoAuditInput,
} from './cryptoAudit';

function makeHardenedInput(overrides: Partial<CryptoAuditInput> = {}): CryptoAuditInput {
  return {
    profile: {
      ...INITIAL_PROFILE,
      email: 'alice@example.com',
      displayName: 'Alice Martin',
      vaultVerifier: 'v2.salt.iv.cipher',
      twoFactorEnabled: true,
      twoFactorSecret: 'enc.salt.iv.cipher',
    },
    vaultItems: [
      {
        id: 'vault_1',
        ownerId: 'local',
        title: 'Clé principale',
        category: 'note',
        fileName: 'cle.enc',
        mimeType: 'text/plain',
        sizeBytes: 32,
        cipher: 'AES-256-GCM',
        iv: 'MTIzNDU2Nzg5MDEy',
        salt: 'MTIzNDU2Nzg5MDEyMzQ1Ng==',
        ciphertext: 'v2:YWJjZGVm',
        createdAtIso: '2026-12-10T00:00:00.000Z',
      },
    ],
    pinEnabled: true,
    passkeyRegistered: true,
    hardwareKeys: [
      {
        id: 'fido_1',
        credentialIdBase64: 'YWJj',
        label: 'YubiKey 5C NFC',
        attachment: 'cross-platform',
        transports: ['usb', 'nfc'],
        algorithm: 'ES256',
        registeredAtIso: '2026-12-01T00:00:00.000Z',
      },
    ],
    requireHardwareKeyWithPin: true,
    driveBackupConfig: {
      ...DEFAULT_DRIVE_BACKUP_CONFIG,
      enabled: true,
      frequency: 'weekly',
      lastBackupAtIso: '2026-12-09T12:00:00.000Z',
      lastBackupFileName: 'vigilys-backup-2026-12-09.enc.json',
    },
    googleWorkspaceConnected: true,
    radioSilenceActive: false,
    isCloudConnected: true,
    servicesTotal: 4,
    servicesWith2FA: 4,
    runtimeOverrides: {
      secureContext: true,
      protocol: 'https:',
      cspEnforced: true,
      webAuthnAvailable: true,
      sessionTokenProbe: async () => ({
        ok: true,
        segments: 6,
        detail: 'Jeton HMAC-SHA256 6 segments valide.',
      }),
      localStorageEntries: [['vigilys_human_v2', '{"profile":{"theme":"dark"}}']],
    },
    ...overrides,
  };
}

test('full E2E cryptographic audit certifies all 8 flows on a hardened workspace and passes ECDSA P-256 verification', async () => {
  const progressEvents: number[] = [];
  const cert = await runFullCryptographicAudit(
    makeHardenedInput({
      onProgress: (done) => progressEvents.push(done),
    })
  );

  assert.equal(cert.app, 'Vigilys');
  assert.equal(cert.flows.length, 8);
  assert.equal(cert.summary.totalFlows, 8);
  assert.equal(cert.summary.certifiedCount, 8);
  assert.equal(cert.summary.failedCount, 0);
  assert.equal(cert.summary.allPrimitivesVerified, true);
  assert.equal(cert.summary.integrityPercent, 100);
  assert.ok(progressEvents.length >= 8);
  assert.equal(cert.signature.algorithm, 'ECDSA-P256-SHA256');
  assert.equal(cert.signature.merkleRootSha256.length, 64);

  const verification = await verifyAuditCertificate(cert);
  assert.equal(verification.valid, true);
  assert.equal(verification.flowDigestsValid, true);
  assert.equal(verification.merkleRootValid, true);
  assert.equal(verification.thumbprintValid, true);
  assert.equal(verification.signatureValid, true);
  assert.match(verification.reasonFr, /auto-signée/i);
  assert.deepEqual(verification.tamperedFlows, []);

  // Tampering publicKeyThumbprintSha256 must fail verification
  const badThumbCert = structuredClone(cert);
  badThumbCert.signature.publicKeyThumbprintSha256 = '0'.repeat(64);
  const badThumbRes = await verifyAuditCertificate(badThumbCert);
  assert.equal(badThumbRes.valid, false);
  assert.equal(badThumbRes.thumbprintValid, false);
});

test('tampering with a single flow status or digest invalidates the ECDSA P-256 certificate immediately', async () => {
  const cert = await runFullCryptographicAudit(makeHardenedInput());

  // Tamper 1: mutate a flow summary without recomputing signature
  const tamperedFlowCert = structuredClone(cert);
  tamperedFlowCert.flows[0].summary = 'Falsifié par un attaquant';
  const res1 = await verifyAuditCertificate(tamperedFlowCert);
  assert.equal(res1.valid, false);
  assert.equal(res1.flowDigestsValid, false);
  assert.equal(res1.tamperedFlows.length, 1);

  // Tamper 2: mutate top-level summary count without touching flows
  const tamperedSummaryCert = structuredClone(cert);
  tamperedSummaryCert.summary.integrityPercent = 99;
  const res2 = await verifyAuditCertificate(tamperedSummaryCert);
  assert.equal(res2.valid, false);
  assert.equal(res2.signatureValid, false);
});

test('audit honestly flags unconfigured vault, missing 2FA, missing PIN, and localStorage secret leaks', async () => {
  const cert = await runFullCryptographicAudit(
    makeHardenedInput({
      profile: {
        ...INITIAL_PROFILE,
        vaultVerifier: '',
        twoFactorEnabled: false,
      },
      vaultItems: [],
      pinEnabled: false,
      passkeyRegistered: false,
      hardwareKeys: [],
      requireHardwareKeyWithPin: false,
      driveBackupConfig: DEFAULT_DRIVE_BACKUP_CONFIG,
      runtimeOverrides: {
        secureContext: true,
        protocol: 'https:',
        cspEnforced: true,
        webAuthnAvailable: true,
        sessionTokenProbe: async () => ({ ok: true, segments: 6, detail: 'OK' }),
        localStorageEntries: [
          ['vigilys_leak_test', '{"token":"ya29.a0AfH6SMC_fake_leaked_oauth_token_123456"}'],
        ],
      },
    })
  );

  const vaultFlow = cert.flows.find((f) => f.id === 'vault-aes256gcm');
  const twoFaFlow = cert.flows.find((f) => f.id === 'totp-rfc6238-sealed');
  const authFlow = cert.flows.find((f) => f.id === 'auth-fido2-pin');
  const storageFlow = cert.flows.find((f) => f.id === 'storage-isolation');

  assert.equal(vaultFlow?.status, 'attention');
  assert.equal(twoFaFlow?.status, 'attention');
  assert.equal(authFlow?.status, 'attention');
  assert.equal(storageFlow?.status, 'failed');
  assert.equal(cert.summary.allPrimitivesVerified, false);

  // Even a failed/attention audit produces a valid signed forensic certificate
  const verify = await verifyAuditCertificate(cert);
  assert.equal(verify.valid, true);
});

test('Shannon entropy calculator accurately distinguishes constant bytes vs uniform random bytes', () => {
  const zeros = new Uint8Array(256);
  assert.equal(computeShannonEntropyBitsPerByte(zeros), 0);

  const uniform = new Uint8Array(256);
  for (let i = 0; i < 256; i++) uniform[i] = i;
  assert.equal(computeShannonEntropyBitsPerByte(uniform), 8);
});

test('forensic text report includes certificate ID, all 8 flows, Merkle root, and ECDSA signature', async () => {
  const cert = await runFullCryptographicAudit(makeHardenedInput());
  const report = buildCryptographicAuditReportText(cert, 'Alice Martin');
  assert.ok(report.includes(cert.certificateId));
  assert.ok(report.includes(cert.signature.merkleRootSha256));
  assert.ok(report.includes(cert.signature.signatureBase64Url));
  assert.ok(report.includes('COFFRE-FORT ZERO-KNOWLEDGE'));
  assert.ok(report.includes('AUTO-TEST X25519 (GÉNÉRATEUR WIREGUARD)'));
  assert.ok(report.includes('auto-signée'));
  assert.ok(report.includes('ECDSA-P256-SHA256'));
});

test('Flow 3 flags plaintext twoFactorSecret and Flow 8 scans TOTP/local secret leaks and real isolation checks', async () => {
  const plaintextCert = await runFullCryptographicAudit(
    makeHardenedInput({
      profile: {
        ...INITIAL_PROFILE,
        twoFactorEnabled: true,
        twoFactorSecret: 'JBSWY3DPEHPK3PXP', // unsealed plaintext!
        vaultVerifier: 'v2.salt.iv.cipher',
      },
      runtimeOverrides: {
        secureContext: true,
        protocol: 'https:',
        cspEnforced: false,
        webAuthnAvailable: true,
        sessionTokenProbe: async () => ({ ok: true, segments: 6, detail: 'OK' }),
        localStorageEntries: [
          ['vigilys_human_v2', '{"twoFactorSecret":"JBSWY3DPEHPK3PXP"}'],
          ['vigilys_totp_accounts_v1', '[{"id":"1","secret":"PLAINTEXTBASE32"}]'],
          ['vigilys_local_secret_key_v1', 'VG-PLAINTEXT-LOCAL-KEY'],
        ],
      },
    })
  );

  const flow3 = plaintextCert.flows.find((f) => f.id === 'totp-rfc6238-sealed');
  const flow5 = plaintextCert.flows.find((f) => f.id === 'vpn-wireguard-x25519');
  const flow8 = plaintextCert.flows.find((f) => f.id === 'storage-isolation');

  assert.equal(flow3?.status, 'failed');
  assert.match(flow5?.summary || '', /aucun tunnel VPN système actif/i);
  assert.equal(flow8?.status, 'failed');
  const leakCheck = flow8?.checks.find((c) => c.id === 'storage-no-plaintext-leak');
  const isoCheck = flow8?.checks.find((c) => c.id === 'storage-cloud-isolation');
  assert.equal(leakCheck?.passed, false);
  assert.match(leakCheck?.detail || '', /vigilys_human_v2/);
  assert.match(leakCheck?.detail || '', /vigilys_totp_accounts_v1/);
  assert.match(leakCheck?.detail || '', /vigilys_local_secret_key_v1/);
  assert.equal(isoCheck?.passed, false);

  // Without CSP or leaks, storage-cloud-isolation still evaluates to failed check / attention status
  const noCspCert = await runFullCryptographicAudit(
    makeHardenedInput({
      runtimeOverrides: {
        secureContext: true,
        protocol: 'https:',
        cspEnforced: false,
        webAuthnAvailable: true,
        sessionTokenProbe: async () => ({ ok: true, segments: 6, detail: 'OK' }),
        localStorageEntries: [
          ['vigilys_human_v2', '{"twoFactorSecret":"enc.salt.iv.cipher"}'],
          ['vigilys_totp_accounts_v1', '[]'],
        ],
      },
    })
  );
  const noCspFlow8 = noCspCert.flows.find((f) => f.id === 'storage-isolation');
  assert.equal(noCspFlow8?.status, 'attention');
  assert.equal(
    noCspFlow8?.checks.find((c) => c.id === 'storage-cloud-isolation')?.passed,
    false
  );
});
