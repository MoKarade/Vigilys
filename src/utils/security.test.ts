import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzePassword,
  buildOtpAuthUri,
  computeSecuritySummary,
  createScoreSnapshot,
  createVaultVerifier,
  decryptVaultPayload,
  encryptVaultPayload,
  filterRealScoreHistory,
  generateBase32Secret,
  generateExtensionPackage,
  generatePassphrase,
  generateRecoveryCodes,
  generateSecurePassword,
  generateTotp,
  sealTotpSecret,
  unsealTotpSecret,
  verifyTotp,
  verifyVaultPassphrase,
} from './security';
import {
  INITIAL_ALERTS,
  INITIAL_BROKERS,
  INITIAL_PROFILE,
  INITIAL_SERVICES,
  INITIAL_SOCIAL_AUDITS,
} from '../data/seedData';
import type { BrokerRequest, ConnectedService, SecurityAlert } from '../types/security';

test('analyzePassword detects weak common passwords vs strong random passwords', () => {
  const weak = analyzePassword('azerty123');
  assert.equal(weak.tier, 'weak');
  assert.ok(weak.score <= 25);
  assert.equal(weak.checks.noCommonPattern, false);

  const strong = analyzePassword('V9#kL2!mP8@qR4$tX7');
  assert.equal(strong.tier, 'strong');
  assert.ok(strong.score >= 85);
  assert.equal(strong.checks.length, true);
  assert.equal(strong.checks.symbols, true);
  assert.equal(strong.checks.noCommonPattern, true);
});

test('generateSecurePassword respects length and character classes', () => {
  const pwd = generateSecurePassword({
    length: 20,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    excludeAmbiguous: true,
  });
  assert.equal(pwd.length, 20);
  assert.match(pwd, /[A-Z]/);
  assert.match(pwd, /[a-z]/);
  assert.match(pwd, /[0-9]/);
  assert.match(pwd, /[^A-Za-z0-9]/);
  assert.doesNotMatch(pwd, /[IOlo01]/);
});

test('generatePassphrase returns French diceware phrase with expected segments', () => {
  const phrase = generatePassphrase(5, '-', true);
  const parts = phrase.split('-');
  assert.equal(parts.length, 6);
  assert.match(parts[5], /^\d{2}$/);
});

test('RFC 6238 TOTP matches standard test vector and verifies valid window', async () => {
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const code = await generateTotp(rfcSecret, 59_000);
  assert.equal(code, '287082');

  const secret = generateBase32Secret(20);
  assert.equal(secret.length, 20);
  const now = 1_700_000_000_000;
  const liveCode = await generateTotp(secret, now);
  assert.match(liveCode, /^\d{6}$/);
  assert.equal(await verifyTotp(secret, liveCode, now), true);

  const uri = buildOtpAuthUri('user@vigilys.fr', secret);
  assert.ok(uri.startsWith('otpauth://totp/Vigilys:'));
  assert.ok(uri.includes(`secret=${secret}`));

  const recovery = generateRecoveryCodes(8);
  assert.equal(recovery.length, 8);
  assert.match(recovery[0], /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
});

test('AES-256-GCM end-to-end vault encryption round-trips and rejects wrong passphrase', async () => {
  const passphrase = 'Phrase-Maitresse-Ultra-Secrete-2026!';
  const plaintext = 'Document confidentiel chiffre E2EE.';

  const verifier = await createVaultVerifier(passphrase);
  assert.equal(await verifyVaultPassphrase(passphrase, verifier), true);
  assert.equal(await verifyVaultPassphrase('mauvais-mot-de-passe', verifier), false);

  const encrypted1 = await encryptVaultPayload(plaintext, passphrase);
  const encrypted2 = await encryptVaultPayload(plaintext, passphrase);

  assert.notEqual(encrypted1.ciphertext, plaintext);
  assert.notEqual(encrypted1.iv, encrypted2.iv);

  const decrypted = await decryptVaultPayload(encrypted1, passphrase);
  assert.equal(decrypted, plaintext);

  await assert.rejects(() => decryptVaultPayload(encrypted1, 'wrong-key'));
});

test('computeSecuritySummary returns null score when nothing is connected (zero fake data)', () => {
  const empty = computeSecuritySummary(
    INITIAL_PROFILE,
    INITIAL_BROKERS,
    INITIAL_SERVICES,
    INITIAL_ALERTS,
    INITIAL_SOCIAL_AUDITS
  );
  assert.equal(empty.globalScore, null);
  assert.equal(empty.connectedSourcesCount, 0);
  assert.equal(empty.pillars.google, null);
  assert.equal(empty.pillars.passwords, null);
  assert.equal(empty.pillars.brokers, null);
});

test('computeSecuritySummary computes live score strictly from real connected sources', () => {
  const realService: ConnectedService = {
    id: 'svc_1',
    ownerId: 'u1',
    name: 'Proton',
    category: 'Mail',
    accountEmail: 'a@b.fr',
    passwordStrength: 'weak',
    passwordReused: true,
    twoFactorEnabled: false,
    privacyScore: 40,
    breachCount: 0,
    trackersBlocked: 0,
    lastAudited: '09/12/2026',
  };
  const realBroker: BrokerRequest = {
    id: 'brk_1',
    ownerId: 'u1',
    name: 'Acxiom',
    category: 'Pub',
    region: 'UE',
    status: 'exposed',
    exposedFields: ['Email'],
    legalBasis: 'RGPD Art. 17',
    lastChecked: '09/12/2026',
  };
  const realAlert: SecurityAlert = {
    id: 'alt_1',
    ownerId: 'u1',
    title: 'Alerte',
    source: 'Gmail',
    identifier: 'a@b.fr',
    severity: 'high',
    category: 'breach',
    exposedData: ['Email'],
    status: 'active',
    detectedAt: '09/12/2026',
    remediation: 'Corriger',
  };

  const before = computeSecuritySummary(
    { ...INITIAL_PROFILE, monitoredIdentifiers: ['a@b.fr'] },
    [realBroker],
    [realService],
    [realAlert],
    []
  );
  assert.notEqual(before.globalScore, null);

  const after = computeSecuritySummary(
    { ...INITIAL_PROFILE, twoFactorEnabled: true, monitoredIdentifiers: ['a@b.fr'] },
    [{ ...realBroker, status: 'removed' }],
    [{ ...realService, passwordStrength: 'strong', passwordReused: false, twoFactorEnabled: true }],
    [{ ...realAlert, status: 'resolved' }],
    []
  );
  assert.ok(after.globalScore! > before.globalScore!);
  assert.equal(after.exposedBrokers, 0);
  assert.equal(after.activeAlerts, 0);
});

test('generateExtensionPackage produces valid Manifest V3 and DNR rules', () => {
  const pkg = generateExtensionPackage(
    {
      ads: true,
      fingerprinting: true,
      analytics: false,
      cookies: true,
      cryptominers: true,
      social: false,
    },
    ['tracker.example.net'],
    ['criteo.com']
  );

  const manifest = JSON.parse(pkg.manifestJson);
  const rules = JSON.parse(pkg.rulesJson);
  assert.equal(manifest.manifest_version, 3);
  assert.ok(Array.isArray(rules));
  assert.ok(rules.some((r: { condition?: { urlFilter?: string } }) => r.condition?.urlFilter === '||tracker.example.net^'));
});

test('filterRealScoreHistory keeps only real snapshots within selected day window', () => {
  const now = new Date('2026-12-09T12:00:00Z');
  const oldSnap = createScoreSnapshot(40, 'Ancien', new Date(now.getTime() - 20 * 86_400_000));
  const recentSnap = createScoreSnapshot(85, 'Récent', new Date(now.getTime() - 2 * 86_400_000));

  const last7 = filterRealScoreHistory([oldSnap, recentSnap], 7, now);
  assert.equal(last7.length, 1);
  assert.equal(last7[0].score, 85);

  const last30 = filterRealScoreHistory([oldSnap, recentSnap], 30, now);
  assert.equal(last30.length, 2);
});

test('sealTotpSecret seals Base32 TOTP with enc. prefix and rejects wrong passphrase', async () => {
  const rawSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  const passphrase = 'Phrase-Maitresse-TOTP-2026!';
  const sealed = await sealTotpSecret(rawSecret, passphrase);

  assert.ok(sealed.startsWith('enc.'));
  assert.ok(sealed.length <= 256);
  const parts = sealed.split('.');
  assert.equal(parts.length, 4);
  assert.ok(parts[1].length >= 12); // salt
  assert.ok(parts[2].length >= 12); // iv
  assert.ok(!sealed.includes(rawSecret));

  const unsealed = await unsealTotpSecret(sealed, passphrase);
  assert.equal(unsealed, rawSecret);
  assert.equal(await unsealTotpSecret(sealed, 'mauvaise-phrase'), null);
});
