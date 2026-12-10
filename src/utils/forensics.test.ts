import test from 'node:test';
import assert from 'node:assert/strict';
import { INITIAL_PROFILE } from '../data/seedData';
import type { ConnectedService, SecurityAlert } from '../types/security';
import {
  buildAlertForensics,
  buildBrokerDeepScan,
  evaluateDnsRecords,
  generatePasswordRotationBatch,
  inspectEmailDomainSecurity,
} from './forensics';

test('buildAlertForensics returns structured who/when/why/data dossier for password leak', () => {
  const alert: SecurityAlert = {
    id: 'alt_1',
    ownerId: 'local_device',
    title: 'GitHub · mot de passe exposé (14 200×)',
    source: 'Google Passwords',
    identifier: 'moi@exemple.fr',
    severity: 'critical',
    category: 'password',
    exposedData: ['Empreinte SHA-1'],
    status: 'active',
    detectedAt: '09/12/2026 · 10:30',
    remediation: 'Remplacez ce mot de passe.',
  };

  const dossier = buildAlertForensics(alert);
  assert.equal(dossier.who, 'Google Passwords');
  assert.equal(dossier.when, '09/12/2026 · 10:30');
  assert.equal(dossier.impact, 'Critique');
  assert.ok(dossier.why.length > 20);
  assert.ok(dossier.exposedData.includes('Mot de passe'));
  assert.ok(dossier.remediationSteps.length >= 2);
});

test('evaluateDnsRecords distinguishes hardened DMARC reject vs missing DMARC', () => {
  const strong = evaluateDnsRecords(
    'moi@proton.me',
    'proton.me',
    ['v=spf1 include:_spf.protonmail.ch ~all'],
    ['v=DMARC1; p=reject'],
    true
  );
  assert.equal(strong.hasSpf, true);
  assert.equal(strong.hasDmarc, true);
  assert.equal(strong.dmarcPolicy, 'reject');
  assert.equal(strong.findings.length, 0);

  const weak = evaluateDnsRecords('moi@exemple.fr', 'exemple.fr', [], [], true);
  assert.equal(weak.hasSpf, false);
  assert.equal(weak.hasDmarc, false);
  assert.equal(weak.findings.length, 2);
});

test('inspectEmailDomainSecurity sets dnsCheckedLive=true when DoH HTTP succeeds even with empty SPF and DMARC', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ Status: 0, Answer: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/dns-json' },
    })) as typeof fetch;

  try {
    const res = await inspectEmailDomainSecurity('user@no-spf-dmarc.example');
    assert.equal(res.dnsCheckedLive, true);
    assert.equal(res.hasSpf, false);
    assert.equal(res.hasDmarc, false);
    assert.equal(res.findings.length, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('buildBrokerDeepScan returns empty when nothing is shared and maps brokers when connected', () => {
  assert.deepEqual(buildBrokerDeepScan(INITIAL_PROFILE, [], [], 0), []);

  const withEmail = {
    ...INITIAL_PROFILE,
    monitoredIdentifiers: ['moi@exemple.fr'],
  };
  const matches = buildBrokerDeepScan(withEmail, [], [], 0);
  assert.ok(matches.length >= 2);
  assert.ok(matches.every((m) => m.whyCollected.length > 5 && m.exposedFields.length > 0));
});

test('generatePasswordRotationBatch rotates only weak/reused accounts with 20-char strong CSPRNG keys', () => {
  const services: ConnectedService[] = [
    {
      id: 's1',
      ownerId: 'local_device',
      name: 'GitHub',
      category: 'Dev',
      accountEmail: 'moi@exemple.fr',
      passwordStrength: 'weak',
      passwordReused: true,
      twoFactorEnabled: false,
      privacyScore: 30,
      breachCount: 1,
      trackersBlocked: 0,
      lastAudited: '09/12/2026',
    },
    {
      id: 's2',
      ownerId: 'local_device',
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
  ];

  const batch = generatePasswordRotationBatch(services);
  assert.equal(batch.length, 1);
  assert.equal(batch[0].serviceName, 'GitHub');
  assert.equal(batch[0].newPassword.length, 20);
  assert.ok(batch[0].entropyBits >= 95);
});
