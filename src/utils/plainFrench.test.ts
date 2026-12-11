import test from 'node:test';
import assert from 'node:assert/strict';
import type { SecurityAlert } from '../types/security';
import {
  explainAlertInPlainFrench,
  explainDomainCheckInPlainFrench,
  TOOL_PLAIN_GUIDES,
} from './plainFrench';
import type { SentinelDomainCheckResult } from './sentinelEngine';

const RAW_JARGON = /\b(DNSSEC|WebRTC|AES-256-GCM|homoglyphes?|SHA-1|OAuth)\b/i;

function makeAlert(overrides: Partial<SecurityAlert> = {}): SecurityAlert {
  return {
    id: 'alt_1',
    ownerId: 'u_1',
    title: 'Fuite détectée',
    source: 'XposedOrNot',
    identifier: 'marc@example.com',
    severity: 'high',
    category: 'breach',
    exposedData: ['Adresse e-mail', 'Mot de passe'],
    status: 'active',
    detectedAt: '11/12/2026',
    remediation: 'Changer le mot de passe',
    ...overrides,
  };
}

function makeDomain(overrides: Partial<SentinelDomainCheckResult> = {}): SentinelDomainCheckResult {
  return {
    hostname: 'securite.hubperso.com',
    httpsOk: true,
    httpStatus: 200,
    grade: 'A',
    score: 94,
    tlsDaysRemaining: 75,
    tlsIssuer: 'Google Trust Services',
    dnsA: ['199.36.158.100'],
    dnsCname: [],
    dnssecValid: true,
    hasCaa: true,
    hasSpf: true,
    hasDmarc: true,
    checkedAtIso: '2026-12-11T12:00:00.000Z',
    ...overrides,
  };
}

test('explainAlertInPlainFrench translates breach, offline site, and expiring lock clearly without jargon', () => {
  const breach = explainAlertInPlainFrench(makeAlert());
  assert.equal(breach.urgencyFr, 'Urgent');
  assert.ok(breach.realLifeImpactFr.includes('mot de passe'));
  assert.equal(RAW_JARGON.test(`${breach.headlineFr} ${breach.whatHappenedFr} ${breach.realLifeImpactFr}`), false);

  const down = explainAlertInPlainFrench(
    makeAlert({
      title: 'Site hors ligne : finance.hubperso.com',
      source: 'Sentinelle 24/7',
      identifier: 'finance.hubperso.com',
      severity: 'critical',
      category: 'password',
      exposedData: ['HTTP 502'],
    })
  );
  assert.equal(down.urgencyFr, 'Urgent');
  assert.ok(down.realLifeImpactFr.includes('page d’erreur'));

  const cert = explainAlertInPlainFrench(
    makeAlert({
      title: 'Certificat TLS expire dans 6 jours',
      source: 'Sentinelle 24/7',
      identifier: 'hubperso.com',
      severity: 'high',
      category: 'breach',
      exposedData: ['Certificat'],
    })
  );
  assert.equal(cert.urgencyFr, 'Urgent');
  assert.ok(cert.realLifeImpactFr.includes('avertissement rouge'));
});

test('explainDomainCheckInPlainFrench gives plain status and concrete impact for good, expiring, and down sites', () => {
  const ok = explainDomainCheckInPlainFrench(makeDomain());
  assert.equal(ok.tone, 'good');
  assert.equal(ok.statusLabelFr, 'Tout fonctionne');
  assert.ok(ok.summaryFr.includes('75 jours'));

  const expiring = explainDomainCheckInPlainFrench(makeDomain({ tlsDaysRemaining: 5 }));
  assert.equal(expiring.tone, 'danger');
  assert.ok(expiring.impactFr.includes('message rouge'));

  const down = explainDomainCheckInPlainFrench(makeDomain({ httpsOk: false, httpStatus: 503 }));
  assert.equal(down.tone, 'danger');
  assert.equal(down.statusLabelFr, 'Site inaccessible');
});

test('TOOL_PLAIN_GUIDES covers all 6 tools in everyday French without raw jargon', () => {
  const keys = Object.keys(TOOL_PLAIN_GUIDES) as Array<keyof typeof TOOL_PLAIN_GUIDES>;
  assert.deepEqual(keys.sort(), ['files', 'network', 'passwords', 'phishing', 'privacy', 'vault']);
  for (const key of keys) {
    const g = TOOL_PLAIN_GUIDES[key];
    assert.ok(g.titleFr.length > 5);
    assert.ok(g.purposeFr.length > 15);
    assert.ok(g.impactFr.length > 15);
    assert.equal(RAW_JARGON.test(`${g.titleFr} ${g.purposeFr} ${g.impactFr}`), false);
  }
});
