import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildSentinelAlerts,
  DEFAULT_HUBPERSO_DOMAINS,
  diffSentinelSnapshots,
  normalizeSentinelDomain,
  type SentinelDomainCheckResult,
  type SentinelSnapshot,
} from './sentinelEngine.ts';

function makeDomain(overrides: Partial<SentinelDomainCheckResult> = {}): SentinelDomainCheckResult {
  return {
    hostname: 'securite.hubperso.com',
    httpsOk: true,
    httpStatus: 200,
    grade: 'A',
    score: 90,
    tlsDaysRemaining: 65,
    tlsIssuer: "Let's Encrypt",
    dnsA: ['199.36.158.100'],
    dnsCname: ['vigilys-securite.web.app'],
    dnssecValid: true,
    hasCaa: false,
    hasSpf: true,
    hasDmarc: true,
    checkedAtIso: '2026-12-10T12:00:00.000Z',
    ...overrides,
  };
}

test('DEFAULT_HUBPERSO_DOMAINS includes all 11 active hubperso.com hosts and excludes dead tunnels and retired domains', () => {
  assert.ok(DEFAULT_HUBPERSO_DOMAINS.includes('securite.hubperso.com'));
  assert.ok(DEFAULT_HUBPERSO_DOMAINS.includes('finance.hubperso.com'));
  assert.ok(DEFAULT_HUBPERSO_DOMAINS.includes('univers.hubperso.com'));
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('memoryai.hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('atelier.hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('hub.hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('ia.hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.includes('api.hubperso.com'), false);
  assert.equal(DEFAULT_HUBPERSO_DOMAINS.length, 11);
});

test('normalizeSentinelDomain strips protocol/path and rejects private targets', () => {
  assert.equal(normalizeSentinelDomain('https://Securite.HubPerso.com/login'), 'securite.hubperso.com');
  assert.equal(normalizeSentinelDomain('http://localhost:3000'), null);
  assert.equal(normalizeSentinelDomain('192.168.1.1'), null);
  assert.equal(normalizeSentinelDomain('router.local'), null);
});

test('diffSentinelSnapshots emits zero noise when state is unchanged', () => {
  const prev: SentinelSnapshot = {
    runAtIso: '2026-12-09T12:00:00.000Z',
    trigger: 'cron',
    domains: [makeDomain()],
    emails: [{ email: 'marc@example.com', breachCount: 1, breachNames: ['OldBreach'], checkedAtIso: '2026-12-09T12:00:00.000Z' }],
    newAlertsCount: 0,
    summaryFr: '',
  };
  const curr: SentinelSnapshot = {
    ...prev,
    runAtIso: '2026-12-10T12:00:00.000Z',
  };
  assert.equal(diffSentinelSnapshots(prev, curr).length, 0);
});

test('diffSentinelSnapshots detects new breaches, HTTPS outage, expiring TLS, and grade drop while ignoring benign CDN DNS rotation', () => {
  const prev: SentinelSnapshot = {
    runAtIso: '2026-12-09T12:00:00.000Z',
    trigger: 'cron',
    domains: [
      makeDomain({ hostname: 'a.hubperso.com', grade: 'A', score: 90 }),
      makeDomain({ hostname: 'b.hubperso.com', tlsDaysRemaining: 40 }),
      makeDomain({ hostname: 'c.hubperso.com', dnsA: ['1.2.3.4'] }),
    ],
    emails: [{ email: 'marc@example.com', breachCount: 1, breachNames: ['OldBreach'], checkedAtIso: '2026-12-09T12:00:00.000Z' }],
    newAlertsCount: 0,
    summaryFr: '',
  };

  const curr: SentinelSnapshot = {
    runAtIso: '2026-12-10T12:00:00.000Z',
    trigger: 'cron',
    domains: [
      makeDomain({ hostname: 'a.hubperso.com', grade: 'D', score: 45 }),
      makeDomain({ hostname: 'b.hubperso.com', tlsDaysRemaining: 4 }),
      makeDomain({ hostname: 'c.hubperso.com', dnsA: ['9.9.9.9'] }),
      makeDomain({ hostname: 'down.hubperso.com', httpsOk: false, httpStatus: 0, error: 'ETIMEDOUT' }),
    ],
    emails: [{ email: 'marc@example.com', breachCount: 2, breachNames: ['OldBreach', 'FreshBreach2026'], checkedAtIso: '2026-12-10T12:00:00.000Z' }],
    newAlertsCount: 5,
    summaryFr: '',
  };

  const diffs = diffSentinelSnapshots(prev, curr);
  const kinds = new Set(diffs.map((d) => d.kind));
  assert.ok(kinds.has('new_breach'));
  assert.ok(kinds.has('grade_drop'));
  assert.ok(kinds.has('tls_expiring'));
  assert.ok(kinds.has('https_down'));
  assert.equal(diffs.length, 4);

  const alerts = buildSentinelAlerts(diffs, 'uid-1', curr.runAtIso);
  assert.equal(alerts.length, diffs.length);
  assert.ok(alerts.every((a) => a.ownerId === 'uid-1' && a.status === 'active' && a.source === 'Sentinelle 24/7'));
});
