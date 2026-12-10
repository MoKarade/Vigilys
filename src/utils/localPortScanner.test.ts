import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateLocalPortAudit,
  isStrictRfc1918Ipv4,
  LOCAL_DEFENSIVE_PORT_CATALOG,
  type LocalPortScanEntry,
} from './localPortScanner';

test('isStrictRfc1918Ipv4 accepts private home LAN IPs and rejects public, loopback, and metadata IPs', () => {
  assert.equal(isStrictRfc1918Ipv4('192.168.1.1'), true);
  assert.equal(isStrictRfc1918Ipv4('192.168.0.254'), true);
  assert.equal(isStrictRfc1918Ipv4('10.0.0.15'), true);
  assert.equal(isStrictRfc1918Ipv4('172.16.4.22'), true);
  assert.equal(isStrictRfc1918Ipv4('172.31.255.10'), true);

  // Reject public, loopback, link-local/metadata, broadcast, invalid
  assert.equal(isStrictRfc1918Ipv4('8.8.8.8'), false);
  assert.equal(isStrictRfc1918Ipv4('1.1.1.1'), false);
  assert.equal(isStrictRfc1918Ipv4('127.0.0.1'), false);
  assert.equal(isStrictRfc1918Ipv4('169.254.169.254'), false);
  assert.equal(isStrictRfc1918Ipv4('172.15.0.1'), false);
  assert.equal(isStrictRfc1918Ipv4('172.32.0.1'), false);
  assert.equal(isStrictRfc1918Ipv4('192.168.1.0'), false);
  assert.equal(isStrictRfc1918Ipv4('192.168.1.255'), false);
  assert.equal(isStrictRfc1918Ipv4('not-an-ip'), false);
});

test('evaluateLocalPortAudit grades hardened LAN hosts as Sain and exposed critical ports as Critique', () => {
  const closedEntries: LocalPortScanEntry[] = LOCAL_DEFENSIVE_PORT_CATALOG.map((p) => ({
    port: p.port,
    service: p.service,
    protocol: p.protocol,
    browserTestable: p.browserTestable,
    state: p.browserTestable ? 'closed' : 'browser_blocked',
    latencyMs: null,
    risk: p.defaultRisk,
    summary: p.summary,
    remediation: p.remediation,
  }));

  const cleanReport = evaluateLocalPortAudit('192.168.1.1', closedEntries);
  assert.equal(cleanReport.score, 100);
  assert.equal(cleanReport.riskLevel, 'Sain');
  assert.equal(cleanReport.reachableCount, 0);

  const exposedEntries: LocalPortScanEntry[] = closedEntries.map((e) =>
    e.port === 80 || e.port === 23
      ? { ...e, state: 'reachable', latencyMs: 12 }
      : e
  );
  const exposedReport = evaluateLocalPortAudit('192.168.1.24', exposedEntries);
  assert.equal(exposedReport.reachableCount, 2);
  assert.equal(exposedReport.criticalExposedCount, 1);
  assert.equal(exposedReport.highExposedCount, 1);
  assert.equal(exposedReport.riskLevel, 'Critique');
  assert.ok(exposedReport.score < 50);
  assert.ok(exposedReport.routerHardeningSteps[0].includes('Priorité absolue'));
});
