import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateNetworkAnonymity, type ClientDohProbe, type ServerAnonymityProbe, type WebRtcLeakProbe } from './networkLeak';
import { createBaselineFromSnapshot, evaluateProactiveIpDnsWatch } from './ipDnsWatch';

function makeHealthyReport(overrides?: {
  ip?: string;
  resolverIpHint?: string | null;
  cloudflareOk?: boolean;
  googleOk?: boolean;
  leakedPublicIps?: string[];
  multiHopDetected?: boolean;
}) {
  const server: ServerAnonymityProbe = {
    observedIp: overrides?.ip ?? '185.40.232.10',
    ipVersion: 'IPv4',
    isPrivateOrLoopback: false,
    proxyHeadersDetected: overrides?.multiHopDetected ? ['x-forwarded-for', 'via'] : [],
    multiHopDetected: overrides?.multiHopDetected ?? false,
    transportEncrypted: true,
    acceptLanguage: 'fr-FR',
    userAgentReduced: true,
    dnssecCloudflareValid: overrides?.cloudflareOk ?? true,
    dnssecGoogleValid: overrides?.googleOk ?? true,
    cloudflareLatencyMs: 14,
    googleLatencyMs: 18,
    checkedAtIso: '2026-12-10T14:30:00.000Z',
  };
  const webrtc: WebRtcLeakProbe = {
    supported: true,
    mdnsObfuscated: true,
    leakedPrivateIps: [],
    leakedPublicIps: overrides?.leakedPublicIps ?? [],
    candidateCount: 2,
  };
  const doh: ClientDohProbe = {
    cloudflareOk: overrides?.cloudflareOk ?? true,
    cloudflareAdFlag: overrides?.cloudflareOk ?? true,
    cloudflareLatencyMs: 15,
    googleOk: overrides?.googleOk ?? true,
    googleAdFlag: overrides?.googleOk ?? true,
    googleLatencyMs: 19,
    resolverIpHint: overrides?.resolverIpHint !== undefined ? overrides.resolverIpHint : '172.71.124.5',
    timezone: 'Europe/Paris',
    dntEnabled: true,
    gpcEnabled: true,
  };
  return evaluateNetworkAnonymity(server, webrtc, doh);
}

test('evaluateProactiveIpDnsWatch reports safe when IP and DNS gateway match baseline', () => {
  const report = makeHealthyReport();
  const first = evaluateProactiveIpDnsWatch({ report, baseline: null });
  assert.equal(first.riskLevel, 'safe');
  assert.equal(first.ipChanged, false);
  assert.equal(first.dnsStatus, 'protected');
  assert.equal(first.anomalies.length, 0);
  assert.equal(first.history.length, 1);

  const second = evaluateProactiveIpDnsWatch({
    report,
    baseline: first.baseline,
    previousHistory: first.history,
  });
  assert.equal(second.riskLevel, 'safe');
  assert.equal(second.history.length, 2);
});

test('evaluateProactiveIpDnsWatch flags suspicious IP drift when IP changes unexpectedly', () => {
  const baseReport = makeHealthyReport({ ip: '185.40.232.10' });
  const initial = evaluateProactiveIpDnsWatch({ report: baseReport, baseline: null });

  const driftedReport = makeHealthyReport({ ip: '91.214.124.88' });
  const result = evaluateProactiveIpDnsWatch({
    report: driftedReport,
    baseline: initial.baseline,
    previousHistory: initial.history,
  });

  assert.equal(result.riskLevel, 'alert');
  assert.equal(result.ipChanged, true);
  assert.ok(result.anomalies.some((a) => a.kind === 'ip_drift'));

  // Accepting the new IP as baseline restores calm status
  const updatedBaseline = createBaselineFromSnapshot(result, 'Europe/Paris');
  const afterAccept = evaluateProactiveIpDnsWatch({
    report: driftedReport,
    baseline: updatedBaseline,
  });
  assert.equal(afterAccept.riskLevel, 'safe');
  assert.equal(afterAccept.ipChanged, false);
});

test('evaluateProactiveIpDnsWatch flags DNS gateway leak and WebRTC public IP bypass', () => {
  const leakedReport = makeHealthyReport({
    cloudflareOk: false,
    googleOk: false,
    leakedPublicIps: ['82.64.12.9'],
  });
  const result = evaluateProactiveIpDnsWatch({ report: leakedReport, baseline: null });

  assert.equal(result.riskLevel, 'alert');
  assert.equal(result.dnsStatus, 'leak');
  assert.equal(result.webrtcStatus, 'public_leak');
  assert.ok(result.anomalies.some((a) => a.kind === 'dns_leak'));
  assert.ok(result.anomalies.some((a) => a.kind === 'webrtc_mismatch'));
});

test('evaluateProactiveIpDnsWatch detects DNS gateway drift as watch state', () => {
  const base = evaluateProactiveIpDnsWatch({
    report: makeHealthyReport({ resolverIpHint: '172.71.124.5' }),
    baseline: null,
  });
  const shifted = evaluateProactiveIpDnsWatch({
    report: makeHealthyReport({ resolverIpHint: '198.51.100.44' }),
    baseline: base.baseline,
  });

  assert.equal(shifted.riskLevel, 'watch');
  assert.equal(shifted.gatewayChanged, true);
  assert.ok(shifted.anomalies.some((a) => a.kind === 'gateway_drift'));
});
