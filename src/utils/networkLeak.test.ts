import assert from 'node:assert/strict';
import test from 'node:test';
import {
  evaluateNetworkAnonymity,
  extractIpsFromIceCandidate,
  isPrivateIpv4,
  type ClientDohProbe,
  type ServerAnonymityProbe,
  type WebRtcLeakProbe,
} from './networkLeak.ts';

test('isPrivateIpv4 classifies RFC1918, CGNAT 100.64.0.0/10, loopback, link-local vs public IPv4', () => {
  assert.equal(isPrivateIpv4('10.0.0.5'), true);
  assert.equal(isPrivateIpv4('192.168.1.42'), true);
  assert.equal(isPrivateIpv4('172.16.0.1'), true);
  assert.equal(isPrivateIpv4('172.31.255.254'), true);
  assert.equal(isPrivateIpv4('127.0.0.1'), true);
  assert.equal(isPrivateIpv4('169.254.1.9'), true);
  assert.equal(isPrivateIpv4('100.64.0.1'), true);
  assert.equal(isPrivateIpv4('100.127.255.254'), true);
  assert.equal(isPrivateIpv4('100.63.255.255'), false);
  assert.equal(isPrivateIpv4('100.128.0.1'), false);
  assert.equal(isPrivateIpv4('172.15.0.1'), false);
  assert.equal(isPrivateIpv4('1.1.1.1'), false);
  assert.equal(isPrivateIpv4('203.0.113.10'), false);
});

test('extractIpsFromIceCandidate distinguishes mDNS, private/CGNAT IPv4, IPv6 local vs global unicast, and public IP', () => {
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:1 1 udp 2122260223 abcdef-1234.local 54321 typ host'),
    { mdns: true }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:2 1 udp 2122260223 192.168.1.24 54321 typ host'),
    { mdns: false, privateIp: '192.168.1.24' }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:2b 1 udp 2122260223 100.64.12.8 54321 typ srflx'),
    { mdns: false, privateIp: '100.64.12.8' }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:3 1 udp 1686052607 198.51.100.42 40000 typ srflx'),
    { mdns: false, publicIp: '198.51.100.42' }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:4 1 udp 1686052607 0.0.0.0 9 typ host'),
    { mdns: false }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:5 1 udp 2122194687 fe80::1ff:fe23:4567:890a 54321 typ host'),
    { mdns: false, privateIp: 'fe80::1ff:fe23:4567:890a' }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:6 1 udp 2122194687 fd12:3456:789a::1 54321 typ host'),
    { mdns: false, privateIp: 'fd12:3456:789a::1' }
  );
  assert.deepEqual(
    extractIpsFromIceCandidate('candidate:7 1 udp 2122194687 2a01:e0a:123:4560::1 54321 typ srflx'),
    { mdns: false, publicIp: '2a01:e0a:123:4560::1' }
  );
});

test('evaluateNetworkAnonymity yields Protégé when DoH+DNSSEC, mDNS, TLS, and GPC are active', () => {
  const server: ServerAnonymityProbe = {
    observedIp: '203.0.113.55',
    ipVersion: 'IPv4',
    isPrivateOrLoopback: false,
    proxyHeadersDetected: [],
    multiHopDetected: false,
    transportEncrypted: true,
    acceptLanguage: 'fr-FR',
    userAgentReduced: true,
    dnssecCloudflareValid: true,
    dnssecGoogleValid: true,
    cloudflareLatencyMs: 24,
    googleLatencyMs: 28,
    checkedAtIso: '2026-12-09T12:00:00Z',
  };
  const webrtc: WebRtcLeakProbe = {
    supported: true,
    mdnsObfuscated: true,
    leakedPrivateIps: [],
    leakedPublicIps: [],
    candidateCount: 2,
  };
  const clientDoh: ClientDohProbe = {
    cloudflareOk: true,
    cloudflareAdFlag: true,
    cloudflareLatencyMs: 21,
    googleOk: true,
    googleAdFlag: true,
    googleLatencyMs: 25,
    resolverIpHint: '203.0.113.55',
    timezone: 'Europe/Paris',
    dntEnabled: true,
    gpcEnabled: true,
  };

  const report = evaluateNetworkAnonymity(server, webrtc, clientDoh);
  assert.equal(report.score, 100);
  assert.equal(report.verdict, 'Protégé');
  assert.equal(report.dnsLeakStatus, 'Protégé (DoH + DNSSEC)');
  assert.equal(report.webrtcStatus, 'Masqué (mDNS)');
  assert.ok(
    report.findings.some((f) => f.label === 'Serveurs DoH joignables (Cloudflare / Google)')
  );
});

test('evaluateNetworkAnonymity flags Fuite détectée when WebRTC leaks a different public IP and DoH fails', () => {
  const server: ServerAnonymityProbe = {
    observedIp: '203.0.113.55',
    ipVersion: 'IPv4',
    isPrivateOrLoopback: false,
    proxyHeadersDetected: ['x-forwarded-for'],
    multiHopDetected: true,
    transportEncrypted: true,
    acceptLanguage: 'fr-FR',
    userAgentReduced: false,
    dnssecCloudflareValid: false,
    dnssecGoogleValid: false,
    cloudflareLatencyMs: null,
    googleLatencyMs: null,
    checkedAtIso: '2026-12-09T12:00:00Z',
  };
  const webrtc: WebRtcLeakProbe = {
    supported: true,
    mdnsObfuscated: false,
    leakedPrivateIps: [],
    leakedPublicIps: ['198.51.100.99'],
    candidateCount: 3,
  };
  const clientDoh: ClientDohProbe = {
    cloudflareOk: false,
    cloudflareAdFlag: false,
    cloudflareLatencyMs: null,
    googleOk: false,
    googleAdFlag: false,
    googleLatencyMs: null,
    resolverIpHint: null,
    timezone: 'Europe/Paris',
    dntEnabled: false,
    gpcEnabled: false,
  };

  const report = evaluateNetworkAnonymity(server, webrtc, clientDoh);
  assert.equal(report.verdict, 'Fuite détectée');
  assert.equal(report.webrtcStatus, 'IP publique exposée');
  assert.equal(report.dnsLeakStatus, 'Fuite / Non vérifié');
  assert.ok(report.score < 55);
  assert.ok(report.findings.some((f) => f.id === 'webrtc-public' && f.severity === 'high'));
  assert.ok(report.findings.some((f) => f.id === 'dns-fail' && f.severity === 'high'));
});
