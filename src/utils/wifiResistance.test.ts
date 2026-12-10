import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAutoDhcpDiagnostic,
  diagnoseRouterBannerEntries,
  evaluateDhcpLeases,
  hardenAllDhcpLeases,
  hardenAllRouterBanners,
  lookupOuiVendor,
  parseDhcpLeaseText,
  parseRawBannerText,
  runWifiStressTick,
  summarizeWifiResistance,
} from './wifiResistance';

test('runWifiStressTick shows high resistance on WPA3+PMF vs exposed drop on WPA2', () => {
  const hardened = runWifiStressTick({
    seq: 4,
    vector: 'deauth_pmf',
    defense: 'hardened_wpa3',
    baseDhcpUsagePct: 16,
    jitterEntropy: 0.4,
  });
  const exposed = runWifiStressTick({
    seq: 4,
    vector: 'deauth_pmf',
    defense: 'exposed_wpa2',
    baseDhcpUsagePct: 16,
    jitterEntropy: 0.4,
  });

  assert.ok(hardened.integrityPct >= 94);
  assert.equal(hardened.framesLeaked, 0);
  assert.ok(exposed.integrityPct < 60);
  assert.ok(exposed.framesLeaked > 0);
  assert.ok(hardened.jitterMs < exposed.jitterMs);
});

test('evaluateDhcpLeases flags IP conflicts, rogue gateways, short starvation leases, and unisolated IoT', () => {
  const diag = evaluateDhcpLeases('192.168.1.1', [
    { ip: '192.168.1.10', mac: '3C:22:FB:1A:44:09', hostname: 'macbook', leaseRemainingMin: 720, vlan: 'principal' },
    { ip: '192.168.1.10', mac: '24:6F:28:9C:11:E2', hostname: 'camera-iot', leaseRemainingMin: 300, vlan: 'principal' },
    { ip: '192.168.1.33', mac: '02:00:00:7F:2B:91', hostname: 'inconnu', leaseRemainingMin: 8, vlan: 'principal' },
    { ip: '192.168.1.44', mac: '50:C7:BF:42:08:7A', hostname: 'prise-salon', leaseRemainingMin: 400, vlan: 'principal', gatewayIp: '192.168.1.99' },
  ]);

  assert.equal(diag.criticalCount, 4);
  assert.ok(diag.score < 40);
  assert.equal(lookupOuiVendor('3C:22:FB:1A:44:09'), 'Apple');

  const hardened = hardenAllDhcpLeases(diag);
  assert.equal(hardened.criticalCount, 0);
  assert.equal(hardened.watchCount, 0);
  assert.equal(hardened.score, 100);
});

test('parseDhcpLeaseText parses raw dnsmasq-style leases and rejects public IPs', () => {
  const sample = `
    1733800000 3c:22:fb:11:22:33 192.168.1.25 laptop-pro *
    1733800000 24:6f:28:aa:bb:cc 192.168.1.41 cam-garage 10m
    1733800000 00:11:22:33:44:55 8.8.8.8 public-ignored
  `;
  const parsed = parseDhcpLeaseText(sample, '192.168.1.1');
  assert.equal(parsed.activeCount, 2);
  assert.equal(parsed.criticalCount, 1); // 10m lease starvation warning
});

test('diagnoseRouterBannerEntries & parseRawBannerText detect vulnerable router banners and harden cleanly', () => {
  const raw = [
    'Server: mini_httpd/1.19 19dec2003',
    'SERVER: Linux/4.9 UPnP/1.1 MiniUPnPd/1.8',
    'SSH-2.0-dropbear_2019.78',
  ].join('\n');

  const diag = parseRawBannerText(raw, '192.168.1.1');
  assert.equal(diag.banners.length, 3);
  assert.equal(diag.criticalCount, 2);
  assert.equal(diag.watchCount, 1);
  assert.ok(diag.score < 50);

  const hardened = hardenAllRouterBanners(diag);
  assert.equal(hardened.criticalCount, 0);
  assert.equal(hardened.watchCount, 0);
  assert.equal(hardened.score, 100);
});

test('summarizeWifiResistance combines stress stream, DHCP leases, and router banners accurately', () => {
  const dhcp = buildAutoDhcpDiagnostic('192.168.1.1', []);
  const banners = diagnoseRouterBannerEntries('192.168.1.1', [
    { port: 443, protocol: 'TCP', service: 'TLS', rawBanner: 'TLS 1.3', hardened: true },
  ]);
  const ticks = [
    runWifiStressTick({
      seq: 1,
      vector: 'deauth_pmf',
      defense: 'hardened_wpa3',
      baseDhcpUsagePct: dhcp.poolUsagePct,
      jitterEntropy: 0.3,
    }),
  ];

  const summary = summarizeWifiResistance(ticks, hardenAllDhcpLeases(dhcp), banners);
  assert.equal(summary.verdict, 'Résistant');
  assert.ok(summary.overallScore >= 95);
});
