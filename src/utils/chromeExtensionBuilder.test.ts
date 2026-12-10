import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildChromeAdblockExtensionBundle,
  computeCrc32,
} from './chromeExtensionBuilder';

test('computeCrc32 matches standard IEEE 802.3 test vector "123456789"', () => {
  const bytes = new TextEncoder().encode('123456789');
  assert.equal(computeCrc32(bytes), 0xcbf43926);
});

test('buildChromeAdblockExtensionBundle builds valid PKZIP MV3 extension respecting blocklist and allowlist', () => {
  const bundle = buildChromeAdblockExtensionBundle(
    {
      ads: true,
      analytics: true,
      fingerprinting: true,
      social: true,
      cryptominers: true,
      cookies: true,
    },
    ['tracker.bad-example.com'],
    ['doubleclick.net', 'mybank.fr'],
    { breachedDomains: ['leaked-service.example'], appUrl: 'https://securite.hubperso.com' }
  );

  assert.ok(bundle.totalRulesCount > 45);
  assert.equal(bundle.categoriesActiveCount, 6);
  assert.equal(bundle.files.length, 7);

  const bgFile = bundle.files.find((f) => f.path.endsWith('background.js'));
  assert.ok(bgFile);
  assert.ok(bgFile.content.includes('leaked-service.example'));
  assert.ok(bgFile.content.includes('https://securite.hubperso.com'));

  // Verify PKZIP magic header (PK\x03\x04) and End of Central Directory (PK\x05\x06)
  assert.equal(bundle.zipBytes[0], 0x50);
  assert.equal(bundle.zipBytes[1], 0x4b);
  assert.equal(bundle.zipBytes[2], 0x03);
  assert.equal(bundle.zipBytes[3], 0x04);
  const tail = bundle.zipBytes.slice(-22);
  assert.equal(tail[0], 0x50);
  assert.equal(tail[1], 0x4b);
  assert.equal(tail[2], 0x05);
  assert.equal(tail[3], 0x06);

  const manifestFile = bundle.files.find((f) => f.path.endsWith('manifest.json'));
  const rulesFile = bundle.files.find((f) => f.path.endsWith('rules.json'));
  assert.ok(manifestFile);
  assert.ok(rulesFile);

  const manifest = JSON.parse(manifestFile.content);
  assert.equal(manifest.manifest_version, 3);
  assert.ok(Array.isArray(manifest.content_scripts));

  const rules = JSON.parse(rulesFile.content) as Array<{
    action: { type: string };
    condition: { urlFilter?: string; requestDomains?: string[] };
  }>;
  // Allowlisted doubleclick.net must not be blocked and must have an allow rule
  assert.equal(
    rules.some((r) => r.action.type === 'block' && r.condition.urlFilter === '||doubleclick.net^'),
    false
  );
  assert.equal(
    rules.some((r) => r.action.type === 'allow' && r.condition.requestDomains?.includes('mybank.fr')),
    true
  );
  // Custom blocklist domain must be present
  assert.equal(
    rules.some(
      (r) => r.action.type === 'block' && r.condition.urlFilter === '||tracker.bad-example.com^'
    ),
    true
  );
});
