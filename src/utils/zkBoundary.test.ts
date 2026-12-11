import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assertZeroKnowledgeBoundary,
  sanitizeMcpOutput,
  scanZeroKnowledgeViolations,
} from './zkBoundary.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

test('sanitizeMcpOutput strips all Zero-Knowledge fields (ciphertext, iv, salt, twoFactorSecret, vaultVerifier, CSV passwords, WireGuard private keys, Shamir shares)', () => {
  const dirty = {
    overview: {
      securityScore: 92,
      twoFactorEnabled: true,
      twoFactorSecret: 'JBSWY3DPEHPK3PXP',
      vaultVerifier: 'v2.AAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBB.v2:CCCCCCCCCCCCCCCCCCCC',
    },
    vaultMeta: [
      {
        id: 'vlt_1',
        title: 'Codes secours',
        cipher: 'AES-256-GCM',
        iv: 'aXYxMjM0NTY3ODkw',
        salt: 'c2FsdDEyMzQ1Njc4OTA=',
        ciphertext: 'v2:ZmFrZWNpcGhlcnRleHRwYXlsb2Fk',
        sizeBytes: 120,
      },
    ],
    csvRow: {
      name: 'GitHub',
      accountEmail: 'user@example.com',
      password: 'super-secret-csv-password',
      csvPassword: 'another-csv-password',
    },
    wireguard: {
      endpoint: 'vpn.example:51820',
      privateKey: 'cHJpdmF0ZUtleUJhc2U2NA==',
      privateKeyBase64: 'cHJpdmF0ZUtleUJhc2U2NA==',
      presharedKey: 'cHNrMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=',
      clientConfigSnippet: '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.66.2/32',
    },
    shamir: {
      threshold: 2,
      total: 3,
      shares: ['VG-S2-1-abcdef123456', 'VG-S2-2-ghijkl789012'],
      shamirShare: 'VG-S2-1-abcdef123456',
    },
  };

  assert.throws(() => assertZeroKnowledgeBoundary(dirty), /Zero-Knowledge boundary violation/);

  const sanitized = sanitizeMcpOutput(dirty);
  assertZeroKnowledgeBoundary(sanitized);

  assert.equal((sanitized.overview as Record<string, unknown>).twoFactorSecret, undefined);
  assert.equal((sanitized.overview as Record<string, unknown>).vaultVerifier, undefined);
  assert.equal(sanitized.overview.securityScore, 92);

  assert.equal((sanitized.vaultMeta[0] as Record<string, unknown>).iv, undefined);
  assert.equal((sanitized.vaultMeta[0] as Record<string, unknown>).salt, undefined);
  assert.equal((sanitized.vaultMeta[0] as Record<string, unknown>).ciphertext, undefined);
  assert.equal(sanitized.vaultMeta[0].title, 'Codes secours');

  assert.equal((sanitized.csvRow as Record<string, unknown>).password, undefined);
  assert.equal((sanitized.csvRow as Record<string, unknown>).csvPassword, undefined);

  assert.equal((sanitized.wireguard as Record<string, unknown>).privateKey, undefined);
  assert.equal((sanitized.wireguard as Record<string, unknown>).privateKeyBase64, undefined);
  assert.equal((sanitized.wireguard as Record<string, unknown>).presharedKey, undefined);
  assert.ok(!sanitized.wireguard.clientConfigSnippet.includes('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='));

  assert.equal((sanitized.shamir as Record<string, unknown>).shares, undefined);
  assert.equal((sanitized.shamir as Record<string, unknown>).shamirShare, undefined);
});

test('piiGuard blocks Google API keys matching /AIzaSy[A-Za-z0-9_-]{33}/ and scans Vigilys source files', () => {
  const fakeKey = 'AIzaSy' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q';
  assert.match(fakeKey, /^AIzaSy[A-Za-z0-9_-]{33}$/);

  const violations = scanZeroKnowledgeViolations({ config: `key=${fakeKey}` });
  assert.ok(violations.some((v) => v.reason === 'google_api_key'));
  assert.throws(() => assertZeroKnowledgeBoundary({ apiKey: fakeKey }), /google_api_key/);

  const redacted = sanitizeMcpOutput({ msg: `leaked ${fakeKey}` });
  assert.equal(redacted.msg, 'leaked [REDACTED:google_api_key]');
  assertZeroKnowledgeBoundary(redacted);

  // Scan all tracked source directories in Vigilys for hardcoded AIzaSy keys or dead bricks
  const scanRoots = ['src', 'cloudrun'];
  const forbiddenRepoPatterns: Array<{ name: string; re: RegExp }> = [
    { name: 'AIzaSy key', re: /AIzaSy[A-Za-z0-9_-]{33}/ },
    { name: 'firebase-applet-config.json', re: /firebase-applet-config\.json/ },
    { name: 'hubperso-firebase', re: /hubperso-firebase/ },
  ];

  const walk = (dir: string) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(ts|tsx|js|mjs|json)$/i.test(entry.name)) {
        if (entry.name === 'zkBoundary.test.ts' || entry.name === 'zkBoundary.ts') continue;
        if (entry.name === 'pii-guard.mjs') continue;
        const content = fs.readFileSync(full, 'utf8');
        for (const { name, re } of forbiddenRepoPatterns) {
          assert.equal(re.test(content), false, `${name} found in ${full}`);
        }
      }
    }
  };

  for (const r of scanRoots) {
    walk(path.join(REPO_ROOT, r));
  }
});
