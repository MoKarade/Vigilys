import test from 'node:test';
import assert from 'node:assert/strict';
import { buildGooglePasswordsCsv, getServiceUrls } from './passwordHandoff.ts';
import type { RotatedPasswordEntry } from './forensics.ts';

test('buildGooglePasswordsCsv produces exact Google Password Manager CSV format without mutating passwords', () => {
  const entries: RotatedPasswordEntry[] = [
    {
      serviceId: 'svc_1',
      serviceName: 'GitHub',
      accountEmail: 'user@gmail.com',
      newPassword: '=Strong#92!xK4mQpZ8vR',
      entropyBits: 131,
    },
    {
      serviceId: 'svc_2',
      serviceName: '=FormulaApp',
      accountEmail: 'test@proton.me',
      newPassword: 'Ab9#kLmN2$pQrS7!tUvW',
      entropyBits: 131,
    },
  ];

  const csv = buildGooglePasswordsCsv(entries);
  const lines = csv.split('\n');
  assert.equal(lines[0], 'name,url,username,password,note');
  // Exact password preserved even when starting with '='
  assert.ok(lines[1].includes('"=Strong#92!xK4mQpZ8vR"'));
  assert.ok(lines[1].includes('"https://github.com/login"'));
  // Metadata formula injection neutralized
  assert.ok(lines[2].startsWith('"\'=FormulaApp"'));
});

test('buildGooglePasswordsCsv neutralizes =, +, -, @, tab, and CR formula injection on metadata while keeping passwords exact', () => {
  const prefixes = ['=', '+', '-', '@', '\t', '\r'];
  const entries: RotatedPasswordEntry[] = prefixes.map((p, idx) => ({
    serviceId: `svc_${idx}`,
    serviceName: `${p}Service${idx}`,
    accountEmail: `${p}user@example.com`,
    newPassword: `${p}ExactPass#99`,
    entropyBits: 100,
  }));

  const csv = buildGooglePasswordsCsv(entries);
  const lines = csv.split('\n').slice(1);
  prefixes.forEach((p, idx) => {
    const row = lines[idx];
    assert.ok(row.startsWith(`"'${p}Service${idx}",`), `Name with ${JSON.stringify(p)} must be neutralized`);
    assert.ok(row.includes(`"'${p}user@example.com"`), `Username with ${JSON.stringify(p)} must be neutralized`);
    assert.ok(row.includes(`"${p}ExactPass#99"`), `Password with ${JSON.stringify(p)} must remain untouched`);
  });
});

test('getServiceUrls returns real official password settings links for known apps', () => {
  assert.equal(
    getServiceUrls('Google').changeUrl,
    'https://myaccount.google.com/signinoptions/password'
  );
  assert.equal(getServiceUrls('GitHub').changeUrl, 'https://github.com/settings/security');
});
