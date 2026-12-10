import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decryptBinaryFileBuffer,
  encryptBinaryFileBuffer,
  estimateCrackTimeFr,
  generateLocalSecretKey,
  generateScopedEmailAlias,
  gradeWebsiteSecurityHeaders,
  isDisallowedPublicIp,
  validateLocalSecretKey,
} from './marketSecurityTools';

test('128-bit Local Secret Key generation and validation', () => {
  const k1 = generateLocalSecretKey();
  const k2 = generateLocalSecretKey();
  assert.ok(validateLocalSecretKey(k1));
  assert.ok(validateLocalSecretKey(k2));
  assert.notEqual(k1, k2);
  assert.equal(validateLocalSecretKey('VG-BAD'), false);
});

test('Proton-style Scoped Email Alias generation strips existing +tag and normalizes service', () => {
  const res = generateScopedEmailAlias('Alice+old@Gmail.com', 'Instagram Pro!');
  assert.ok(res);
  assert.match(res.alias, /^alice\+vg\.instagrampro\.[0-9a-f]{4}@gmail\.com$/);
  assert.equal(generateScopedEmailAlias('invalid-email', 'Instagram'), null);
});

test('estimateCrackTimeFr differentiates weak vs unbreakable entropy', () => {
  const weak = estimateCrackTimeFr(25);
  const strong = estimateCrackTimeFr(110);
  assert.equal(weak.rating, 'faible');
  assert.equal(strong.rating, 'incassable');
  assert.equal(strong.offlinePbkdf2, 'Milliards d’années');
});

test('encryptBinaryFileBuffer & decryptBinaryFileBuffer round-trip binary bytes', async () => {
  const original = new Uint8Array([0, 1, 2, 127, 255, 42, 99, 128]);
  const envelope = await encryptBinaryFileBuffer(
    original.buffer,
    'passeport.pdf',
    'application/pdf',
    'PassphraseRobuste#2026'
  );
  assert.equal(envelope.magic, 'VIGILYS_FILE_V1');

  const restored = await decryptBinaryFileBuffer(JSON.stringify(envelope), 'PassphraseRobuste#2026');
  assert.equal(restored.fileName, 'passeport.pdf');
  assert.equal(restored.mimeType, 'application/pdf');
  assert.deepEqual(Array.from(restored.bytes), Array.from(original));

  await assert.rejects(() =>
    decryptBinaryFileBuffer(JSON.stringify(envelope), 'MauvaisePhrase#0000')
  );
});

test('isDisallowedPublicIp blocks loopback, private, link-local, metadata, and IPv6 ULA', () => {
  const blocked = [
    '127.0.0.1',
    '10.0.0.5',
    '172.16.4.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'fc00::1',
    'fd12::1',
    'fe80::1',
    '::ffff:127.0.0.1',
  ];
  for (const ip of blocked) {
    assert.equal(isDisallowedPublicIp(ip), true, `Expected ${ip} to be blocked`);
  }

  assert.equal(isDisallowedPublicIp('1.1.1.1'), false);
  assert.equal(isDisallowedPublicIp('8.8.8.8'), false);
  assert.equal(isDisallowedPublicIp('140.82.121.4'), false);
});

test('gradeWebsiteSecurityHeaders awards A+ to fully hardened HTTPS site and F to insecure HTTP', () => {
  const hardened = gradeWebsiteSecurityHeaders({
    url: 'https://cloudflare.com',
    hostname: 'cloudflare.com',
    httpStatus: 200,
    httpsEnforced: true,
    dnssecValid: true,
    hasCaa: true,
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=()',
      'x-frame-options': 'DENY',
      'cross-origin-opener-policy': 'same-origin',
    },
  });
  assert.equal(hardened.grade, 'A+');
  assert.equal(hardened.score, 100);

  const insecure = gradeWebsiteSecurityHeaders({
    url: 'http://legacy.example',
    hostname: 'legacy.example',
    httpStatus: 200,
    httpsEnforced: false,
    dnssecValid: false,
    hasCaa: false,
    headers: {},
  });
  assert.equal(insecure.grade, 'F');
  assert.equal(insecure.score, 0);
});
