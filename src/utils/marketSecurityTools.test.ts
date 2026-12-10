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

import { encryptVaultPayload } from './security';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
} from './encoding';
import {
  findPlatformEntry,
  getOfficialPlatformRevocationUrl,
  getOfficialPlatformSecurityUrl,
} from './platformDirectory';

test('encryptBinaryFileBuffer & decryptBinaryFileBuffer round-trip V2 with AAD binding and preserve V1 compatibility', async () => {
  const original = new Uint8Array([0, 1, 2, 127, 255, 42, 99, 128]);
  const envelope = await encryptBinaryFileBuffer(
    original.buffer,
    'passeport.pdf',
    'application/pdf',
    'PassphraseRobuste#2026'
  );
  assert.equal(envelope.magic, 'VIGILYS_FILE_V2');

  const restored = await decryptBinaryFileBuffer(JSON.stringify(envelope), 'PassphraseRobuste#2026');
  assert.equal(restored.fileName, 'passeport.pdf');
  assert.equal(restored.mimeType, 'application/pdf');
  assert.deepEqual(Array.from(restored.bytes), Array.from(original));

  // Wrong passphrase fails
  await assert.rejects(() =>
    decryptBinaryFileBuffer(JSON.stringify(envelope), 'MauvaisePhrase#0000')
  );

  // Tampered fileName or mimeType fails AAD verification
  await assert.rejects(() =>
    decryptBinaryFileBuffer(
      JSON.stringify({ ...envelope, fileName: 'malware.exe' }),
      'PassphraseRobuste#2026'
    )
  );
  await assert.rejects(() =>
    decryptBinaryFileBuffer(
      JSON.stringify({ ...envelope, mimeType: 'application/x-msdownload' }),
      'PassphraseRobuste#2026'
    )
  );

  // Backward-compatible V1 decryption still succeeds
  const v1Blob = await encryptVaultPayload(bytesToBase64(original), 'PassphraseRobuste#2026');
  const v1Envelope = {
    magic: 'VIGILYS_FILE_V1' as const,
    cipher: 'AES-256-GCM' as const,
    fileName: 'legacy.bin',
    mimeType: 'application/octet-stream',
    originalSizeBytes: original.byteLength,
    encryptedAtIso: new Date().toISOString(),
    iv: v1Blob.iv,
    salt: v1Blob.salt,
    ciphertext: v1Blob.ciphertext,
  };
  const restoredV1 = await decryptBinaryFileBuffer(
    JSON.stringify(v1Envelope),
    'PassphraseRobuste#2026'
  );
  assert.equal(restoredV1.fileName, 'legacy.bin');
  assert.deepEqual(Array.from(restoredV1.bytes), Array.from(original));
});

test('isDisallowedPublicIp blocks IPv4 private/CGNAT/reserved and IPv6 SSRF transition/local/multicast ranges', () => {
  const blocked = [
    // IPv4
    '0.0.0.0',
    '0.255.255.255',
    '10.0.0.5',
    '100.64.0.1',
    '100.127.255.254',
    '127.0.0.1',
    '127.255.0.1',
    '169.254.169.254',
    '172.16.4.1',
    '172.31.255.255',
    '192.168.1.1',
    '198.18.0.1',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '0177.0.0.1',
    // IPv6 unspecified, loopback, IPv4-compatible
    '::',
    '::1',
    '0:0:0:0:0:0:0:1',
    '::127.0.0.1',
    '::7f00:1',
    // IPv4-mapped IPv6 (::ffff:0:0/96)
    '::ffff:127.0.0.1',
    '::ffff:7f00:0001',
    '0:0:0:0:0:ffff:7f00:0001',
    '0000:0000:0000:0000:0000:ffff:169.254.169.254',
    // NAT64, 6to4, Teredo
    '64:ff9b::127.0.0.1',
    '64:ff9b::7f00:1',
    '64:ff9b:1::1',
    '2002:7f00:0001::',
    '2001:0:4136:e378:8000:63bf:3fff:fdd2',
    // ULA, link-local, site-local, multicast, zone-id
    'fc00::1',
    'fd12:3456:789a::1',
    'fe80::1',
    'febf::1',
    'fe80::1%eth0',
    'fec0::1',
    'feff::1',
    'ff02::1',
  ];
  for (const ip of blocked) {
    assert.equal(isDisallowedPublicIp(ip), true, `Expected ${ip} to be blocked`);
  }

  const allowed = [
    '1.1.1.1',
    '8.8.8.8',
    '100.63.255.255',
    '100.128.0.1',
    '140.82.121.4',
    '172.15.255.255',
    '172.32.0.1',
    '2606:4700:4700::1111',
    '2001:4860:4860::8888',
  ];
  for (const ip of allowed) {
    assert.equal(isDisallowedPublicIp(ip), false, `Expected ${ip} to be allowed`);
  }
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

test('encoding helpers round-trip base64, base64url, and hex', () => {
  const sample = new Uint8Array([0, 15, 251, 255, 62, 63, 128]);
  const b64 = bytesToBase64(sample);
  assert.deepEqual(Array.from(base64ToBytes(b64)), Array.from(sample));

  const b64Url = bytesToBase64Url(sample);
  assert.equal(/[+/=]/.test(b64Url), false);
  assert.deepEqual(Array.from(base64UrlToBytes(b64Url)), Array.from(sample));

  assert.equal(bytesToHex(sample), '000ffbff3e3f80');
});

test('platformDirectory resolves official security/revocation URLs without false X matches', () => {
  assert.equal(getOfficialPlatformSecurityUrl('Google'), 'https://myaccount.google.com/security');
  assert.equal(getOfficialPlatformRevocationUrl('GitHub'), 'https://github.com/settings/applications');
  assert.equal(findPlatformEntry('Netflix')?.id, 'netflix');
  assert.equal(findPlatformEntry('Dropbox')?.id, 'dropbox');
  assert.equal(findPlatformEntry('X')?.id, 'x');
  assert.equal(findPlatformEntry('PayPal')?.id, 'paypal');
  assert.equal(findPlatformEntry('UnknownServiceXYZ'), null);
});
