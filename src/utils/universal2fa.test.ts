import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createTotpAccount,
  decodeGoogleAuthMigrationUri,
  encodeGoogleAuthMigrationUri,
  getAccountOtpUri,
  parseBulkOtpInput,
  parseOtpAuthInput,
  runRfc6238CompatibilityProof,
  UNIVERSAL_2FA_PRESETS,
} from './universal2fa.ts';

test('parseOtpAuthInput parses otpauth:// URIs (including SHA256, 8 digits, 60s) and raw Base32 keys', () => {
  const fromUri = parseOtpAuthInput(
    'otpauth://totp/GitHub:dev@exemple.fr?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60'
  );
  assert.ok(fromUri);
  assert.equal(fromUri.issuer, 'GitHub');
  assert.equal(fromUri.accountName, 'dev@exemple.fr');
  assert.equal(fromUri.secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(fromUri.algorithm, 'SHA-256');
  assert.equal(fromUri.digits, 8);
  assert.equal(fromUri.period, 60);

  const fromRaw = parseOtpAuthInput('jbsw y3dp ehpk 3pxp', 'Google', 'moi@gmail.com');
  assert.ok(fromRaw);
  assert.equal(fromRaw.issuer, 'Google');
  assert.equal(fromRaw.secret, 'JBSWY3DPEHPK3PXP');

  assert.equal(parseOtpAuthInput('trop-court'), null);
});

test('Google Authenticator Migration Protobuf round-trip encodes and decodes multiple accounts accurately', () => {
  const acc1 = createTotpAccount('GitHub', 'dev@exemple.fr', 'JBSWY3DPEHPK3PXP', {
    algorithm: 'SHA-1',
    digits: 6,
    period: 30,
  });
  const acc2 = createTotpAccount('Binance', 'trader@exemple.fr', 'GEZDGNBVGY3TQOJQ', {
    algorithm: 'SHA-256',
    digits: 8,
    period: 30,
  });

  const migrationUri = encodeGoogleAuthMigrationUri([acc1, acc2]);
  assert.ok(migrationUri.startsWith('otpauth-migration://offline?data='));

  const decoded = decodeGoogleAuthMigrationUri(migrationUri);
  assert.equal(decoded.length, 2);
  assert.equal(decoded[0].issuer, 'GitHub');
  assert.equal(decoded[0].secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(decoded[1].issuer, 'Binance');
  assert.equal(decoded[1].algorithm, 'SHA-256');
  assert.equal(decoded[1].digits, 8);

  const bulk = parseBulkOtpInput(`${migrationUri}\n${getAccountOtpUri(acc1)}`);
  assert.equal(bulk.length, 3);
});

test('runRfc6238CompatibilityProof passes IETF SHA-1 & SHA-256 vectors and covers 40+ market apps', async () => {
  assert.ok(UNIVERSAL_2FA_PRESETS.length >= 40);
  const acc = createTotpAccount('Discord', 'alex@exemple.fr');
  const uri = getAccountOtpUri(acc);
  assert.ok(uri.startsWith('otpauth://totp/Discord:'));

  const proof = await runRfc6238CompatibilityProof(acc.secret);
  assert.equal(proof.vectorPassed, true);
  assert.equal(proof.sha256VectorPassed, true);
  assert.equal(proof.computedCode, '287082');
  assert.equal(proof.liveRoundTripPassed, true);
  assert.match(proof.liveSampleCode, /^\d{6}$/);
});
