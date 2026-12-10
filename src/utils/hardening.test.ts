import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitialLockoutState,
  getLockoutRemainingSeconds,
  getPinLengthFromHash,
  hashPin,
  isLockedOut,
  isValidPinFormat,
  recordFailedAttempt,
  sanitizeExternalUrl,
  sanitizePlainText,
  secureRandomId,
  timingSafeEqual,
  verifyPin,
} from './hardening';
import {
  createVaultVerifier,
  decryptVaultPayload,
  encryptVaultPayload,
  sealTotpSecret,
  unsealTotpSecret,
  verifyVaultPassphrase,
} from './security';

test('secureRandomId generates unique Firestore-safe CSPRNG identifiers', () => {
  const a = secureRandomId('svc');
  const b = secureRandomId('svc');
  assert.notEqual(a, b);
  assert.match(a, /^svc_[a-zA-Z0-9]{12}$/);
  assert.match(b, /^svc_[a-zA-Z0-9]{12}$/);
});

test('timingSafeEqual compares strings accurately', () => {
  assert.equal(timingSafeEqual('123456', '123456'), true);
  assert.equal(timingSafeEqual('123456', '123457'), false);
  assert.equal(timingSafeEqual('123456', '12345'), false);
});

test('sanitizeExternalUrl blocks dangerous schemes and accepts HTTPS', () => {
  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeExternalUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(
    sanitizeExternalUrl('https://passwords.google.com/options'),
    'https://passwords.google.com/options'
  );
});

test('sanitizePlainText neutralizes CSV formula prefixes and control chars', () => {
  assert.equal(sanitizePlainText('=CMD("calc")'), 'CMD("calc")');
  assert.equal(sanitizePlainText('+1+1'), '1+1');
  assert.equal(sanitizePlainText('  Proton\u0000Mail  '), 'ProtonMail');
});

test('progressive brute-force lockout triggers after 5 failed attempts', () => {
  const baseTime = 1_700_000_000_000;
  let state = createInitialLockoutState();
  for (let i = 0; i < 4; i++) {
    state = recordFailedAttempt(state, baseTime);
    assert.equal(isLockedOut(state, baseTime), false);
  }
  state = recordFailedAttempt(state, baseTime);
  assert.equal(isLockedOut(state, baseTime), true);
  assert.equal(getLockoutRemainingSeconds(state, baseTime), 30);

  // 6th failure doubles cooldown to 60s
  state = recordFailedAttempt(state, baseTime + 31_000);
  assert.equal(getLockoutRemainingSeconds(state, baseTime + 31_000), 60);
});

test('PBKDF2-600k salted PIN hashing verifies exact match and never stores plaintext', async () => {
  assert.equal(isValidPinFormat('2580'), true);
  assert.equal(isValidPinFormat('123456'), true);
  assert.equal(isValidPinFormat('123'), false);
  assert.equal(isValidPinFormat('abcd'), false);

  const hash = await hashPin('2580');
  assert.ok(hash.startsWith('pinv1.4.'));
  assert.equal(hash.includes('2580'), false);
  assert.equal(getPinLengthFromHash(hash), 4);
  assert.equal(await verifyPin('2580', hash), true);
  assert.equal(await verifyPin('2581', hash), false);
});

test('PBKDF2-600k AES-256-GCM v2 vault verifier, payload AAD, and sealed TOTP secret round-trip cleanly', async () => {
  const passphrase = 'Vigilys!MaxHardening#2026';
  const verifier = await createVaultVerifier(passphrase);
  assert.ok(verifier.startsWith('v2.'));
  assert.ok(verifier.length <= 256, `Verifier length ${verifier.length} must fit Firestore <= 256`);

  assert.equal(await verifyVaultPassphrase(passphrase, verifier), true);
  assert.equal(await verifyVaultPassphrase('wrong-passphrase', verifier), false);

  const blob = await encryptVaultPayload('Secret critique', passphrase);
  assert.ok(blob.ciphertext.startsWith('v2:'));
  assert.equal(await decryptVaultPayload(blob, passphrase), 'Secret critique');
  await assert.rejects(() => decryptVaultPayload(blob, 'wrong-passphrase'));

  // Sealed TOTP secret must fit Firestore's 128-character field limit
  const sealed = await sealTotpSecret('JBSWY3DPEHPK3PXP2345', passphrase);
  assert.ok(sealed.startsWith('enc.'));
  assert.ok(sealed.length <= 128, `Sealed TOTP length ${sealed.length} exceeds Firestore 128 cap`);
  assert.equal(await unsealTotpSecret(sealed, passphrase), 'JBSWY3DPEHPK3PXP2345');
  assert.equal(await unsealTotpSecret(sealed, 'wrong'), null);
});
