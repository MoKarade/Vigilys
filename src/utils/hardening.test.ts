import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitialLockoutState,
  getLockoutRemainingSeconds,
  getPinLengthFromHash,
  hashPin,
  isLockedOut,
  isValidPinFormat,
  normalizeEcdsaP256SignatureToP1363,
  recordFailedAttempt,
  registerHardwareSecurityKey,
  sanitizeExternalUrl,
  sanitizePlainText,
  secureRandomId,
  timingSafeEqual,
  verifyHardwareSecurityKey,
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

function encodeDerEcdsaFromP1363(p1363: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    const slice = bytes.slice(i);
    const needsPad = slice[0] >= 0x80;
    const out = new Uint8Array((needsPad ? 1 : 0) + slice.length + 2);
    out[0] = 0x02;
    out[1] = (needsPad ? 1 : 0) + slice.length;
    if (needsPad) {
      out[2] = 0x00;
      out.set(slice, 3);
    } else {
      out.set(slice, 2);
    }
    return out;
  };
  const rDer = encodeInt(p1363.slice(0, 32));
  const sDer = encodeInt(p1363.slice(32, 64));
  const seq = new Uint8Array(2 + rDer.length + sDer.length);
  seq[0] = 0x30;
  seq[1] = rDer.length + sDer.length;
  seq.set(rDer, 2);
  seq.set(sDer, 2 + rDer.length);
  return seq;
}

test('registerHardwareSecurityKey extracts SPKI publicKeyBase64 and verifyHardwareSecurityKey verifies ECDSA P-256 signature', async () => {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const spkiBuf = await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey);
  const credIdBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const credIdB64 = Buffer.from(credIdBytes).toString('base64');
  const origin = 'https://vigilys.local';
  const rpId = 'vigilys.local';

  const origWindowDesc = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

  try {
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      writable: true,
      value: {
        PublicKeyCredential: function PublicKeyCredential() {},
        isSecureContext: true,
        location: { origin, hostname: rpId },
      },
    });
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      writable: true,
      value: {
        credentials: {
          create: async () => ({
            rawId: credIdBytes.buffer,
            response: {
              getTransports: () => ['usb'],
              getPublicKey: () => spkiBuf,
              getPublicKeyAlgorithm: () => -7,
            },
          }),
          get: async (opts: { publicKey: { challenge: Uint8Array } }) => {
            const challengeB64Url = Buffer.from(opts.publicKey.challenge).toString('base64url');
            const clientDataBytes = new TextEncoder().encode(
              JSON.stringify({
                type: 'webauthn.get',
                challenge: challengeB64Url,
                origin,
                crossOrigin: false,
              })
            );
            const rpIdHash = new Uint8Array(
              await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId))
            );
            const authDataBytes = new Uint8Array(37);
            authDataBytes.set(rpIdHash, 0);
            authDataBytes[32] = 0x05; // UP + UV
            const clientHash = new Uint8Array(
              await globalThis.crypto.subtle.digest('SHA-256', clientDataBytes)
            );
            const signedPayload = new Uint8Array(authDataBytes.length + clientHash.length);
            signedPayload.set(authDataBytes, 0);
            signedPayload.set(clientHash, authDataBytes.length);

            const p1363Sig = new Uint8Array(
              await globalThis.crypto.subtle.sign(
                { name: 'ECDSA', hash: 'SHA-256' },
                keyPair.privateKey,
                signedPayload
              )
            );
            const derSig = encodeDerEcdsaFromP1363(p1363Sig);
            assert.deepEqual(normalizeEcdsaP256SignatureToP1363(derSig), p1363Sig);

            return {
              rawId: credIdBytes.buffer,
              response: {
                authenticatorData: authDataBytes.buffer,
                clientDataJSON: clientDataBytes.buffer,
                signature: derSig.buffer,
              },
            };
          },
        },
      },
    });

    const reg = await registerHardwareSecurityKey('alice@example.com', 'YubiKey 5C', 'cross-platform');
    assert.ok(reg.record);
    assert.equal(reg.record.publicKeyBase64, Buffer.from(spkiBuf).toString('base64'));
    assert.equal(reg.record.publicKeyAlgorithm, -7);

    // Cryptographic signature verification succeeds when SPKI key is provided via allowedKeys
    const verified = await verifyHardwareSecurityKey([credIdB64], 'preferred', {
      allowedKeys: [reg.record],
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(verified.verified, true);
    assert.equal(verified.signatureVerified, true);
    assert.equal(verified.matchedCredentialId, credIdB64);

    // Without SPKI key, assertion binding passes but signatureVerified is honestly false
    const presenceOnly = await verifyHardwareSecurityKey([credIdB64], 'preferred', {
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(presenceOnly.verified, true);
    assert.equal(presenceOnly.signatureVerified, false);

    // Wrong SPKI public key must fail verification
    const otherPair = await globalThis.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const otherSpki = Buffer.from(
      await globalThis.crypto.subtle.exportKey('spki', otherPair.publicKey)
    ).toString('base64');
    const badSig = await verifyHardwareSecurityKey([credIdB64], 'preferred', {
      allowedKeys: [{ ...reg.record, publicKeyBase64: otherSpki }],
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    assert.equal(badSig.verified, false);
    assert.equal(badSig.signatureVerified, false);
  } finally {
    if (origWindowDesc) Object.defineProperty(globalThis, 'window', origWindowDesc);
    else delete (globalThis as Record<string, unknown>).window;
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete (globalThis as Record<string, unknown>).navigator;
  }
});
