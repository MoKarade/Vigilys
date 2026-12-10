import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditWebAuthnAssertion,
  bytesToBase64Url,
  computeRpIdHashHex,
  parseAuthenticatorData,
} from './webauthnTester';

test('parseAuthenticatorData decodes RP ID hash, UP/UV/BE/BS flags, and big-endian signCount', () => {
  const raw = new Uint8Array(37);
  raw.fill(0xab, 0, 32);
  raw[32] = 0x01 | 0x04 | 0x08; // UP + UV + BE
  // signCount = 42 in big-endian
  raw[33] = 0x00;
  raw[34] = 0x00;
  raw[35] = 0x00;
  raw[36] = 0x2a;

  const parsed = parseAuthenticatorData(raw);
  assert.equal(parsed.rpIdHashHex, 'ab'.repeat(32));
  assert.equal(parsed.userPresent, true);
  assert.equal(parsed.userVerified, true);
  assert.equal(parsed.backupEligible, true);
  assert.equal(parsed.backupState, false);
  assert.equal(parsed.signCount, 42);
});

test('auditWebAuthnAssertion validates authentic hardware assertion and rejects phishing origin mismatch', async () => {
  const rpId = 'vigilys.local';
  const origin = 'https://vigilys.local';
  const challenge = new Uint8Array(32);
  for (let i = 0; i < 32; i++) challenge[i] = i + 1;

  const rpIdHashHex = await computeRpIdHashHex(rpId);
  const authData = new Uint8Array(37);
  for (let i = 0; i < 32; i++) {
    authData[i] = parseInt(rpIdHashHex.slice(i * 2, i * 2 + 2), 16);
  }
  authData[32] = 0x05; // UP + UV
  authData[36] = 7;

  const clientDataValid = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64Url(challenge),
      origin,
      crossOrigin: false,
    })
  );

  const signature = new Uint8Array(64).fill(0x55);

  const okAudit = await auditWebAuthnAssertion({
    credentialIdBase64: 'cred_demo_fido2_key_001',
    authenticatorDataBytes: authData,
    clientDataJsonBytes: clientDataValid,
    signatureBytes: signature,
    expectedChallengeBytes: challenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
  });

  assert.equal(okAudit.verdict, 'verified_presence');
  assert.equal(okAudit.typeMatched, true);
  assert.equal(okAudit.signatureVerified, false);
  assert.equal(okAudit.challengeMatched, true);
  assert.equal(okAudit.originMatched, true);
  assert.equal(okAudit.rpIdHashMatched, true);
  assert.equal(okAudit.hardwareBoundProof, true);
  assert.equal(okAudit.signCount, 7);

  // Wrong clientData.type (e.g. webauthn.create instead of webauthn.get) must fail
  const wrongTypeClientData = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.create',
      challenge: bytesToBase64Url(challenge),
      origin,
      crossOrigin: false,
    })
  );
  const wrongTypeAudit = await auditWebAuthnAssertion({
    credentialIdBase64: 'cred_demo_fido2_key_001',
    authenticatorDataBytes: authData,
    clientDataJsonBytes: wrongTypeClientData,
    signatureBytes: signature,
    expectedChallengeBytes: challenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
  });
  assert.equal(wrongTypeAudit.typeMatched, false);
  assert.equal(wrongTypeAudit.verdict, 'failed');

  // Phishing AiTM domain mismatch must fail cryptographic audit
  const phishingClientData = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64Url(challenge),
      origin: 'https://evil-vigilys-login.example',
      crossOrigin: false,
    })
  );

  const failedAudit = await auditWebAuthnAssertion({
    credentialIdBase64: 'cred_demo_fido2_key_001',
    authenticatorDataBytes: authData,
    clientDataJsonBytes: phishingClientData,
    signatureBytes: signature,
    expectedChallengeBytes: challenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
  });

  assert.equal(failedAudit.verdict, 'failed');
  assert.equal(failedAudit.originMatched, false);
  assert.equal(failedAudit.hardwareBoundProof, false);
});

test('auditWebAuthnAssertion performs real ECDSA P-256 Web Crypto signature verification when SPKI public key is provided', async () => {
  const rpId = 'vigilys.local';
  const origin = 'https://vigilys.local';
  const challenge = new Uint8Array(32).fill(0x22);
  const rpIdHashHex = await computeRpIdHashHex(rpId);
  const authData = new Uint8Array(37);
  for (let i = 0; i < 32; i++) {
    authData[i] = parseInt(rpIdHashHex.slice(i * 2, i * 2 + 2), 16);
  }
  authData[32] = 0x05; // UP + UV

  const clientData = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64Url(challenge),
      origin,
      crossOrigin: false,
    })
  );

  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const spkiBase64 = Buffer.from(
    await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey)
  ).toString('base64');

  const clientHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', clientData));
  const payload = new Uint8Array(authData.length + clientHash.length);
  payload.set(authData, 0);
  payload.set(clientHash, authData.length);

  const validSig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, payload)
  );

  const verifiedAudit = await auditWebAuthnAssertion({
    credentialIdBase64: 'cred_ecdsa_p256',
    authenticatorDataBytes: authData,
    clientDataJsonBytes: clientData,
    signatureBytes: validSig,
    expectedChallengeBytes: challenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
    publicKeySpkiBase64: spkiBase64,
  });

  assert.equal(verifiedAudit.signatureVerified, true);
  assert.equal(verifiedAudit.hardwareBoundProof, true);
  assert.equal(verifiedAudit.verdict, 'verified_hardware');

  // Tampering a single byte of the signature must fail verification when SPKI key is present
  const badSig = new Uint8Array(validSig);
  badSig[0] ^= 0xff;
  const tamperedAudit = await auditWebAuthnAssertion({
    credentialIdBase64: 'cred_ecdsa_p256',
    authenticatorDataBytes: authData,
    clientDataJsonBytes: clientData,
    signatureBytes: badSig,
    expectedChallengeBytes: challenge,
    expectedOrigin: origin,
    expectedRpId: rpId,
    publicKeySpkiBase64: spkiBase64,
  });

  assert.equal(tamperedAudit.signatureVerified, false);
  assert.equal(tamperedAudit.hardwareBoundProof, false);
  assert.equal(tamperedAudit.verdict, 'failed');
});
