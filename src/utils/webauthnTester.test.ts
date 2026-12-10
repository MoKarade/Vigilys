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

  assert.equal(okAudit.verdict, 'verified_hardware');
  assert.equal(okAudit.challengeMatched, true);
  assert.equal(okAudit.originMatched, true);
  assert.equal(okAudit.rpIdHashMatched, true);
  assert.equal(okAudit.hardwareBoundProof, true);
  assert.equal(okAudit.signCount, 7);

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
