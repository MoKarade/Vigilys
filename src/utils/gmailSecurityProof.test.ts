import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGmailSecurityProofQuery,
  classifySecurityReceiptText,
  resolvePlatformSenderProfile,
} from './gmailSecurityProof';

test('resolvePlatformSenderProfile maps Instagram, GitHub, Apple and generic domains', () => {
  const insta = resolvePlatformSenderProfile('Instagram');
  assert.ok(insta.senderDomains.includes('mail.instagram.com'));

  const gh = resolvePlatformSenderProfile('GitHub');
  assert.ok(gh.senderDomains.includes('github.com'));

  const apple = resolvePlatformSenderProfile('Apple iCloud');
  assert.ok(apple.senderDomains.includes('id.apple.com'));

  const custom = resolvePlatformSenderProfile('Notion');
  assert.deepEqual(custom.senderDomains, ['notion.com']);
});

test('buildGmailSecurityProofQuery targets official sender domains and 365d window', () => {
  const q = buildGmailSecurityProofQuery('Instagram');
  assert.ok(q.query.includes('from:mail.instagram.com'));
  assert.ok(q.query.includes('newer_than:365d'));
  assert.equal(q.senderDomain, 'mail.instagram.com');
});

test('classifySecurityReceiptText identifies French and English 2FA, password, and revocation receipts', () => {
  const insta2fa = classifySecurityReceiptText(
    'Authentification à deux facteurs activée sur votre compte Instagram',
    'Vous avez activé une application d’authentification.'
  );
  assert.ok(insta2fa.includes('2fa_enabled'));

  const pwdEn = classifySecurityReceiptText(
    'Your GitHub password was changed',
    'We noticed a password reset and signed out other sessions.'
  );
  assert.ok(pwdEn.includes('password_changed'));
  assert.ok(pwdEn.includes('device_revoked'));

  const neutral = classifySecurityReceiptText('Newsletter hebdomadaire', 'Nouveautés produit');
  assert.equal(neutral.length, 0);
});
