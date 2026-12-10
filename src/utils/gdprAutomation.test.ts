import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildGdprEmailDraft,
  classifyGdprReplySnippet,
  mapReplyStatusToBrokerStatus,
  resolveBrokerDpoContact,
  sanitizeMimeHeaderValue,
} from './gdprAutomation.ts';
import type { BrokerRequest } from '../types/security.ts';

const SAMPLE_BROKER: BrokerRequest = {
  id: 'b-1',
  ownerId: 'u-1',
  name: 'Criteo',
  category: 'AdTech',
  region: 'UE',
  status: 'exposed',
  exposedFields: ['Email', 'Cookies publicitaires'],
  lastChecked: '2026-12-09',
  legalBasis: 'RGPD Art. 17',
};

test('resolveBrokerDpoContact resolves verified broker DPOs and custom DPO overrides', () => {
  const criteo = resolveBrokerDpoContact('Criteo');
  assert.equal(criteo?.dpoEmail, 'dpo@criteo.com');
  assert.equal(criteo?.domain, 'criteo.com');

  const custom = resolveBrokerDpoContact('UnknownCorp', 'privacy@unknowncorp.fr');
  assert.equal(custom?.dpoEmail, 'privacy@unknowncorp.fr');
  assert.equal(custom?.domain, 'unknowncorp.fr');

  assert.equal(resolveBrokerDpoContact('UnknownCorp', 'not-an-email'), null);
});

test('sanitizeMimeHeaderValue strips CR/LF and control characters to block MIME header injection', () => {
  const malicious = 'dpo@criteo.com\r\nBcc: attacker@evil.com\nSubject: Hijacked\x00';
  const cleaned = sanitizeMimeHeaderValue(malicious);
  assert.equal(cleaned.includes('\r'), false);
  assert.equal(cleaned.includes('\n'), false);
  assert.equal(cleaned.includes('\x00'), false);
  assert.equal(cleaned, 'dpo@criteo.com Bcc: attacker@evil.com Subject: Hijacked');
});

test('buildGdprEmailDraft generates RFC2822 base64url MIME for initial, followup, and CNIL stages', () => {
  const initial = buildGdprEmailDraft({
    broker: SAMPLE_BROKER,
    dpoEmail: 'dpo@criteo.com',
    userName: 'Alice Martin',
    userEmail: 'alice@example.fr',
    stage: 'initial',
  });
  assert.equal(initial.to, 'dpo@criteo.com');
  assert.match(initial.subject, /Article 17/i);
  assert.match(initial.body, /Cookies publicitaires/);
  assert.ok(!initial.rawMimeBase64Url.includes('+'));
  assert.ok(!initial.rawMimeBase64Url.includes('/'));

  const followup = buildGdprEmailDraft({
    broker: SAMPLE_BROKER,
    dpoEmail: 'dpo@criteo.com',
    userName: 'Alice Martin',
    userEmail: 'alice@example.fr',
    stage: 'followup',
  });
  assert.match(followup.subject, /RELANCE FORMELLE/i);

  const cnil = buildGdprEmailDraft({
    broker: SAMPLE_BROKER,
    dpoEmail: 'dpo@criteo.com',
    userName: 'Alice Martin',
    userEmail: 'alice@example.fr',
    stage: 'cnil_notice',
  });
  assert.match(cnil.subject, /MISE EN DEMEURE AVANT SAISINE CNIL/i);
});

test('classifyGdprReplySnippet and mapReplyStatusToBrokerStatus track erasure confirmations accurately', () => {
  assert.equal(
    classifyGdprReplySnippet('Re: RGPD Art 17', 'Vos données ont été effacées de nos bases.'),
    'confirmed_deleted'
  );
  assert.equal(
    classifyGdprReplySnippet('Erasure update', 'Your personal data has been deleted.'),
    'confirmed_deleted'
  );
  assert.equal(
    classifyGdprReplySnippet('Action required', 'Please verify your identity to proceed.'),
    'verification_needed'
  );
  assert.equal(
    classifyGdprReplySnippet('Ticket #123', 'We received your privacy inquiry.'),
    'acknowledged'
  );

  assert.equal(mapReplyStatusToBrokerStatus('requested', 'confirmed_deleted'), 'removed');
  assert.equal(mapReplyStatusToBrokerStatus('requested', 'acknowledged'), 'verifying');
  assert.equal(mapReplyStatusToBrokerStatus('requested', 'none'), 'requested');
});
