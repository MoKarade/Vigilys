import assert from 'node:assert/strict';
import test from 'node:test';
import type { BrokerRequest } from '../types/security';
import {
  classifySecurityAlertEmail,
  computeOverdueGdprDispatches,
  discoverAccountFromEmail,
} from './gmailAutoPilot.ts';
import type { GdprDispatchRecord } from './gdprAutomation.ts';

test('classifySecurityAlertEmail flags real security alerts and ignores marketing noise', () => {
  const realAlert = classifySecurityAlertEmail(
    'Alerte de sécurité : nouvelle connexion depuis un appareil inconnu',
    'Une connexion à votre compte a été détectée.',
    'security@github.com'
  );
  assert.equal(realAlert.isSecurityAlert, true);
  assert.equal(realAlert.severity, 'medium');

  const highAlert = classifySecurityAlertEmail(
    'Your password was changed',
    'If you did not make this change, secure your account.',
    'no-reply@accounts.google.com'
  );
  assert.equal(highAlert.isSecurityAlert, true);
  assert.equal(highAlert.severity, 'high');

  const promo = classifySecurityAlertEmail(
    'Promo : -40% sur la sécurité cloud !',
    'Cliquez ici pour se désabonner de cette newsletter.',
    'promo@example.com'
  );
  assert.equal(promo.isSecurityAlert, false);
});

test('discoverAccountFromEmail extracts known service and 2FA confirmation status', () => {
  const res = discoverAccountFromEmail(
    'GitHub <noreply@github.com>',
    'Two-factor authentication enabled on your account',
    'You have successfully activated 2FA.'
  );
  assert.ok(res);
  assert.equal(res.serviceName, 'GitHub');
  assert.equal(res.twoFactorConfirmed, true);
});

test('computeOverdueGdprDispatches finds J+30 followups and J+60 CNIL escalations', () => {
  const now = Date.parse('2026-12-10T12:00:00.000Z');
  const brokers: BrokerRequest[] = [
    {
      id: 'b1',
      ownerId: 'u1',
      name: 'Acxiom',
      category: 'Publicité',
      region: 'UE',
      status: 'requested',
      exposedFields: ['Email'],
      legalBasis: 'RGPD Art. 17',
      lastChecked: '01/11/2026',
    },
    {
      id: 'b2',
      ownerId: 'u1',
      name: 'Criteo',
      category: 'Reciblage',
      region: 'UE',
      status: 'verifying',
      exposedFields: ['Email'],
      legalBasis: 'RGPD Art. 17',
      lastChecked: '01/10/2026',
    },
    {
      id: 'b3',
      ownerId: 'u1',
      name: 'Spokeo',
      category: 'Annuaire',
      region: 'US',
      status: 'removed',
      exposedFields: ['Email'],
      legalBasis: 'RGPD Art. 17',
      lastChecked: '01/10/2026',
    },
  ];
  const dispatches: Record<string, GdprDispatchRecord> = {
    b1: {
      brokerId: 'b1',
      brokerName: 'Acxiom',
      dpoEmail: 'euprivacy@acxiom.com',
      stage: 'initial',
      sentAtIso: '2026-11-05T12:00:00.000Z',
      replyStatus: 'none',
      followUpCount: 0,
    },
    b2: {
      brokerId: 'b2',
      brokerName: 'Criteo',
      dpoEmail: 'dpo@criteo.com',
      stage: 'followup',
      sentAtIso: '2026-10-01T12:00:00.000Z',
      replyStatus: 'none',
      followUpCount: 1,
    },
    b3: {
      brokerId: 'b3',
      brokerName: 'Spokeo',
      dpoEmail: 'privacy@spokeo.com',
      stage: 'initial',
      sentAtIso: '2026-10-01T12:00:00.000Z',
      replyStatus: 'confirmed_deleted',
      followUpCount: 0,
    },
  };

  const due = computeOverdueGdprDispatches(brokers, dispatches, now);
  assert.equal(due.length, 2);
  assert.equal(due[0].broker.id, 'b1');
  assert.equal(due[0].nextStage, 'followup');
  assert.equal(due[1].broker.id, 'b2');
  assert.equal(due[1].nextStage, 'cnil_notice');
});
