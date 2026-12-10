import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeNextScanTimestamp,
  deduplicateIdentifiers,
  DEFAULT_MONITORING_SETTINGS,
  detectNewLiveAlerts,
  formatIncidentReportText,
  formatRelativeNextScanFr,
  isAutoScanDue,
} from './monitoring.ts';
import { buildAlertForensics } from './forensics.ts';
import type { SecurityAlert } from '../types/security.ts';

test('deduplicateIdentifiers normalizes case/whitespace and prevents duplicate React keys', () => {
  const input = [
    'Alex.Martin@example.com',
    ' alex.martin@example.com ',
    'ALEX.MARTIN@EXAMPLE.COM',
    'autre@example.org',
    '',
    '  ',
  ];
  assert.deepEqual(deduplicateIdentifiers(input), [
    'alex.martin@example.com',
    'autre@example.org',
  ]);
});

test('auto-scan scheduler computes next run and respects enabled + connected sources', () => {
  const now = 1_700_000_000_000;
  const next = computeNextScanTimestamp(now, 15);
  assert.equal(next, now + 15 * 60_000);
  assert.equal(formatRelativeNextScanFr(next, now), 'dans 15 min');

  const dueSettings = { ...DEFAULT_MONITORING_SETTINGS, nextAutoScanAtMs: now - 1000 };
  assert.equal(isAutoScanDue(dueSettings, now, true), true);
  assert.equal(isAutoScanDue(dueSettings, now, false), false);
  assert.equal(isAutoScanDue({ ...dueSettings, autoScanEnabled: false }, now, true), false);
});

test('detectNewLiveAlerts flags only unseen unresolved alerts and formats incident report', () => {
  const seen = new Set(['a1']);
  const alerts: SecurityAlert[] = [
    {
      id: 'a1',
      ownerId: 'local',
      title: 'Ancienne alerte',
      source: 'Gmail',
      identifier: 'a@b.fr',
      severity: 'medium',
      status: 'active',
      category: 'breach',
      detectedAt: '01/12/2026',
      exposedData: ['Email'],
      remediation: 'Vérifier',
    },
    {
      id: 'a2',
      ownerId: 'local',
      title: 'Nouvelle fuite critique',
      source: 'Have I Been Pwned',
      identifier: 'Hash 7C4A8…',
      severity: 'critical',
      status: 'active',
      category: 'password',
      detectedAt: '09/12/2026',
      exposedData: ['Mot de passe'],
      remediation: 'Changer la clé',
    },
    {
      id: 'a3',
      ownerId: 'local',
      title: 'Résolue',
      source: 'Courtier',
      identifier: 'a@b.fr',
      severity: 'low',
      status: 'resolved',
      category: 'broker',
      detectedAt: '09/12/2026',
      exposedData: ['Email'],
      remediation: 'Fait',
    },
  ];

  const fresh = detectNewLiveAlerts(seen, alerts);
  assert.equal(fresh.length, 1);
  assert.equal(fresh[0].id, 'a2');

  const dossier = buildAlertForensics(fresh[0]);
  const report = formatIncidentReportText(fresh[0], dossier);
  assert.ok(report.includes('Nouvelle fuite critique'));
  assert.ok(report.includes('CHRONOLOGIE'));
  assert.ok(report.includes('PLAN D\'ACTION'));
});
