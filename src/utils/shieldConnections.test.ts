import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCurvedFiberPath,
  buildShieldHubTopology,
  SHIELD_CENTER_X,
  SHIELD_CENTER_Y,
} from './shieldConnections';
import { summarizeAccountsPortfolio } from './accountsHub';
import type { ConnectedService } from '../types/security';

const makeService = (overrides: Partial<ConnectedService>): ConnectedService => ({
  id: 's1',
  ownerId: 'u1',
  name: 'GitHub',
  category: 'Dev',
  accountEmail: 'alex@example.com',
  passwordStrength: 'strong',
  passwordReused: false,
  twoFactorEnabled: true,
  privacyScore: 95,
  breachCount: 0,
  trackersBlocked: 0,
  lastAudited: '2026-12-10',
  ...overrides,
});

test('buildCurvedFiberPath produces valid cubic Bezier curves terminating at central shield perimeter', () => {
  const leftPath = buildCurvedFiberPath(240, 48);
  assert.ok(leftPath.startsWith('M 246.0 48.0 C '));
  assert.ok(leftPath.includes(`${(SHIELD_CENTER_X - 46).toFixed(1)}`));

  const rightPath = buildCurvedFiberPath(720, 188);
  assert.ok(rightPath.startsWith('M 714.0 188.0 C '));
  assert.ok(rightPath.includes(`${(SHIELD_CENTER_X + 46).toFixed(1)}`));
});

test('buildShieldHubTopology balances empty state into 2 left and 2 right orbital nodes', () => {
  const portfolio = summarizeAccountsPortfolio([], [], 0);
  const topo = buildShieldHubTopology({
    services: [],
    portfolio,
    globalScore: null,
    googleConnected: false,
    activeAlertsCount: 0,
    criticalAlertsCount: 0,
  });

  assert.equal(topo.centerX, SHIELD_CENTER_X);
  assert.equal(topo.centerY, SHIELD_CENTER_Y);
  assert.equal(topo.nodes.filter((n) => n.side === 'left').length, 2);
  assert.equal(topo.nodes.filter((n) => n.side === 'right').length, 2);
  assert.equal(topo.hiddenOverflowCount, 0);
});

test('buildShieldHubTopology dynamically connects real services with staggered cadence and urgent tone propagation', () => {
  const services = [
    makeService({ id: '1', name: 'GitHub', passwordStrength: 'strong', twoFactorEnabled: true }),
    makeService({ id: '2', name: 'Banque', passwordStrength: 'weak', twoFactorEnabled: false }),
    makeService({ id: '3', name: 'Proton', passwordStrength: 'fair', twoFactorEnabled: true }),
  ];
  const portfolio = summarizeAccountsPortfolio(services, [], 1);
  const topo = buildShieldHubTopology({
    services,
    portfolio,
    globalScore: 68,
    googleConnected: true,
    activeAlertsCount: 0,
    criticalAlertsCount: 0,
  });

  assert.equal(topo.connectedCount, 4);
  assert.equal(topo.shieldTone, 'alert');

  const banqueNode = topo.nodes.find((n) => n.label === 'Banque');
  const githubNode = topo.nodes.find((n) => n.label === 'GitHub');
  assert.ok(banqueNode && githubNode);
  assert.equal(banqueNode.tone, 'alert');
  assert.equal(githubNode.tone, 'good');
  // Alert accounts pulse faster than calm protected accounts
  assert.ok(banqueNode.durationSec < githubNode.durationSec);
});
