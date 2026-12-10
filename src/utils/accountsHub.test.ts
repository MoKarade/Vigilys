import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeServiceHealth,
  filterAndSortServices,
  getOfficialSecurityUrl,
  summarizeAccountsPortfolio,
} from './accountsHub';
import type { ConnectedService } from '../types/security';

const makeService = (overrides: Partial<ConnectedService>): ConnectedService => ({
  id: 'svc-1',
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

test('computeServiceHealth scores strong 2FA account at 100 and flags reused weak accounts', () => {
  const strong = computeServiceHealth(makeService({}));
  assert.equal(strong.score, 100);
  assert.equal(strong.tier, 'strong');
  assert.equal(strong.needs2FA, false);
  assert.equal(strong.needsPasswordUpgrade, false);
  assert.equal(strong.officialSecurityUrl, 'https://github.com/settings/security');

  const risky = computeServiceHealth(
    makeService({
      name: 'Instagram',
      passwordStrength: 'weak',
      passwordReused: true,
      twoFactorEnabled: false,
      breachCount: 1,
    })
  );
  assert.equal(risky.tier, 'risk');
  assert.equal(risky.needs2FA, true);
  assert.equal(risky.needsPasswordUpgrade, true);
  assert.ok(risky.score < 30);
});

test('summarizeAccountsPortfolio aggregates counts and average health cleanly', () => {
  const services = [
    makeService({ id: '1', name: 'GitHub' }),
    makeService({ id: '2', name: 'Proton', passwordStrength: 'fair', twoFactorEnabled: false }),
  ];

  const summary = summarizeAccountsPortfolio(services, [], 2);
  assert.equal(summary.totalServices, 2);
  assert.equal(summary.securedCount, 1);
  assert.equal(summary.needsAttentionCount, 1);
  assert.equal(summary.without2FACount, 1);
  assert.equal(summary.weakOrReusedCount, 1);
  assert.equal(summary.monitoredEmailsCount, 2);
  assert.equal(summary.averageHealthScore, 69);
});

test('filterAndSortServices puts most vulnerable accounts first and filters accurately', () => {
  const services = [
    makeService({ id: '1', name: 'GitHub', passwordStrength: 'strong', twoFactorEnabled: true }),
    makeService({ id: '2', name: 'Banque', passwordStrength: 'weak', twoFactorEnabled: false }),
    makeService({ id: '3', name: 'Proton', passwordStrength: 'fair', twoFactorEnabled: true }),
  ];

  const allSorted = filterAndSortServices(services, 'all', '');
  assert.deepEqual(
    allSorted.map((item) => item.service.name),
    ['Banque', 'Proton', 'GitHub']
  );

  const no2fa = filterAndSortServices(services, 'no2fa', '');
  assert.equal(no2fa.length, 1);
  assert.equal(no2fa[0].service.name, 'Banque');

  const byQuery = filterAndSortServices(services, 'all', 'pro');
  assert.equal(byQuery.length, 1);
  assert.equal(byQuery[0].service.name, 'Proton');

  assert.equal(getOfficialSecurityUrl('Apple iCloud'), 'https://account.apple.com/account/manage');
});
