import test from 'node:test';
import assert from 'node:assert/strict';
import { buildConnectedCircuit, getContextualFlowLinks } from './connectedFlow';
import type { SecuritySummary } from '../types/security';

const emptySummary: SecuritySummary = {
  globalScore: null,
  connectedSourcesCount: 0,
  googleConnectedCount: 0,
  pillars: {
    google: null,
    passwords: null,
    breaches: null,
    protection: null,
    brokers: null,
    social: null,
  },
  exposedBrokers: 0,
  removedBrokers: 0,
  activeAlerts: 0,
  criticalAlerts: 0,
  weakOrReusedPasswords: 0,
  servicesWith2FA: 0,
  totalServices: 0,
  hardenedSocialChecks: 0,
  totalSocialChecks: 0,
  totalTrackersBlocked: 0,
};

test('buildConnectedCircuit builds 4 interconnected nodes and 4 fiber links in ready state', () => {
  const { nodes, links } = buildConnectedCircuit({
    summary: emptySummary,
    vaultItemsCount: 0,
    hardwareKeysCount: 0,
  });

  assert.equal(nodes.length, 4);
  assert.equal(links.length, 4);
  assert.deepEqual(
    nodes.map((n) => n.id),
    ['accounts', 'vault', 'network', 'breaches']
  );
  assert.equal(nodes[0].status, 'ready');
  assert.equal(nodes[2].testId, 'home-relay-tunnel-link');
});

test('buildConnectedCircuit propagates live alert status across connected fibers', () => {
  const { nodes, links } = buildConnectedCircuit({
    summary: {
      ...emptySummary,
      globalScore: 78,
      connectedSourcesCount: 3,
      pillars: {
        google: 90,
        passwords: 85,
        breaches: 40,
        protection: 80,
        brokers: 80,
        social: 80,
      },
      activeAlerts: 2,
      criticalAlerts: 1,
    },
    vaultItemsCount: 4,
    hardwareKeysCount: 1,
    ipDnsRisk: 'alert',
    ipDnsChecked: true,
  });

  const accounts = nodes.find((n) => n.id === 'accounts')!;
  const vault = nodes.find((n) => n.id === 'vault')!;
  const network = nodes.find((n) => n.id === 'network')!;
  const breaches = nodes.find((n) => n.id === 'breaches')!;

  assert.equal(accounts.status, 'good');
  assert.equal(vault.status, 'good');
  assert.equal(vault.shortMetric, '1 clé FIDO2');
  assert.equal(network.status, 'alert');
  assert.equal(breaches.status, 'alert');

  const vaultNetLink = links.find((l) => l.id === 'vault-network')!;
  assert.equal(vaultNetLink.status, 'alert');

  const accountsVaultLink = links.find((l) => l.id === 'accounts-vault')!;
  assert.equal(accountsVaultLink.status, 'good');
});

test('getContextualFlowLinks returns seamless next and previous steps across hubs and 6 flat tools', () => {
  const fromConnect = getContextualFlowLinks('connect');
  assert.equal(fromConnect.prev.targetSection, 'overview');
  assert.equal(fromConnect.next.targetSection, 'control');

  const fromPasswords = getContextualFlowLinks('tools', 'passwords');
  assert.equal(fromPasswords.prev.targetSection, 'connect');
  assert.equal(fromPasswords.next.targetTool, 'vault');

  const fromVault = getContextualFlowLinks('tools', 'vault');
  assert.equal(fromVault.prev.targetTool, 'passwords');
  assert.equal(fromVault.next.targetTool, 'phishing');

  const fromPhishing = getContextualFlowLinks('tools', 'phishing');
  assert.equal(fromPhishing.prev.targetTool, 'vault');
  assert.equal(fromPhishing.next.targetTool, 'network');

  const fromNetwork = getContextualFlowLinks('tools', 'network');
  assert.equal(fromNetwork.prev.targetTool, 'phishing');
  assert.equal(fromNetwork.next.targetTool, 'files');

  const fromFiles = getContextualFlowLinks('tools', 'files');
  assert.equal(fromFiles.prev.targetTool, 'network');
  assert.equal(fromFiles.next.targetTool, 'privacy');

  const fromPrivacy = getContextualFlowLinks('tools', 'privacy');
  assert.equal(fromPrivacy.prev.targetTool, 'files');
  assert.equal(fromPrivacy.next.targetSection, 'journal');
});
