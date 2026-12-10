import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyRelayLatency,
  createRelayBenchmarkKey,
  DEFAULT_SELECTED_RELAY_IDS,
  INTERNATIONAL_RELAY_NODES,
  runRelayLatencyTick,
  summarizeRelayLatency,
} from './relayLatency';

test('INTERNATIONAL_RELAY_NODES exposes 6 distinct international nodes', () => {
  assert.equal(INTERNATIONAL_RELAY_NODES.length, 6);
  const ids = new Set(INTERNATIONAL_RELAY_NODES.map((n) => n.id));
  assert.equal(ids.size, 6);
  assert.equal(DEFAULT_SELECTED_RELAY_IDS.length, 4);
});

test('classifyRelayLatency assigns human-readable latency grades accurately', () => {
  assert.equal(classifyRelayLatency(22), 'excellent');
  assert.equal(classifyRelayLatency(75), 'good');
  assert.equal(classifyRelayLatency(145), 'moderate');
  assert.equal(classifyRelayLatency(215), 'slow');
});

test('runRelayLatencyTick measures real Web Crypto overhead and ranks European relays fastest', async () => {
  const key = await createRelayBenchmarkKey();
  const tick = await runRelayLatencyTick({
    sessionKey: key,
    tickIndex: 1,
    selectedRelayIds: ['ch-zrh', 'de-fra', 'us-nyc', 'jp-tyo'],
    localBaselineMs: 4,
    nowMs: 1700000000000,
  });

  assert.equal(tick.tickIndex, 1);
  assert.ok(tick.cryptoOverheadMs > 0, 'crypto overhead should be positive');
  assert.equal(tick.bestRelayId, 'ch-zrh');
  assert.ok(
    tick.measurements['ch-zrh'].totalLatencyMs < tick.measurements['us-nyc'].totalLatencyMs,
    'Zurich should have lower latency than New York'
  );
  assert.ok(
    tick.measurements['us-nyc'].totalLatencyMs < tick.measurements['jp-tyo'].totalLatencyMs,
    'New York should have lower latency than Tokyo'
  );
});

test('summarizeRelayLatency computes averages, jitter, and plain-French best-relay advice', async () => {
  const key = await createRelayBenchmarkKey();
  const ticks = [];
  for (let i = 1; i <= 6; i++) {
    ticks.push(
      await runRelayLatencyTick({
        sessionKey: key,
        tickIndex: i,
        selectedRelayIds: ['ch-zrh', 'us-nyc', 'jp-tyo'],
        localBaselineMs: 2,
        measuredCryptoMsOverride: 1.5,
        nowMs: 1700000000000 + i * 500,
      })
    );
  }

  const summary = summarizeRelayLatency(ticks, ['ch-zrh', 'us-nyc', 'jp-tyo']);
  assert.equal(summary.totalTicks, 6);
  assert.equal(summary.selectedSummaries.length, 3);
  assert.equal(summary.bestRelay?.relay.id, 'ch-zrh');
  assert.equal(summary.avgCryptoOverheadMs, 1.5);
  assert.ok(summary.bestRelay!.jitterMs > 0);
  assert.ok(summary.recommendationFr.includes('Zurich'));
});

test('summarizeRelayLatency advises activating a European relay when only distant relays are selected', async () => {
  const key = await createRelayBenchmarkKey();
  const tick = await runRelayLatencyTick({
    sessionKey: key,
    tickIndex: 2,
    selectedRelayIds: ['sg-sin', 'jp-tyo'],
    measuredCryptoMsOverride: 1.2,
  });

  const summary = summarizeRelayLatency([tick], ['sg-sin', 'jp-tyo']);
  assert.equal(summary.bestRelay?.relay.id, 'sg-sin');
  assert.ok(summary.recommendationFr.includes('Zurich'));
});

test('summarizeRelayLatency confirms European relay as optimal even with elevated local baseline', async () => {
  const key = await createRelayBenchmarkKey();
  const tick = await runRelayLatencyTick({
    sessionKey: key,
    tickIndex: 3,
    selectedRelayIds: ['ch-zrh', 'us-nyc'],
    localBaselineMs: 40,
    measuredCryptoMsOverride: 0.8,
  });

  const summary = summarizeRelayLatency([tick], ['ch-zrh', 'us-nyc']);
  assert.equal(summary.bestRelay?.relay.id, 'ch-zrh');
  assert.ok(summary.recommendationFr.startsWith('Relais conseillé : Zurich'));
  assert.ok(!summary.recommendationFr.includes('activez un relais européen'));
});

test('summarizeRelayLatency returns calm empty guidance when no ticks recorded', () => {
  const empty = summarizeRelayLatency([], DEFAULT_SELECTED_RELAY_IDS);
  assert.equal(empty.totalTicks, 0);
  assert.equal(empty.bestRelay, null);
  assert.ok(empty.recommendationFr.includes('Mesurer en direct'));
});
