import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createTunnelBenchmarkKey,
  runTunnelStressTick,
  summarizeStressSession,
  TUNNEL_TUTORIAL_STEPS,
} from './tunnelStressTest';

test('runTunnelStressTick executes real AES-256-GCM encryption & rejects 100% of 1-bit tampered packets in protected mode', async () => {
  const key = await createTunnelBenchmarkKey();
  const tick = await runTunnelStressTick({
    sessionKey: key,
    tickIndex: 1,
    scenario: 'mitm_spoof',
    loadLevel: 'intensive',
    protectedMode: true,
    nowDate: new Date('2026-12-10T14:00:00Z'),
  });

  assert.equal(tick.protectedMode, true);
  assert.equal(tick.leakedQueries, 0);
  assert.equal(tick.integrityPercent, 100);
  assert.equal(tick.blockedInterceptions, tick.attackAttempts);
  assert.equal(tick.tamperRejections, 4);
  assert.ok(tick.cryptoLatencyMs > 0);
  assert.ok(tick.throughputRps >= 280);
});

test('runTunnelStressTick demonstrates DNS interception leaks when protection is disabled', async () => {
  const key = await createTunnelBenchmarkKey();
  const tick = await runTunnelStressTick({
    sessionKey: key,
    tickIndex: 2,
    scenario: 'udp53_hijack',
    loadLevel: 'moderate',
    protectedMode: false,
    nowDate: new Date('2026-12-10T14:00:01Z'),
  });

  assert.equal(tick.protectedMode, false);
  assert.ok(tick.leakedQueries > 0);
  assert.ok(tick.integrityPercent < 100);
  assert.equal(tick.blockedInterceptions + tick.leakedQueries, tick.attackAttempts);
});

test('summarizeStressSession computes hermetic, degraded, and compromised verdicts accurately', async () => {
  const key = await createTunnelBenchmarkKey();
  const t1 = await runTunnelStressTick({
    sessionKey: key,
    tickIndex: 1,
    scenario: 'downgrade_flood',
    loadLevel: 'saturated',
    protectedMode: true,
  });
  const t2 = await runTunnelStressTick({
    sessionKey: key,
    tickIndex: 2,
    scenario: 'downgrade_flood',
    loadLevel: 'saturated',
    protectedMode: true,
  });

  const hermetic = summarizeStressSession([t1, t2]);
  assert.equal(hermetic.verdict, 'hermetic');
  assert.equal(hermetic.totalLeaked, 0);
  assert.equal(hermetic.blockRatePercent, 100);
  assert.ok(hermetic.p95LatencyMs >= hermetic.avgLatencyMs || hermetic.p95LatencyMs > 0);

  const tLeak = await runTunnelStressTick({
    sessionKey: key,
    tickIndex: 3,
    scenario: 'mitm_spoof',
    loadLevel: 'moderate',
    protectedMode: false,
  });
  const compromised = summarizeStressSession([t1, tLeak]);
  assert.equal(compromised.verdict, 'compromised');
  assert.ok(compromised.totalLeaked > 0);

  const recovered = summarizeStressSession([t1, tLeak, t2]);
  assert.equal(recovered.verdict, 'degraded');
});

test('TUNNEL_TUTORIAL_STEPS provides 5 sequential French tutorial steps with actionable interactive triggers', () => {
  assert.equal(TUNNEL_TUTORIAL_STEPS.length, 5);
  assert.deepEqual(
    TUNNEL_TUTORIAL_STEPS.map((s) => s.step),
    [1, 2, 3, 4, 5]
  );
  assert.ok(TUNNEL_TUTORIAL_STEPS.some((s) => s.actionType === 'start_protected'));
  assert.ok(TUNNEL_TUTORIAL_STEPS.some((s) => s.actionType === 'switch_unprotected'));
  assert.ok(TUNNEL_TUTORIAL_STEPS.some((s) => s.actionType === 'open_vpn'));
});
