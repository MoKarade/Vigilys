import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createWifiDeviceFromPreset,
  evaluateHomeWifiPosture,
  evaluateWifiDevice,
  hardenWifiDevice,
  WIFI_DEVICE_PRESETS,
} from './wifiAudit.ts';

test('evaluateHomeWifiPosture returns null score when nothing is added or probed', () => {
  const empty = evaluateHomeWifiPosture([], null);
  assert.equal(empty.score, null);
  assert.equal(empty.deviceCount, 0);
  assert.equal(empty.totalFlaws, 0);
});

test('evaluateWifiDevice detects critical IoT flaws and hardenWifiDevice brings score to 100', () => {
  const cameraPreset = WIFI_DEVICE_PRESETS.find((p) => p.type === 'camera')!;
  const camera = createWifiDeviceFromPreset(cameraPreset);

  const before = evaluateWifiDevice(camera);
  assert.equal(before.riskLevel, 'Critique');
  assert.ok(before.vulnerabilities.some((v) => v.code === 'DEFAULT_CREDENTIALS'));
  assert.ok(before.vulnerabilities.some((v) => v.code === 'WAN_ADMIN_EXPOSED'));
  assert.ok(before.score < 45);

  const after = evaluateWifiDevice(hardenWifiDevice(camera));
  assert.equal(after.score, 100);
  assert.equal(after.riskLevel, 'Sain');
  assert.equal(after.vulnerabilities.length, 0);
});
