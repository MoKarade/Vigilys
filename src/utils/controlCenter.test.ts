import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyRadioSilenceToControlState,
  computeControlCenterSummary,
  createManagedAppAccess,
  createManagedDevice,
  detectCurrentBrowserSession,
  revokeAllOtherDevices,
  revokeSingleAppAccess,
  revokeSingleDevice,
  toggleDeviceAllowedApp,
  toggleDeviceCapability,
  toggleManagedAppPermission,
} from './controlCenter';

test('detectCurrentBrowserSession parses real OS and browser strings accurately', () => {
  const session = detectCurrentBrowserSession(
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36',
    'MacIntel',
    'Europe/Paris'
  );
  assert.equal(session.isCurrent, true);
  assert.equal(session.osLabel, 'macOS');
  assert.equal(session.browserOrClient, 'Chrome / Chromium');
  assert.equal(session.locationHint, 'Europe/Paris');
  assert.equal(session.status, 'active');
});

test('toggleManagedAppPermission and revokeSingleAppAccess enforce granular control', () => {
  const app = createManagedAppAccess('GitHub', 'Dev', 'dev@example.com');
  const apps = [app];
  const toggled = toggleManagedAppPermission(apps, app.id, 'email');
  const emailGrant = toggled[0].permissions.find((p) => p.key === 'email');
  assert.equal(emailGrant?.granted, false);
  assert.equal(toggled[0].status, 'restricted');

  const revoked = revokeSingleAppAccess(toggled, app.id);
  assert.equal(revoked[0].status, 'revoked');
  assert.equal(
    revoked[0].permissions.every((p) => !p.granted),
    true
  );
});

test('device capability toggle, app toggle, single revoke, and revokeAllOtherDevices work cleanly', () => {
  const current = detectCurrentBrowserSession('Chrome/125 Windows', 'Win32', 'Europe/Paris');
  const phone = createManagedDevice('iPhone 15', 'phone', 'iOS', 'Safari', ['GitHub', 'Gmail']);
  assert.equal(phone.locationHint, 'Suivi manuel');
  const laptop = createManagedDevice('MacBook', 'laptop', 'macOS', 'Chrome', ['GitHub']);

  const afterCap = toggleDeviceCapability([current, phone, laptop], phone.id, 'vault');
  const phoneAfterCap = afterCap.find((d) => d.id === phone.id)!;
  assert.equal(phoneAfterCap.capabilities.find((c) => c.id === 'vault')?.allowed, false);
  assert.equal(phoneAfterCap.status, 'restricted');

  const afterApp = toggleDeviceAllowedApp(afterCap, phone.id, 'GitHub');
  assert.deepEqual(
    afterApp.find((d) => d.id === phone.id)?.allowedApps,
    ['Gmail']
  );

  const afterSingle = revokeSingleDevice(afterApp, phone.id);
  assert.equal(afterSingle.find((d) => d.id === phone.id)?.status, 'revoked');
  assert.equal(afterSingle.find((d) => d.id === laptop.id)?.status, 'active');

  const afterOthers = revokeAllOtherDevices(afterSingle);
  assert.equal(afterOthers.find((d) => d.isCurrent)?.status, 'active');
  assert.equal(afterOthers.find((d) => d.id === laptop.id)?.status, 'revoked');
});

test('applyRadioSilenceToControlState cuts all external sessions, apps, and scopes atomically', () => {
  const current = detectCurrentBrowserSession('Chrome/125 Mac OS X', 'MacIntel', 'Europe/Paris');
  const phone = createManagedDevice('iPhone', 'phone', 'iOS', 'Safari', ['Gmail']);
  const app1 = createManagedAppAccess('GitHub', 'Dev', 'marc@example.com');
  const app2 = createManagedAppAccess('Instagram', 'Social', 'marc@example.com');

  const res = applyRadioSilenceToControlState({
    devices: [current, phone],
    apps: [app1, app2],
    activeGoogleScopes: ['gmail', 'drive', 'calendar'],
    oauthTokenRevoked: true,
    firebaseSignedOut: true,
  });

  assert.equal(res.receipt.oauthTokenRevoked, true);
  assert.equal(res.receipt.firebaseSignedOut, true);
  assert.equal(res.receipt.revokedDevicesCount, 1);
  assert.equal(res.receipt.revokedAppsCount, 2);
  assert.equal(res.receipt.revokedGoogleScopesCount, 3);
  assert.equal(res.receipt.backgroundSyncHalted, true);
  assert.equal(res.devices.find((d) => d.id === phone.id)?.status, 'revoked');
  assert.equal(res.devices.find((d) => d.isCurrent)?.status, 'restricted');
  assert.equal(
    res.apps.every((a) => a.status === 'revoked'),
    true
  );

  const summary = computeControlCenterSummary({
    devices: res.devices,
    apps: res.apps,
    connectedGoogleScopesCount: 0,
    revokedGoogleScopesCount: 0,
  });
  assert.equal(summary.revokedDevices, 1);
  assert.equal(summary.activeAppPermissions, 0);
});
