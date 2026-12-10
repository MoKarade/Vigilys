import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDriveBackupFileName,
  DEFAULT_DRIVE_BACKUP_CONFIG,
  decryptBackupEnvelope,
  encryptBackupEnvelope,
  isDriveBackupDue,
  type VigilysBackupSnapshot,
} from './driveBackup';

const SAMPLE_SNAPSHOT: VigilysBackupSnapshot = {
  exportedAtIso: '2026-12-09T12:00:00.000Z',
  profile: { displayName: 'Alice', email: 'alice@example.com' },
  services: [{ id: 's1', name: 'Instagram' }],
  brokers: [{ id: 'b1', name: 'Acxiom' }],
  alerts: [],
  socialAudits: [],
  vaultItems: [],
  managedAppAccess: [{ id: 'a1', appName: 'Instagram' }],
  managedDevices: [{ id: 'd1', name: 'MacBook Pro' }],
  scoreHistory: [{ fullDate: '2026-12-09', score: 92 }],
};

test('encryptBackupEnvelope & decryptBackupEnvelope round-trip with integrity check', async () => {
  const pass = 'PhraseTresSecrete#2026!';
  const envelope = await encryptBackupEnvelope(SAMPLE_SNAPSHOT, pass);

  assert.equal(envelope.app, 'Vigilys');
  assert.equal(envelope.cipher, 'AES-256-GCM');
  assert.equal(envelope.itemCounts.services, 1);
  assert.equal(envelope.itemCounts.brokers, 1);
  assert.ok(envelope.ciphertext.length > 30);
  assert.ok(!envelope.ciphertext.includes('alice@example.com'));

  const restored = await decryptBackupEnvelope(envelope, pass);
  assert.deepEqual(restored.profile, SAMPLE_SNAPSHOT.profile);
  assert.equal(restored.services.length, 1);
});

test('decryptBackupEnvelope rejects wrong passphrase and tampered checksum', async () => {
  const envelope = await encryptBackupEnvelope(SAMPLE_SNAPSHOT, 'BonneCleSecrete#99!');

  await assert.rejects(
    () => decryptBackupEnvelope(envelope, 'MauvaiseCleSecrete#00!'),
    /OperationError|Error/
  );

  const tampered = { ...envelope, sha256Checksum: '0'.repeat(64) };
  await assert.rejects(
    () => decryptBackupEnvelope(tampered, 'BonneCleSecrete#99!'),
    /Intégrité compromise/
  );
});

test('isDriveBackupDue respects manual, daily, and weekly schedules', () => {
  const now = Date.parse('2026-12-10T12:00:00.000Z');
  assert.equal(isDriveBackupDue({ ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: false }, now), false);
  assert.equal(
    isDriveBackupDue({ ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: true, frequency: 'manual' }, now),
    false
  );
  assert.equal(
    isDriveBackupDue({ ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: true, frequency: 'daily' }, now),
    true
  );

  const recentIso = new Date(now - 2 * 60 * 60 * 1000).toISOString();
  assert.equal(
    isDriveBackupDue(
      { ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: true, frequency: 'daily', lastBackupAtIso: recentIso },
      now
    ),
    false
  );

  const oldDailyIso = new Date(now - 25 * 60 * 60 * 1000).toISOString();
  assert.equal(
    isDriveBackupDue(
      { ...DEFAULT_DRIVE_BACKUP_CONFIG, enabled: true, frequency: 'daily', lastBackupAtIso: oldDailyIso },
      now
    ),
    true
  );

  const fileName = buildDriveBackupFileName(new Date('2026-12-09T10:15:30.000Z'));
  assert.equal(fileName, 'vigilys-backup-2026-12-09T10-15-30.enc.json');
});
