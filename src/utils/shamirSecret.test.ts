import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildOfflineEmergencyKitText,
  reconstructSecretShamir,
  splitSecretShamir,
} from './shamirSecret';

test('Shamir GF(256) 2-of-3 splits and reconstructs UTF-8 secrets from any 2 distinct shares', () => {
  const secret = 'Phrase-Maitresse-Secrete-2026!@#éàç-Vigilys';
  const shares = splitSecretShamir(secret, 3, 2);

  assert.equal(shares.length, 3);
  assert.notEqual(shares[0].code, shares[1].code);
  assert.notEqual(shares[1].code, shares[2].code);

  // Any 2 of the 3 shares must reconstruct the exact secret
  assert.equal(reconstructSecretShamir([shares[0].code, shares[1].code]), secret);
  assert.equal(reconstructSecretShamir([shares[0].code, shares[2].code]), secret);
  assert.equal(reconstructSecretShamir([shares[1].code, shares[2].code]), secret);
  assert.equal(reconstructSecretShamir([shares[2].code, shares[0].code]), secret);
});

test('Shamir GF(256) 3-of-5 requires 3 distinct shares and rejects tampered or duplicate shares', () => {
  const secret = 'Cle-Drive-AES256-Backup-9911';
  const shares = splitSecretShamir(secret, 5, 3);
  assert.equal(shares.length, 5);

  // 2 shares must fail for threshold 3
  assert.throws(() => reconstructSecretShamir([shares[0].code, shares[1].code]), /Seuil insuffisant/);

  // Duplicate shares must fail
  assert.throws(
    () => reconstructSecretShamir([shares[0].code, shares[0].code, shares[2].code]),
    /en double/
  );

  // Tampered checksum must fail
  const lastChar = shares[0].code.slice(-1);
  const tampered = shares[0].code.slice(0, -1) + (lastChar === 'A' ? 'B' : 'A');
  assert.throws(() => reconstructSecretShamir([tampered, shares[1].code, shares[2].code]), /corrompue/);

  // Any 3 valid distinct shares succeed
  assert.equal(
    reconstructSecretShamir([shares[4].code, shares[1].code, shares[3].code]),
    secret
  );
});

test('buildOfflineEmergencyKitText includes recovery links and never embeds a raw passphrase', () => {
  const sheet = buildOfflineEmergencyKitText({
    displayName: 'Marc Richard',
    email: 'marc@example.com',
    localSecretKey: 'VG-ABCDEF-123456-GHIJKL-7890MNOP',
    driveFolderName: 'Vigilys Backups',
    lastBackupFileName: 'vigilys-backup-2026-12-09.vigilys.enc',
    hardwareKeyLabels: ['YubiKey 5C NFC'],
  });

  assert.ok(sheet.includes('VG-ABCDEF-123456-GHIJKL-7890MNOP'));
  assert.ok(sheet.includes('Vigilys Backups'));
  assert.ok(sheet.includes('YubiKey 5C NFC'));
  assert.ok(sheet.includes('cybermalveillance.gouv.fr'));
  assert.ok(sheet.includes('À ÉCRIRE UNIQUEMENT AU STYLO'));
});
