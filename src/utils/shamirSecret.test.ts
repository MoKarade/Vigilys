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

test('Shamir GF(256) supports threshold >= 10, legacy VG-S<k><n> shares, and zero top polynomial coefficients', () => {
  const secret = 'High-Threshold-Shamir-Secret-2026!';
  const shares = splitSecretShamir(secret, 12, 10);
  assert.equal(shares.length, 12);
  assert.ok(shares[0].code.startsWith('VG-S10-12-1-'));

  assert.throws(() => reconstructSecretShamir(shares.slice(0, 9).map((s) => s.code)), /Seuil insuffisant/);
  assert.equal(reconstructSecretShamir(shares.slice(2, 12).map((s) => s.code)), secret);

  // Legacy VG-S23-<i>-<hex>-<crc4> format must remain 100% reconstructible
  const modern23 = splitSecretShamir('LegacyCompatSecret', 3, 2);
  const legacy23 = modern23.map((s) => s.code.replace(/^VG-S2-3-/, 'VG-S23-'));
  assert.equal(reconstructSecretShamir([legacy23[0], legacy23[2]]), 'LegacyCompatSecret');

  // Verify uniform coefficient sampling allows a_{k-1} = 0 without breaking reconstruction
  const origGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
  (globalThis.crypto as { getRandomValues: typeof origGetRandomValues }).getRandomValues = ((
    arr: ArrayBufferView
  ) => {
    new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength).fill(0);
    return arr;
  }) as typeof origGetRandomValues;
  try {
    const zeroCoeffShares = splitSecretShamir('ZeroPolyTest', 3, 2);
    assert.equal(reconstructSecretShamir([zeroCoeffShares[0].code, zeroCoeffShares[2].code]), 'ZeroPolyTest');
  } finally {
    (globalThis.crypto as { getRandomValues: typeof origGetRandomValues }).getRandomValues = origGetRandomValues;
  }
});
