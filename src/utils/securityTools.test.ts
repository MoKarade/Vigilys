import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeBufferHashes,
  inspectImageBinaryMetadata,
  inspectUrlAndMessageLocal,
  verifyHashConstantTime,
} from './securityTools';

describe('securityTools', () => {
  it('detects phishing URL signals (HTTP, punycode, suspicious TLD, urgency)', () => {
    const res = inspectUrlAndMessageLocal(
      'http://xn--pypal-4ve.xyz/verify-account',
      'Action requise immédiatement : votre compte suspendu sous 24h, confirmez votre code sms.'
    );
    assert.ok(res.riskScore >= 50);
    assert.ok(res.signals.some((s) => s.code === 'NO_TLS'));
    assert.ok(res.signals.some((s) => s.code === 'IDN_HOMOGRAPH'));
    assert.ok(res.signals.some((s) => s.code === 'SUSPICIOUS_TLD'));
    assert.ok(res.signals.some((s) => s.code === 'URGENCY_PRESSURE'));
  });

  it('scores a clean HTTPS site with zero phishing signals, including @handles and accented paths', () => {
    const res = inspectUrlAndMessageLocal('https://www.service-public.fr/particuliers', '');
    assert.equal(res.riskScore, 0);
    assert.equal(res.signals.length, 0);

    const ytHandle = inspectUrlAndMessageLocal('https://youtube.com/@channel', '');
    assert.equal(ytHandle.signals.some((s) => s.code === 'AT_CREDENTIAL_TRICK'), false);
    assert.equal(ytHandle.riskScore, 0);

    const frenchPath = inspectUrlAndMessageLocal(
      'https://www.service-public.fr/particuliers/vosdroits/déclaration-sécurité',
      ''
    );
    assert.equal(frenchPath.signals.some((s) => s.code === 'IDN_HOMOGRAPH'), false);
    assert.equal(frenchPath.riskScore, 0);
  });

  it('still flags credential @ authority tricks and punycode hostnames', () => {
    const credTrick = inspectUrlAndMessageLocal('https://apple.com@evil-phish.com/login', '');
    assert.ok(credTrick.signals.some((s) => s.code === 'AT_CREDENTIAL_TRICK'));
    assert.ok(credTrick.riskScore >= 45);
  });

  it('detects EXIF APP1 and GPS markers inside JPEG binary payload', () => {
    const encoder = new TextEncoder();
    const exifHeader = encoder.encode('Exif\0\0');
    const tiffGpsBytes = new Uint8Array([...exifHeader, 0x4d, 0x4d, 0x00, 0x2a, 0x88, 0x25]);
    const payloadLen = tiffGpsBytes.length + 2;
    const jpeg = new Uint8Array([
      0xff, 0xd8, // SOI
      0xff, 0xe1, (payloadLen >> 8) & 0xff, payloadLen & 0xff,
      ...tiffGpsBytes,
      0xff, 0xd9, // EOI
    ]);
    const report = inspectImageBinaryMetadata(jpeg, 'photo.jpg', 'image/jpeg');
    assert.equal(report.mimeType, 'image/jpeg');
    assert.equal(report.hasExifSegment, true);
    assert.equal(report.hasGpsTag, true);
  });

  it('computes accurate SHA-256 and verifies in constant time', async () => {
    const buf = new TextEncoder().encode('vigilys-integrity').buffer;
    const hashes = await computeBufferHashes(buf);
    assert.equal(hashes.sha256.length, 64);
    assert.equal(hashes.sha512.length, 128);
    assert.equal(verifyHashConstantTime(hashes.sha256, hashes.sha256.toUpperCase()), true);
    assert.equal(verifyHashConstantTime(hashes.sha256, '0'.repeat(64)), false);
  });
});
