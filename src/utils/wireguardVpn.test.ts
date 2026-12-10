import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildHomeVpnBundle,
  generateWireGuardKeyPair,
  sanitizeEndpoint,
  x25519ScalarMult,
} from './wireguardVpn';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

test('x25519ScalarMult matches official RFC 7748 Section 6.1 Curve25519 test vector', () => {
  // Official RFC 7748 Section 6.1 Alice/Bob Diffie-Hellman test vector
  const alicePriv = hexToBytes(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'
  );
  const bobPriv = hexToBytes(
    '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'
  );
  const basepoint = new Uint8Array(32);
  basepoint[0] = 9;

  const alicePub = x25519ScalarMult(alicePriv, basepoint);
  const bobPub = x25519ScalarMult(bobPriv, basepoint);

  assert.equal(
    bytesToHex(alicePub),
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
  );
  assert.equal(
    bytesToHex(bobPub),
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
  );

  const sharedA = x25519ScalarMult(alicePriv, bobPub);
  const sharedB = x25519ScalarMult(bobPriv, alicePub);
  assert.equal(
    bytesToHex(sharedA),
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'
  );
  assert.equal(bytesToHex(sharedA), bytesToHex(sharedB));
});

test('generateWireGuardKeyPair & buildHomeVpnBundle generate valid 44-char Base64 WireGuard configs', () => {
  const pair = generateWireGuardKeyPair();
  assert.equal(pair.privateKey.length, 44);
  assert.equal(pair.publicKey.length, 44);
  assert.notEqual(pair.privateKey, pair.publicKey);

  const bundle = buildHomeVpnBundle({
    publicEndpoint: 'vpn.maison-exemple.fr',
    listenPort: 51820,
    subnetPrefix: '10.13.13',
    clientName: 'iPhone-Pro',
    tunnelMode: 'full',
    dnsChoice: 'quad9_9999',
    hostTarget: 'raspberry_pi',
    enablePresharedKey: true,
  });

  assert.ok(bundle.serverConfig.includes(`PrivateKey = ${bundle.serverKeys.privateKey}`));
  assert.ok(bundle.serverConfig.includes(`PublicKey = ${bundle.clientKeys.publicKey}`));
  assert.ok(bundle.serverConfig.includes(`PresharedKey = ${bundle.presharedKey}`));
  assert.ok(bundle.clientConfig.includes(`PrivateKey = ${bundle.clientKeys.privateKey}`));
  assert.ok(bundle.clientConfig.includes(`PublicKey = ${bundle.serverKeys.publicKey}`));
  assert.ok(bundle.clientConfig.includes('Endpoint = vpn.maison-exemple.fr:51820'));
  assert.ok(bundle.clientConfig.includes('AllowedIPs = 0.0.0.0/0, ::/0'));
  assert.ok(bundle.clientConfig.includes('DNS = 9.9.9.9, 149.112.112.112'));
  assert.ok(bundle.serverConfig.includes('-o eth0 -j MASQUERADE'));
});

test('sanitizeEndpoint preserves IPv6 literals and buildHomeVpnBundle supports custom wanInterface', () => {
  assert.equal(sanitizeEndpoint('[2001:db8::1]:51820'), '[2001:db8::1]:51820');
  assert.equal(sanitizeEndpoint('https://[2001:db8::1]/path'), '[2001:db8::1]');

  const bundle = buildHomeVpnBundle({
    publicEndpoint: '[2001:db8::1]:51820',
    listenPort: 51820,
    subnetPrefix: '10.13.13',
    clientName: 'Linux-Client',
    tunnelMode: 'full',
    dnsChoice: 'cloudflare_1111',
    hostTarget: 'docker',
    enablePresharedKey: false,
    wanInterface: 'enp3s0; rm -rf /',
  });

  assert.ok(bundle.clientConfig.includes('Endpoint = [2001:db8::1]:51820\n'));
  assert.ok(!bundle.clientConfig.includes(':51820:51820'));
  assert.ok(bundle.serverConfig.includes('-o enp3s0rm-rf -j MASQUERADE'));
});
