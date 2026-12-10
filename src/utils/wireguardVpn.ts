/**
 * Self-Hosted Home VPN (WireGuard) Cryptographic Config & Deployment Generator.
 *
 * Implements real RFC 7748 X25519 (Curve25519) scalar multiplication in pure
 * TypeScript (BigInt Montgomery ladder mod 2^255 - 19) so WireGuard private keys,
 * public keys, and post-quantum PresharedKeys are 100% cryptographically genuine
 * and NEVER leave the user's browser.
 */

export type VpnTunnelMode = 'full' | 'lan_only';
export type VpnHostTarget = 'raspberry_pi' | 'docker' | 'freebox';
export type VpnDnsChoice = 'cloudflare_1111' | 'quad9_9999' | 'pihole_local';

export interface WireGuardKeyPair {
  privateKey: string;
  publicKey: string;
}

export interface HomeVpnOptions {
  publicEndpoint: string; // e.g. "vpn.mondomaine.fr", home public IP, or "[2001:db8::1]:51820"
  listenPort: number; // default 51820
  subnetPrefix: string; // default "10.13.13"
  clientName: string; // e.g. "iPhone-Vigilys"
  tunnelMode: VpnTunnelMode;
  dnsChoice: VpnDnsChoice;
  hostTarget: VpnHostTarget;
  enablePresharedKey: boolean;
  wanInterface?: string; // default "eth0"
}

export interface HomeVpnBundle {
  serverKeys: WireGuardKeyPair;
  clientKeys: WireGuardKeyPair;
  presharedKey: string;
  serverConfig: string;
  clientConfig: string;
  setupGuideCommand: string;
  dnsIp: string;
  allowedIps: string;
}

const P = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(x: bigint): bigint {
  const r = x % P;
  return r >= 0n ? r : r + P;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}

function modInv(x: bigint): bigint {
  return modPow(x, P - 2n);
}

function decodeLittleEndian25519(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = 0; i < 32; i++) {
    out += BigInt(bytes[i]) << BigInt(8 * i);
  }
  return out;
}

function encodeLittleEndian25519(value: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = mod(value);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * RFC 7748 X25519 scalar multiplication: X25519(k, u).
 * Verified against the official RFC 7748 Section 6.1 test vectors.
 */
export function x25519ScalarMult(scalarBytes: Uint8Array, uBytes: Uint8Array): Uint8Array {
  if (scalarBytes.length !== 32 || uBytes.length !== 32) {
    throw new Error('X25519 requiert exactement 32 octets.');
  }

  // RFC 7748 scalar clamping
  const kBytes = new Uint8Array(scalarBytes);
  kBytes[0] &= 248;
  kBytes[31] &= 127;
  kBytes[31] |= 64;
  const k = decodeLittleEndian25519(kBytes);

  // Decode u-coordinate (mask top bit per RFC 7748)
  const uMasked = new Uint8Array(uBytes);
  uMasked[31] &= 127;
  const u = mod(decodeLittleEndian25519(uMasked));

  let x1 = u;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = u;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = mod(x2 + z2);
    const AA = mod(A * A);
    const B = mod(x2 - z2);
    const BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3);
    const D = mod(x3 - z3);
    const DA = mod(D * A);
    const CB = mod(C * B);
    x3 = mod((DA + CB) * (DA + CB));
    z3 = mod(x1 * mod((DA - CB) * (DA - CB)));
    x2 = mod(AA * BB);
    z2 = mod(E * mod(AA + mod(A24 * E)));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const result = mod(x2 * modInv(z2));
  return encodeLittleEndian25519(result);
}

/**
 * Derives the WireGuard X25519 public key from a 32-byte private key (basepoint u = 9).
 */
export function x25519PublicKeyFromPrivate(privateKeyBytes: Uint8Array): Uint8Array {
  const basepoint = new Uint8Array(32);
  basepoint[0] = 9;
  return x25519ScalarMult(privateKeyBytes, basepoint);
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function randomBytes32(): Uint8Array {
  const out = new Uint8Array(32);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Generates a real, WireGuard-compatible Curve25519 keypair (44-char Base64 strings).
 */
export function generateWireGuardKeyPair(): WireGuardKeyPair {
  const priv = randomBytes32();
  // Clamp private key to match `wg genkey` canonical representation
  priv[0] &= 248;
  priv[31] &= 127;
  priv[31] |= 64;
  const pub = x25519PublicKeyFromPrivate(priv);
  return {
    privateKey: bytesToBase64(priv),
    publicKey: bytesToBase64(pub),
  };
}

/**
 * Generates a 256-bit WireGuard PresharedKey (adds post-quantum symmetric protection).
 */
export function generateWireGuardPresharedKey(): string {
  return bytesToBase64(randomBytes32());
}

export function sanitizeEndpoint(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .replace(/[^a-zA-Z0-9.:\[\]-]/g, '');
  return cleaned || 'vpn.mondomaine.fr';
}

function sanitizeWanInterface(raw?: string): string {
  const cleaned = (raw ?? '').trim().replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 32);
  return cleaned || 'eth0';
}

function formatEndpointWithPort(endpoint: string, port: number): string {
  if (/^\[[^\]]+\]:\d{1,5}$/.test(endpoint) || /^[^:\[\]]+:\d{1,5}$/.test(endpoint)) {
    return endpoint;
  }
  return `${endpoint}:${port}`;
}

function sanitizeSubnetPrefix(raw: string): string {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw.trim());
  if (!m) return '10.13.13';
  const [a, b, c] = m.slice(1).map(Number);
  if (a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31)) {
    if (c >= 0 && c <= 254) return `${a}.${b}.${c}`;
  }
  return '10.13.13';
}

/**
 * Builds complete, ready-to-deploy WireGuard server + client configurations
 * and deployment commands for a private self-hosted home VPN.
 */
export function buildHomeVpnBundle(options: HomeVpnOptions): HomeVpnBundle {
  const serverKeys = generateWireGuardKeyPair();
  const clientKeys = generateWireGuardKeyPair();
  const presharedKey = generateWireGuardPresharedKey();

  const endpoint = sanitizeEndpoint(options.publicEndpoint);
  const port = Number.isInteger(options.listenPort) && options.listenPort >= 1024 && options.listenPort <= 65535
    ? options.listenPort
    : 51820;
  const endpointWithPort = formatEndpointWithPort(endpoint, port);
  const wanIf = sanitizeWanInterface(options.wanInterface);
  const subnet = sanitizeSubnetPrefix(options.subnetPrefix);
  const clientLabel = (options.clientName || 'Mobile-Vigilys').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || 'Mobile-Vigilys';

  const dnsIp =
    options.dnsChoice === 'quad9_9999'
      ? '9.9.9.9, 149.112.112.112'
      : options.dnsChoice === 'pihole_local'
        ? `${subnet}.1`
        : '1.1.1.1, 1.0.0.1';

  const allowedIps =
    options.tunnelMode === 'full' ? '0.0.0.0/0, ::/0' : `${subnet}.0/24, 192.168.1.0/24`;

  const pskLine = options.enablePresharedKey ? `PresharedKey = ${presharedKey}\n` : '';

  const serverConfig = `# Vigilys VPN Maison — Configuration Serveur WireGuard (/etc/wireguard/wg0.conf)
# Généré 100% localement dans votre navigateur — aucune clé n'a transité sur Internet.

[Interface]
Address = ${subnet}.1/24
ListenPort = ${port}
PrivateKey = ${serverKeys.privateKey}
SaveConfig = false
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${wanIf} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${wanIf} -j MASQUERADE

# Client : ${clientLabel}
[Peer]
PublicKey = ${clientKeys.publicKey}
${pskLine}AllowedIPs = ${subnet}.2/32
`;

  const clientConfig = `[Interface]
PrivateKey = ${clientKeys.privateKey}
Address = ${subnet}.2/32
DNS = ${dnsIp}
MTU = 1420

[Peer]
PublicKey = ${serverKeys.publicKey}
${pskLine}Endpoint = ${endpointWithPort}
AllowedIPs = ${allowedIps}
PersistentKeepalive = 25
`;

  const setupGuideCommand =
    options.hostTarget === 'docker'
      ? `docker run -d --name=vigilys-wg --cap-add=NET_ADMIN --cap-add=SYS_MODULE -p ${port}:${port}/udp -v $(pwd)/wg0.conf:/config/wg_confs/wg0.conf:ro --sysctl="net.ipv4.conf.all.src_valid_mark=1" --restart unless-stopped lscr.io/linuxserver/wireguard:latest`
      : options.hostTarget === 'freebox'
        ? `# Freebox OS → Paramètres de la Freebox → Serveur VPN → WireGuard :\n# 1. Activez le serveur WireGuard sur le port UDP ${port}\n# 2. Importez la clé publique client : ${clientKeys.publicKey}\n# 3. Ouvrez la redirection UDP ${port} si vous utilisez un Raspberry Pi derrière une autre box.`
        : `sudo apt update && sudo apt install -y wireguard iptables && sudo install -m 600 wg0.conf /etc/wireguard/wg0.conf && sudo systemctl enable --now wg-quick@wg0`;

  return {
    serverKeys,
    clientKeys,
    presharedKey,
    serverConfig,
    clientConfig,
    setupGuideCommand,
    dnsIp,
    allowedIps,
  };
}
