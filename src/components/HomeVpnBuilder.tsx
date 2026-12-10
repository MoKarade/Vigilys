import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Lock,
  RefreshCw,
  Server,
  ShieldCheck,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  generateWireGuardKeyPair,
  generateWireGuardPresharedKey,
  sanitizeEndpoint,
  type HomeVpnBundle,
  type VpnDnsChoice,
  type VpnHostTarget,
  type VpnTunnelMode,
  type WireGuardKeyPair,
} from '../utils/wireguardVpn';
import { LocalQrCode } from './LocalQrCode';

interface StoredWireGuardKeys {
  serverKeys: WireGuardKeyPair;
  clientKeys: WireGuardKeyPair;
  presharedKey: string;
}

function createFreshWireGuardKeys(): StoredWireGuardKeys {
  return {
    serverKeys: generateWireGuardKeyPair(),
    clientKeys: generateWireGuardKeyPair(),
    presharedKey: generateWireGuardPresharedKey(),
  };
}

function sanitizeWanInterface(raw: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 32);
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

export function HomeVpnBuilder() {
  const { pushToast } = useSecurity();
  const [publicEndpoint, setPublicEndpoint] = useState('vpn.mondomaine.fr');
  const [listenPort, setListenPort] = useState(51820);
  const [subnetPrefix, setSubnetPrefix] = useState('10.13.13');
  const [clientName, setClientName] = useState('Mobile-Vigilys');
  const [wanInterface, setWanInterface] = useState('eth0');
  const [tunnelMode, setTunnelMode] = useState<VpnTunnelMode>('full');
  const [dnsChoice, setDnsChoice] = useState<VpnDnsChoice>('quad9_9999');
  const [hostTarget, setHostTarget] = useState<VpnHostTarget>('raspberry_pi');
  const [enablePresharedKey, setEnablePresharedKey] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Keys live in dedicated useState so typing endpoint/client/interface never rotates keys
  const [keys, setKeys] = useState<StoredWireGuardKeys>(() => createFreshWireGuardKeys());

  const handleRegenerateKeys = () => {
    setKeys(createFreshWireGuardKeys());
    pushToast({ title: 'Nouvelles clés Curve25519 générées localement', severity: 'info' });
  };

  const bundle: HomeVpnBundle = useMemo(() => {
    const endpoint = sanitizeEndpoint(publicEndpoint);
    const port =
      Number.isInteger(listenPort) && listenPort >= 1024 && listenPort <= 65535
        ? listenPort
        : 51820;
    const endpointWithPort = formatEndpointWithPort(endpoint, port);
    const wanIf = sanitizeWanInterface(wanInterface);
    const subnet = sanitizeSubnetPrefix(subnetPrefix);
    const clientLabel =
      (clientName || 'Mobile-Vigilys').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) ||
      'Mobile-Vigilys';

    const dnsIp =
      dnsChoice === 'quad9_9999'
        ? '9.9.9.9, 149.112.112.112'
        : dnsChoice === 'pihole_local'
          ? `${subnet}.1`
          : '1.1.1.1, 1.0.0.1';

    const allowedIps =
      tunnelMode === 'full' ? '0.0.0.0/0, ::/0' : `${subnet}.0/24, 192.168.1.0/24`;

    const pskLine = enablePresharedKey ? `PresharedKey = ${keys.presharedKey}\n` : '';

    const serverConfig = `# Vigilys VPN Maison — Configuration Serveur WireGuard (/etc/wireguard/wg0.conf)
# Généré 100% localement dans votre navigateur — aucune clé n'a transité sur Internet.

[Interface]
Address = ${subnet}.1/24
ListenPort = ${port}
PrivateKey = ${keys.serverKeys.privateKey}
SaveConfig = false
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${wanIf} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${wanIf} -j MASQUERADE

# Client : ${clientLabel}
[Peer]
PublicKey = ${keys.clientKeys.publicKey}
${pskLine}AllowedIPs = ${subnet}.2/32
`;

    const clientConfig = `[Interface]
PrivateKey = ${keys.clientKeys.privateKey}
Address = ${subnet}.2/32
DNS = ${dnsIp}
MTU = 1420

[Peer]
PublicKey = ${keys.serverKeys.publicKey}
${pskLine}Endpoint = ${endpointWithPort}
AllowedIPs = ${allowedIps}
PersistentKeepalive = 25
`;

    const setupGuideCommand =
      hostTarget === 'docker'
        ? `docker run -d --name=vigilys-wg --cap-add=NET_ADMIN --cap-add=SYS_MODULE -p ${port}:${port}/udp -v $(pwd)/wg0.conf:/config/wg_confs/wg0.conf:ro --sysctl="net.ipv4.conf.all.src_valid_mark=1" --restart unless-stopped lscr.io/linuxserver/wireguard:latest`
        : hostTarget === 'freebox'
          ? `# Freebox OS → Paramètres de la Freebox → Serveur VPN → WireGuard :\n# 1. Activez le serveur WireGuard sur le port UDP ${port}\n# 2. Importez la clé publique client : ${keys.clientKeys.publicKey}\n# 3. Ouvrez la redirection UDP ${port} si vous utilisez un Raspberry Pi derrière une autre box.`
          : `sudo apt update && sudo apt install -y wireguard iptables && sudo install -m 600 wg0.conf /etc/wireguard/wg0.conf && sudo systemctl enable --now wg-quick@wg0`;

    return {
      serverKeys: keys.serverKeys,
      clientKeys: keys.clientKeys,
      presharedKey: keys.presharedKey,
      serverConfig,
      clientConfig,
      setupGuideCommand,
      dnsIp,
      allowedIps,
    };
  }, [
    keys,
    publicEndpoint,
    listenPort,
    subnetPrefix,
    clientName,
    wanInterface,
    tunnelMode,
    dnsChoice,
    hostTarget,
    enablePresharedKey,
  ]);

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      pushToast({ title: 'Configuration copiée dans le presse-papiers', severity: 'success' });
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 2000);
    } catch {
      pushToast({ title: 'Impossible de copier automatiquement', severity: 'warning' });
    }
  };

  const downloadFile = (fileName: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      a.click();
      pushToast({ title: `${fileName} téléchargé`, severity: 'success' });
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  return (
    <div className="space-y-6" data-testid="home-vpn-builder">
      {/* Intro & Architecture Clarification */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <div className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Curve25519 (X25519) + ChaCha20-Poly1305 · Clés 100% locales</span>
            </div>
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Générateur de VPN Maison privé (WireGuard)
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
              Un navigateur seul ne peut pas créer de tunnel réseau système, mais vous pouvez
              déployer votre propre <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">VPN maison privé</strong>{' '}
              chez vous (Raspberry Pi, Docker ou Freebox). Vos clés Curve25519 et la clé pré-partagée
              sont générées localement dans votre navigateur et restent stables pendant l’édition.
            </p>
          </div>

          <button
            type="button"
            onClick={handleRegenerateKeys}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Régénérer les clés</span>
          </button>
        </div>

        {/* Configuration Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-2 border-t border-[#E7E1D6] dark:border-[#26231F]">
          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Adresse publique / DynDNS
            </span>
            <input
              type="text"
              value={publicEndpoint}
              onChange={(e) => setPublicEndpoint(e.target.value)}
              placeholder="vpn.mondomaine.fr"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Port UDP WireGuard
            </span>
            <input
              type="number"
              min={1024}
              max={65535}
              value={listenPort}
              onChange={(e) => setListenPort(Number(e.target.value) || 51820)}
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Nom de l’appareil client
            </span>
            <input
              type="text"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              placeholder="iPhone-Vigilys"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Sous-réseau tunnel
            </span>
            <input
              type="text"
              value={subnetPrefix}
              onChange={(e) => setSubnetPrefix(e.target.value)}
              placeholder="10.13.13"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Interface WAN serveur
            </span>
            <input
              type="text"
              value={wanInterface}
              onChange={(e) => setWanInterface(e.target.value)}
              placeholder="eth0"
              aria-label="Interface réseau WAN (ex: eth0, enp3s0)"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
          </label>
        </div>

        {/* Mode / Host / DNS Switchers */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="p-3 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
            <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Hébergement maison
            </p>
            <div className="grid grid-cols-3 gap-1">
              {(
                [
                  { id: 'raspberry_pi', label: 'Raspberry Pi' },
                  { id: 'docker', label: 'Docker' },
                  { id: 'freebox', label: 'Freebox' },
                ] as const
              ).map((h) => (
                <button
                  key={h.id}
                  type="button"
                  onClick={() => setHostTarget(h.id)}
                  className={`py-1.5 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                    hostTarget === h.id
                      ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] font-semibold'
                      : 'bg-white dark:bg-[#1A1815] text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9]'
                  }`}
                >
                  {h.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-3 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
            <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Mode du tunnel
            </p>
            <div className="grid grid-cols-2 gap-1">
              {(
                [
                  { id: 'full', label: 'Tout le trafic' },
                  { id: 'lan_only', label: 'Maison / NAS' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setTunnelMode(m.id)}
                  className={`py-1.5 px-2 rounded-full text-[11px] font-medium cursor-pointer transition-colors truncate ${
                    tunnelMode === m.id
                      ? 'bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] font-semibold'
                      : 'bg-white dark:bg-[#1A1815] text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9]'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-3 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                DNS &amp; Clé pré-partagée
              </p>
              <button
                type="button"
                onClick={() => setEnablePresharedKey((v) => !v)}
                aria-pressed={enablePresharedKey}
                className={`text-[10px] font-mono px-2 py-0.5 rounded-full cursor-pointer ${
                  enablePresharedKey
                    ? 'bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693]'
                    : 'bg-[#EDE7DC] text-[#5C554D] dark:bg-[#1F1D1A] dark:text-[#A39B8F]'
                }`}
              >
                PSK {enablePresharedKey ? 'ON' : 'OFF'}
              </button>
            </div>
            <div className="grid grid-cols-3 gap-1">
              {(
                [
                  { id: 'quad9_9999', label: 'Quad9' },
                  { id: 'cloudflare_1111', label: '1.1.1.1' },
                  { id: 'pihole_local', label: 'Pi-hole' },
                ] as const
              ).map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => setDnsChoice(d.id)}
                  className={`py-1.5 rounded-full text-[11px] font-medium cursor-pointer transition-colors ${
                    dnsChoice === d.id
                      ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] font-semibold'
                      : 'bg-white dark:bg-[#1A1815] text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9]'
                  }`}
                >
                  {d.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Client QR + Server & Client Config Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Mobile Client QR Code + Config */}
        <section className="lg:col-span-6 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Smartphone className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              <h3 className="font-display text-base font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Client (iOS / Android / PC)
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void copyText('client', bundle.clientConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer"
              >
                {copiedId === 'client' ? (
                  <Check className="w-3 h-3 text-[#1F5E43] dark:text-[#38C693]" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>Copier</span>
              </button>
              <button
                type="button"
                onClick={() => downloadFile(`${clientName || 'vigilys'}.conf`, bundle.clientConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>.conf</span>
              </button>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-4 p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
            <LocalQrCode
              value={bundle.clientConfig}
              size={146}
              label="QR Code configuration client WireGuard"
            />
            <div className="space-y-1.5 text-xs text-[#5C554D] dark:text-[#A39B8F]">
              <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                Scan direct dans l’app WireGuard
              </p>
              <p>
                Ouvrez l’application officielle{' '}
                <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">WireGuard</strong> sur iOS
                ou Android, touchez{' '}
                <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">+ → Scanner un QR code</strong>.
              </p>
              <p className="text-[11px] font-mono text-[#1F5E43] dark:text-[#38C693] flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>QR généré 100% hors-ligne</span>
              </p>
            </div>
          </div>

          <pre className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] text-[11px] font-mono text-[#1F1D1A] dark:text-[#CFC8BC] overflow-x-auto leading-relaxed">
            {bundle.clientConfig}
          </pre>
        </section>

        {/* Home Server wg0.conf + 1-Line Deploy */}
        <section className="lg:col-span-6 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Server className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              <h3 className="font-display text-base font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Serveur maison (wg0.conf)
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void copyText('server', bundle.serverConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer"
              >
                {copiedId === 'server' ? (
                  <Check className="w-3 h-3 text-[#1F5E43] dark:text-[#38C693]" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>Copier</span>
              </button>
              <button
                type="button"
                onClick={() => downloadFile('wg0.conf', bundle.serverConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>wg0.conf</span>
              </button>
            </div>
          </div>

          <pre className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] text-[11px] font-mono text-[#1F1D1A] dark:text-[#CFC8BC] overflow-x-auto leading-relaxed">
            {bundle.serverConfig}
          </pre>

          <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
                <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  Déploiement (
                  {hostTarget === 'docker'
                    ? 'Docker'
                    : hostTarget === 'freebox'
                      ? 'Freebox OS'
                      : 'Raspberry Pi / Linux'}
                  )
                </span>
              </span>
              <button
                type="button"
                onClick={() => void copyText('cmd', bundle.setupGuideCommand)}
                className="text-[11px] font-mono text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-[#38C693] cursor-pointer"
              >
                {copiedId === 'cmd' ? 'Copié ✓' : 'Copier'}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] whitespace-pre-wrap break-all">
              {bundle.setupGuideCommand}
            </pre>
          </div>
        </section>
      </div>
    </div>
  );
}
