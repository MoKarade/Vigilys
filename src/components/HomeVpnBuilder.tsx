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
  buildHomeVpnBundle,
  type HomeVpnOptions,
  type VpnDnsChoice,
  type VpnHostTarget,
  type VpnTunnelMode,
} from '../utils/wireguardVpn';
import { LocalQrCode } from './LocalQrCode';

export function HomeVpnBuilder() {
  const { pushToast } = useSecurity();
  const [publicEndpoint, setPublicEndpoint] = useState('vpn.mondomaine.fr');
  const [listenPort, setListenPort] = useState(51820);
  const [subnetPrefix, setSubnetPrefix] = useState('10.13.13');
  const [clientName, setClientName] = useState('Mobile-Vigilys');
  const [tunnelMode, setTunnelMode] = useState<VpnTunnelMode>('full');
  const [dnsChoice, setDnsChoice] = useState<VpnDnsChoice>('quad9_9999');
  const [hostTarget, setHostTarget] = useState<VpnHostTarget>('raspberry_pi');
  const [enablePresharedKey, setEnablePresharedKey] = useState(true);
  const [regenNonce, setRegenNonce] = useState(0);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const bundle = useMemo(() => {
    void regenNonce;
    const opts: HomeVpnOptions = {
      publicEndpoint,
      listenPort,
      subnetPrefix,
      clientName,
      tunnelMode,
      dnsChoice,
      hostTarget,
      enablePresharedKey,
    };
    return buildHomeVpnBundle(opts);
  }, [
    publicEndpoint,
    listenPort,
    subnetPrefix,
    clientName,
    tunnelMode,
    dnsChoice,
    hostTarget,
    enablePresharedKey,
    regenNonce,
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
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);
    pushToast({ title: `${fileName} téléchargé`, severity: 'success' });
  };

  return (
    <div className="space-y-6" data-testid="home-vpn-builder">
      {/* Intro & Architecture Clarification */}
      <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <div className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#38C693]">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Curve25519 (X25519) + ChaCha20-Poly1305 · Clés 100% locales</span>
            </div>
            <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
              Générateur de VPN Maison privé (WireGuard)
            </h2>
            <p className="text-xs text-[#9B9488] leading-relaxed">
              Un navigateur seul ne peut pas créer de tunnel réseau système, mais vous pouvez
              déployer votre propre <strong className="text-[#F2EFE9]">VPN maison zéro-log</strong>{' '}
              chez vous (Raspberry Pi, Docker ou Freebox) en 2 minutes. Toutes les clés Curve25519
              et la clé pré-partagée post-quantique ci-dessous sont générées mathématiquement dans
              votre navigateur et ne quittent jamais votre appareil.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setRegenNonce((n) => n + 1)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors cursor-pointer shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Régénérer les clés</span>
          </button>
        </div>

        {/* Configuration Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-[#26231F]">
          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#8E877C]">
              Adresse publique / DynDNS
            </span>
            <input
              type="text"
              value={publicEndpoint}
              onChange={(e) => setPublicEndpoint(e.target.value)}
              placeholder="vpn.mondomaine.fr"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#8E877C]">
              Port UDP WireGuard
            </span>
            <input
              type="number"
              min={1024}
              max={65535}
              value={listenPort}
              onChange={(e) => setListenPort(Number(e.target.value) || 51820)}
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#8E877C]">
              Nom de l’appareil client
            </span>
            <input
              type="text"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              placeholder="iPhone-Vigilys"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
          </label>

          <label className="space-y-1.5 block">
            <span className="text-[10px] font-mono uppercase text-[#8E877C]">
              Sous-réseau tunnel
            </span>
            <input
              type="text"
              value={subnetPrefix}
              onChange={(e) => setSubnetPrefix(e.target.value)}
              placeholder="10.13.13"
              className="w-full px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
          </label>
        </div>

        {/* Mode / Host / DNS Switchers */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
            <p className="text-[10px] font-mono uppercase text-[#8E877C]">Hébergement maison</p>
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
                      ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                      : 'bg-[#1A1815] text-[#9B9488] hover:text-[#F2EFE9]'
                  }`}
                >
                  {h.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
            <p className="text-[10px] font-mono uppercase text-[#8E877C]">Mode du tunnel</p>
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
                      ? 'bg-[#F2EFE9] text-[#0E0D0C] font-semibold'
                      : 'bg-[#1A1815] text-[#9B9488] hover:text-[#F2EFE9]'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">DNS & Post-Quantique</p>
              <button
                type="button"
                onClick={() => setEnablePresharedKey((v) => !v)}
                aria-pressed={enablePresharedKey}
                className={`text-[10px] font-mono px-2 py-0.5 rounded-full cursor-pointer ${
                  enablePresharedKey
                    ? 'bg-[#38C693]/15 text-[#38C693]'
                    : 'bg-[#1F1D1A] text-[#8E877C]'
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
                      ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                      : 'bg-[#1A1815] text-[#9B9488] hover:text-[#F2EFE9]'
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
        <section className="lg:col-span-6 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Smartphone className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
              <h3 className="font-display text-base font-medium text-[#F2EFE9]">
                Client (iOS / Android / PC)
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void copyText('client', bundle.clientConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
              >
                {copiedId === 'client' ? (
                  <Check className="w-3 h-3 text-[#38C693]" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>Copier</span>
              </button>
              <button
                type="button"
                onClick={() => downloadFile(`${clientName || 'vigilys'}.conf`, bundle.clientConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>.conf</span>
              </button>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-4 p-4 rounded-2xl bg-[#12110F] border border-[#26231F]">
            <LocalQrCode
              value={bundle.clientConfig}
              size={146}
              label="QR Code configuration client WireGuard"
            />
            <div className="space-y-1.5 text-xs text-[#9B9488]">
              <p className="font-semibold text-[#F2EFE9]">Scan direct dans l’app WireGuard</p>
              <p>
                Ouvrez l’application officielle <strong className="text-[#F2EFE9]">WireGuard</strong>{' '}
                sur iOS ou Android, touchez <strong className="text-[#F2EFE9]">+ → Scanner un QR code</strong>.
              </p>
              <p className="text-[11px] font-mono text-[#38C693] flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>QR généré 100% hors-ligne</span>
              </p>
            </div>
          </div>

          <pre className="p-3.5 rounded-2xl bg-[#0E0D0C] border border-[#26231F] text-[11px] font-mono text-[#CFC8BC] overflow-x-auto leading-relaxed">
            {bundle.clientConfig}
          </pre>
        </section>

        {/* Home Server wg0.conf + 1-Line Deploy */}
        <section className="lg:col-span-6 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Server className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
              <h3 className="font-display text-base font-medium text-[#F2EFE9]">
                Serveur maison (wg0.conf)
              </h3>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void copyText('server', bundle.serverConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
              >
                {copiedId === 'server' ? (
                  <Check className="w-3 h-3 text-[#38C693]" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>Copier</span>
              </button>
              <button
                type="button"
                onClick={() => downloadFile('wg0.conf', bundle.serverConfig)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#F2EFE9] text-[#0E0D0C] cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>wg0.conf</span>
              </button>
            </div>
          </div>

          <pre className="p-3.5 rounded-2xl bg-[#0E0D0C] border border-[#26231F] text-[11px] font-mono text-[#CFC8BC] overflow-x-auto leading-relaxed">
            {bundle.serverConfig}
          </pre>

          <div className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#38C693]">
                <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Déploiement ({hostTarget === 'docker' ? 'Docker' : hostTarget === 'freebox' ? 'Freebox OS' : 'Raspberry Pi / Linux'})</span>
              </span>
              <button
                type="button"
                onClick={() => void copyText('cmd', bundle.setupGuideCommand)}
                className="text-[11px] font-mono text-[#CFC8BC] hover:text-[#38C693] cursor-pointer"
              >
                {copiedId === 'cmd' ? 'Copié ✓' : 'Copier'}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-[#9B9488] whitespace-pre-wrap break-all">
              {bundle.setupGuideCommand}
            </pre>
          </div>
        </section>
      </div>
    </div>
  );
}
