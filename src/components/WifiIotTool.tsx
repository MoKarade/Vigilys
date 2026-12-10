import React, { useEffect, useMemo, useState } from 'react';
import {
  Camera,
  Check,
  ChevronDown,
  ChevronUp,
  HardDrive,
  Laptop,
  Loader2,
  Plug,
  Plus,
  Printer,
  Radar,
  Router,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Speaker,
  Trash2,
  Tv,
  Wifi,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  buildLocalPortVerifyCommand,
  evaluateLocalPortAudit,
  isStrictRfc1918Ipv4,
  runLocalLanPortScan,
  type LocalPortAuditReport,
} from '../utils/localPortScanner';
import {
  createWifiDeviceFromPreset,
  evaluateHomeWifiPosture,
  hardenWifiDevice,
  probeLocalNetworkSignals,
  WIFI_DEVICE_PRESETS,
  type LocalNetworkProbeResult,
  type WifiDeviceEntry,
  type WifiDeviceType,
  type WifiSecurityMode,
} from '../utils/wifiAudit';
import { VisualRing } from './VisualRing';
import { WifiResistanceLab } from './WifiResistanceLab';

const WIFI_STORAGE_KEY = 'vigilys_wifi_devices_v1';

const DEVICE_ICONS: Record<WifiDeviceType, React.ComponentType<{ className?: string }>> = {
  router: Router,
  camera: Camera,
  speaker: Speaker,
  tv: Tv,
  plug: Plug,
  nas: HardDrive,
  printer: Printer,
  phone: Smartphone,
  laptop: Laptop,
};

function loadSavedDevices(): WifiDeviceEntry[] {
  try {
    const raw = localStorage.getItem(WIFI_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 40) : [];
  } catch {
    return [];
  }
}

export function WifiIotTool() {
  const { pushToast } = useSecurity();
  const [devices, setDevices] = useState<WifiDeviceEntry[]>(() => loadSavedDevices());
  const [probe, setProbe] = useState<LocalNetworkProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [customName, setCustomName] = useState('');
  const [customIp, setCustomIp] = useState('');

  // Local LAN Port & Vulnerability Scanner (RFC 1918 strictly)
  const [portTargetIp, setPortTargetIp] = useState('192.168.1.1');
  const [portScanning, setPortScanning] = useState(false);
  const [portProgress, setPortProgress] = useState<{
    done: number;
    total: number;
    port: number;
  } | null>(null);
  const [portError, setPortError] = useState<string | null>(null);
  const [portReport, setPortReport] = useState<LocalPortAuditReport | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(WIFI_STORAGE_KEY, JSON.stringify(devices));
    } catch {
      // ignore
    }
  }, [devices]);

  const posture = useMemo(() => evaluateHomeWifiPosture(devices, probe), [devices, probe]);

  const handleRunProbe = async () => {
    setProbing(true);
    try {
      const res = await probeLocalNetworkSignals();
      setProbe(res);
      pushToast({
        title:
          res.webrtcLeakedLocalIps.length > 0
            ? 'Fuite IP locale WebRTC détectée'
            : 'Diagnostic réseau local terminé',
        severity: res.webrtcLeakedLocalIps.length > 0 ? 'warning' : 'success',
      });
    } finally {
      setProbing(false);
    }
  };

  const handleRunPortScan = async (overrideIp?: string) => {
    const target = (overrideIp ?? portTargetIp).trim();
    if (overrideIp) setPortTargetIp(target);
    setPortError(null);
    if (!isStrictRfc1918Ipv4(target)) {
      setPortError(
        'Adresse refusée : seules les IP privées de votre réseau domestique (192.168.x.x, 10.x.x.x, 172.16-31.x.x) sont autorisées.'
      );
      return;
    }
    setPortScanning(true);
    setPortProgress({ done: 0, total: 13, port: 80 });
    try {
      const report = await runLocalLanPortScan(target, (done, total, port) => {
        setPortProgress({ done, total, port });
      });
      setPortReport(report);
      pushToast({
        title: `Scan ports ${report.targetIp} terminé · ${report.reachableCount} service${
          report.reachableCount > 1 ? 's' : ''
        } joignable${report.reachableCount > 1 ? 's' : ''}`,
        severity:
          report.criticalExposedCount > 0 || report.highExposedCount > 0 ? 'warning' : 'success',
      });
    } catch (err) {
      setPortError(err instanceof Error ? err.message : 'Erreur pendant le scan de ports local.');
    } finally {
      setPortScanning(false);
    }
  };

  const addPreset = (presetIndex: number) => {
    const preset = WIFI_DEVICE_PRESETS[presetIndex];
    if (!preset) return;
    const item = createWifiDeviceFromPreset(preset);
    setDevices((prev) => [item, ...prev].slice(0, 40));
    setExpandedId(item.id);
    pushToast({ title: `${item.name} ajouté à l’audit`, severity: 'info' });
  };

  const handleAddCustom = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customName.trim()) return;
    const item: WifiDeviceEntry = {
      id: createWifiDeviceFromPreset(WIFI_DEVICE_PRESETS[5]).id,
      name: customName.trim().slice(0, 60),
      type: 'plug',
      ipHint: customIp.trim().slice(0, 32) || '192.168.1.42',
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: false,
      firmwareUpToDate: false,
      upnpDisabled: false,
      wpsDisabled: true,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    };
    setDevices((prev) => [item, ...prev].slice(0, 40));
    setExpandedId(item.id);
    setCustomName('');
    setCustomIp('');
  };

  const toggleField = (
    id: string,
    field: keyof Pick<
      WifiDeviceEntry,
      | 'defaultPasswordChanged'
      | 'firmwareUpToDate'
      | 'upnpDisabled'
      | 'wpsDisabled'
      | 'isolatedGuestVlan'
      | 'remoteWanDisabled'
    >
  ) => {
    setDevices((prev) => prev.map((d) => (d.id === id ? { ...d, [field]: !d[field] } : d)));
  };

  const setProtocol = (id: string, wifiProtocol: WifiSecurityMode) => {
    setDevices((prev) => prev.map((d) => (d.id === id ? { ...d, wifiProtocol } : d)));
  };

  const handleHardenDevice = (id: string) => {
    setDevices((prev) => prev.map((d) => (d.id === id ? hardenWifiDevice(d) : d)));
    pushToast({ title: 'Appareil durci · 0 faille IoT', severity: 'success' });
  };

  const handleHardenAll = () => {
    setDevices((prev) => prev.map(hardenWifiDevice));
    pushToast({ title: 'Tous vos appareils Wi-Fi durcis', severity: 'success' });
  };

  const removeDevice = (id: string) => {
    setDevices((prev) => prev.filter((d) => d.id !== id));
  };

  return (
    <div className="space-y-8">
      {/* 0. Local Wi-Fi Resistance Test + Automatic DHCP Leases & Router Banner Diagnostics */}
      <WifiResistanceLab
        devices={devices}
        onSyncGatewayIp={(gwIp) => setPortTargetIp(gwIp)}
      />

      {/* 1. Hero Wi-Fi & IoT Diagnostic Card (Pure Obsidian Dark Theme) */}
      <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 sm:p-8 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-6">
          <div className="flex items-center gap-5">
            <VisualRing
              value={posture.score}
              size={84}
              strokeWidth={6}
              sublabel={
                posture.deviceCount > 0
                  ? `${posture.deviceCount} app.`
                  : probe
                    ? 'Réseau'
                    : '0 app.'
              }
            />
            <div className="space-y-1">
              <h2 className="font-display text-xl sm:text-2xl font-medium text-[#F2EFE9]">
                Audit <span className="whitespace-nowrap">Wi-Fi</span>, Ports &amp; IoT local
              </h2>
              <p className="text-xs text-[#9B9488] max-w-md">
                {posture.totalFlaws > 0
                  ? `${posture.totalFlaws} faille${posture.totalFlaws > 1 ? 's' : ''} détectée${posture.totalFlaws > 1 ? 's' : ''} (${posture.criticalCount} critique${posture.criticalCount > 1 ? 's' : ''})`
                  : 'Scanner de ports domestiques RFC 1918, sonde WebRTC/DoH et audit de vulnérabilités IoT.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleRunProbe()}
              disabled={probing}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              <Radar className={`w-3.5 h-3.5 ${probing ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{probing ? 'Analyse...' : 'Sonder le Wi-Fi'}</span>
            </button>
            {posture.totalFlaws > 0 && (
              <button
                type="button"
                onClick={handleHardenAll}
                className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Tout durcir</span>
              </button>
            )}
          </div>
        </div>

        {/* Live Browser Local Network Probe Results */}
        {probe && (
          <div className="pt-4 border-t border-[#26231F] grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">Transport</p>
              <p
                className={`text-xs font-semibold mt-1 ${
                  probe.isHttps ? 'text-[#38C693]' : 'text-[#E05A47]'
                }`}
              >
                {probe.isHttps ? 'HTTPS / TLS actif' : 'Local HTTP'}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">Fuite IP WebRTC</p>
              <p
                className={`text-xs font-semibold mt-1 font-mono ${
                  probe.webrtcLeakedLocalIps.length === 0 ? 'text-[#38C693]' : 'text-[#E05A47]'
                }`}
              >
                {probe.webrtcLeakedLocalIps.length === 0
                  ? 'Masquée (mDNS)'
                  : probe.webrtcLeakedLocalIps.join(', ')}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">DNS chiffré (DoH)</p>
              <p
                className={`text-xs font-semibold mt-1 ${
                  probe.dohEncryptedDnsOk ? 'text-[#38C693]' : 'text-[#E8A849]'
                }`}
              >
                {probe.dohEncryptedDnsOk ? 'Joignable' : 'Bloqué / Filtré'}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">Lien local</p>
              <p className="text-xs font-semibold font-mono text-[#F2EFE9] mt-1">
                {probe.effectiveType}
                {probe.rttMs !== null ? ` · ${probe.rttMs}ms` : ''}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* 2. Defensive Local LAN Port & Vulnerability Scanner */}
      <section
        aria-label="Scanner de ports et vulnérabilités locales Wi-Fi"
        data-testid="local-port-scanner"
        className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <p className="text-[10px] font-mono uppercase text-[#38C693]">
              Audit défensif LAN · Strictement limité aux IP privées RFC 1918
            </p>
            <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
              Scanner de ports &amp; services exposés sur votre Wi-Fi
            </h3>
            <p className="text-xs text-[#9B9488]">
              Teste depuis votre navigateur les interfaces d’administration HTTP/HTTPS, NAS, caméras
              IP et hubs domotiques de votre réseau local, et signale les ports critiques à fermer
              sur votre box (Telnet 23, SMB 445, UPnP 1900, RDP 3389).
            </p>
          </div>
          {portReport && (
            <VisualRing
              value={portReport.score}
              size={64}
              strokeWidth={5}
              sublabel={portReport.riskLevel}
            />
          )}
        </div>

        {/* Gateway Presets + Target LAN IP Input */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {[
              { label: 'Livebox / Box (192.168.1.1)', ip: '192.168.1.1' },
              { label: 'Freebox (192.168.1.254)', ip: '192.168.1.254' },
              { label: 'Routeur (192.168.0.1)', ip: '192.168.0.1' },
              { label: 'NAS / LAN (10.0.0.1)', ip: '10.0.0.1' },
            ].map((p) => (
              <button
                key={p.ip}
                type="button"
                onClick={() => setPortTargetIp(p.ip)}
                className={`px-3 py-1 rounded-full text-[11px] font-mono cursor-pointer transition-colors ${
                  portTargetIp === p.ip
                    ? 'bg-[#38C693]/15 text-[#38C693] border border-[#38C693]/35'
                    : 'bg-[#12110F] border border-[#26231F] text-[#9B9488] hover:text-[#F2EFE9]'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleRunPortScan();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <input
              type="text"
              value={portTargetIp}
              onChange={(e) => setPortTargetIp(e.target.value)}
              placeholder="IP locale RFC 1918 (ex: 192.168.1.1)"
              aria-label="Adresse IP locale à scanner"
              className="flex-1 px-4 py-2.5 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
            <button
              type="submit"
              disabled={portScanning}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] cursor-pointer disabled:opacity-50 shrink-0"
            >
              {portScanning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Radar className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{portScanning ? 'Scan des ports...' : 'Lancer le scan de ports'}</span>
            </button>
          </form>
        </div>

        {/* Live Scan Progress Bar */}
        {portScanning && portProgress && (
          <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
            <div className="flex items-center justify-between text-[11px] font-mono text-[#CFC8BC]">
              <span>
                Sonde active sur {portTargetIp} · Port {portProgress.port}
              </span>
              <span className="text-[#38C693]">
                {portProgress.done}/{portProgress.total}
              </span>
            </div>
            <div className="h-1.5 rounded-full bg-[#0E0D0C] overflow-hidden">
              <div
                className="h-full rounded-full bg-[#38C693] transition-all duration-200"
                style={{ width: `${Math.round((portProgress.done / portProgress.total) * 100)}%` }}
              />
            </div>
          </div>
        )}

        {portError && (
          <div className="p-3.5 rounded-2xl bg-[#221614] border border-[#E05A47]/40 flex items-center gap-2 text-xs text-[#E8B4AC]">
            <ShieldAlert className="w-4 h-4 text-[#E05A47] shrink-0" aria-hidden="true" />
            <span>{portError}</span>
          </div>
        )}

        {/* Port Audit Results Grid */}
        {portReport && (
          <div className="space-y-4">
            <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs">
              <div className="space-y-0.5 min-w-0">
                <p className="text-[#CFC8BC]">
                  Vérification complète sans limite navigateur (Mac / Linux) : cliquez sur un port
                  détecté ouvert ci-dessous pour recalculer le risque en direct.
                </p>
                <code className="block text-[11px] font-mono text-[#8E877C] truncate">
                  {buildLocalPortVerifyCommand(portReport.targetIp)}
                </code>
              </div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(
                      buildLocalPortVerifyCommand(portReport.targetIp)
                    );
                    pushToast({ title: 'Commande de vérification LAN copiée', severity: 'info' });
                  } catch {
                    // ignore
                  }
                }}
                className="px-3 py-1.5 rounded-full text-[11px] font-mono border border-[#3A352E] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer shrink-0"
              >
                Copier commande
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {portReport.entries.map((entry) => (
                <div
                  key={entry.port}
                  className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-semibold text-[#F2EFE9]">
                      :{entry.port} · {entry.protocol}
                    </span>
                    <button
                      type="button"
                      title="Cliquer pour basculer Ouvert / Fermé après vérification"
                      onClick={() => {
                        const nextEntries = portReport.entries.map((item) =>
                          item.port === entry.port
                            ? {
                                ...item,
                                state:
                                  item.state === 'reachable'
                                    ? ('closed' as const)
                                    : ('reachable' as const),
                              }
                            : item
                        );
                        setPortReport(evaluateLocalPortAudit(portReport.targetIp, nextEntries));
                      }}
                      className={`text-[10px] font-mono px-2 py-0.5 rounded-full cursor-pointer transition-colors ${
                        entry.state === 'reachable'
                          ? entry.risk === 'low'
                            ? 'bg-[#38C693]/15 text-[#38C693]'
                            : 'bg-[#E05A47]/15 text-[#E05A47]'
                          : entry.state === 'browser_blocked'
                            ? 'bg-[#E8A849]/15 text-[#E8A849]'
                            : 'bg-[#1F1D1A] text-[#8E877C]'
                      }`}
                    >
                      {entry.state === 'reachable'
                        ? `Ouvert${entry.latencyMs ? ` (${entry.latencyMs}ms)` : ''}`
                        : entry.state === 'browser_blocked'
                          ? 'À vérifier'
                          : 'Fermé / Filtré'}
                    </button>
                  </div>
                  <p className="text-xs font-medium text-[#CFC8BC]">{entry.service}</p>
                  <p className="text-[11px] text-[#8E877C] leading-snug">{entry.remediation}</p>
                </div>
              ))}
            </div>

            <div className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2">
              <p className="text-[10px] font-mono uppercase text-[#38C693]">
                Actions de durcissement routeur / box recommandées
              </p>
              <ul className="space-y-1.5 text-xs text-[#CFC8BC]">
                {portReport.routerHardeningSteps.map((step) => (
                  <li key={step} className="flex items-start gap-2">
                    <ShieldCheck className="w-3.5 h-3.5 text-[#38C693] shrink-0 mt-0.5" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </section>

      {/* 3. Home Wi-Fi & IoT Device Inventory */}
      <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
            Appareils Wi-Fi &amp; IoT ({devices.length})
          </h3>
        </div>

        <div className="flex flex-wrap gap-2">
          {WIFI_DEVICE_PRESETS.map((preset, idx) => {
            const Icon = DEVICE_ICONS[preset.type] || Wifi;
            return (
              <button
                key={preset.label}
                type="button"
                onClick={() => addPreset(idx)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium bg-[#12110F] border border-[#26231F] text-[#F2EFE9] hover:border-[#3A352E] transition-colors cursor-pointer"
              >
                <Icon className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                <span>{preset.label}</span>
                <Plus className="w-3 h-3 text-[#8E877C]" aria-hidden="true" />
              </button>
            );
          })}
        </div>

        <form onSubmit={handleAddCustom} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            placeholder="Nom de l’appareil (ex: Thermostat salon)"
            aria-label="Nom de l'appareil Wi-Fi"
            className="flex-1 min-w-[180px] px-3.5 py-2 text-xs rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
          />
          <input
            type="text"
            value={customIp}
            onChange={(e) => setCustomIp(e.target.value)}
            placeholder="IP locale (ex: 192.168.1.42)"
            aria-label="Adresse IP locale"
            className="w-44 px-3.5 py-2 text-xs font-mono rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Ajouter</span>
          </button>
        </form>

        {devices.length === 0 ? (
          <div className="py-10 flex flex-col items-center gap-2 text-[#8E877C]">
            <Wifi className="w-6 h-6" aria-hidden="true" />
            <span className="text-xs">
              Sélectionnez un appareil ci-dessus pour auditer ses failles IoT et scanner ses ports
            </span>
          </div>
        ) : (
          <div className="space-y-3">
            {devices.map((dev) => {
              const Icon = DEVICE_ICONS[dev.type] || Wifi;
              const audit = posture.deviceAudits[dev.id];
              const isOpen = expandedId === dev.id;
              return (
                <div
                  key={dev.id}
                  className="rounded-2xl bg-[#12110F] border border-[#26231F]"
                >
                  <div className="p-4 flex items-center justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => setExpandedId(isOpen ? null : dev.id)}
                      aria-expanded={isOpen}
                      className="flex items-center gap-3 min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <span
                        className={`w-9 h-9 rounded-full flex items-center justify-center shrink-0 ${
                          audit.riskLevel === 'Sain'
                            ? 'bg-[#38C693]/12 text-[#38C693]'
                            : audit.riskLevel === 'Critique'
                              ? 'bg-[#E05A47]/12 text-[#E05A47]'
                              : 'bg-[#E8A849]/12 text-[#E8A849]'
                        }`}
                      >
                        <Icon className="w-4 h-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-semibold text-[#F2EFE9] truncate">
                          {dev.name}{' '}
                          <span className="font-mono font-normal text-[11px] text-[#8E877C]">
                            · {dev.ipHint}
                          </span>
                        </p>
                        <p className="text-[11px] font-mono text-[#9B9488]">
                          {audit.score}/100 · {audit.riskLevel} · {dev.wifiProtocol}
                          {audit.vulnerabilities.length > 0
                            ? ` · ${audit.vulnerabilities.length} faille${audit.vulnerabilities.length > 1 ? 's' : ''}`
                            : ''}
                        </p>
                      </div>
                      <span className="text-[#8E877C] shrink-0">
                        {isOpen ? (
                          <ChevronUp className="w-4 h-4" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="w-4 h-4" aria-hidden="true" />
                        )}
                      </span>
                    </button>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {isStrictRfc1918Ipv4(dev.ipHint) && (
                        <button
                          type="button"
                          onClick={() => void handleRunPortScan(dev.ipHint)}
                          className="px-2.5 py-1 rounded-full text-[11px] font-mono border border-[#3A352E] text-[#CFC8BC] hover:border-[#38C693] hover:text-[#38C693] cursor-pointer"
                        >
                          Ports
                        </button>
                      )}
                      {audit.vulnerabilities.length > 0 && (
                        <button
                          type="button"
                          onClick={() => handleHardenDevice(dev.id)}
                          aria-label={`Durcir ${dev.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                        >
                          <Check className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => removeDevice(dev.id)}
                        aria-label={`Supprimer ${dev.name}`}
                        className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#E05A47] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="px-4 pb-4 pt-3 border-t border-[#26231F] space-y-4">
                      {/* Protocol selector */}
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[10px] font-mono uppercase text-[#8E877C]">
                          Chiffrement Wi-Fi
                        </span>
                        <div className="inline-flex items-center p-0.5 rounded-full bg-[#161513] border border-[#2E2A25]">
                          {(['WPA3', 'WPA2', 'WPA', 'WEP', 'OPEN'] as WifiSecurityMode[]).map(
                            (m) => (
                              <button
                                key={m}
                                type="button"
                                onClick={() => setProtocol(dev.id, m)}
                                className={`px-2.5 py-1 rounded-full text-[11px] font-mono cursor-pointer ${
                                  dev.wifiProtocol === m
                                    ? 'bg-[#F2EFE9] text-[#0E0D0C] font-semibold'
                                    : 'text-[#8E877C]'
                                }`}
                              >
                                {m}
                              </button>
                            )
                          )}
                        </div>
                      </div>

                      {/* Tactile IoT Security Check Switches */}
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                        {[
                          { key: 'defaultPasswordChanged' as const, label: 'Mdp usine changé' },
                          { key: 'firmwareUpToDate' as const, label: 'Firmware à jour' },
                          { key: 'upnpDisabled' as const, label: 'UPnP désactivé' },
                          { key: 'wpsDisabled' as const, label: 'WPS désactivé' },
                          { key: 'isolatedGuestVlan' as const, label: 'VLAN / Invité isolé' },
                          { key: 'remoteWanDisabled' as const, label: 'Accès WAN coupé' },
                        ].map((chk) => {
                          const ok = dev[chk.key];
                          return (
                            <button
                              key={chk.key}
                              type="button"
                              onClick={() => toggleField(dev.id, chk.key)}
                              aria-pressed={ok}
                              className={`px-3 py-2 rounded-xl border text-xs flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                                ok
                                  ? 'bg-[#38C693]/12 border-[#38C693]/35 text-[#38C693]'
                                  : 'bg-[#161513] border-[#2E2A25] text-[#9B9488]'
                              }`}
                            >
                              <span className="truncate">{chk.label}</span>
                              {ok ? (
                                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              ) : (
                                <ShieldAlert
                                  className="w-3.5 h-3.5 shrink-0 text-[#E05A47]"
                                  aria-hidden="true"
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>

                      {/* Detected IoT Vulnerabilities & Fixes */}
                      {audit.vulnerabilities.length > 0 && (
                        <div className="space-y-2">
                          <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                            Failles détectées &amp; correctifs
                          </p>
                          {audit.vulnerabilities.map((v) => (
                            <div
                              key={v.code}
                              className="p-3 rounded-xl bg-[#161513] border border-[#26231F] space-y-0.5"
                            >
                              <p
                                className={`text-xs font-semibold ${
                                  v.severity === 'critical'
                                    ? 'text-[#E05A47]'
                                    : v.severity === 'high'
                                      ? 'text-[#E8A849]'
                                      : 'text-[#CFC8BC]'
                                }`}
                              >
                                {v.title}
                              </p>
                              <p className="text-[11px] text-[#9B9488]">{v.fix}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
