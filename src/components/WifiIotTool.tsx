import React, { useEffect, useMemo, useState } from 'react';
import {
  Camera,
  Check,
  CheckCheck,
  ChevronDown,
  ChevronUp,
  Copy,
  FileSearch,
  HardDrive,
  Laptop,
  Plug,
  Plus,
  Printer,
  Radar,
  Router,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Speaker,
  Terminal,
  Trash2,
  Tv,
  Wifi,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { db } from '../firebase';
import {
  deleteWifiDeviceFromCloud,
  loadWifiDevicesFromCloud,
  syncWifiDeviceToCloud,
} from '../utils/cloudRegistriesSync';
import {
  buildLocalPortChecklist,
  buildLocalPortCliCommands,
  evaluateLocalPortAudit,
  isStrictRfc1918Ipv4,
  type LocalPortAuditReport,
  type LocalPortCliCommands,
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
import {
  parseDhcpLeaseText,
  parseRawBannerText,
  type DhcpDiagnosticSummary,
  type RouterBannerDiagnostic,
} from '../utils/wifiResistance';
import { VisualRing } from './VisualRing';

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
  const { pushToast, isCloudConnected, user } = useSecurity();
  const [devices, setDevices] = useState<WifiDeviceEntry[]>(() => loadSavedDevices());
  const wifiCloudHydratedRef = React.useRef<string | null>(null);
  const [probe, setProbe] = useState<LocalNetworkProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [customName, setCustomName] = useState('');
  const [customIp, setCustomIp] = useState('');

  // Honest Local LAN Port Verification (CLI Commands + Manual Verified Checklist, RFC 1918 only)
  const [portTargetIp, setPortTargetIp] = useState('192.168.1.1');
  const [portError, setPortError] = useState<string | null>(null);
  const [portCommands, setPortCommands] = useState<LocalPortCliCommands | null>(() =>
    buildLocalPortCliCommands('192.168.1.1')
  );
  const [portReport, setPortReport] = useState<LocalPortAuditReport | null>(() =>
    buildLocalPortChecklist('192.168.1.1')
  );
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  // Manual Paste Analyzer (DHCP Leases & Router Banners)
  const [dhcpPaste, setDhcpPaste] = useState('');
  const [dhcpResult, setDhcpResult] = useState<DhcpDiagnosticSummary | null>(null);
  const [bannerPaste, setBannerPaste] = useState('');
  const [bannerResult, setBannerResult] = useState<RouterBannerDiagnostic | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(WIFI_STORAGE_KEY, JSON.stringify(devices));
    } catch {
      // ignore
    }
    if (isCloudConnected && user && db && wifiCloudHydratedRef.current === user.uid) {
      for (const dev of devices.slice(0, 40)) {
        void syncWifiDeviceToCloud(db, user.uid, dev).catch(() => {});
      }
    }
  }, [devices, isCloudConnected, user]);

  useEffect(() => {
    if (!isCloudConnected || !user || !db) {
      wifiCloudHydratedRef.current = null;
      return;
    }
    if (wifiCloudHydratedRef.current === user.uid) return;
    const uid = user.uid;
    const firestore = db;
    wifiCloudHydratedRef.current = uid;
    void loadWifiDevicesFromCloud(firestore, uid)
      .then((cloudDevices) => {
        setDevices((prev) => {
          const byId = new Map<string, WifiDeviceEntry>();
          for (const d of cloudDevices) byId.set(d.id, d);
          for (const d of prev) {
            if (!byId.has(d.id)) {
              byId.set(d.id, d);
              void syncWifiDeviceToCloud(firestore, uid, d).catch(() => {});
            }
          }
          return Array.from(byId.values()).slice(0, 40);
        });
      })
      .catch(() => {});
  }, [isCloudConnected, user]);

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
            : 'Diagnostic réseau navigateur terminé',
        severity: res.webrtcLeakedLocalIps.length > 0 ? 'warning' : 'success',
      });
    } finally {
      setProbing(false);
    }
  };

  const handlePrepareCliChecklist = (overrideIp?: string) => {
    const target = (overrideIp ?? portTargetIp).trim();
    if (overrideIp) setPortTargetIp(target);
    setPortError(null);
    if (!isStrictRfc1918Ipv4(target)) {
      setPortError(
        'Adresse refusée : seules les IP privées de votre réseau domestique (192.168.x.x, 10.x.x.x, 172.16-31.x.x) sont autorisées.'
      );
      return;
    }
    setPortCommands(buildLocalPortCliCommands(target));
    setPortReport(buildLocalPortChecklist(target));
  };

  const copyCommand = async (id: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(id);
      pushToast({ title: 'Commande copiée dans le presse-papiers', severity: 'info' });
      window.setTimeout(() => setCopiedCmd((curr) => (curr === id ? null : curr)), 1800);
    } catch {
      pushToast({ title: 'Impossible de copier automatiquement', severity: 'warning' });
    }
  };

  const handleAnalyzeDhcp = (e: React.FormEvent) => {
    e.preventDefault();
    if (!dhcpPaste.trim()) return;
    const gw = isStrictRfc1918Ipv4(portTargetIp) ? portTargetIp.trim() : '192.168.1.1';
    setDhcpResult(parseDhcpLeaseText(dhcpPaste, gw));
  };

  const handleAnalyzeBanners = (e: React.FormEvent) => {
    e.preventDefault();
    if (!bannerPaste.trim()) return;
    const gw = isStrictRfc1918Ipv4(portTargetIp) ? portTargetIp.trim() : '192.168.1.1';
    setBannerResult(parseRawBannerText(bannerPaste, gw));
  };

  const addPreset = (presetIndex: number) => {
    const preset = WIFI_DEVICE_PRESETS[presetIndex];
    if (!preset) return;
    const item = createWifiDeviceFromPreset(preset);
    setDevices((prev) => [item, ...prev].slice(0, 40));
    setExpandedId(item.id);
    pushToast({ title: `${item.name} ajouté à la liste de contrôle`, severity: 'info' });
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

  const handleMarkDeviceVerified = (id: string) => {
    setDevices((prev) => prev.map((d) => (d.id === id ? hardenWifiDevice(d) : d)));
    pushToast({ title: 'Appareil marqué comme vérifié (suivi manuel)', severity: 'success' });
  };

  const handleMarkAllVerified = () => {
    setDevices((prev) => prev.map(hardenWifiDevice));
    pushToast({ title: 'Liste de contrôle marquée comme vérifiée', severity: 'success' });
  };

  const removeDevice = (id: string) => {
    setDevices((prev) => prev.filter((d) => d.id !== id));
    if (isCloudConnected && user && db) {
      void deleteWifiDeviceFromCloud(db, user.uid, id).catch(() => {});
    }
  };

  return (
    <div className="space-y-8">
      {/* 1. Hero Wi-Fi & IoT Hygiene Summary */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 sm:p-8 space-y-6">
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
              <h2 className="font-display text-xl sm:text-2xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Hygiène <span className="whitespace-nowrap">Wi-Fi</span>, Ports &amp; IoT local
              </h2>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] max-w-md">
                {posture.totalFlaws > 0
                  ? `${posture.totalFlaws} point${posture.totalFlaws > 1 ? 's' : ''} à vérifier (${posture.criticalCount} critique${posture.criticalCount > 1 ? 's' : ''})`
                  : 'Commandes de vérification locale (nmap / PowerShell), analyseur DHCP/bannières et liste de contrôle IoT.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleRunProbe()}
              disabled={probing}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              <Radar className={`w-3.5 h-3.5 ${probing ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{probing ? 'Analyse...' : 'Tester WebRTC & DoH'}</span>
            </button>
            {posture.totalFlaws > 0 && (
              <button
                type="button"
                onClick={handleMarkAllVerified}
                className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer"
              >
                <CheckCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Tout marquer comme vérifié</span>
              </button>
            )}
          </div>
        </div>

        {/* Live Browser Local Network Probe Results */}
        {probe && (
          <div className="pt-4 border-t border-[#E7E1D6] dark:border-[#26231F] grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                Transport
              </p>
              <p
                className={`text-xs font-semibold mt-1 ${
                  probe.isHttps
                    ? 'text-[#1F5E43] dark:text-[#38C693]'
                    : 'text-[#B83824] dark:text-[#E57A61]'
                }`}
              >
                {probe.isHttps ? 'HTTPS / TLS actif' : 'Local HTTP'}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                Fuite IP WebRTC
              </p>
              <p
                className={`text-xs font-semibold mt-1 font-mono ${
                  probe.webrtcLeakedLocalIps.length === 0
                    ? 'text-[#1F5E43] dark:text-[#38C693]'
                    : 'text-[#B83824] dark:text-[#E57A61]'
                }`}
              >
                {probe.webrtcLeakedLocalIps.length === 0
                  ? 'Masquée (mDNS)'
                  : probe.webrtcLeakedLocalIps.join(', ')}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                Joignabilité DoH
              </p>
              <p
                className={`text-xs font-semibold mt-1 ${
                  probe.dohEncryptedDnsOk
                    ? 'text-[#1F5E43] dark:text-[#38C693]'
                    : 'text-[#8F5A0C] dark:text-[#E8A849]'
                }`}
              >
                {probe.dohEncryptedDnsOk ? 'Joignable' : 'Bloqué / Filtré'}
              </p>
            </div>
            <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                Lien local
              </p>
              <p className="text-xs font-semibold font-mono text-[#1F1D1A] dark:text-[#F2EFE9] mt-1">
                {probe.effectiveType}
                {probe.rttMs !== null ? ` · ${probe.rttMs}ms` : ''}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* 2. Honest CLI Port Verification Commands + Manual Port Checklist */}
      <section
        aria-label="Vérification locale des ports via terminal"
        data-testid="local-port-scanner"
        className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <p className="text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
              Vérification locale RFC 1918 · Commandes terminal en lecture seule
            </p>
            <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Audit des ports exposés sur votre réseau local
            </h3>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Un navigateur ne peut pas scanner les ports TCP/UDP arbitraires de votre box. Exécutez
              l’une des commandes ci-dessous dans votre terminal local puis cochez les ports ouverts
              ou fermés pour calculer le risque réel.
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
                onClick={() => handlePrepareCliChecklist(p.ip)}
                className={`px-3 py-1 rounded-full text-[11px] font-mono cursor-pointer transition-colors ${
                  portTargetIp === p.ip
                    ? 'bg-[#1F5E43]/15 text-[#1F5E43] border border-[#1F5E43]/35 dark:bg-[#38C693]/15 dark:text-[#38C693] dark:border-[#38C693]/35'
                    : 'bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9]'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handlePrepareCliChecklist();
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <input
              type="text"
              value={portTargetIp}
              onChange={(e) => setPortTargetIp(e.target.value)}
              placeholder="IP locale RFC 1918 (ex: 192.168.1.1)"
              aria-label="Adresse IP locale à vérifier"
              className="flex-1 px-4 py-2.5 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] cursor-pointer shrink-0"
            >
              <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Générer commandes &amp; grille</span>
            </button>
          </form>
        </div>

        {portError && (
          <div
            role="alert"
            className="p-3.5 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 flex items-center gap-2 text-xs text-[#B83824] dark:text-[#E8B4AC]"
          >
            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{portError}</span>
          </div>
        )}

        {/* Copyable CLI Commands (nmap & PowerShell Test-NetConnection) */}
        {portCommands && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {[
              { id: 'nmap', label: 'Linux / macOS (nmap)', cmd: portCommands.nmap },
              {
                id: 'ps',
                label: 'Windows (PowerShell Test-NetConnection)',
                cmd: portCommands.powershell,
              },
            ].map((item) => (
              <div
                key={item.id}
                className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
                    {item.label}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyCommand(item.id, item.cmd)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-mono border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#38C693] cursor-pointer"
                  >
                    {copiedCmd === item.id ? (
                      <Check className="w-3 h-3 text-[#1F5E43] dark:text-[#38C693]" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedCmd === item.id ? 'Copié' : 'Copier'}</span>
                  </button>
                </div>
                <code className="block text-[11px] font-mono text-[#1F1D1A] dark:text-[#CFC8BC] break-all">
                  {item.cmd}
                </code>
              </div>
            ))}
          </div>
        )}

        {/* Honest Manual Port State Toggles */}
        {portReport && (
          <div className="space-y-4">
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Cliquez sur le statut d’un port après exécution de la commande pour enregistrer s’il
              est <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">Ouvert</strong> ou{' '}
              <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">Fermé</strong> ({portReport.testedCount}/
              {portReport.entries.length} vérifiés) :
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {portReport.entries.map((entry) => {
                const nextState =
                  entry.state === 'untested'
                    ? ('closed' as const)
                    : entry.state === 'closed'
                      ? ('reachable' as const)
                      : ('untested' as const);
                return (
                  <div
                    key={entry.port}
                    className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                        :{entry.port} · {entry.protocol}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          const nextEntries = portReport.entries.map((item) =>
                            item.port === entry.port ? { ...item, state: nextState } : item
                          );
                          setPortReport(evaluateLocalPortAudit(portReport.targetIp, nextEntries));
                        }}
                        className={`text-[10px] font-mono px-2.5 py-0.5 rounded-full cursor-pointer transition-colors ${
                          entry.state === 'reachable'
                            ? entry.risk === 'low'
                              ? 'bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693]'
                              : 'bg-[#B83824]/15 text-[#B83824] dark:bg-[#E05A47]/15 dark:text-[#E57A61]'
                            : entry.state === 'closed'
                              ? 'bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693]'
                              : 'bg-[#EDE7DC] text-[#5C554D] dark:bg-[#1F1D1A] dark:text-[#A39B8F]'
                        }`}
                      >
                        {entry.state === 'reachable'
                          ? 'Ouvert'
                          : entry.state === 'closed'
                            ? 'Fermé'
                            : 'Non testé'}
                      </button>
                    </div>
                    <p className="text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]">
                      {entry.service}
                    </p>
                    <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F] leading-snug">
                      {entry.remediation}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>

      {/* 3. Manual Paste Analyzer for DHCP Leases & Router Banners */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="space-y-1">
          <p className="text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
            Analyse locale hors-ligne · Aucun envoi serveur
          </p>
          <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
            Analyseur manuel de baux DHCP &amp; bannières routeur
          </h3>
          <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
            Collez ici la table DHCP de votre box (format <code className="font-mono">IP MAC nom</code>)
            ou les bannières renvoyées par <code className="font-mono">nmap -sV</code> /{' '}
            <code className="font-mono">curl -I</code>.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* DHCP Lease Paste Analyzer */}
          <form onSubmit={handleAnalyzeDhcp} className="space-y-3">
            <label htmlFor="dhcp-paste-input" className="block text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Baux DHCP (dnsmasq / OpenWrt / box opérateur)
            </label>
            <textarea
              id="dhcp-paste-input"
              rows={4}
              value={dhcpPaste}
              onChange={(e) => setDhcpPaste(e.target.value)}
              placeholder={'192.168.1.24  B8:27:EB:11:22:33  raspberrypi\n192.168.1.51  AC:84:C6:44:55:66  camera-entree guest'}
              className="w-full p-3 text-xs font-mono rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
            <button
              type="submit"
              disabled={!dhcpPaste.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-45"
            >
              <FileSearch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Analyser les baux DHCP</span>
            </button>

            {dhcpResult && (
              <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2 text-xs">
                <p className="font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {dhcpResult.activeCount} appareil(s) détecté(s) · Score {dhcpResult.score}/100 ·{' '}
                  {dhcpResult.criticalCount} critique(s)
                </p>
                {dhcpResult.leases.map((lease) => (
                  <div
                    key={lease.id}
                    className="pt-2 border-t border-[#E7E1D6] dark:border-[#221F1B] flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                        {lease.hostname} ({lease.ip}) · {lease.vendor}
                      </p>
                      <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                        {lease.finding} — {lease.fix}
                      </p>
                    </div>
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded-full shrink-0 ${
                        lease.risk === 'safe'
                          ? 'bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693]'
                          : lease.risk === 'critical'
                            ? 'bg-[#B83824]/15 text-[#B83824] dark:bg-[#E05A47]/15 dark:text-[#E57A61]'
                            : 'bg-[#8F5A0C]/15 text-[#8F5A0C] dark:bg-[#E8A849]/15 dark:text-[#E8A849]'
                      }`}
                    >
                      {lease.risk === 'safe'
                        ? 'Sain'
                        : lease.risk === 'critical'
                          ? 'Critique'
                          : 'Vigilance'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </form>

          {/* Router Banner Paste Analyzer */}
          <form onSubmit={handleAnalyzeBanners} className="space-y-3">
            <label htmlFor="banner-paste-input" className="block text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Bannières services / routeur (HTTP, SSH, UPnP, TR-069)
            </label>
            <textarea
              id="banner-paste-input"
              rows={4}
              value={bannerPaste}
              onChange={(e) => setBannerPaste(e.target.value)}
              placeholder={'Server: mini_httpd/1.19\nSSH-2.0-dropbear_2019.78\nSERVER: Linux/4.9 UPnP/1.1 MiniUPnPd/2.1'}
              className="w-full p-3 text-xs font-mono rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
            <button
              type="submit"
              disabled={!bannerPaste.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-45"
            >
              <FileSearch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Analyser les bannières</span>
            </button>

            {bannerResult && (
              <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2 text-xs">
                <p className="font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {bannerResult.banners.length} bannière(s) · Score {bannerResult.score}/100 ·{' '}
                  {bannerResult.criticalCount} critique(s)
                </p>
                {bannerResult.banners.map((b) => (
                  <div
                    key={b.id}
                    className="pt-2 border-t border-[#E7E1D6] dark:border-[#221F1B] space-y-0.5"
                  >
                    <p className="font-mono text-[#1F1D1A] dark:text-[#F2EFE9]">
                      :{b.port} {b.service} — {b.issue}
                    </p>
                    <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                      {b.fix}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </form>
        </div>
      </section>

      {/* 4. Honest Manual IoT Device Checklist */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Liste de contrôle Wi-Fi &amp; IoT ({devices.length})
            </h3>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Suivi manuel des bonnes pratiques effectuées dans l’interface de votre box ou appareil.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {WIFI_DEVICE_PRESETS.map((preset, idx) => {
            const Icon = DEVICE_ICONS[preset.type] || Wifi;
            return (
              <button
                key={preset.label}
                type="button"
                onClick={() => addPreset(idx)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#3A352E] transition-colors cursor-pointer"
              >
                <Icon className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                <span>{preset.label}</span>
                <Plus className="w-3 h-3 text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true" />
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
            className="flex-1 min-w-[180px] px-3.5 py-2 text-xs rounded-full border border-[#DDD6C9] dark:border-[#2E2A25] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9]"
          />
          <input
            type="text"
            value={customIp}
            onChange={(e) => setCustomIp(e.target.value)}
            placeholder="IP locale (ex: 192.168.1.42)"
            aria-label="Adresse IP locale"
            className="w-44 px-3.5 py-2 text-xs font-mono rounded-full border border-[#DDD6C9] dark:border-[#2E2A25] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9]"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Ajouter</span>
          </button>
        </form>

        {devices.length === 0 ? (
          <div className="py-10 flex flex-col items-center gap-2 text-[#5C554D] dark:text-[#A39B8F]">
            <Wifi className="w-6 h-6" aria-hidden="true" />
            <span className="text-xs">
              Ajoutez un appareil ci-dessus pour suivre manuellement sa configuration Wi-Fi et IoT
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
                  className="rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]"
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
                            ? 'bg-[#1F5E43]/12 text-[#1F5E43] dark:bg-[#38C693]/12 dark:text-[#38C693]'
                            : audit.riskLevel === 'Critique'
                              ? 'bg-[#B83824]/12 text-[#B83824] dark:bg-[#E05A47]/12 dark:text-[#E57A61]'
                              : 'bg-[#8F5A0C]/12 text-[#8F5A0C] dark:bg-[#E8A849]/12 dark:text-[#E8A849]'
                        }`}
                      >
                        <Icon className="w-4 h-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                          {dev.name}{' '}
                          <span className="font-mono font-normal text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                            · {dev.ipHint}
                          </span>
                        </p>
                        <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                          {audit.score}/100 · {audit.riskLevel} · {dev.wifiProtocol}
                          {audit.vulnerabilities.length > 0
                            ? ` · ${audit.vulnerabilities.length} point${audit.vulnerabilities.length > 1 ? 's' : ''} restant${audit.vulnerabilities.length > 1 ? 's' : ''}`
                            : ''}
                        </p>
                      </div>
                      <span className="text-[#5C554D] dark:text-[#A39B8F] shrink-0">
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
                          onClick={() => handlePrepareCliChecklist(dev.ipHint)}
                          className="px-2.5 py-1 rounded-full text-[11px] font-mono border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:border-[#1F5E43] dark:hover:border-[#38C693] cursor-pointer"
                        >
                          Ports CLI
                        </button>
                      )}
                      {audit.vulnerabilities.length > 0 && (
                        <button
                          type="button"
                          onClick={() => handleMarkDeviceVerified(dev.id)}
                          aria-label={`Marquer ${dev.name} comme vérifié`}
                          title="Marquer comme vérifié"
                          className="px-2.5 py-1 rounded-full inline-flex items-center gap-1 text-[11px] font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer"
                        >
                          <Check className="w-3 h-3" aria-hidden="true" />
                          <span className="hidden sm:inline">Vérifié</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => removeDevice(dev.id)}
                        aria-label={`Supprimer ${dev.name}`}
                        className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] dark:text-[#A39B8F] hover:text-[#B83824] dark:hover:text-[#E57A61] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="px-4 pb-4 pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-4">
                      {/* Protocol selector */}
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                          Chiffrement Wi-Fi
                        </span>
                        <div className="inline-flex items-center p-0.5 rounded-full bg-white dark:bg-[#161513] border border-[#DDD6C9] dark:border-[#2E2A25]">
                          {(['WPA3', 'WPA2', 'WPA', 'WEP', 'OPEN'] as WifiSecurityMode[]).map(
                            (m) => (
                              <button
                                key={m}
                                type="button"
                                onClick={() => setProtocol(dev.id, m)}
                                className={`px-2.5 py-1 rounded-full text-[11px] font-mono cursor-pointer ${
                                  dev.wifiProtocol === m
                                    ? 'bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] font-semibold'
                                    : 'text-[#5C554D] dark:text-[#A39B8F]'
                                }`}
                              >
                                {m}
                              </button>
                            )
                          )}
                        </div>
                      </div>

                      {/* Manual IoT Checklist Switches */}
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
                                  ? 'bg-[#1F5E43]/12 border-[#1F5E43]/35 text-[#1F5E43] dark:bg-[#38C693]/12 dark:border-[#38C693]/35 dark:text-[#38C693]'
                                  : 'bg-white dark:bg-[#161513] border-[#DDD6C9] dark:border-[#2E2A25] text-[#5C554D] dark:text-[#A39B8F]'
                              }`}
                            >
                              <span className="truncate">{chk.label}</span>
                              {ok ? (
                                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              ) : (
                                <ShieldAlert
                                  className="w-3.5 h-3.5 shrink-0 text-[#B83824] dark:text-[#E57A61]"
                                  aria-hidden="true"
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>

                      {/* Detected Checklist Items */}
                      {audit.vulnerabilities.length > 0 && (
                        <div className="space-y-2">
                          <p className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                            Points à vérifier manuellement sur l’appareil / la box
                          </p>
                          {audit.vulnerabilities.map((v) => (
                            <div
                              key={v.code}
                              className="p-3 rounded-xl bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#26231F] space-y-0.5"
                            >
                              <p
                                className={`text-xs font-semibold ${
                                  v.severity === 'critical'
                                    ? 'text-[#B83824] dark:text-[#E57A61]'
                                    : v.severity === 'high'
                                      ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                                      : 'text-[#1F1D1A] dark:text-[#CFC8BC]'
                                }`}
                              >
                                {v.title}
                              </p>
                              <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                                {v.fix}
                              </p>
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
