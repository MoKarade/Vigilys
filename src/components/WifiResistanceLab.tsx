import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  FileText,
  Pause,
  Play,
  RefreshCw,
  Router,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { WifiDeviceEntry } from '../utils/wifiAudit';
import {
  buildAutoDhcpDiagnostic,
  hardenAllDhcpLeases,
  hardenAllRouterBanners,
  hardenDhcpLease,
  parseDhcpLeaseText,
  parseRawBannerText,
  probeAndDiagnoseRouterBanners,
  runWifiStressTick,
  summarizeWifiResistance,
  toggleRouterBannerHardened,
  WIFI_STRESS_VECTORS,
  type DhcpDiagnosticSummary,
  type RouterBannerDiagnostic,
  type WifiDefenseProfile,
  type WifiResistanceTick,
  type WifiStressVectorId,
} from '../utils/wifiResistance';
import { VisualRing } from './VisualRing';

interface WifiResistanceLabProps {
  devices: WifiDeviceEntry[];
  onSyncGatewayIp?: (gatewayIp: string) => void;
}

const GATEWAY_PRESETS = [
  { label: 'Box 192.168.1.1', ip: '192.168.1.1' },
  { label: 'Freebox 192.168.1.254', ip: '192.168.1.254' },
  { label: 'Routeur 192.168.0.1', ip: '192.168.0.1' },
] as const;

function buildSmoothPolyline(values: number[], width: number, height: number, padY: number): string {
  if (values.length === 0) return '';
  const usableH = height - padY * 2;
  const stepX = values.length > 1 ? width / (values.length - 1) : width;
  const pts = values.map((v, idx) => {
    const x = idx * stepX;
    const clamped = Math.max(0, Math.min(100, v));
    const y = padY + usableH * (1 - clamped / 100);
    return { x, y };
  });

  if (pts.length === 1) {
    return `M 0 ${pts[0].y.toFixed(1)} L ${width} ${pts[0].y.toFixed(1)}`;
  }

  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const prev = pts[i - 1];
    const curr = pts[i];
    const midX = ((prev.x + curr.x) / 2).toFixed(1);
    d += ` C ${midX} ${prev.y.toFixed(1)}, ${midX} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
  }
  return d;
}

export function WifiResistanceLab({ devices, onSyncGatewayIp }: WifiResistanceLabProps) {
  const { pushToast } = useSecurity();

  const [gatewayIp, setGatewayIp] = useState<string>('192.168.1.1');
  const [defense, setDefense] = useState<WifiDefenseProfile>('hardened_wpa3');
  const [vector, setVector] = useState<WifiStressVectorId>('deauth_pmf');
  const [running, setRunning] = useState<boolean>(false);

  const [dhcpDiag, setDhcpDiag] = useState<DhcpDiagnosticSummary>(() =>
    buildAutoDhcpDiagnostic('192.168.1.1', devices)
  );
  const [bannerDiag, setBannerDiag] = useState<RouterBannerDiagnostic | null>(null);
  const [probingAuto, setProbingAuto] = useState<boolean>(false);

  const [showDhcpPaste, setShowDhcpPaste] = useState<boolean>(false);
  const [dhcpRawInput, setDhcpRawInput] = useState<string>('');
  const [showBannerPaste, setShowBannerPaste] = useState<boolean>(false);
  const [bannerRawInput, setBannerRawInput] = useState<string>('');

  const seqRef = useRef<number>(8);
  const [ticks, setTicks] = useState<WifiResistanceTick[]>(() =>
    Array.from({ length: 8 }, (_, idx) =>
      runWifiStressTick({
        seq: idx + 1,
        vector: 'deauth_pmf',
        defense: 'hardened_wpa3',
        baseDhcpUsagePct: 12,
      })
    )
  );

  const runAutomaticDiagnostics = useCallback(
    async (targetGw: string, notify: boolean) => {
      setProbingAuto(true);
      try {
        const autoDhcp = buildAutoDhcpDiagnostic(targetGw, devices);
        setDhcpDiag(autoDhcp);
        const autoBanners = await probeAndDiagnoseRouterBanners(targetGw);
        setBannerDiag(autoBanners);
        if (notify) {
          pushToast({
            title: `Diagnostic Wi-Fi ${targetGw} terminé · ${autoDhcp.activeCount} baux · ${autoBanners.banners.length} bannières`,
            severity:
              autoDhcp.criticalCount > 0 || autoBanners.criticalCount > 0 ? 'warning' : 'success',
          });
        }
      } finally {
        setProbingAuto(false);
      }
    },
    [devices, pushToast]
  );

  // Run automatic DHCP + Router banner diagnosis on mount & when gateway switches
  useEffect(() => {
    void runAutomaticDiagnostics(gatewayIp, false);
  }, [gatewayIp, runAutomaticDiagnostics]);

  // Live resistance test timer (compositor-friendly 850ms interval)
  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => {
      seqRef.current += 1;
      const nextTick = runWifiStressTick({
        seq: seqRef.current,
        vector,
        defense,
        baseDhcpUsagePct: dhcpDiag.poolUsagePct,
      });
      setTicks((prev) => [...prev.slice(-17), nextTick]);
    }, 850);
    return () => window.clearInterval(id);
  }, [running, vector, defense, dhcpDiag.poolUsagePct]);

  // Inject immediate responsive sample when switching defense profile or attack vector
  const handleSwitchDefense = (nextDefense: WifiDefenseProfile) => {
    setDefense(nextDefense);
    seqRef.current += 1;
    const sample = runWifiStressTick({
      seq: seqRef.current,
      vector,
      defense: nextDefense,
      baseDhcpUsagePct: dhcpDiag.poolUsagePct,
    });
    setTicks((prev) => [...prev.slice(-17), sample]);
  };

  const handleSwitchVector = (nextVector: WifiStressVectorId) => {
    setVector(nextVector);
    seqRef.current += 1;
    const sample = runWifiStressTick({
      seq: seqRef.current,
      vector: nextVector,
      defense,
      baseDhcpUsagePct: dhcpDiag.poolUsagePct,
    });
    setTicks((prev) => [...prev.slice(-17), sample]);
  };

  const handleSelectGateway = (nextIp: string) => {
    setGatewayIp(nextIp);
    onSyncGatewayIp?.(nextIp);
  };

  const handleAnalyzePastedDhcp = (e: React.FormEvent) => {
    e.preventDefault();
    if (!dhcpRawInput.trim()) return;
    const parsed = parseDhcpLeaseText(dhcpRawInput, gatewayIp);
    if (parsed.activeCount === 0) {
      pushToast({
        title: 'Aucun bail RFC 1918 reconnu (format attendu : IP + MAC)',
        severity: 'warning',
      });
      return;
    }
    setDhcpDiag(parsed);
    setShowDhcpPaste(false);
    setDhcpRawInput('');
    pushToast({
      title: `${parsed.activeCount} baux DHCP analysés`,
      severity: parsed.criticalCount > 0 ? 'warning' : 'success',
    });
  };

  const handleAnalyzePastedBanners = (e: React.FormEvent) => {
    e.preventDefault();
    if (!bannerRawInput.trim()) return;
    const parsed = parseRawBannerText(bannerRawInput, gatewayIp);
    if (parsed.banners.length === 0) return;
    setBannerDiag(parsed);
    setShowBannerPaste(false);
    setBannerRawInput('');
    pushToast({
      title: `${parsed.banners.length} bannières routeur diagnostiquées`,
      severity: parsed.criticalCount > 0 ? 'warning' : 'success',
    });
  };

  const summary = useMemo(
    () => summarizeWifiResistance(ticks, dhcpDiag, bannerDiag),
    [ticks, dhcpDiag, bannerDiag]
  );

  const latest = ticks[ticks.length - 1];
  const activeVectorMeta =
    WIFI_STRESS_VECTORS.find((v) => v.id === vector) ?? WIFI_STRESS_VECTORS[0];

  const chartW = 720;
  const chartH = 148;
  const integrityPath = useMemo(
    () =>
      buildSmoothPolyline(
        ticks.map((t) => t.integrityPct),
        chartW,
        chartH,
        14
      ),
    [ticks]
  );
  const pressurePath = useMemo(
    () =>
      buildSmoothPolyline(
        ticks.map((t) => t.pressurePct),
        chartW,
        chartH,
        14
      ),
    [ticks]
  );
  const integrityArea = integrityPath
    ? `${integrityPath} L ${chartW} ${chartH} L 0 ${chartH} Z`
    : '';

  const latestIntegrityY =
    14 + (chartH - 28) * (1 - Math.max(0, Math.min(100, latest?.integrityPct ?? 100)) / 100);
  const integrityStroke =
    (latest?.integrityPct ?? 100) >= 85
      ? '#38C693'
      : (latest?.integrityPct ?? 100) >= 58
        ? '#E8A849'
        : '#E05A47';

  return (
    <section
      aria-label="Test de résistance du réseau Wi-Fi local, baux DHCP et bannières routeur"
      data-testid="wifi-resistance-lab"
      className="divide-y divide-[#221F1B]"
    >
      {/* 1. HEADER + RESISTANCE RING + PRIMARY CONTROLS */}
      <div className="pb-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
        <div className="flex items-center gap-4">
          <VisualRing
            value={summary.overallScore}
            size={84}
            strokeWidth={6}
            sublabel={summary.verdict}
          />
          <div className="space-y-1">
            <h2 className="font-display text-xl sm:text-2xl font-medium text-[#F2EFE9]">
              Résistance <span className="whitespace-nowrap">Wi-Fi</span> · DHCP &amp; Bannières
            </h2>
            <p className="text-xs font-mono tabular-nums text-[#8E877C]">
              Passerelle {gatewayIp} · {dhcpDiag.activeCount} baux ·{' '}
              {bannerDiag ? `${bannerDiag.banners.length} bannières` : 'Sonde...'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="wifi-stress-toggle-btn"
            onClick={() => setRunning((r) => !r)}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold cursor-pointer transition-colors whitespace-nowrap ${
              running
                ? 'bg-[#E8A849] text-[#0E0D0C] hover:bg-[#F2B95E]'
                : 'bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2]'
            }`}
          >
            {running ? (
              <Pause className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{running ? 'Mettre en pause' : 'Lancer le test Wi-Fi'}</span>
          </button>

          <button
            type="button"
            data-testid="wifi-auto-diagnose-btn"
            disabled={probingAuto}
            onClick={() => void runAutomaticDiagnostics(gatewayIp, true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#2F2B25] text-[#CFC8BC] hover:text-white hover:border-[#38C693]/50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[#38C693] ${probingAuto ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{probingAuto ? 'Diagnostic...' : 'Diagnostic auto'}</span>
          </button>
        </div>
      </div>

      {/* 2. LIVE WI-FI STRESS TELEMETRY CURVE + VECTOR & DEFENSE SELECTORS */}
      <div className="py-6 space-y-5">
        {/* Controls Row: Defense Mode + Attack Vector */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div
            role="group"
            aria-label="Profil de défense Wi-Fi simulé"
            className="inline-flex items-center p-0.5 rounded-full bg-[#141311] border border-[#26231F] self-start"
          >
            <button
              type="button"
              data-testid="wifi-defense-hardened"
              aria-pressed={defense === 'hardened_wpa3'}
              onClick={() => handleSwitchDefense('hardened_wpa3')}
              className={`px-3 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                defense === 'hardened_wpa3'
                  ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                  : 'text-[#8E877C] hover:text-[#F2EFE9]'
              }`}
            >
              Wi-Fi durci (WPA3 + PMF)
            </button>
            <button
              type="button"
              data-testid="wifi-defense-exposed"
              aria-pressed={defense === 'exposed_wpa2'}
              onClick={() => handleSwitchDefense('exposed_wpa2')}
              className={`px-3 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                defense === 'exposed_wpa2'
                  ? 'bg-[#E05A47] text-[#0E0D0C] font-semibold'
                  : 'text-[#8E877C] hover:text-[#F2EFE9]'
              }`}
            >
              Wi-Fi exposé (WPA2)
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {WIFI_STRESS_VECTORS.map((item) => {
              const active = vector === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`wifi-vector-${item.id}`}
                  aria-pressed={active}
                  onClick={() => handleSwitchVector(item.id)}
                  className={`px-3 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-[#F2EFE9] text-[#0E0D0C]'
                      : 'border border-[#26231F] text-[#8E877C] hover:text-[#F2EFE9]'
                  }`}
                >
                  {item.shortLabel}
                </button>
              );
            })}
          </div>
        </div>

        {/* Live SVG Resistance Waveform */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
            <span className="text-[#CFC8BC] flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
              <span>{activeVectorMeta.description}</span>
            </span>
            <span className="font-mono tabular-nums text-[11px] text-[#8E877C]">
              Intégrité {latest?.integrityPct ?? 100}% · Pression {latest?.pressurePct ?? 0}%
            </span>
          </div>

          <div className="relative w-full h-[148px] border-y border-[#1E1C19] py-1">
            <svg
              viewBox={`0 0 ${chartW} ${chartH}`}
              preserveAspectRatio="none"
              role="img"
              aria-label={`Graphique de résistance Wi-Fi : intégrité ${latest?.integrityPct ?? 100} pour cent`}
              className="w-full h-full overflow-visible"
            >
              <defs>
                <linearGradient id="vigilys-wifi-integrity-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={integrityStroke} stopOpacity="0.24" />
                  <stop offset="100%" stopColor={integrityStroke} stopOpacity="0" />
                </linearGradient>
              </defs>

              {[25, 50, 75].map((pct) => {
                const y = 14 + (chartH - 28) * (1 - pct / 100);
                return (
                  <line
                    key={pct}
                    x1="0"
                    y1={y}
                    x2={chartW}
                    y2={y}
                    stroke="#1C1A17"
                    strokeDasharray="3 6"
                  />
                );
              })}

              {/* Attack pressure curve */}
              {pressurePath && (
                <path
                  d={pressurePath}
                  fill="none"
                  stroke="#E8A849"
                  strokeWidth="1.5"
                  strokeOpacity="0.72"
                  className={running ? 'vigilys-dash-silk-fast' : 'vigilys-dash-silk'}
                />
              )}

              {/* Resistance integrity fill & primary line */}
              {integrityArea && <path d={integrityArea} fill="url(#vigilys-wifi-integrity-fill)" />}
              {integrityPath && (
                <path
                  d={integrityPath}
                  fill="none"
                  stroke={integrityStroke}
                  strokeWidth="2.4"
                  strokeLinecap="round"
                />
              )}

              {/* Live leading signal bead */}
              <circle
                cx={chartW}
                cy={latestIntegrityY}
                r="4"
                fill={integrityStroke}
              />
            </svg>
          </div>

          {/* 4-Column Unboxed Tabular Telemetry Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-y-3 sm:divide-x divide-[#221F1B] pt-1">
            <div className="sm:pr-4">
              <p className="text-[11px] text-[#8E877C]">Intégrité Wi-Fi</p>
              <p
                className="text-base font-mono font-semibold tabular-nums mt-0.5"
                style={{ color: integrityStroke }}
              >
                {latest?.integrityPct ?? 100}%
              </p>
            </div>
            <div className="sm:px-4">
              <p className="text-[11px] text-[#8E877C]">Gigue locale</p>
              <p className="text-base font-mono font-semibold tabular-nums text-[#F2EFE9] mt-0.5">
                {latest?.jitterMs ?? 2.4} ms
              </p>
            </div>
            <div className="sm:px-4">
              <p className="text-[11px] text-[#8E877C]">Charge pool DHCP</p>
              <p
                className={`text-base font-mono font-semibold tabular-nums mt-0.5 ${
                  (latest?.dhcpPoolPct ?? dhcpDiag.poolUsagePct) >= 75
                    ? 'text-[#E05A47]'
                    : 'text-[#F2EFE9]'
                }`}
              >
                {latest?.dhcpPoolPct ?? dhcpDiag.poolUsagePct}%
              </p>
            </div>
            <div className="sm:pl-4">
              <p className="text-[11px] text-[#8E877C]">Trames neutralisées</p>
              <p className="text-base font-mono font-semibold tabular-nums text-[#38C693] mt-0.5">
                {summary.totalBlocked}
                {summary.totalLeaked > 0 && (
                  <span className="text-xs text-[#E05A47] ml-1.5">
                    ({summary.totalLeaked} fuite{summary.totalLeaked > 1 ? 's' : ''})
                  </span>
                )}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* 3. UNIFIED 2-COLUMN AUTOMATIC DIAGNOSTICS: DHCP LEASES & ROUTER BANNERS */}
      <div className="py-6 grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B]">
        {/* LEFT (6 cols): AUTOMATIC DHCP LEASE DIAGNOSTIC */}
        <div
          data-testid="dhcp-leases-panel"
          className="lg:col-span-6 pb-6 lg:pb-0 lg:pr-7 space-y-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="font-display text-base sm:text-lg font-medium text-[#F2EFE9]">
                Diagnostic baux DHCP
              </h3>
              <p className="text-[11px] font-mono tabular-nums text-[#8E877C] mt-0.5">
                {dhcpDiag.subnetPrefix}.0/24 · {dhcpDiag.activeCount}/{dhcpDiag.poolCapacity} baux ({dhcpDiag.poolUsagePct}%) · Score {dhcpDiag.score}%
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowDhcpPaste((v) => !v)}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#8E877C] hover:text-[#F2EFE9] transition-colors cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{showDhcpPaste ? 'Fermer' : 'Coller table'}</span>
              </button>

              {(dhcpDiag.criticalCount > 0 || dhcpDiag.watchCount > 0) && (
                <button
                  type="button"
                  data-testid="dhcp-harden-all-btn"
                  onClick={() => {
                    setDhcpDiag((prev) => hardenAllDhcpLeases(prev));
                    pushToast({
                      title: 'Baux DHCP assainis et équipements IoT isolés',
                      severity: 'success',
                    });
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1 rounded-full text-[11px] font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Zap className="w-3 h-3" aria-hidden="true" />
                  <span>Tout assainir</span>
                </button>
              )}
            </div>
          </div>

          {/* Pool Capacity Hairline Meter */}
          <div className="h-1.5 w-full bg-[#1C1A17] rounded-full overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-500 ${
                dhcpDiag.poolUsagePct >= 80
                  ? 'bg-[#E05A47]'
                  : dhcpDiag.criticalCount > 0
                    ? 'bg-[#E8A849]'
                    : 'bg-[#38C693]'
              }`}
              style={{ width: `${Math.max(6, dhcpDiag.poolUsagePct)}%` }}
            />
          </div>

          {showDhcpPaste && (
            <form onSubmit={handleAnalyzePastedDhcp} className="space-y-2 vigilys-view-glide">
              <textarea
                rows={3}
                value={dhcpRawInput}
                onChange={(e) => setDhcpRawInput(e.target.value)}
                placeholder="Collez une table dnsmasq.leases ou box (ex: 192.168.1.25 3c:22:fb:11:22:33 macbook)"
                aria-label="Table de baux DHCP à analyser"
                className="w-full p-3 text-xs font-mono rounded-xl bg-[#131210] border border-[#2A2723] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
              />
              <button
                type="submit"
                className="px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
              >
                Analyser ces baux
              </button>
            </form>
          )}

          {/* DHCP Lease Diagnostic Rows */}
          <div className="divide-y divide-[#1D1B18]">
            {dhcpDiag.leases.map((lease) => {
              const tone =
                lease.risk === 'critical'
                  ? 'text-[#E05A47]'
                  : lease.risk === 'watch'
                    ? 'text-[#E8A849]'
                    : 'text-[#38C693]';

              return (
                <div key={lease.id} className="py-3 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                        <span className="text-xs font-semibold text-[#F2EFE9] truncate">
                          {lease.hostname}
                        </span>
                        <span className="text-[11px] font-mono tabular-nums text-[#CFC8BC]">
                          {lease.ip}
                        </span>
                        <span className="text-[10px] font-mono text-[#7B756B]">
                          {lease.vendor}
                        </span>
                      </div>
                      <p className="text-[10px] font-mono tabular-nums text-[#7B756B] mt-0.5">
                        {lease.mac} · Bail {lease.leaseRemainingMin} min ·{' '}
                        {lease.vlan === 'invite_iot' ? 'VLAN Invité' : 'LAN principal'}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className={`inline-flex items-center gap-1 text-[11px] font-medium ${tone}`}>
                        {lease.risk === 'critical' ? (
                          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : lease.risk === 'watch' ? (
                          <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>
                          {lease.risk === 'critical'
                            ? 'Critique'
                            : lease.risk === 'watch'
                              ? 'À isoler'
                              : 'Sain'}
                        </span>
                      </span>

                      {lease.risk !== 'safe' && (
                        <button
                          type="button"
                          onClick={() =>
                            setDhcpDiag((prev) => hardenDhcpLease(prev, lease.id))
                          }
                          aria-label={`Isoler le bail ${lease.hostname}`}
                          className="px-2.5 py-1 rounded-full text-[10px] font-medium border border-[#2F2B25] text-[#CFC8BC] hover:border-[#38C693] hover:text-[#38C693] transition-colors cursor-pointer"
                        >
                          Isoler
                        </button>
                      )}
                    </div>
                  </div>

                  {lease.risk !== 'safe' && (
                    <p className="text-[11px] text-[#9B9488] leading-snug">
                      {lease.finding} — {lease.fix}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* RIGHT (6 cols): AUTOMATIC ROUTER BANNER DIAGNOSTIC */}
        <div
          data-testid="router-banners-panel"
          className="lg:col-span-6 pt-6 lg:pt-0 lg:pl-7 space-y-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="font-display text-base sm:text-lg font-medium text-[#F2EFE9]">
                Bannières routeur
              </h3>
              <p className="text-[11px] font-mono tabular-nums text-[#8E877C] mt-0.5">
                {bannerDiag
                  ? `${bannerDiag.detectedModel} · Score ${bannerDiag.score}%${
                      bannerDiag.reachabilityMs !== null ? ` · ${bannerDiag.reachabilityMs}ms` : ''
                    }`
                  : 'Analyse des signatures HTTP, SSH & UPnP...'}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowBannerPaste((v) => !v)}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#8E877C] hover:text-[#F2EFE9] transition-colors cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{showBannerPaste ? 'Fermer' : 'Coller bannières'}</span>
              </button>

              {bannerDiag && (bannerDiag.criticalCount > 0 || bannerDiag.watchCount > 0) && (
                <button
                  type="button"
                  data-testid="banners-harden-all-btn"
                  onClick={() => {
                    setBannerDiag((prev) => (prev ? hardenAllRouterBanners(prev) : prev));
                    pushToast({
                      title: 'Bannières routeur masquées et services critiques fermés',
                      severity: 'success',
                    });
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1 rounded-full text-[11px] font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Check className="w-3 h-3" aria-hidden="true" />
                  <span>Tout masquer</span>
                </button>
              )}
            </div>
          </div>

          {/* Gateway Quick Selector */}
          <div className="flex flex-wrap items-center gap-1.5">
            {GATEWAY_PRESETS.map((gw) => {
              const active = gatewayIp === gw.ip;
              return (
                <button
                  key={gw.ip}
                  type="button"
                  onClick={() => handleSelectGateway(gw.ip)}
                  aria-pressed={active}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#38C693]/15 text-[#38C693] border border-[#38C693]/40'
                      : 'border border-[#26231F] text-[#8E877C] hover:text-[#F2EFE9]'
                  }`}
                >
                  <Router className="w-3 h-3" aria-hidden="true" />
                  <span>{gw.label}</span>
                </button>
              );
            })}
          </div>

          {showBannerPaste && (
            <form onSubmit={handleAnalyzePastedBanners} className="space-y-2 vigilys-view-glide">
              <textarea
                rows={3}
                value={bannerRawInput}
                onChange={(e) => setBannerRawInput(e.target.value)}
                placeholder="Collez des en-têtes routeur (ex: Server: mini_httpd/1.19, SSH-2.0-dropbear_2019.78)"
                aria-label="Bannières routeur à diagnostiquer"
                className="w-full p-3 text-xs font-mono rounded-xl bg-[#131210] border border-[#2A2723] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
              />
              <button
                type="submit"
                className="px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
              >
                Diagnostiquer ces bannières
              </button>
            </form>
          )}

          {/* Router Banner Rows */}
          {!bannerDiag ? (
            <div className="py-8 flex items-center justify-center gap-2 text-xs text-[#8E877C]">
              <Wifi className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
              <span>Sonde des bannières de la passerelle...</span>
            </div>
          ) : (
            <div className="divide-y divide-[#1D1B18]">
              {bannerDiag.banners.map((b) => {
                const tone =
                  b.severity === 'critical'
                    ? 'text-[#E05A47]'
                    : b.severity === 'watch'
                      ? 'text-[#E8A849]'
                      : 'text-[#38C693]';

                return (
                  <div key={b.id} className="py-3 space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="text-xs font-mono font-semibold text-[#F2EFE9]">
                            :{b.port} · {b.protocol}
                          </span>
                          <span className="text-xs text-[#CFC8BC]">{b.service}</span>
                          <span className={`text-[11px] font-medium ${tone}`}>
                            {b.fingerprint}
                          </span>
                        </div>
                        <code className="block text-[11px] font-mono text-[#8E877C] truncate mt-0.5">
                          {b.rawBanner}
                        </code>
                      </div>

                      <button
                        type="button"
                        onClick={() =>
                          setBannerDiag((prev) =>
                            prev ? toggleRouterBannerHardened(prev, b.id) : prev
                          )
                        }
                        aria-pressed={b.hardened}
                        className={`px-2.5 py-1 rounded-full text-[10px] font-medium shrink-0 transition-colors cursor-pointer ${
                          b.hardened
                            ? 'bg-[#38C693]/15 text-[#38C693]'
                            : 'border border-[#2F2B25] text-[#CFC8BC] hover:border-[#38C693] hover:text-[#38C693]'
                        }`}
                      >
                        {b.hardened ? 'Masquée' : 'Masquer'}
                      </button>
                    </div>

                    {!b.hardened && b.severity !== 'safe' && (
                      <p className="text-[11px] text-[#9B9488] leading-snug">
                        {b.issue} — {b.fix}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
