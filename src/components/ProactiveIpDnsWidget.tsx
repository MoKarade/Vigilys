import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  createBaselineFromSnapshot,
  evaluateProactiveIpDnsWatch,
  loadIpDnsBaseline,
  saveIpDnsBaseline,
  type IpDnsBaseline,
  type IpDnsCheckPoint,
  type ProactiveIpDnsSnapshot,
} from '../utils/ipDnsWatch';
import {
  evaluateNetworkAnonymity,
  runClientDohProbe,
  runWebRtcLeakProbe,
  type ServerAnonymityProbe,
} from '../utils/networkLeak';
import { safeApiFetchJson } from '../utils/safeApi';

interface ProactiveIpDnsWidgetProps {
  onOpenNetwork: () => void;
  onStatusSync?: (risk: 'safe' | 'watch' | 'alert' | null, checked: boolean) => void;
}

const PROACTIVE_POLL_INTERVAL_MS = 45_000;

function useThemeAndMotion() {
  const [state, setState] = useState(() => ({
    isDark:
      typeof document !== 'undefined'
        ? document.documentElement.classList.contains('dark')
        : true,
    reducedMotion:
      typeof window !== 'undefined' && typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
        : false,
  }));

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const root = document.documentElement;
    const mq =
      typeof window !== 'undefined' && typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;

    const update = () => {
      setState({
        isDark: root.classList.contains('dark'),
        reducedMotion: mq ? mq.matches : false,
      });
    };

    const observer =
      typeof MutationObserver !== 'undefined' ? new MutationObserver(update) : null;
    observer?.observe(root, { attributes: true, attributeFilter: ['class'] });
    mq?.addEventListener('change', update);
    return () => {
      observer?.disconnect();
      mq?.removeEventListener('change', update);
    };
  }, []);

  return state;
}

export function ProactiveIpDnsWidget({
  onOpenNetwork,
  onStatusSync,
}: ProactiveIpDnsWidgetProps) {
  const [snapshot, setSnapshot] = useState<ProactiveIpDnsSnapshot | null>(null);
  const [checking, setChecking] = useState<boolean>(false);
  const [probeError, setProbeError] = useState<string | null>(null);
  const { isDark, reducedMotion } = useThemeAndMotion();

  const baselineRef = useRef<IpDnsBaseline | null>(loadIpDnsBaseline());
  const historyRef = useRef<IpDnsCheckPoint[]>([]);
  const inFlightRef = useRef<boolean>(false);
  const mountedRef = useRef<boolean>(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const runProactiveCheck = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    if (mountedRef.current) {
      setChecking(true);
      setProbeError(null);
    }
    try {
      const [serverRes, webrtc, clientDoh] = await Promise.all([
        safeApiFetchJson<ServerAnonymityProbe>('/api/network/anonymity-check', {
          method: 'GET',
          requireSession: false,
        }),
        runWebRtcLeakProbe(),
        runClientDohProbe(),
      ]);

      if (!mountedRef.current) return;

      if (!serverRes.ok || !serverRes.data) {
        setProbeError('Sonde réseau indisponible');
        return;
      }

      const report = evaluateNetworkAnonymity(serverRes.data, webrtc, clientDoh);
      const next = evaluateProactiveIpDnsWatch({
        report,
        baseline: baselineRef.current,
        previousHistory: historyRef.current,
      });

      if (!baselineRef.current) {
        baselineRef.current = next.baseline;
        saveIpDnsBaseline(next.baseline);
      }
      historyRef.current = next.history;
      setSnapshot(next);
      onStatusSync?.(next.riskLevel, true);
    } catch {
      if (mountedRef.current) {
        setProbeError('Sonde réseau indisponible');
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setChecking(false);
      }
    }
  }, [onStatusSync]);

  useEffect(() => {
    void runProactiveCheck();
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void runProactiveCheck();
      }
    }, PROACTIVE_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [runProactiveCheck]);

  const handleAcceptBaseline = () => {
    if (!snapshot) return;
    const nextBase = createBaselineFromSnapshot(
      snapshot,
      Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
    );
    baselineRef.current = nextBase;
    saveIpDnsBaseline(nextBase);
    void runProactiveCheck();
  };

  const riskLevel = snapshot?.riskLevel ?? 'safe';
  const safeAccent = isDark ? '#38C693' : '#1F5E43';
  const watchAccent = isDark ? '#E8A849' : '#8F5A0C';
  const alertAccent = isDark ? '#E57A61' : '#B83824';
  const mutedColor = isDark ? '#A39B8F' : '#5C554D';
  const nodeFill = isDark ? '#0E0D0C' : '#FFFFFF';
  const textFill = isDark ? '#F2EFE9' : '#1F1D1A';
  const trackStroke = isDark ? '#1E1C19' : '#E7E1D6';

  const accentColor =
    riskLevel === 'alert' ? alertAccent : riskLevel === 'watch' ? watchAccent : safeAccent;

  const dnsNodeColor =
    !snapshot
      ? mutedColor
      : snapshot.dnsStatus === 'leak'
        ? alertAccent
        : snapshot.dnsStatus === 'partial' || snapshot.gatewayChanged
          ? watchAccent
          : safeAccent;

  const ipNodeColor =
    !snapshot
      ? mutedColor
      : snapshot.ipChanged || snapshot.webrtcStatus === 'public_leak'
        ? alertAccent
        : snapshot.webrtcStatus === 'local_leak'
          ? watchAccent
          : safeAccent;

  const dashClass = reducedMotion
    ? ''
    : checking
      ? 'vigilys-flow-dash-active'
      : snapshot
        ? 'vigilys-flow-dash'
        : '';

  return (
    <section
      aria-label="Surveillance proactive IP et passerelle DoH"
      data-testid="proactive-ip-dns-widget"
      className={`py-6 sm:py-7 space-y-5 transition-colors ${
        riskLevel === 'alert'
          ? 'bg-gradient-to-r from-[#B83824]/[0.06] dark:from-[#E05A47]/[0.07] via-transparent to-transparent'
          : riskLevel === 'watch'
            ? 'bg-gradient-to-r from-[#8F5A0C]/[0.05] dark:from-[#E8A849]/[0.06] via-transparent to-transparent'
            : ''
      }`}
    >
      {/* Top Row: Live Status + Quiet Refresh + Direct Link */}
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
          <span
            aria-hidden="true"
            className={`w-2 h-2 rounded-full shrink-0 ${reducedMotion ? '' : 'vigilys-live-beacon'}`}
            style={{ backgroundColor: checking && !snapshot ? mutedColor : accentColor }}
          />
          <h2 className="font-display text-base sm:text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
            Veille IP &amp; joignabilité DoH
          </h2>
          {snapshot && (
            <span
              data-testid="proactive-watch-status"
              className="text-xs font-medium shrink-0"
              style={{ color: accentColor }}
            >
              · {snapshot.statusLabelFr}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {snapshot && (snapshot.ipChanged || snapshot.gatewayChanged) && (
            <button
              type="button"
              onClick={handleAcceptBaseline}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] cursor-pointer whitespace-nowrap mr-1"
            >
              <Check className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Valider cette IP</span>
            </button>
          )}

          <button
            type="button"
            data-testid="proactive-watch-refresh-btn"
            onClick={() => void runProactiveCheck()}
            disabled={checking}
            aria-label="Vérifier IP et DoH maintenant"
            title="Vérifier maintenant"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] hover:text-[#1F1D1A] hover:bg-[#EFE9DF] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] dark:hover:bg-[#191815] transition-colors cursor-pointer disabled:opacity-45"
          >
            {checking ? (
              <Loader2
                className={`w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] ${
                  reducedMotion ? '' : 'animate-spin'
                }`}
                aria-hidden="true"
              />
            ) : (
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={onOpenNetwork}
            aria-label="Ouvrir Réseau et IP"
            title="Ouvrir Réseau & IP"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] hover:text-[#1F5E43] hover:bg-[#EFE9DF] dark:text-[#A39B8F] dark:hover:text-[#38C693] dark:hover:bg-[#191815] transition-colors cursor-pointer"
          >
            <ArrowUpRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Open Borderless Live Vector Stream */}
      <div className="py-1">
        <svg
          viewBox="0 0 720 64"
          className="w-full h-auto block"
          role="img"
          aria-label="Schéma temps réel entre votre appareil, la joignabilité DoH et votre adresse IP de sortie"
        >
          <line x1="28" y1="26" x2="692" y2="26" stroke={trackStroke} strokeWidth="1.5" />

          {/* Stream 1: Device -> DoH Reachability */}
          <line
            x1="44"
            y1="26"
            x2="342"
            y2="26"
            stroke={dnsNodeColor}
            strokeWidth="2"
            strokeDasharray={snapshot?.dnsStatus === 'leak' ? '4 5' : '6 6'}
            className={dashClass}
            opacity="0.82"
          />
          {snapshot && !reducedMotion && (
            <g transform="translate(46, 26)">
              <circle cx="0" cy="0" r="3" fill={dnsNodeColor} className="vigilys-packet-x" />
            </g>
          )}
          <text
            x="193"
            y="14"
            textAnchor="middle"
            fill={dnsNodeColor}
            fontSize="10"
            fontFamily="JetBrains Mono, monospace"
          >
            {snapshot?.dnsStatus === 'leak'
              ? 'DoH bloqué'
              : snapshot?.dnsStatus === 'partial'
                ? 'DoH partiel'
                : 'DoH joignable · DNSSEC'}
          </text>

          {/* Stream 2: DoH -> Exit IP */}
          <line
            x1="378"
            y1="26"
            x2="676"
            y2="26"
            stroke={ipNodeColor}
            strokeWidth="2"
            strokeDasharray={snapshot?.ipChanged ? '4 5' : '6 6'}
            className={dashClass}
            opacity="0.82"
          />
          {snapshot && !reducedMotion && (
            <g transform="translate(380, 26)">
              <circle cx="0" cy="0" r="3" fill={ipNodeColor} className="vigilys-packet-x-delay" />
            </g>
          )}
          <text
            x="527"
            y="14"
            textAnchor="middle"
            fill={ipNodeColor}
            fontSize="10"
            fontFamily="JetBrains Mono, monospace"
          >
            {snapshot?.ipChanged
              ? 'IP modifiée'
              : snapshot?.webrtcStatus === 'public_leak'
                ? 'Fuite WebRTC'
                : 'Trajet stable'}
          </text>

          {/* Node 1: Appareil */}
          <g className="cursor-pointer" onClick={() => void runProactiveCheck()}>
            {checking && !reducedMotion && (
              <circle
                cx="28"
                cy="26"
                r="14"
                fill="none"
                stroke={safeAccent}
                strokeWidth="1.2"
                className="vigilys-node-ripple"
                style={{ transformOrigin: '28px 26px' }}
              />
            )}
            <circle cx="28" cy="26" r="11" fill={nodeFill} stroke={safeAccent} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="28" cy="26" r="4" fill={safeAccent} />
            <text x="17" y="54" fill={textFill} fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              Appareil
            </text>
            <text x="70" y="54" fill={mutedColor} fontSize="9.5" fontFamily="JetBrains Mono, monospace">
              · {snapshot?.webrtcStatus === 'masked' ? 'mDNS OK' : 'WebRTC'}
            </text>
          </g>

          {/* Node 2: Résolveur DoH */}
          <g className="cursor-pointer" onClick={onOpenNetwork}>
            {(checking || snapshot?.dnsStatus === 'leak') && !reducedMotion && (
              <circle
                cx="360"
                cy="26"
                r="14"
                fill="none"
                stroke={dnsNodeColor}
                strokeWidth="1.2"
                className="vigilys-node-ripple"
                style={{ transformOrigin: '360px 26px' }}
              />
            )}
            <circle cx="360" cy="26" r="11" fill={nodeFill} stroke={dnsNodeColor} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="360" cy="26" r="4" fill={dnsNodeColor} />
            <text x="360" y="54" textAnchor="middle" fill={textFill} fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              Sonde DoH{' '}
              <tspan fill={mutedColor} fontSize="9.5" fontWeight="400" fontFamily="JetBrains Mono, monospace">
                {snapshot
                  ? snapshot.cloudflareMs !== null
                    ? `· ${snapshot.cloudflareMs} ms`
                    : '· Joignable'
                  : '· Sonde...'}
              </tspan>
            </text>
          </g>

          {/* Node 3: IP Sortie */}
          <g className="cursor-pointer" onClick={onOpenNetwork}>
            {(checking || snapshot?.ipChanged || snapshot?.webrtcStatus === 'public_leak') && !reducedMotion && (
              <circle
                cx="692"
                cy="26"
                r="14"
                fill="none"
                stroke={ipNodeColor}
                strokeWidth="1.2"
                className="vigilys-node-ripple"
                style={{ transformOrigin: '692px 26px' }}
              />
            )}
            <circle cx="692" cy="26" r="11" fill={nodeFill} stroke={ipNodeColor} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="692" cy="26" r="4" fill={ipNodeColor} />
            <text x="704" y="54" textAnchor="end" fill={textFill} fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              IP Sortie{' '}
              <tspan fill={mutedColor} fontSize="9.5" fontWeight="400" fontFamily="JetBrains Mono, monospace">
                {snapshot ? `· ${snapshot.observedIp.slice(0, 15)}` : ''}
              </tspan>
            </text>
          </g>
        </svg>
      </div>

      {/* Seamless Hairline-Separated 3-Column Telemetry Strip */}
      <div className="pt-2 sm:pt-4 border-t border-[#E7E1D6] dark:border-[#1A1815] grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#E7E1D6] dark:divide-[#1A1815] text-xs">
        <div className="py-2.5 sm:py-0 sm:pr-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">Adresse IP</p>
          <p
            data-testid="proactive-observed-ip"
            className="font-mono tabular-nums text-xs sm:text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] sm:mt-0.5"
          >
            {snapshot ? snapshot.observedIp : checking ? 'Sonde...' : '—'}
          </p>
        </div>

        <div className="py-2.5 sm:py-0 sm:px-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">Joignabilité DoH</p>
          <p className="font-mono tabular-nums text-xs sm:text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] sm:mt-0.5">
            {snapshot
              ? snapshot.dnsStatus === 'protected'
                ? 'DoH joignable (CF/Google)'
                : snapshot.dnsStatus === 'partial'
                  ? 'DoH partiel'
                  : 'DoH injoignable'
              : '—'}
          </p>
        </div>

        <div className="py-2.5 sm:py-0 sm:pl-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">Historique veille</p>
          <div className="flex items-center gap-1.5 sm:mt-1.5">
            {(snapshot?.history ?? []).slice(-6).map((pt) => (
              <span
                key={pt.checkedAtIso}
                title={`${pt.timeLabel} · ${pt.observedIp}`}
                className="w-2 h-2 rounded-full shrink-0"
                style={{
                  backgroundColor:
                    pt.riskLevel === 'alert'
                      ? alertAccent
                      : pt.riskLevel === 'watch'
                        ? watchAccent
                        : safeAccent,
                }}
              />
            ))}
            <span className="text-[11px] font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F] truncate">
              {snapshot ? snapshot.timeLabel : probeError || 'Auto 45s'}
            </span>
          </div>
        </div>
      </div>

      {/* Concise Anomaly Ribbon */}
      {snapshot && snapshot.anomalies.length > 0 && (
        <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#221F1B] flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
          {snapshot.anomalies.slice(0, 2).map((item) => (
            <span
              key={item.id}
              className={`inline-flex items-center gap-1.5 font-medium ${
                item.severity === 'alert'
                  ? 'text-[#B83824] dark:text-[#E57A61]'
                  : 'text-[#8F5A0C] dark:text-[#E8A849]'
              }`}
            >
              {item.severity === 'alert' ? (
                <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{item.shortLabelFr}</span>
            </span>
          ))}
        </div>
      )}

      {probeError && !snapshot && (
        <p className="text-xs text-[#8F5A0C] dark:text-[#E8A849] inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{probeError}</span>
        </p>
      )}
    </section>
  );
}
