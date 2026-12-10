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

export function ProactiveIpDnsWidget({
  onOpenNetwork,
  onStatusSync,
}: ProactiveIpDnsWidgetProps) {
  const [snapshot, setSnapshot] = useState<ProactiveIpDnsSnapshot | null>(null);
  const [checking, setChecking] = useState<boolean>(false);
  const [probeError, setProbeError] = useState<string | null>(null);

  const baselineRef = useRef<IpDnsBaseline | null>(loadIpDnsBaseline());
  const historyRef = useRef<IpDnsCheckPoint[]>([]);
  const inFlightRef = useRef<boolean>(false);

  const runProactiveCheck = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setChecking(true);
    setProbeError(null);
    try {
      const [serverRes, webrtc, clientDoh] = await Promise.all([
        safeApiFetchJson<ServerAnonymityProbe>('/api/network/anonymity-check', {
          method: 'GET',
          requireSession: false,
        }),
        runWebRtcLeakProbe(),
        runClientDohProbe(),
      ]);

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
      setProbeError('Sonde réseau indisponible');
    } finally {
      setChecking(false);
      inFlightRef.current = false;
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
  const accentColor =
    riskLevel === 'alert' ? '#E05A47' : riskLevel === 'watch' ? '#E8A849' : '#38C693';

  const dnsNodeColor =
    !snapshot
      ? '#524C44'
      : snapshot.dnsStatus === 'leak'
        ? '#E05A47'
        : snapshot.dnsStatus === 'partial' || snapshot.gatewayChanged
          ? '#E8A849'
          : '#38C693';

  const ipNodeColor =
    !snapshot
      ? '#524C44'
      : snapshot.ipChanged || snapshot.webrtcStatus === 'public_leak'
        ? '#E05A47'
        : snapshot.webrtcStatus === 'local_leak'
          ? '#E8A849'
          : '#38C693';

  return (
    <section
      aria-label="Surveillance proactive IP et passerelle DNS"
      data-testid="proactive-ip-dns-widget"
      className={`py-6 sm:py-7 space-y-5 transition-colors ${
        riskLevel === 'alert'
          ? 'bg-gradient-to-r from-[#E05A47]/[0.07] via-transparent to-transparent'
          : riskLevel === 'watch'
            ? 'bg-gradient-to-r from-[#E8A849]/[0.06] via-transparent to-transparent'
            : ''
      }`}
    >
      {/* Top Row: Live Status + Quiet Refresh + Direct Link */}
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
          <span
            aria-hidden="true"
            className="w-2 h-2 rounded-full shrink-0 vigilys-live-beacon"
            style={{ backgroundColor: checking && !snapshot ? '#8E877C' : accentColor }}
          />
          <h2 className="font-display text-base sm:text-lg font-medium text-[#F2EFE9]">
            Veille IP &amp; passerelle DNS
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
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] cursor-pointer whitespace-nowrap mr-1"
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
            aria-label="Vérifier IP et DNS maintenant"
            title="Vérifier maintenant"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#9B9488] hover:text-[#F2EFE9] hover:bg-[#191815] transition-colors cursor-pointer disabled:opacity-45"
          >
            {checking ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin text-[#38C693]" aria-hidden="true" />
            ) : (
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={onOpenNetwork}
            aria-label="Ouvrir Tunnel et Relais"
            title="Ouvrir Tunnel & Relais"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#9B9488] hover:text-[#38C693] hover:bg-[#191815] transition-colors cursor-pointer"
          >
            <ArrowUpRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Open Borderless Live Vector Stream: Appareil ── Passerelle DNS ── IP Sortie */}
      <div className="py-1">
        <svg
          viewBox="0 0 720 64"
          className="w-full h-auto block"
          role="img"
          aria-label="Schéma temps réel du trajet réseau entre votre appareil, la passerelle DNS et votre adresse IP"
        >
          {/* Ambient Horizontal Track */}
          <line x1="28" y1="26" x2="692" y2="26" stroke="#1E1C19" strokeWidth="1.5" />

          {/* Stream 1: Device -> DNS Gateway + traveling signal bead */}
          <line
            x1="44"
            y1="26"
            x2="342"
            y2="26"
            stroke={dnsNodeColor}
            strokeWidth="2"
            strokeDasharray={snapshot?.dnsStatus === 'leak' ? '4 5' : '6 6'}
            className={checking ? 'vigilys-flow-dash-active' : snapshot ? 'vigilys-flow-dash' : ''}
            opacity="0.82"
          />
          {snapshot && (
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
              ? 'DNS en clair'
              : snapshot?.dnsStatus === 'partial'
                ? 'DoH partiel'
                : 'DoH + DNSSEC'}
          </text>

          {/* Stream 2: DNS Gateway -> Exit IP + traveling signal bead */}
          <line
            x1="378"
            y1="26"
            x2="676"
            y2="26"
            stroke={ipNodeColor}
            strokeWidth="2"
            strokeDasharray={snapshot?.ipChanged ? '4 5' : '6 6'}
            className={checking ? 'vigilys-flow-dash-active' : snapshot ? 'vigilys-flow-dash' : ''}
            opacity="0.82"
          />
          {snapshot && (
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

          {/* Node 1: Appareil (Clickable Open Orbital Ring) */}
          <g className="cursor-pointer" onClick={() => void runProactiveCheck()}>
            {checking && (
              <circle
                cx="28"
                cy="26"
                r="14"
                fill="none"
                stroke="#38C693"
                strokeWidth="1.2"
                className="vigilys-node-ripple"
                style={{ transformOrigin: '28px 26px' }}
              />
            )}
            <circle cx="28" cy="26" r="11" fill="#0E0D0C" stroke="#38C693" strokeOpacity="0.5" strokeWidth="1.5" />
            <circle cx="28" cy="26" r="4" fill="#38C693" />
            <text x="17" y="54" fill="#F2EFE9" fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              Appareil
            </text>
            <text x="70" y="54" fill="#7B756B" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
              · {snapshot?.webrtcStatus === 'masked' ? 'mDNS OK' : 'WebRTC'}
            </text>
          </g>

          {/* Node 2: Passerelle DNS (Clickable Open Orbital Ring) */}
          <g className="cursor-pointer" onClick={onOpenNetwork}>
            {(checking || snapshot?.dnsStatus === 'leak') && (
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
            <circle cx="360" cy="26" r="11" fill="#0E0D0C" stroke={dnsNodeColor} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="360" cy="26" r="4" fill={dnsNodeColor} />
            <text x="360" y="54" textAnchor="middle" fill="#F2EFE9" fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              Passerelle DNS{' '}
              <tspan fill="#8E877C" fontSize="9.5" fontWeight="400" fontFamily="JetBrains Mono, monospace">
                {snapshot
                  ? snapshot.cloudflareMs !== null
                    ? `· ${snapshot.cloudflareMs} ms`
                    : '· Actif'
                  : '· Sonde...'}
              </tspan>
            </text>
          </g>

          {/* Node 3: IP Sortie (Clickable Open Orbital Ring) */}
          <g className="cursor-pointer" onClick={onOpenNetwork}>
            {(checking || snapshot?.ipChanged || snapshot?.webrtcStatus === 'public_leak') && (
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
            <circle cx="692" cy="26" r="11" fill="#0E0D0C" stroke={ipNodeColor} strokeOpacity="0.6" strokeWidth="1.5" />
            <circle cx="692" cy="26" r="4" fill={ipNodeColor} />
            <text x="704" y="54" textAnchor="end" fill="#F2EFE9" fontSize="11" fontWeight="600" fontFamily="Manrope, sans-serif">
              IP Sortie{' '}
              <tspan fill="#8E877C" fontSize="9.5" fontWeight="400" fontFamily="JetBrains Mono, monospace">
                {snapshot ? `· ${snapshot.observedIp.slice(0, 15)}` : ''}
              </tspan>
            </text>
          </g>
        </svg>
      </div>

      {/* Seamless Hairline-Separated 3-Column Telemetry Strip */}
      <div className="pt-2 sm:pt-4 border-t border-[#1A1815] grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#1A1815] text-xs">
        <div className="py-2.5 sm:py-0 sm:pr-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#8E877C]">Adresse IP</p>
          <p
            data-testid="proactive-observed-ip"
            className="font-mono tabular-nums text-xs sm:text-sm font-semibold text-[#F2EFE9] sm:mt-0.5"
          >
            {snapshot ? snapshot.observedIp : checking ? 'Sonde...' : '—'}
          </p>
        </div>

        <div className="py-2.5 sm:py-0 sm:px-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#8E877C]">Passerelle DNS</p>
          <p className="font-mono tabular-nums text-xs sm:text-sm font-semibold text-[#F2EFE9] sm:mt-0.5">
            {snapshot
              ? snapshot.dnsStatus === 'protected'
                ? 'Chiffrée (DoH)'
                : snapshot.dnsStatus === 'partial'
                  ? 'Partielle'
                  : 'Fuite DNS'
              : '—'}
          </p>
        </div>

        <div className="py-2.5 sm:py-0 sm:pl-6 min-w-0 flex sm:block items-center justify-between gap-3">
          <p className="text-[11px] text-[#8E877C]">Historique veille</p>
          <div className="flex items-center gap-1.5 sm:mt-1.5">
            {(snapshot?.history ?? []).slice(-6).map((pt) => (
              <span
                key={pt.checkedAtIso}
                title={`${pt.timeLabel} · ${pt.observedIp}`}
                className="w-2 h-2 rounded-full shrink-0"
                style={{
                  backgroundColor:
                    pt.riskLevel === 'alert'
                      ? '#E05A47'
                      : pt.riskLevel === 'watch'
                        ? '#E8A849'
                        : '#38C693',
                }}
              />
            ))}
            <span className="text-[11px] font-mono tabular-nums text-[#7B756B] truncate">
              {snapshot ? snapshot.timeLabel : probeError || 'Auto 45s'}
            </span>
          </div>
        </div>
      </div>

      {/* Concise Anomaly Ribbon (Only shown if a real IP drift or DNS leak is detected) */}
      {snapshot && snapshot.anomalies.length > 0 && (
        <div className="pt-3 border-t border-[#221F1B] flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
          {snapshot.anomalies.slice(0, 2).map((item) => (
            <span
              key={item.id}
              className={`inline-flex items-center gap-1.5 font-medium ${
                item.severity === 'alert' ? 'text-[#E05A47]' : 'text-[#E8A849]'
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
        <p className="text-xs text-[#E8A849] inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{probeError}</span>
        </p>
      )}
    </section>
  );
}
