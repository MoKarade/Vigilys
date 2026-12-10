import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Globe, Pause, Play, RotateCcw, ShieldCheck } from 'lucide-react';
import {
  createRelayBenchmarkKey,
  DEFAULT_SELECTED_RELAY_IDS,
  INTERNATIONAL_RELAY_NODES,
  probeLocalNetworkBaselineMs,
  runRelayLatencyTick,
  summarizeRelayLatency,
  type RelayLatencyTick,
  type RelayNodeId,
} from '../utils/relayLatency';

interface RelayLatencyChartProps {
  onOpenVpnBuilder?: () => void;
}

const MAX_WINDOW_TICKS = 28;
const TICK_INTERVAL_MS = 450;

export function RelayLatencyChart({ onOpenVpnBuilder }: RelayLatencyChartProps) {
  const [selectedRelayIds, setSelectedRelayIds] = useState<RelayNodeId[]>(
    DEFAULT_SELECTED_RELAY_IDS
  );
  const [running, setRunning] = useState<boolean>(false);
  const [ticks, setTicks] = useState<RelayLatencyTick[]>([]);
  const [hoveredTickIndex, setHoveredTickIndex] = useState<number | null>(null);
  const [localBaselineMs, setLocalBaselineMs] = useState<number>(0);

  const sessionKeyRef = useRef<CryptoKey | null>(null);
  const tickCounterRef = useRef<number>(0);
  const inFlightRef = useRef<boolean>(false);
  const baselineCalibratedRef = useRef<boolean>(false);
  const selectedRef = useRef<RelayNodeId[]>(selectedRelayIds);
  const baselineRef = useRef<number>(localBaselineMs);

  useEffect(() => {
    selectedRef.current = selectedRelayIds;
  }, [selectedRelayIds]);

  useEffect(() => {
    baselineRef.current = localBaselineMs;
  }, [localBaselineMs]);

  const executeOneTick = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      if (!sessionKeyRef.current) {
        sessionKeyRef.current = await createRelayBenchmarkKey();
      }
      if (!baselineCalibratedRef.current) {
        baselineCalibratedRef.current = true;
        const baseline = await probeLocalNetworkBaselineMs();
        baselineRef.current = baseline;
        setLocalBaselineMs(baseline);
      }
      tickCounterRef.current += 1;
      const tick = await runRelayLatencyTick({
        sessionKey: sessionKeyRef.current,
        tickIndex: tickCounterRef.current,
        selectedRelayIds: selectedRef.current,
        localBaselineMs: baselineRef.current,
      });
      setTicks((prev) => [...prev.slice(-(MAX_WINDOW_TICKS - 1)), tick]);
    } finally {
      inFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    if (!running) return;
    void executeOneTick();
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void executeOneTick();
      }
    }, TICK_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [running, executeOneTick]);

  const toggleRelay = (id: RelayNodeId) => {
    setSelectedRelayIds((prev) => {
      if (prev.includes(id)) {
        // Keep at least 1 active relay so the chart always has a clear signal
        if (prev.length <= 1) return prev;
        return prev.filter((item) => item !== id);
      }
      return [...prev, id];
    });
  };

  const handleReset = () => {
    setRunning(false);
    setTicks([]);
    setHoveredTickIndex(null);
    tickCounterRef.current = 0;
  };

  const summary = useMemo(
    () => summarizeRelayLatency(ticks, selectedRelayIds),
    [ticks, selectedRelayIds]
  );

  const latestTick = ticks.length > 0 ? ticks[ticks.length - 1] : null;
  const inspectedTick =
    hoveredTickIndex !== null
      ? ticks.find((t) => t.tickIndex === hoveredTickIndex) ?? latestTick
      : latestTick;

  const activeNodes = useMemo(
    () => INTERNATIONAL_RELAY_NODES.filter((node) => selectedRelayIds.includes(node.id)),
    [selectedRelayIds]
  );

  // Build SVG multi-line chart geometry
  const chartGeometry = useMemo(() => {
    const width = 720;
    const height = 236;
    const padLeft = 46;
    const padRight = 18;
    const padTop = 18;
    const padBottom = 26;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    let rawMax = 60;
    for (const t of ticks) {
      for (const node of activeNodes) {
        const val = t.measurements[node.id]?.totalLatencyMs ?? 0;
        if (val > rawMax) rawMax = val;
      }
    }
    const maxMs = Math.ceil((rawMax * 1.15) / 20) * 20;

    const denom = Math.max(1, MAX_WINDOW_TICKS - 1);
    const xCoords = ticks.map((_, i) => {
      const slot = MAX_WINDOW_TICKS - ticks.length + i;
      return padLeft + (slot / denom) * plotW;
    });

    const series = activeNodes.map((node) => {
      const pts = ticks.map((t, i) => {
        const ms = t.measurements[node.id].totalLatencyMs;
        const y = padTop + plotH - (Math.min(maxMs, ms) / maxMs) * plotH;
        return { x: xCoords[i], y, ms, tick: t };
      });
      const pathD = pts
        .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
        .join(' ');
      const areaD =
        pts.length > 1
          ? `${pathD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} Z`
          : '';
      return { node, pts, pathD, areaD };
    });

    const yTicks = [maxMs, Math.round(maxMs / 2), 0];

    return {
      width,
      height,
      padLeft,
      padRight,
      padTop,
      padBottom,
      plotW,
      plotH,
      maxMs,
      xCoords,
      series,
      yTicks,
    };
  }, [ticks, activeNodes]);

  const bestNodeId = summary.bestRelay?.relay.id ?? null;

  return (
    <section
      aria-label="Graphique de latence en temps réel des nœuds relais internationaux"
      data-testid="relay-latency-monitor"
      className="space-y-6"
    >
      {/* Header + Single Primary Action */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1 max-w-2xl min-w-0">
          <p className="text-xs font-mono text-[#38C693]">
            Chiffrement AES-256-GCM en direct · 6 relais
          </p>
          <h2 className="font-display text-xl sm:text-2xl font-medium text-[#F2EFE9] tracking-tight">
            Vitesse du tunnel selon le pays relais
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
          {ticks.length > 0 && (
            <button
              type="button"
              onClick={handleReset}
              aria-label="Réinitialiser la mesure de latence"
              className="inline-flex items-center justify-center w-9 h-9 rounded-full border border-[#2F2B25] text-[#9B9488] hover:text-[#F2EFE9] hover:bg-[#191815] transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            data-testid="relay-start-stop-btn"
            onClick={() => setRunning((r) => !r)}
            className={`inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
              running
                ? 'bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white'
                : 'bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2]'
            }`}
          >
            {running ? (
              <Pause className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{running ? 'Mettre en pause' : 'Mesurer en direct'}</span>
          </button>
        </div>
      </div>

      {/* Unified Seamless 6-Relay Horizontal Strip (Zero Separate Boxes) */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#8E877C]">
          <span>Relais comparés ({selectedRelayIds.length}/6)</span>
          <span className="font-mono text-[11px]">
            Base locale : {localBaselineMs > 0 ? `+${localBaselineMs.toFixed(1)} ms` : 'auto'}
          </span>
        </div>

        <div
          role="group"
          aria-label="Sélection des nœuds relais internationaux"
          className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-[#221F1B] divide-y sm:divide-y lg:divide-y-0 divide-x divide-[#221F1B]"
        >
          {INTERNATIONAL_RELAY_NODES.map((node) => {
            const active = selectedRelayIds.includes(node.id);
            const liveMs = latestTick?.measurements[node.id]?.totalLatencyMs;
            const isFastest = active && bestNodeId === node.id && ticks.length > 0;
            return (
              <button
                key={node.id}
                type="button"
                aria-pressed={active}
                data-testid={`relay-toggle-${node.id}`}
                onClick={() => toggleRelay(node.id)}
                className={`px-3.5 py-3 text-left transition-colors cursor-pointer space-y-1 ${
                  active
                    ? 'bg-[#141311] text-[#F2EFE9]'
                    : 'bg-transparent text-[#6E685F] hover:text-[#9B9488] hover:bg-[#12110F]'
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="inline-flex items-center gap-1.5 min-w-0">
                    <span
                      aria-hidden="true"
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{ backgroundColor: active ? node.color : '#3A352E' }}
                    />
                    <span className="text-xs font-medium truncate">{node.cityFr}</span>
                  </span>
                  <span className="text-[10px] font-mono text-[#7B756B] shrink-0">
                    {node.countryCode}
                  </span>
                </div>
                <div className="flex items-baseline justify-between gap-1 font-mono tabular-nums">
                  <span
                    className={`text-xs font-semibold ${
                      active ? 'text-[#F2EFE9]' : 'text-[#6E685F]'
                    }`}
                  >
                    {typeof liveMs === 'number' && active ? `${liveMs.toFixed(0)} ms` : '—'}
                  </span>
                  {isFastest && (
                    <span className="text-[10px] text-[#38C693] font-sans font-medium">
                      Rapide
                    </span>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Borderless Real-Time Multi-Line Streaming Latency Chart */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <span
              aria-hidden="true"
              className={`w-2 h-2 rounded-full shrink-0 ${
                running ? 'bg-[#38C693] vigilys-live-beacon' : 'bg-[#524C44]'
              }`}
            />
            <span className="font-medium text-[#F2EFE9] truncate" data-testid="relay-live-status">
              {running
                ? 'Mesure en temps réel active'
                : ticks.length > 0
                  ? 'Mesure en pause'
                  : 'Prêt à comparer les relais'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 text-[11px] font-mono text-[#8E877C]">
            {activeNodes.map((node) => (
              <span key={node.id} className="inline-flex items-center gap-1.5">
                <span
                  className="w-2.5 h-0.5"
                  style={{ backgroundColor: node.color }}
                  aria-hidden="true"
                />
                <span>{node.cityFr}</span>
              </span>
            ))}
          </div>
        </div>

        <div className="w-full overflow-hidden" data-testid="relay-latency-svg-wrap">
          <svg
            viewBox={`0 0 ${chartGeometry.width} ${chartGeometry.height}`}
            className="w-full h-auto block"
            role="img"
            aria-label="Graphique temps réel de la latence en millisecondes du tunnel chiffré selon les relais internationaux"
            onMouseLeave={() => setHoveredTickIndex(null)}
          >
            <defs>
              <linearGradient id="vigilysBestRelayFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#38C693" stopOpacity="0.22" />
                <stop offset="100%" stopColor="#38C693" stopOpacity="0" />
              </linearGradient>
            </defs>

            {/* Horizontal ms Grid Lines */}
            {chartGeometry.yTicks.map((val) => {
              const y =
                chartGeometry.padTop +
                chartGeometry.plotH -
                (val / chartGeometry.maxMs) * chartGeometry.plotH;
              return (
                <g key={val}>
                  <line
                    x1={chartGeometry.padLeft}
                    y1={y}
                    x2={chartGeometry.width - chartGeometry.padRight}
                    y2={y}
                    stroke="#1E1C19"
                    strokeWidth="1"
                    strokeDasharray={val === 0 ? 'none' : '3 5'}
                  />
                  <text
                    x={chartGeometry.padLeft - 8}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="#7B756B"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {val}ms
                  </text>
                </g>
              );
            })}

            {/* Empty Prompt */}
            {ticks.length === 0 && (
              <g>
                <text
                  x={chartGeometry.width / 2}
                  y={chartGeometry.height / 2 - 4}
                  textAnchor="middle"
                  fill="#9B9488"
                  fontSize="12.5"
                  fontFamily="Manrope, sans-serif"
                >
                  Cliquez sur « Mesurer en direct » pour comparer Zurich, Francfort, New York et Tokyo
                </text>
                <text
                  x={chartGeometry.width / 2}
                  y={chartGeometry.height / 2 + 16}
                  textAnchor="middle"
                  fill="#6E685F"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  Chiffrement AES-256-GCM mesuré localement dans votre navigateur
                </text>
              </g>
            )}

            {/* Soft Area Under the Fastest Relay */}
            {chartGeometry.series.map(
              (s) =>
                s.node.id === bestNodeId &&
                s.areaD && (
                  <path
                    key={`area-${s.node.id}`}
                    d={s.areaD}
                    fill="url(#vigilysBestRelayFill)"
                  />
                )
            )}

            {/* Multi-Node Streaming Curves */}
            {chartGeometry.series.map(
              (s) =>
                s.pathD && (
                  <path
                    key={`line-${s.node.id}`}
                    d={s.pathD}
                    fill="none"
                    stroke={s.node.color}
                    strokeWidth={s.node.id === bestNodeId ? '2.5' : '1.8'}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    opacity={s.node.id === bestNodeId ? '1' : '0.88'}
                  />
                )
            )}

            {/* Invisible Hover Hit Columns */}
            {ticks.map((t, i) => {
              const x = chartGeometry.xCoords[i];
              const colW = Math.max(10, chartGeometry.plotW / MAX_WINDOW_TICKS);
              return (
                <rect
                  key={`hit-${t.tickIndex}`}
                  x={x - colW / 2}
                  y={chartGeometry.padTop}
                  width={colW}
                  height={chartGeometry.plotH}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoveredTickIndex(t.tickIndex)}
                />
              );
            })}

            {/* Active / Hovered Crosshair & Dots */}
            {ticks.length > 0 &&
              (() => {
                const activeIdx =
                  hoveredTickIndex !== null
                    ? Math.max(
                        0,
                        ticks.findIndex((t) => t.tickIndex === hoveredTickIndex)
                      )
                    : ticks.length - 1;
                const activeX = chartGeometry.xCoords[activeIdx];
                return (
                  <g>
                    <line
                      x1={activeX}
                      y1={chartGeometry.padTop}
                      x2={activeX}
                      y2={chartGeometry.padTop + chartGeometry.plotH}
                      stroke="#3A352E"
                      strokeDasharray="2 3"
                    />
                    {chartGeometry.series.map((s) => {
                      const pt = s.pts[activeIdx];
                      if (!pt) return null;
                      return (
                        <circle
                          key={`dot-${s.node.id}`}
                          cx={pt.x}
                          cy={pt.y}
                          r={s.node.id === bestNodeId ? '4.5' : '3.4'}
                          fill={s.node.color}
                          stroke="#0E0D0C"
                          strokeWidth="1.8"
                        />
                      );
                    })}
                  </g>
                );
              })()}

            {/* Time Axis */}
            {ticks.length > 0 && (
              <g fill="#6E685F" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                <text x={chartGeometry.padLeft} y={chartGeometry.height - 6} textAnchor="start">
                  {ticks[0].timeLabel}
                </text>
                <text
                  x={chartGeometry.width - chartGeometry.padRight}
                  y={chartGeometry.height - 6}
                  textAnchor="end"
                >
                  {ticks[ticks.length - 1].timeLabel}
                </text>
              </g>
            )}
          </svg>
        </div>

        {/* Live Inspected Tick Readout */}
        <div className="pt-2.5 border-t border-[#1D1B18] flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[#8E877C]">
          {inspectedTick ? (
            <>
              <span>
                Mesure #{inspectedTick.tickIndex} ({inspectedTick.timeLabel}) · Chiffrement local{' '}
                <strong className="text-[#38C693]">
                  +{inspectedTick.cryptoOverheadMs.toFixed(1)} ms
                </strong>
              </span>
              <span className="truncate">
                {activeNodes
                  .map(
                    (n) =>
                      `${n.cityFr} ${inspectedTick.measurements[n.id].totalLatencyMs.toFixed(0)} ms`
                  )
                  .join(' · ')}
              </span>
            </>
          ) : (
            <>
              <span>Survolez la courbe pour lire chaque pays en direct.</span>
              <span>&lt; 50 ms = très fluide</span>
            </>
          )}
        </div>
      </div>

      {/* 4 Clean Hairline-Divided Tabular Metrics */}
      <div
        data-testid="relay-kpi-strip"
        className="pt-5 border-t border-[#221F1B] grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B] text-xs"
      >
        <div className="py-2 lg:py-0 lg:pr-5 space-y-1">
          <p className="text-[#8E877C]">Relais le plus rapide</p>
          <p
            className="font-display text-base font-medium text-[#38C693] truncate"
            data-testid="best-relay-name"
          >
            {summary.bestRelay
              ? `${summary.bestRelay.relay.cityFr} (${summary.bestRelay.relay.countryCode})`
              : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#7B756B] truncate">
            {summary.bestRelay
              ? `${summary.bestRelay.stabilityLabelFr} · ${summary.bestRelay.relay.jurisdictionFr.split('·')[0].trim()}`
              : 'Auto en direct'}
          </p>
        </div>

        <div className="py-2 lg:py-0 lg:px-5 space-y-1">
          <p className="text-[#8E877C]">Latence moyenne</p>
          <p className="font-mono tabular-nums text-base font-semibold text-[#F2EFE9]">
            {summary.bestRelay ? `${summary.bestRelay.avgMs.toFixed(1)} ms` : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#7B756B]">
            {summary.bestRelay
              ? `Min ${summary.bestRelay.minMs} · Max ${summary.bestRelay.maxMs} ms`
              : 'Aller-retour total'}
          </p>
        </div>

        <div className="py-2 lg:py-0 lg:px-5 space-y-1">
          <p className="text-[#8E877C]">Stabilité (gigue)</p>
          <p className="font-mono tabular-nums text-base font-semibold text-[#F2EFE9]">
            {summary.bestRelay ? `±${summary.bestRelay.jitterMs.toFixed(1)} ms` : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#7B756B]">
            {summary.bestRelay
              ? `Perte : ${summary.bestRelay.avgPacketLossPct}%`
              : 'Variation'}
          </p>
        </div>

        <div className="py-2 lg:py-0 lg:pl-5 space-y-1">
          <p className="text-[#8E877C]">Surcoût E2E</p>
          <p className="font-mono tabular-nums text-base font-semibold text-[#38C693]">
            {ticks.length > 0 ? `+${summary.avgCryptoOverheadMs.toFixed(2)} ms` : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#7B756B]">
            AES-256-GCM local
          </p>
        </div>
      </div>

      {/* Inline Hairline Recommendation Strip */}
      <div className="pt-4 border-t border-[#221F1B] flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-start gap-2.5 min-w-0 flex-1">
          {summary.bestRelay ? (
            <ShieldCheck className="w-4 h-4 text-[#38C693] shrink-0 mt-0.5" aria-hidden="true" />
          ) : (
            <Globe className="w-4 h-4 text-[#8E877C] shrink-0 mt-0.5" aria-hidden="true" />
          )}
          <p className="text-[#CFC8BC] leading-relaxed">{summary.recommendationFr}</p>
        </div>

        {onOpenVpnBuilder && (
          <button
            type="button"
            onClick={onOpenVpnBuilder}
            className="text-xs font-medium text-[#38C693] hover:underline cursor-pointer whitespace-nowrap shrink-0"
          >
            Créer mon VPN personnel →
          </button>
        )}
      </div>
    </section>
  );
}
