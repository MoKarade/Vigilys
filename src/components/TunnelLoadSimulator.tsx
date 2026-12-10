import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Globe,
  Lock,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { RelayLatencyChart } from './RelayLatencyChart';
import {
  createTunnelBenchmarkKey,
  runTunnelStressTick,
  summarizeStressSession,
  TUNNEL_ATTACK_SCENARIOS,
  TUNNEL_LOAD_PROFILES,
  TUNNEL_TUTORIAL_STEPS,
  type TunnelAttackScenarioId,
  type TunnelLoadLevel,
  type TunnelStressTick,
} from '../utils/tunnelStressTest';

interface TunnelLoadSimulatorProps {
  onOpenVpnBuilder?: () => void;
  onOpenLeakTest?: () => void;
}

const MAX_WINDOW_TICKS = 32;
const TICK_INTERVAL_MS = 380;

export function TunnelLoadSimulator({
  onOpenVpnBuilder,
  onOpenLeakTest,
}: TunnelLoadSimulatorProps) {
  const [activeMode, setActiveMode] = useState<'relays' | 'stress'>('relays');
  const [scenario, setScenario] = useState<TunnelAttackScenarioId>('mitm_spoof');
  const [loadLevel, setLoadLevel] = useState<TunnelLoadLevel>('intensive');
  const [protectedMode, setProtectedMode] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [ticks, setTicks] = useState<TunnelStressTick[]>([]);
  const [hoveredTickIndex, setHoveredTickIndex] = useState<number | null>(null);

  // Interactive 5-Step Guided French Tutorial
  const [tutorialOpen, setTutorialOpen] = useState<boolean>(false);
  const [tutorialStepIdx, setTutorialStepIdx] = useState<number>(0);

  const sessionKeyRef = useRef<CryptoKey | null>(null);
  const tickCounterRef = useRef<number>(0);
  const inFlightRef = useRef<boolean>(false);

  // Keep live parameters accessible inside the interval callback without resetting the chart
  const liveParamsRef = useRef({ scenario, loadLevel, protectedMode });
  useEffect(() => {
    liveParamsRef.current = { scenario, loadLevel, protectedMode };
  }, [scenario, loadLevel, protectedMode]);

  const executeOneTick = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      if (!sessionKeyRef.current) {
        sessionKeyRef.current = await createTunnelBenchmarkKey();
      }
      tickCounterRef.current += 1;
      const { scenario: sc, loadLevel: ll, protectedMode: pm } = liveParamsRef.current;
      const tick = await runTunnelStressTick({
        sessionKey: sessionKeyRef.current,
        tickIndex: tickCounterRef.current,
        scenario: sc,
        loadLevel: ll,
        protectedMode: pm,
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

  const handleReset = () => {
    setRunning(false);
    setTicks([]);
    setHoveredTickIndex(null);
    tickCounterRef.current = 0;
  };

  const summary = useMemo(() => summarizeStressSession(ticks), [ticks]);
  const latestTick = ticks.length > 0 ? ticks[ticks.length - 1] : null;
  const inspectedTick =
    hoveredTickIndex !== null
      ? ticks.find((t) => t.tickIndex === hoveredTickIndex) ?? latestTick
      : latestTick;

  const activeScenario = useMemo(
    () => TUNNEL_ATTACK_SCENARIOS.find((s) => s.id === scenario) ?? TUNNEL_ATTACK_SCENARIOS[0],
    [scenario]
  );

  // Compute SVG chart geometry for the 32-tick real-time window
  const chartGeometry = useMemo(() => {
    const width = 720;
    const height = 232;
    const padLeft = 40;
    const padRight = 46;
    const padTop = 18;
    const padBottom = 26;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    const maxLatency = Math.max(
      12,
      ...ticks.map((t) => t.cryptoLatencyMs * 1.25)
    );
    const maxAttacks = Math.max(
      15,
      ...ticks.map((t) => t.attackAttempts * 1.25)
    );

    const points = ticks.map((t, i) => {
      const denom = Math.max(1, MAX_WINDOW_TICKS - 1);
      const offsetSlot = MAX_WINDOW_TICKS - ticks.length + i;
      const x = padLeft + (offsetSlot / denom) * plotW;
      const yIntegrity =
        padTop + plotH - (Math.max(0, Math.min(100, t.integrityPercent)) / 100) * plotH;
      const yLatency =
        padTop + plotH - (Math.min(maxLatency, t.cryptoLatencyMs) / maxLatency) * plotH;
      const barH = Math.max(4, (t.attackAttempts / maxAttacks) * (plotH * 0.65));
      const leakBarH =
        t.leakedQueries > 0
          ? Math.max(4, (t.leakedQueries / maxAttacks) * (plotH * 0.65))
          : 0;
      return { x, yIntegrity, yLatency, barH, leakBarH, tick: t };
    });

    const integrityLine = points
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.yIntegrity.toFixed(1)}`)
      .join(' ');
    const integrityArea =
      points.length > 1
        ? `${integrityLine} L ${points[points.length - 1].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padTop + plotH).toFixed(1)} Z`
        : '';
    const latencyLine = points
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.yLatency.toFixed(1)}`)
      .join(' ');

    return {
      width,
      height,
      padLeft,
      padRight,
      padTop,
      padBottom,
      plotW,
      plotH,
      maxLatency: Math.round(maxLatency),
      points,
      integrityLine,
      integrityArea,
      latencyLine,
    };
  }, [ticks]);

  const currentTutorial = TUNNEL_TUTORIAL_STEPS[tutorialStepIdx] ?? TUNNEL_TUTORIAL_STEPS[0];

  const handleTutorialAction = () => {
    const action = currentTutorial.actionType;
    if (action === 'start_protected') {
      setProtectedMode(true);
      setScenario('mitm_spoof');
      setRunning(true);
    } else if (action === 'switch_unprotected') {
      if (protectedMode) {
        setProtectedMode(false);
        setRunning(true);
      } else {
        setProtectedMode(true);
        setRunning(true);
      }
    } else if (action === 'restore_protected') {
      setProtectedMode(true);
      setRunning(true);
    } else if (action === 'open_vpn' && onOpenVpnBuilder) {
      setRunning(false);
      onOpenVpnBuilder();
    }
  };

  const verdictColor =
    summary.verdict === 'hermetic'
      ? 'text-[#38C693]'
      : summary.verdict === 'degraded'
        ? 'text-[#E8A849]'
        : 'text-[#E05A47]';

  const curveStroke =
    latestTick && !latestTick.protectedMode ? '#E05A47' : '#38C693';

  return (
    <div className="space-y-5" data-testid="tunnel-load-simulator">
      {/* Clean Unboxed Inline Mode Switch: Relais mondiaux · Résistance DNS */}
      <div
        role="tablist"
        aria-label="Analyses du tunnel chiffré"
        className="flex items-center gap-5 text-xs"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeMode === 'relays'}
          data-testid="tunnel-tab-relays"
          onClick={() => {
            setRunning(false);
            setActiveMode('relays');
          }}
          className={`inline-flex items-center gap-1.5 py-1.5 px-3 rounded-full font-medium transition-colors cursor-pointer whitespace-nowrap ${
            activeMode === 'relays'
              ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
              : 'text-[#8E877C] hover:text-[#F2EFE9]'
          }`}
        >
          <Globe className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Relais mondiaux</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeMode === 'stress'}
          data-testid="tunnel-tab-stress"
          onClick={() => setActiveMode('stress')}
          className={`inline-flex items-center gap-1.5 py-1.5 px-3 rounded-full font-medium transition-colors cursor-pointer whitespace-nowrap ${
            activeMode === 'stress'
              ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
              : 'text-[#8E877C] hover:text-[#F2EFE9]'
          }`}
        >
          <Activity className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Résistance DNS</span>
        </button>
      </div>

      {activeMode === 'relays' ? (
        <RelayLatencyChart onOpenVpnBuilder={onOpenVpnBuilder} />
      ) : (
      /* Main Live Tunnel Load & DNS Interception Section (Seamless Canvas) */
      <section
        aria-label="Simulation de test de charge du tunnel E2E et résistance DNS"
        className="space-y-6"
      >
        {/* Header Row */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 max-w-2xl min-w-0">
            <p className="text-xs font-mono text-[#38C693]">
              AES-256-GCM · Rejet d’altération 1-bit · Anti-interception DNS
            </p>
            <h2 className="font-display text-xl sm:text-2xl font-medium text-[#F2EFE9] tracking-tight">
              Test de charge du tunnel E2E
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <button
              type="button"
              data-testid="toggle-tunnel-tutorial"
              aria-expanded={tutorialOpen}
              onClick={() => setTutorialOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-full text-xs font-medium border transition-colors cursor-pointer whitespace-nowrap ${
                tutorialOpen
                  ? 'bg-[#22201C] border-[#38C693] text-[#38C693]'
                  : 'border-[#3A352E] text-[#F2EFE9] hover:bg-[#1F1D1A]'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tutorialOpen ? 'Masquer le tuto' : 'Tutoriel guidé'}</span>
            </button>

            {ticks.length > 0 && (
              <button
                type="button"
                onClick={handleReset}
                aria-label="Réinitialiser le graphique"
                className="inline-flex items-center justify-center w-9 h-9 rounded-full border border-[#3A352E] text-[#9B9488] hover:text-[#F2EFE9] hover:bg-[#1F1D1A] transition-colors cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}

            <button
              type="button"
              data-testid="tunnel-start-stop-btn"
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
              <span>{running ? 'Mettre en pause' : 'Lancer le test en direct'}</span>
            </button>
          </div>
        </div>

        {/* Interactive Guided 5-Step French Tutorial (Smooth CSS Grid Collapse) */}
        <div
          className={`grid transition-[grid-template-rows,opacity] duration-300 vigilys-ease-out ${
            tutorialOpen ? 'grid-rows-[1fr] opacity-100' : 'grid-rows-[0fr] opacity-0'
          }`}
          aria-hidden={!tutorialOpen}
        >
          <div className="overflow-hidden">
            <div
              data-testid="tunnel-tutorial-panel"
              className="p-5 rounded-2xl bg-[#12110F] border border-[#38C693]/35 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <p className="text-xs font-mono text-[#38C693]">
                    Tutoriel interactif · Étape {currentTutorial.step} / {TUNNEL_TUTORIAL_STEPS.length}
                  </p>
                  <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
                    {currentTutorial.step}. {currentTutorial.titleFr}
                  </h3>
                </div>

                {/* Direct Step Selector */}
                <div
                  role="tablist"
                  aria-label="Étapes du tutoriel tunnel E2E"
                  className="flex items-center gap-1.5"
                >
                  {TUNNEL_TUTORIAL_STEPS.map((s, idx) => (
                    <button
                      key={s.step}
                      type="button"
                      role="tab"
                      aria-selected={tutorialStepIdx === idx}
                      onClick={() => setTutorialStepIdx(idx)}
                      className={`w-7 h-7 rounded-full text-xs font-mono font-semibold transition-colors cursor-pointer ${
                        tutorialStepIdx === idx
                          ? 'bg-[#38C693] text-[#0E0D0C]'
                          : idx < tutorialStepIdx
                            ? 'bg-[#1F2A25] text-[#38C693]'
                            : 'bg-[#161513] border border-[#2E2A25] text-[#8E877C] hover:text-[#F2EFE9]'
                      }`}
                    >
                      {s.step}
                    </button>
                  ))}
                </div>
              </div>

              <p className="text-xs sm:text-sm text-[#CFC8BC] leading-relaxed">
                {currentTutorial.summaryFr}
              </p>

              <p className="text-xs font-mono text-[#9B9488] pt-2 border-t border-[#26231F]">
                À retenir : <span className="text-[#F2EFE9]">{currentTutorial.keyTakeawayFr}</span>
              </p>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={tutorialStepIdx === 0}
                    onClick={() => setTutorialStepIdx((i) => Math.max(0, i - 1))}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:text-[#F2EFE9] cursor-pointer disabled:opacity-35"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Précédent</span>
                  </button>
                  <button
                    type="button"
                    disabled={tutorialStepIdx === TUNNEL_TUTORIAL_STEPS.length - 1}
                    data-testid="tutorial-next-btn"
                    onClick={() =>
                      setTutorialStepIdx((i) =>
                        Math.min(TUNNEL_TUTORIAL_STEPS.length - 1, i + 1)
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer disabled:opacity-35"
                  >
                    <span>Suivant</span>
                    <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>

                {currentTutorial.actionLabelFr && (
                  <button
                    type="button"
                    data-testid="tutorial-action-btn"
                    onClick={handleTutorialAction}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>
                      {currentTutorial.actionType === 'switch_unprotected' && !protectedMode
                        ? 'Rétablir le tunnel E2E + DoH'
                        : currentTutorial.actionLabelFr}
                    </span>
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Live Configuration Controls: Protection Mode + Attack Scenario + Load Profile */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 pt-1">
          {/* Protection Toggle (Changeable LIVE during test!) */}
          <div className="lg:col-span-4 space-y-1.5">
            <p className="text-xs text-[#8E877C]">État du tunnel (modifiable en direct)</p>
            <div
              role="group"
              aria-label="Mode de protection du tunnel"
              className="grid grid-cols-2 p-1 rounded-2xl bg-[#0E0D0C] border border-[#26231F] gap-1"
            >
              <button
                type="button"
                aria-pressed={protectedMode}
                data-testid="mode-protected-btn"
                onClick={() => setProtectedMode(true)}
                className={`inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-xl text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  protectedMode
                    ? 'bg-[#38C693]/18 text-[#38C693] font-semibold'
                    : 'text-[#8E877C] hover:text-[#CFC8BC]'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Tunnel E2E</span>
              </button>
              <button
                type="button"
                aria-pressed={!protectedMode}
                data-testid="mode-unprotected-btn"
                onClick={() => setProtectedMode(false)}
                className={`inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-xl text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  !protectedMode
                    ? 'bg-[#E05A47]/18 text-[#E05A47] font-semibold'
                    : 'text-[#8E877C] hover:text-[#CFC8BC]'
                }`}
              >
                <ShieldOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>DNS clair</span>
              </button>
            </div>
          </div>

          {/* Attack Scenario Selector */}
          <div className="lg:col-span-5 space-y-1.5">
            <p className="text-xs text-[#8E877C]">Scénario d’interception DNS</p>
            <div
              role="group"
              aria-label="Scénario d'attaque DNS"
              className="grid grid-cols-3 p-1 rounded-2xl bg-[#0E0D0C] border border-[#26231F] gap-1"
            >
              {TUNNEL_ATTACK_SCENARIOS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={scenario === item.id}
                  onClick={() => setScenario(item.id)}
                  className={`px-2 py-2 rounded-xl text-[11px] font-medium transition-colors cursor-pointer truncate ${
                    scenario === item.id
                      ? 'bg-[#26231F] text-[#F2EFE9]'
                      : 'text-[#8E877C] hover:text-[#CFC8BC]'
                  }`}
                >
                  {item.shortLabelFr}
                </button>
              ))}
            </div>
          </div>

          {/* Load Intensity Selector */}
          <div className="lg:col-span-3 space-y-1.5">
            <p className="text-xs text-[#8E877C]">Intensité de charge</p>
            <select
              aria-label="Intensité de charge du tunnel"
              value={loadLevel}
              onChange={(e) => setLoadLevel(e.target.value as TunnelLoadLevel)}
              className="w-full px-3.5 py-2.5 text-xs font-mono rounded-2xl bg-[#0E0D0C] border border-[#26231F] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
            >
              {TUNNEL_LOAD_PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.labelFr}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Borderless Real-Time Dual-Layer Streaming Chart */}
        <div className="pt-4 border-t border-[#221F1B] space-y-3">
          {/* Chart Top Telemetry Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <span
                aria-hidden="true"
                className={`w-2 h-2 rounded-full shrink-0 ${
                  running
                    ? protectedMode
                      ? 'bg-[#38C693] vigilys-live-beacon'
                      : 'bg-[#E05A47] vigilys-live-beacon'
                    : 'bg-[#524C44]'
                }`}
              />
              <span className={`font-semibold truncate ${verdictColor}`} data-testid="tunnel-verdict">
                {summary.verdictLabelFr}
              </span>
            </div>

            {/* Clean Unboxed Legend */}
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-[#8E877C]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-[#38C693]" aria-hidden="true" />
                <span>Intégrité (%)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 border-t border-dashed border-[#E8A849]" aria-hidden="true" />
                <span>Latence AES-GCM (ms)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-xs bg-[#E05A47]/70" aria-hidden="true" />
                <span>Fuites DNS</span>
              </span>
            </div>
          </div>

          {/* Interactive SVG Streaming Viewport */}
          <div className="w-full overflow-hidden" data-testid="tunnel-load-chart">
            <svg
              viewBox={`0 0 ${chartGeometry.width} ${chartGeometry.height}`}
              className="w-full h-auto block"
              role="img"
              aria-label="Graphique temps réel de l'intégrité du tunnel chiffré, de la latence AES-256-GCM et des tentatives d'interception DNS"
              onMouseLeave={() => setHoveredTickIndex(null)}
            >
              <defs>
                <linearGradient id="vigilysTunnelAreaGreen" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38C693" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#38C693" stopOpacity="0" />
                </linearGradient>
                <linearGradient id="vigilysTunnelAreaRed" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#E05A47" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#E05A47" stopOpacity="0" />
                </linearGradient>
              </defs>

              {/* Reference Horizontal Grid Lines (100%, 50%, 0%) */}
              {[100, 50, 0].map((pct) => {
                const y =
                  chartGeometry.padTop +
                  chartGeometry.plotH -
                  (pct / 100) * chartGeometry.plotH;
                const msVal = Math.round((pct / 100) * chartGeometry.maxLatency);
                return (
                  <g key={pct}>
                    <line
                      x1={chartGeometry.padLeft}
                      y1={y}
                      x2={chartGeometry.width - chartGeometry.padRight}
                      y2={y}
                      stroke="#22201C"
                      strokeWidth="1"
                      strokeDasharray={pct === 0 ? 'none' : '3 5'}
                    />
                    <text
                      x={chartGeometry.padLeft - 8}
                      y={y + 3.5}
                      textAnchor="end"
                      fill="#7B756B"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {pct}%
                    </text>
                    <text
                      x={chartGeometry.width - chartGeometry.padRight + 8}
                      y={y + 3.5}
                      textAnchor="start"
                      fill="#8E7A55"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {msVal}ms
                    </text>
                  </g>
                );
              })}

              {/* Empty Idle Prompt inside Chart Viewport */}
              {ticks.length === 0 && (
                <g>
                  <line
                    x1={chartGeometry.padLeft}
                    y1={chartGeometry.padTop}
                    x2={chartGeometry.width - chartGeometry.padRight}
                    y2={chartGeometry.padTop}
                    stroke="#38C693"
                    strokeOpacity="0.25"
                    strokeDasharray="6 6"
                  />
                  <text
                    x={chartGeometry.width / 2}
                    y={chartGeometry.height / 2 - 4}
                    textAnchor="middle"
                    fill="#9B9488"
                    fontSize="12.5"
                    fontFamily="Manrope, sans-serif"
                  >
                    Cliquez sur « Lancer le test en direct » pour démarrer le flux AES-256-GCM
                  </text>
                  <text
                    x={chartGeometry.width / 2}
                    y={chartGeometry.height / 2 + 16}
                    textAnchor="middle"
                    fill="#6E685F"
                    fontSize="10.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {activeScenario.titleFr}
                  </text>
                </g>
              )}

              {/* Layer 1: Attack Impulse & DNS Leak Bars */}
              {chartGeometry.points.map((p) => {
                const baseBottom = chartGeometry.padTop + chartGeometry.plotH;
                const barW = Math.max(6, chartGeometry.plotW / MAX_WINDOW_TICKS - 6);
                return (
                  <g
                    key={`bar-${p.tick.tickIndex}`}
                    onMouseEnter={() => setHoveredTickIndex(p.tick.tickIndex)}
                    className="cursor-crosshair"
                  >
                    {/* Blocked DNS interception attempts (quiet charcoal/emerald impulse) */}
                    <rect
                      x={p.x - barW / 2}
                      y={baseBottom - p.barH}
                      width={barW}
                      height={p.barH}
                      rx="2"
                      fill={p.tick.leakedQueries > 0 ? '#5C2620' : '#23362F'}
                      opacity="0.85"
                    />
                    {/* Actual DNS leak spike when unprotected */}
                    {p.leakBarH > 0 && (
                      <rect
                        x={p.x - barW / 2}
                        y={baseBottom - p.leakBarH}
                        width={barW}
                        height={p.leakBarH}
                        rx="2"
                        fill="#E05A47"
                        opacity="0.92"
                      />
                    )}
                    {/* Invisible hover hit strip */}
                    <rect
                      x={p.x - barW}
                      y={chartGeometry.padTop}
                      width={barW * 2}
                      height={chartGeometry.plotH}
                      fill="transparent"
                    />
                  </g>
                );
              })}

              {/* Layer 2: Integrity Area & Primary Curve */}
              {chartGeometry.integrityArea && (
                <path
                  d={chartGeometry.integrityArea}
                  fill={
                    latestTick && !latestTick.protectedMode
                      ? 'url(#vigilysTunnelAreaRed)'
                      : 'url(#vigilysTunnelAreaGreen)'
                  }
                />
              )}
              {chartGeometry.integrityLine && (
                <path
                  d={chartGeometry.integrityLine}
                  fill="none"
                  stroke={curveStroke}
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )}

              {/* Layer 3: Real Web Crypto AES-256-GCM Latency Curve */}
              {chartGeometry.latencyLine && (
                <path
                  d={chartGeometry.latencyLine}
                  fill="none"
                  stroke="#E8A849"
                  strokeWidth="1.6"
                  strokeDasharray="4 4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  opacity="0.9"
                />
              )}

              {/* Active / Hovered Point Highlight */}
              {chartGeometry.points.length > 0 &&
                (() => {
                  const activePt =
                    (hoveredTickIndex !== null
                      ? chartGeometry.points.find((p) => p.tick.tickIndex === hoveredTickIndex)
                      : null) ?? chartGeometry.points[chartGeometry.points.length - 1];
                  return (
                    <g>
                      <line
                        x1={activePt.x}
                        y1={chartGeometry.padTop}
                        x2={activePt.x}
                        y2={chartGeometry.padTop + chartGeometry.plotH}
                        stroke="#3A352E"
                        strokeDasharray="2 3"
                      />
                      <circle
                        cx={activePt.x}
                        cy={activePt.yIntegrity}
                        r="4.5"
                        fill={activePt.tick.protectedMode ? '#38C693' : '#E05A47'}
                        stroke="#0E0D0C"
                        strokeWidth="2"
                      />
                      <circle
                        cx={activePt.x}
                        cy={activePt.yLatency}
                        r="3.2"
                        fill="#E8A849"
                        stroke="#0E0D0C"
                        strokeWidth="1.5"
                      />
                    </g>
                  );
                })()}

              {/* Bottom Time Axis Ticks */}
              {chartGeometry.points.length > 0 && (
                <g fill="#6E685F" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                  <text x={chartGeometry.padLeft} y={chartGeometry.height - 6} textAnchor="start">
                    {chartGeometry.points[0].tick.timeLabel}
                  </text>
                  <text
                    x={chartGeometry.width - chartGeometry.padRight}
                    y={chartGeometry.height - 6}
                    textAnchor="end"
                  >
                    {chartGeometry.points[chartGeometry.points.length - 1].tick.timeLabel}
                  </text>
                </g>
              )}
            </svg>
          </div>

          {/* Live Inspected Tick Readout Strip */}
          <div className="pt-2.5 border-t border-[#26231F] flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[#8E877C]">
            {inspectedTick ? (
              <>
                <span>
                  Cycle #{inspectedTick.tickIndex} ({inspectedTick.timeLabel}) ·{' '}
                  <strong
                    className={
                      inspectedTick.protectedMode ? 'text-[#38C693]' : 'text-[#E05A47]'
                    }
                  >
                    {inspectedTick.protectedMode ? 'Tunnel E2E actif' : 'DNS clair exposé'}
                  </strong>
                </span>
                <span>
                  {inspectedTick.blockedInterceptions}/{inspectedTick.attackAttempts} attaques
                  bloquées · {inspectedTick.tamperRejections} altérations 1-bit rejetées ·{' '}
                  {inspectedTick.cryptoLatencyMs.toFixed(1)} ms
                </span>
              </>
            ) : (
              <>
                <span>Scénario prêt : {activeScenario.titleFr}</span>
                <span>Astuce : ouvrez le Tutoriel guidé (5 étapes) pour une visite pas-à-pas.</span>
              </>
            )}
          </div>
        </div>

        {/* 4 Hairline-Divided Tabular KPI Readouts */}
        <div
          data-testid="tunnel-kpi-strip"
          className="pt-5 border-t border-[#221F1B] grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B] text-xs"
        >
          <div className="py-2 lg:py-0 lg:pr-5 space-y-1">
            <p className="text-[#8E877C]">Intégrité du tunnel</p>
            <p
              className={`font-mono tabular-nums text-base font-semibold ${
                ticks.length === 0
                  ? 'text-[#F2EFE9]'
                  : summary.totalLeaked === 0
                    ? 'text-[#38C693]'
                    : 'text-[#E05A47]'
              }`}
            >
              {ticks.length > 0 ? `${latestTick?.integrityPercent ?? 100}%` : '—'}
            </p>
            <p className="text-[11px] font-mono text-[#7B756B]">
              {ticks.length > 0
                ? `${summary.totalLeaked} fuite${summary.totalLeaked > 1 ? 's' : ''} DNS`
                : 'En attente'}
            </p>
          </div>

          <div className="py-2 lg:py-0 lg:px-5 space-y-1">
            <p className="text-[#8E877C]">Interceptions bloquées</p>
            <p className="font-mono tabular-nums text-base font-semibold text-[#F2EFE9]">
              {ticks.length > 0
                ? `${summary.totalBlocked.toLocaleString('fr-FR')} / ${summary.totalAttacks.toLocaleString('fr-FR')}`
                : '—'}
            </p>
            <p className="text-[11px] font-mono text-[#7B756B]">
              {ticks.length > 0
                ? `Taux ${summary.blockRatePercent}%`
                : 'AES-GCM + DNSSEC'}
            </p>
          </div>

          <div className="py-2 lg:py-0 lg:px-5 space-y-1">
            <p className="text-[#8E877C]">Latence AES-256-GCM</p>
            <p className="font-mono tabular-nums text-base font-semibold text-[#F2EFE9]">
              {ticks.length > 0 ? `${summary.avgLatencyMs.toFixed(1)} ms` : '—'}
            </p>
            <p className="text-[11px] font-mono text-[#7B756B]">
              {ticks.length > 0
                ? `p95 : ${summary.p95LatencyMs.toFixed(1)} ms · ${summary.totalTamperRejections} preuves`
                : 'Web Crypto réel'}
            </p>
          </div>

          <div className="py-2 lg:py-0 lg:pl-5 space-y-1">
            <p className="text-[#8E877C]">Débit chiffré</p>
            <p className="font-mono tabular-nums text-base font-semibold text-[#F2EFE9]">
              {ticks.length > 0 ? `${latestTick?.throughputRps ?? 0} req/s` : '—'}
            </p>
            <p className="text-[11px] font-mono text-[#7B756B]">
              {ticks.length > 0
                ? `${summary.totalPackets.toLocaleString('fr-FR')} paquets`
                : 'Pic en direct'}
            </p>
          </div>
        </div>

        {/* Inline Hairline Recommendation Strip */}
        <div className="pt-4 border-t border-[#221F1B] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            {summary.verdict === 'compromised' ? (
              <ShieldAlert className="w-4 h-4 text-[#E05A47] shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <Lock className="w-4 h-4 text-[#38C693] shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <p className="text-[#CFC8BC] leading-relaxed">{summary.recommendationFr}</p>
          </div>

          <div className="flex flex-wrap items-center gap-4 shrink-0">
            {onOpenLeakTest && (
              <button
                type="button"
                onClick={onOpenLeakTest}
                className="text-xs font-medium text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer whitespace-nowrap"
              >
                Sonde Fuite DNS
              </button>
            )}
            {onOpenVpnBuilder && (
              <button
                type="button"
                onClick={onOpenVpnBuilder}
                className="text-xs font-medium text-[#38C693] hover:underline cursor-pointer whitespace-nowrap"
              >
                VPN WireGuard →
              </button>
            )}
          </div>
        </div>
      </section>
      )}
    </div>
  );
}
