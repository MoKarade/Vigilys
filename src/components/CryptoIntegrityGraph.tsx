import React, { useEffect, useMemo, useState } from 'react';
import type {
  AuditedCryptoFlow,
  CryptoFlowCategory,
  CryptographicAuditCertificate,
} from '../utils/cryptoAudit';
import {
  computeCategoryIntegrityScores,
  type AuditIntegrityHistoryPoint,
} from '../utils/hardwareTelemetry';

interface CryptoIntegrityGraphProps {
  certificate: CryptographicAuditCertificate | null;
  history: AuditIntegrityHistoryPoint[];
  running: boolean;
  activeStepIndex: number;
  selectedCategory: CryptoFlowCategory | 'all';
  onSelectCategory: (category: CryptoFlowCategory | 'all') => void;
}

const STREAM_NODES: Array<{
  category: CryptoFlowCategory;
  label: string;
  sublabel: string;
  y: number;
  pathD: string;
  stepRange: [number, number];
}> = [
  {
    category: 'storage',
    label: 'Stockage',
    sublabel: 'AES-256-GCM · CSPRNG',
    y: 42,
    pathD: 'M 210 42 C 296 42, 322 128, 392 134',
    stepRange: [0, 7],
  },
  {
    category: 'transport',
    label: 'Transport',
    sublabel: 'X25519 · HMAC-SHA256',
    y: 106,
    pathD: 'M 210 106 C 292 106, 324 134, 392 136',
    stepRange: [4, 6],
  },
  {
    category: 'identity',
    label: 'Identité',
    sublabel: 'TOTP · FIDO2',
    y: 170,
    pathD: 'M 210 170 C 292 170, 324 140, 392 138',
    stepRange: [2, 3],
  },
  {
    category: 'recovery',
    label: 'Récupération',
    sublabel: 'Drive E2E · Shamir',
    y: 234,
    pathD: 'M 210 234 C 296 234, 322 146, 392 140',
    stepRange: [1, 5],
  },
];

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReduced(mq.matches);
    const handler = (e: MediaQueryListEvent) => setReduced(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);
  return reduced;
}

function useAnimatedNumber(target: number, durationMs = 650): number {
  const reducedMotion = usePrefersReducedMotion();
  const [display, setDisplay] = useState(target);

  useEffect(() => {
    if (reducedMotion) {
      setDisplay(target);
      return;
    }
    let rafId = 0;
    const startVal = display;
    const delta = target - startVal;
    if (delta === 0) return;

    const startTime = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - startTime) / durationMs);
      // Cubic ease-out settling curve
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(Math.round(startVal + delta * eased));
      if (t < 1) {
        rafId = window.requestAnimationFrame(tick);
      }
    };
    rafId = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(rafId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, reducedMotion]);

  return display;
}

function getCategoryColor(score: number, hasFailed: boolean, hasCert: boolean): string {
  if (!hasCert) return '#524C44';
  if (hasFailed) return '#E05A47';
  if (score >= 95) return '#38C693';
  return '#E8A849';
}

export function CryptoIntegrityGraph({
  certificate,
  history,
  running,
  activeStepIndex,
  selectedCategory,
  onSelectCategory,
}: CryptoIntegrityGraphProps) {
  const reducedMotion = usePrefersReducedMotion();
  const [hoveredCategory, setHoveredCategory] = useState<CryptoFlowCategory | null>(null);

  const flows: AuditedCryptoFlow[] = certificate?.flows ?? [];
  const categories = useMemo(() => computeCategoryIntegrityScores(flows), [flows]);
  const animatedOverall = useAnimatedNumber(certificate?.summary.integrityPercent ?? 0);

  const categoryMap = useMemo(() => {
    const map = new Map(categories.map((c) => [c.category, c]));
    return map;
  }, [categories]);

  // Build SVG sparkline geometry for real historical audit integrity runs
  const sparkline = useMemo(() => {
    const width = 320;
    const height = 78;
    const padX = 14;
    const padY = 12;
    const points = history.slice(-10);
    if (points.length === 0) return null;

    const coords = points.map((pt, idx) => {
      const x =
        points.length === 1
          ? width / 2
          : padX + (idx / (points.length - 1)) * (width - padX * 2);
      const clamped = Math.max(0, Math.min(100, pt.integrityPercent));
      const y = height - padY - (clamped / 100) * (height - padY * 2);
      return { x, y, pt };
    });

    const linePath = coords
      .map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
      .join(' ');
    const areaPath =
      coords.length > 1
        ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${height - 4} L ${coords[0].x.toFixed(1)} ${height - 4} Z`
        : '';

    return { width, height, coords, linePath, areaPath };
  }, [history]);

  return (
    <section
      aria-label="Visualisation des flux chiffrés et graphique d'intégrité"
      data-testid="crypto-integrity-graph"
      className="grid grid-cols-1 lg:grid-cols-12 gap-6"
    >
      {/* LEFT: Animated Live Encrypted Data Flow Topology */}
      <div className="lg:col-span-7 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 flex flex-col justify-between gap-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
              Topologie des flux chiffrés E2E
            </h2>
            <p className="text-xs text-[#9B9488]">
              {running
                ? 'Injection des preuves cryptographiques en direct…'
                : 'Sélectionnez un canal pour filtrer les flux vérifiés ci-dessous.'}
            </p>
          </div>
          {selectedCategory !== 'all' && (
            <button
              type="button"
              onClick={() => onSelectCategory('all')}
              className="text-xs font-medium text-[#38C693] hover:underline cursor-pointer whitespace-nowrap"
            >
              Afficher les 4 canaux
            </button>
          )}
        </div>

        {/* Precision Animated SVG Flow Graph */}
        <div className="w-full overflow-hidden rounded-2xl bg-[#12110F] border border-[#26231F] p-2 sm:p-3">
          <svg
            viewBox="0 0 560 276"
            className="w-full h-auto block"
            role="img"
            aria-label="Schéma animé des 4 canaux chiffrés convergeant vers le sceau ECDSA P-256"
          >
            <defs>
              <radialGradient id="vigilysSealGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#38C693" stopOpacity="0.22" />
                <stop offset="100%" stopColor="#38C693" stopOpacity="0" />
              </radialGradient>
            </defs>

            {/* Subtle background grid lines */}
            <g stroke="#1F1C18" strokeWidth="1" opacity="0.7">
              <line x1="252" y1="16" x2="252" y2="260" strokeDasharray="2 6" />
              <line x1="336" y1="16" x2="336" y2="260" strokeDasharray="2 6" />
            </g>

            {/* Animated Bezier Encrypted Streams */}
            {STREAM_NODES.map((node, idx) => {
              const metric = categoryMap.get(node.category);
              const score = metric?.scorePercent ?? 0;
              const hasFailed = (metric?.failed ?? 0) > 0;
              const isHighlighted =
                selectedCategory === node.category || hoveredCategory === node.category;
              const isAuditingNode =
                running &&
                (activeStepIndex === node.stepRange[0] ||
                  activeStepIndex === node.stepRange[1] ||
                  activeStepIndex % 4 === idx);
              const strokeColor = isAuditingNode
                ? '#38C693'
                : getCategoryColor(score, hasFailed, Boolean(certificate));
              const dimmed =
                selectedCategory !== 'all' && selectedCategory !== node.category && !running;

              return (
                <g
                  key={node.category}
                  style={{
                    opacity: dimmed ? 0.32 : 1,
                    transition: 'opacity 220ms cubic-bezier(0.16, 1, 0.3, 1)',
                  }}
                >
                  {/* Base conduit */}
                  <path
                    d={node.pathD}
                    fill="none"
                    stroke="#26231F"
                    strokeWidth={isHighlighted ? 3 : 2}
                    strokeLinecap="round"
                  />

                  {/* Animated encrypted packet dash stream */}
                  <path
                    d={node.pathD}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={isAuditingNode || isHighlighted ? 2.5 : 1.75}
                    strokeLinecap="round"
                    className={
                      isAuditingNode
                        ? 'vigilys-flow-dash-active'
                        : certificate && !hasFailed
                          ? 'vigilys-flow-dash'
                          : ''
                    }
                    style={{
                      transition: 'stroke 320ms cubic-bezier(0.16, 1, 0.3, 1)',
                    }}
                  />

                  {/* Gliding encrypted packet photon along curve (respects reduced motion) */}
                  {!reducedMotion && (running || (certificate && !hasFailed)) && (
                    <circle
                      r={isAuditingNode ? 3.8 : 2.6}
                      fill={strokeColor}
                      opacity={isAuditingNode ? 1 : 0.88}
                    >
                      <animateMotion
                        dur={isAuditingNode ? '1.15s' : `${2.4 + idx * 0.35}s`}
                        repeatCount="indefinite"
                        path={node.pathD}
                      />
                    </circle>
                  )}

                  {/* Source Channel Node Box */}
                  <g
                    onClick={() =>
                      onSelectCategory(
                        selectedCategory === node.category ? 'all' : node.category
                      )
                    }
                    onMouseEnter={() => setHoveredCategory(node.category)}
                    onMouseLeave={() => setHoveredCategory(null)}
                    className="cursor-pointer"
                  >
                    <rect
                      x="12"
                      y={node.y - 22}
                      width="198"
                      height="44"
                      rx="14"
                      fill={isHighlighted ? '#1C1B18' : '#161513'}
                      stroke={isHighlighted || isAuditingNode ? strokeColor : '#2A2723'}
                      strokeWidth={isHighlighted || isAuditingNode ? 1.5 : 1}
                      style={{
                        transition: 'stroke 200ms ease, fill 200ms ease',
                      }}
                    />
                    <circle cx="28" cy={node.y} r="4" fill={strokeColor} />
                    <text
                      x="40"
                      y={node.y - 3}
                      fill="#F2EFE9"
                      fontSize="12"
                      fontWeight="600"
                      fontFamily="Manrope, sans-serif"
                    >
                      {node.label}
                    </text>
                    <text
                      x="40"
                      y={node.y + 12}
                      fill="#8E877C"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.sublabel}
                    </text>
                    {certificate && (
                      <text
                        x="198"
                        y={node.y - 3}
                        textAnchor="end"
                        fill={strokeColor}
                        fontSize="10.5"
                        fontWeight="600"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {score}%
                      </text>
                    )}
                  </g>
                </g>
              );
            })}

            {/* Central ECDSA P-256 + Merkle Root Hub */}
            <g transform="translate(468, 138)">
              <circle r="66" fill="url(#vigilysSealGlow)" />
              <circle
                r="52"
                fill="#161513"
                stroke={running ? '#38C693' : certificate ? '#38C693' : '#2A2723'}
                strokeOpacity={certificate || running ? 0.55 : 1}
                strokeWidth="1.5"
              />
              {/* Rotating verification arc during live audit */}
              <circle
                r="58"
                fill="none"
                stroke="#38C693"
                strokeWidth="1.5"
                strokeDasharray={running ? '22 18' : '4 8'}
                strokeOpacity={running ? 0.9 : 0.3}
                className={running ? 'vigilys-radar-ring' : ''}
              />
              <text
                y="-11"
                textAnchor="middle"
                fill="#8E877C"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                SCEAU E2E
              </text>
              <text
                y="10"
                textAnchor="middle"
                fill="#F2EFE9"
                fontSize="22"
                fontWeight="600"
                fontFamily="Fraunces, serif"
              >
                {certificate ? `${animatedOverall}%` : running ? '…' : '—'}
              </text>
              <text
                y="26"
                textAnchor="middle"
                fill="#38C693"
                fontSize="9"
                fontFamily="JetBrains Mono, monospace"
              >
                ECDSA P-256
              </text>
            </g>
          </svg>
        </div>

        {/* Accessible Category Channel Selector Buttons (keyboard + mobile parity with SVG nodes) */}
        <div
          role="group"
          aria-label="Filtrer par canal chiffré"
          className="flex flex-wrap items-center gap-2"
        >
          {STREAM_NODES.map((node) => {
            const metric = categoryMap.get(node.category);
            const active = selectedCategory === node.category;
            return (
              <button
                key={node.category}
                type="button"
                aria-pressed={active}
                onClick={() => onSelectCategory(active ? 'all' : node.category)}
                data-testid={`channel-filter-${node.category}`}
                className={`px-3 py-1.5 rounded-full text-xs font-medium transition-colors duration-200 whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                    : 'bg-[#12110F] border border-[#26231F] text-[#CFC8BC] hover:border-[#3A352E]'
                }`}
              >
                <span>{node.label}</span>
                {certificate && metric && (
                  <span className="ml-1.5 font-mono tabular-nums opacity-80">
                    {metric.certified}/{metric.total}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* RIGHT: Animated Category Integrity Bars & Real Historical Trajectory */}
      <div className="lg:col-span-5 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 flex flex-col justify-between gap-5">
        <div className="space-y-1">
          <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
            Graphique d’intégrité par pilier
          </h2>
          <p className="text-xs text-[#9B9488]">
            Mesures cryptographiques réelles et évolution des audits signés.
          </p>
        </div>

        {/* 4 Smoothly Animated Horizontal Integrity Meters */}
        <div className="space-y-3.5" data-testid="integrity-pillar-bars">
          {categories.map((cat, idx) => {
            const barColor =
              !certificate
                ? 'bg-[#2E2A25]'
                : cat.failed > 0
                  ? 'bg-[#E05A47]'
                  : cat.scorePercent >= 95
                    ? 'bg-[#38C693]'
                    : 'bg-[#E8A849]';
            const widthPct = certificate ? Math.max(4, cat.scorePercent) : 0;

            return (
              <div key={cat.category} className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-[#F2EFE9]">{cat.labelFr}</span>
                  <div className="flex items-center gap-2 font-mono tabular-nums text-[11px]">
                    <span className="text-[#8E877C]">
                      {certificate ? `${cat.avgDurationMs} ms` : '—'}
                    </span>
                    <span className="text-[#F2EFE9] font-semibold">
                      {certificate ? `${cat.scorePercent}%` : '—'}
                    </span>
                  </div>
                </div>
                <div className="h-2 w-full rounded-full bg-[#0E0D0C] border border-[#26231F] overflow-hidden">
                  <div
                    className={`h-full rounded-full ${barColor} transition-all duration-700 vigilys-ease-out`}
                    style={{
                      width: `${widthPct}%`,
                      transitionDelay: `${idx * 65}ms`,
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>

        {/* Historical Signed Audit Trajectory Sparkline */}
        <div className="pt-4 border-t border-[#26231F] space-y-2">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="text-[#9B9488]">Historique des audits signés</span>
            <span className="font-mono tabular-nums text-[11px] text-[#8E877C]">
              {history.length} audit{history.length > 1 ? 's' : ''}
            </span>
          </div>

          <div
            data-testid="audit-history-sparkline"
            className="rounded-2xl bg-[#12110F] border border-[#26231F] px-3 py-2.5"
          >
            {sparkline ? (
              <svg
                viewBox={`0 0 ${sparkline.width} ${sparkline.height}`}
                className="w-full h-20 block"
                role="img"
                aria-label={`Évolution de l'intégrité cryptographique sur ${history.length} audits`}
              >
                <defs>
                  <linearGradient id="vigilysAuditArea" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38C693" stopOpacity="0.32" />
                    <stop offset="100%" stopColor="#38C693" stopOpacity="0" />
                  </linearGradient>
                </defs>
                {/* Reference 100% baseline */}
                <line
                  x1="12"
                  y1="12"
                  x2={sparkline.width - 12}
                  y2="12"
                  stroke="#38C693"
                  strokeOpacity="0.22"
                  strokeDasharray="3 4"
                />
                {sparkline.areaPath && (
                  <path d={sparkline.areaPath} fill="url(#vigilysAuditArea)" />
                )}
                <path
                  d={sparkline.linePath}
                  fill="none"
                  stroke="#38C693"
                  strokeWidth="2.25"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  style={{ transition: 'all 500ms cubic-bezier(0.16, 1, 0.3, 1)' }}
                />
                {sparkline.coords.map((c, idx) => {
                  const isLast = idx === sparkline.coords.length - 1;
                  return (
                    <g key={c.pt.certificateId}>
                      <circle
                        cx={c.x}
                        cy={c.y}
                        r={isLast ? 4.5 : 3}
                        fill={isLast ? '#38C693' : '#161513'}
                        stroke="#38C693"
                        strokeWidth="1.75"
                      >
                        <title>
                          {c.pt.timeLabel} · {c.pt.integrityPercent}% ({c.pt.certifiedCount}/
                          {c.pt.totalFlows} flux)
                        </title>
                      </circle>
                      {isLast && (
                        <text
                          x={Math.min(sparkline.width - 28, Math.max(28, c.x))}
                          y={Math.max(18, c.y - 9)}
                          textAnchor="middle"
                          fill="#F2EFE9"
                          fontSize="10"
                          fontWeight="600"
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {c.pt.integrityPercent}%
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            ) : (
              <div className="h-20 flex items-center justify-center text-xs text-[#7B756B]">
                Lancez un premier audit pour tracer la courbe d’intégrité.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
