import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowUpRight,
  AtSign,
  Cloud,
  KeyRound,
  Radar,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ConnectedService } from '../types/security';
import type { AccountsPortfolioSummary } from '../utils/accountsHub';
import {
  buildShieldHubTopology,
  SHIELD_CENTER_X,
  SHIELD_CENTER_Y,
  SHIELD_VIEWBOX_HEIGHT,
  SHIELD_VIEWBOX_WIDTH,
  type ShieldFiberTone,
  type ShieldNodeKind,
  type ShieldOrbitNode,
} from '../utils/shieldConnections';

interface AccountIdentityMeshProps {
  services: ConnectedService[];
  portfolio: AccountsPortfolioSummary;
  globalScore: number | null;
  activeAlertsCount: number;
  criticalAlertsCount: number;
  googleConnected: boolean;
  pulseNonce?: number;
  onSelectService: (serviceId: string) => void;
  onFocusEmails: () => void;
  onGoogleAction: () => void;
  onFocusServices: () => void;
  onOpenBreaches: () => void;
}

function toneColor(tone: ShieldFiberTone): string {
  if (tone === 'alert') return '#E05A47';
  if (tone === 'watch') return '#E8A849';
  if (tone === 'good') return '#38C693';
  return '#38C693';
}

function toneTextClass(tone: ShieldFiberTone): string {
  if (tone === 'alert') return 'text-[#E05A47]';
  if (tone === 'watch') return 'text-[#E8A849]';
  if (tone === 'good') return 'text-[#38C693]';
  return 'text-[#8E877C]';
}

function iconForNode(
  kind: ShieldNodeKind
): React.ComponentType<{ className?: string; style?: React.CSSProperties }> {
  if (kind === 'google') return Cloud;
  if (kind === 'identity') return AtSign;
  if (kind === 'breaches') return Radar;
  return KeyRound;
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReduced(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReduced(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return reduced;
}

/**
 * Living Central Shield <-> Connected Accounts Constellation.
 * Every connected service radiates a curved cubic-Bezier optical fiber directly
 * into the central shield core with staggered, smooth comet impulses and
 * interactive spotlighting.
 */
export function AccountIdentityMesh({
  services,
  portfolio,
  globalScore,
  activeAlertsCount,
  criticalAlertsCount,
  googleConnected,
  pulseNonce = 0,
  onSelectService,
  onFocusEmails,
  onGoogleAction,
  onFocusServices,
  onOpenBreaches,
}: AccountIdentityMeshProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [shieldFocused, setShieldFocused] = useState(false);
  const [waveNonce, setWaveNonce] = useState(0);
  const [pulseCaption, setPulseCaption] = useState<string | null>(null);
  const prefersReducedMotion = usePrefersReducedMotion();

  const topology = useMemo(
    () =>
      buildShieldHubTopology({
        services,
        portfolio,
        globalScore,
        googleConnected,
        activeAlertsCount,
        criticalAlertsCount,
      }),
    [
      services,
      portfolio,
      globalScore,
      googleConnected,
      activeAlertsCount,
      criticalAlertsCount,
    ]
  );

  // Trigger a calm radial wave whenever external account actions harden or link a service
  useEffect(() => {
    if (pulseNonce <= 0) return;
    setWaveNonce((n) => n + 1);
  }, [pulseNonce]);

  useEffect(() => {
    if (!pulseCaption) return;
    const timer = window.setTimeout(() => setPulseCaption(null), 2600);
    return () => window.clearTimeout(timer);
  }, [pulseCaption]);

  const handleNodeActivate = (node: ShieldOrbitNode) => {
    if (node.serviceId) {
      onSelectService(node.serviceId);
      return;
    }
    if (node.kind === 'google') {
      onGoogleAction();
    } else if (node.kind === 'identity') {
      onFocusEmails();
    } else if (node.kind === 'breaches') {
      onOpenBreaches();
    } else {
      onFocusServices();
    }
  };

  const handleShieldPulse = () => {
    setWaveNonce((n) => n + 1);
    const totalLinks = topology.nodes.length;
    setPulseCaption(
      `Impulsion vérifiée · ${totalLinks} liaison${totalLinks > 1 ? 's' : ''} reliée${totalLinks > 1 ? 's' : ''} au bouclier`
    );
  };

  const shieldAccent = toneColor(topology.shieldTone);
  const hoveredNode = topology.nodes.find((n) => n.id === hoveredId) ?? null;

  const activeCaption =
    hoveredNode?.hint ||
    pulseCaption ||
    (shieldFocused
      ? 'Cliquez sur le bouclier pour envoyer une onde de vérification sur tous les comptes'
      : topology.hiddenOverflowCount > 0
        ? `Bouclier central actif · +${topology.hiddenOverflowCount} autre${topology.hiddenOverflowCount > 1 ? 's' : ''} compte${topology.hiddenOverflowCount > 1 ? 's' : ''} synchronisé${topology.hiddenOverflowCount > 1 ? 's' : ''}`
        : 'Flux optique en direct · chaque compte est relié au bouclier central');

  const ShieldCoreIcon =
    topology.shieldTone === 'alert'
      ? ShieldAlert
      : topology.shieldTone === 'good'
        ? ShieldCheck
        : Shield;

  return (
    <section
      aria-label="Constellation des comptes reliés au bouclier central"
      data-testid="account-identity-mesh"
      className="py-6 space-y-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-xs font-mono text-[#8E877C] transition-opacity duration-200">
          {activeCaption}
        </span>
        {topology.connectedCount > 0 && (
          <span className="text-[11px] font-mono tabular-nums text-[#38C693]">
            {topology.connectedCount} connecté{topology.connectedCount > 1 ? 's' : ''}
          </span>
        )}
      </div>

      {/* DESKTOP & TABLET (md+): Pixel-locked Central Shield <-> Curved Optical Fiber Constellation */}
      <div
        className="hidden md:block relative w-full max-w-[960px] mx-auto aspect-[960/236]"
        data-testid="shield-constellation-desktop"
      >
        <svg
          viewBox={`0 0 ${SHIELD_VIEWBOX_WIDTH} ${SHIELD_VIEWBOX_HEIGHT}`}
          preserveAspectRatio="xMidYMid meet"
          aria-hidden="true"
          className="pointer-events-none w-full h-full overflow-visible"
        >
          <defs>
            <radialGradient id="vigilys-shield-core-aura" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={shieldAccent} stopOpacity="0.22" />
              <stop offset="55%" stopColor={shieldAccent} stopOpacity="0.06" />
              <stop offset="100%" stopColor={shieldAccent} stopOpacity="0" />
            </radialGradient>

            {topology.nodes.map((node) => {
              const accent = toneColor(node.tone);
              const endX =
                node.side === 'left' ? SHIELD_CENTER_X - 46 : SHIELD_CENTER_X + 46;
              return (
                <linearGradient
                  key={`grad-${node.id}`}
                  id={`vigilys-fiber-grad-${node.id}`}
                  gradientUnits="userSpaceOnUse"
                  x1={node.x}
                  y1={node.y}
                  x2={endX}
                  y2={SHIELD_CENTER_Y}
                >
                  <stop offset="0%" stopColor={accent} stopOpacity="0.9" />
                  <stop offset="58%" stopColor={accent} stopOpacity="0.55" />
                  <stop offset="100%" stopColor={shieldAccent} stopOpacity="0.88" />
                </linearGradient>
              );
            })}
          </defs>

          {/* Ambient Shield Aura & Quiet Concentric Orbital Rings */}
          <circle
            cx={SHIELD_CENTER_X}
            cy={SHIELD_CENTER_Y}
            r="96"
            fill="url(#vigilys-shield-core-aura)"
          />
          <circle
            cx={SHIELD_CENTER_X}
            cy={SHIELD_CENTER_Y}
            r="74"
            fill="none"
            stroke="#1D1B18"
            strokeWidth="1"
            strokeDasharray="2 6"
          />
          <circle
            cx={SHIELD_CENTER_X}
            cy={SHIELD_CENTER_Y}
            r="56"
            fill="none"
            stroke={shieldAccent}
            strokeOpacity="0.22"
            strokeWidth="1"
            className="vigilys-halo-breathe"
            style={{ transformOrigin: `${SHIELD_CENTER_X}px ${SHIELD_CENTER_Y}px` }}
          />
          {/* Quiet continuous orbital sweep arc */}
          <circle
            cx={SHIELD_CENTER_X}
            cy={SHIELD_CENTER_Y}
            r="52"
            fill="none"
            stroke={shieldAccent}
            strokeOpacity="0.45"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeDasharray="28 300"
            className="vigilys-radar-ring"
            style={{ transformOrigin: `${SHIELD_CENTER_X}px ${SHIELD_CENTER_Y}px` }}
          />

          {/* Triggerable Outward Defense Wave Ring */}
          {waveNonce > 0 && !prefersReducedMotion && (
            <circle
              key={`wave-${waveNonce}`}
              cx={SHIELD_CENTER_X}
              cy={SHIELD_CENTER_Y}
              r="48"
              fill="none"
              stroke={shieldAccent}
              strokeWidth="1.8"
              className="vigilys-shield-wave"
              style={{ transformOrigin: `${SHIELD_CENTER_X}px ${SHIELD_CENTER_Y}px` }}
            />
          )}

          {/* Curved Cubic-Bezier Optical Fibers + Precision Motion Comets */}
          {topology.nodes.map((node) => {
            const accent = toneColor(node.tone);
            const isHi = hoveredId === node.id || shieldFocused;
            const isDim = hoveredId !== null && hoveredId !== node.id;
            const effectiveOpacity = isDim
              ? 0.16
              : isHi
                ? 1
                : node.tone === 'ready'
                  ? 0.45
                  : 0.84;
            const durSec = isHi ? Number((node.durationSec * 0.6).toFixed(2)) : node.durationSec;
            const shieldEntryX =
              node.side === 'left' ? SHIELD_CENTER_X - 46 : SHIELD_CENTER_X + 46;
            const shieldEntryY =
              SHIELD_CENTER_Y + (node.y - SHIELD_CENTER_Y) * 0.16;

            return (
              <g
                key={node.id}
                style={{
                  opacity: effectiveOpacity,
                  transition: 'opacity 240ms cubic-bezier(0.16, 1, 0.3, 1)',
                }}
              >
                {/* Layer 1: Quiet Obsidian Conduit Track */}
                <path
                  d={node.pathToShield}
                  fill="none"
                  stroke="#1E1C19"
                  strokeWidth="1.6"
                  strokeLinecap="round"
                />

                {/* Layer 2: Continuous Silk Gradient Fiber */}
                <path
                  d={node.pathToShield}
                  fill="none"
                  stroke={`url(#vigilys-fiber-grad-${node.id})`}
                  strokeWidth={isHi ? '2.1' : '1.25'}
                  strokeOpacity={isHi ? '0.92' : '0.52'}
                  strokeLinecap="round"
                />

                {/* Layer 3: Subtle Micro-Dash Energy Drift */}
                <path
                  d={node.pathToShield}
                  fill="none"
                  stroke={accent}
                  strokeWidth={isHi ? '1.6' : '1.05'}
                  strokeOpacity={isHi ? '0.9' : '0.42'}
                  strokeLinecap="round"
                  className={isHi ? 'vigilys-dash-silk-fast' : 'vigilys-dash-silk'}
                />

                {/* Layer 4: Tapered Dual-Layer Optical Comet Gliding Exactly Along Curve */}
                {!prefersReducedMotion && (
                  <g>
                    <ellipse
                      cx="0"
                      cy="0"
                      rx={isHi ? '10.5' : '8.2'}
                      ry={isHi ? '3.4' : '2.6'}
                      fill={accent}
                      fillOpacity="0.26"
                    />
                    <ellipse
                      cx="0.6"
                      cy="0"
                      rx={isHi ? '5.2' : '4'}
                      ry={isHi ? '1.8' : '1.45'}
                      fill={accent}
                      fillOpacity="0.92"
                    />
                    <ellipse
                      cx="1.4"
                      cy="0"
                      rx={isHi ? '2.4' : '1.8'}
                      ry="1.05"
                      fill="#F2EFE9"
                      fillOpacity="0.95"
                    />
                    <animateMotion
                      dur={`${durSec}s`}
                      begin={`${node.delaySec}s`}
                      repeatCount="indefinite"
                      rotate="auto"
                      calcMode="spline"
                      keyPoints="0;1"
                      keyTimes="0;1"
                      keySplines="0.42 0.04 0.24 1"
                      path={node.pathToShield}
                    />
                    <animate
                      attributeName="opacity"
                      values="0;1;1;0"
                      keyTimes="0;0.14;0.84;1"
                      dur={`${durSec}s`}
                      begin={`${node.delaySec}s`}
                      repeatCount="indefinite"
                    />
                  </g>
                )}

                {/* Secondary harmonic comet when focused/hovered for effortless tactile feedback */}
                {!prefersReducedMotion && isHi && (
                  <g>
                    <ellipse cx="0" cy="0" rx="6.5" ry="2.2" fill={accent} fillOpacity="0.24" />
                    <ellipse cx="0.8" cy="0" rx="2.8" ry="1.1" fill="#F2EFE9" fillOpacity="0.88" />
                    <animateMotion
                      dur={`${durSec}s`}
                      begin={`${Number((node.delaySec + durSec * 0.5).toFixed(2))}s`}
                      repeatCount="indefinite"
                      rotate="auto"
                      calcMode="spline"
                      keyPoints="0;1"
                      keyTimes="0;1"
                      keySplines="0.42 0.04 0.24 1"
                      path={node.pathToShield}
                    />
                    <animate
                      attributeName="opacity"
                      values="0;0.88;0.88;0"
                      keyTimes="0;0.16;0.82;1"
                      dur={`${durSec}s`}
                      begin={`${Number((node.delaySec + durSec * 0.5).toFixed(2))}s`}
                      repeatCount="indefinite"
                    />
                  </g>
                )}

                {/* Precision Socket Pin at Node Endpoint & Arrival Pin on Shield Rim */}
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={isHi ? '5.2' : '4'}
                  fill="#0E0D0C"
                  stroke={accent}
                  strokeWidth={isHi ? '1.8' : '1.3'}
                />
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={isHi ? '2.2' : '1.6'}
                  fill={accent}
                />
                <circle
                  cx={shieldEntryX}
                  cy={shieldEntryY}
                  r={isHi ? '2.6' : '1.9'}
                  fill={shieldAccent}
                  fillOpacity={isHi ? '0.95' : '0.68'}
                />
              </g>
            );
          })}
        </svg>

        {/* Interactive Satellite Account Nodes Positioned Flush With Their Fiber Sockets */}
        <div className="absolute inset-0 z-10">
          {topology.nodes.map((node) => {
            const Icon = iconForNode(node.kind);
            const accent = toneColor(node.tone);
            const isHi = hoveredId === node.id;
            const isDim = hoveredId !== null && hoveredId !== node.id;
            const topPct = (node.y / SHIELD_VIEWBOX_HEIGHT) * 100;

            const positionStyle: React.CSSProperties =
              node.side === 'left'
                ? {
                    top: `${topPct}%`,
                    right: `${((SHIELD_VIEWBOX_WIDTH - node.x + 14) / SHIELD_VIEWBOX_WIDTH) * 100}%`,
                    maxWidth: `${((node.x - 16) / SHIELD_VIEWBOX_WIDTH) * 100}%`,
                  }
                : {
                    top: `${topPct}%`,
                    left: `${((node.x + 14) / SHIELD_VIEWBOX_WIDTH) * 100}%`,
                    maxWidth: `${((SHIELD_VIEWBOX_WIDTH - node.x - 16) / SHIELD_VIEWBOX_WIDTH) * 100}%`,
                  };

            return (
              <button
                key={node.id}
                type="button"
                data-testid={`shield-node-${node.id}`}
                onClick={() => handleNodeActivate(node)}
                onMouseEnter={() => setHoveredId(node.id)}
                onMouseLeave={() => setHoveredId(null)}
                onFocus={() => setHoveredId(node.id)}
                onBlur={() => setHoveredId(null)}
                style={positionStyle}
                className={`group absolute -translate-y-1/2 flex items-center gap-2.5 px-2.5 py-1.5 rounded-xl transition-all duration-200 vigilys-ease-out cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#38C693] ${
                  node.side === 'left' ? 'flex-row-reverse text-right' : 'flex-row text-left'
                } ${isDim ? 'opacity-40' : 'opacity-100'} ${
                  isHi ? 'bg-[#161512]/90' : 'hover:bg-[#141311]/70'
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`w-8 h-8 rounded-full bg-[#0E0D0C] border flex items-center justify-center shrink-0 transition-transform duration-200 vigilys-ease-out ${
                    isHi ? 'scale-110' : 'group-hover:scale-105'
                  }`}
                  style={{
                    borderColor: isHi || node.tone !== 'ready' ? accent : '#2C2823',
                  }}
                >
                  <Icon
                    className="w-3.5 h-3.5 transition-colors"
                    style={{
                      color: isHi || node.tone !== 'ready' ? accent : '#CFC8BC',
                    }}
                  />
                </span>

                <span className="min-w-0 leading-tight">
                  <span
                    className={`flex items-center gap-1 text-xs font-medium text-[#F2EFE9] group-hover:text-white transition-colors ${
                      node.side === 'left' ? 'justify-end' : 'justify-start'
                    }`}
                  >
                    <span className="truncate">{node.label}</span>
                    <ArrowUpRight
                      className="w-3 h-3 shrink-0 text-[#756E64] group-hover:text-[#38C693] transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                      aria-hidden="true"
                    />
                  </span>
                  <span
                    className={`block text-[10px] font-mono tabular-nums truncate mt-0.5 ${toneTextClass(
                      node.tone
                    )}`}
                  >
                    {node.metric}
                  </span>
                </span>
              </button>
            );
          })}

          {/* Central Living Shield Core */}
          <button
            type="button"
            data-testid="central-shield-core"
            aria-label="Bouclier central · envoyer une impulsion de vérification"
            onClick={handleShieldPulse}
            onMouseEnter={() => setShieldFocused(true)}
            onMouseLeave={() => setShieldFocused(false)}
            onFocus={() => setShieldFocused(true)}
            onBlur={() => setShieldFocused(false)}
            className="group absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 w-[88px] h-[88px] rounded-full bg-[#0E0D0C] border flex flex-col items-center justify-center transition-transform duration-300 vigilys-ease-out hover:scale-105 active:scale-95 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#38C693]"
            style={{
              borderColor: shieldFocused ? '#F2EFE9' : shieldAccent,
              boxShadow: `0 0 28px -8px ${shieldAccent}55`,
            }}
          >
            <ShieldCoreIcon
              className="w-5 h-5 transition-transform duration-300 group-hover:scale-110"
              style={{ color: shieldAccent }}
              aria-hidden="true"
            />
            <span className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-[#F2EFE9]">
              {topology.shieldScore !== null ? `${topology.shieldScore}%` : 'Actif'}
            </span>
            <span className="text-[9px] font-mono uppercase tracking-[0.12em] text-[#8E877C]">
              Bouclier
            </span>
          </button>
        </div>
      </div>

      {/* MOBILE (< md): Compact Central Shield Flowing into 2-Column Connected Nodes */}
      <div className="md:hidden flex flex-col items-center" data-testid="shield-constellation-mobile">
        <button
          type="button"
          onClick={handleShieldPulse}
          aria-label="Bouclier central · vérifier les liaisons"
          className="relative w-20 h-20 rounded-full bg-[#0E0D0C] border flex flex-col items-center justify-center cursor-pointer active:scale-95 transition-transform"
          style={{
            borderColor: shieldAccent,
            boxShadow: `0 0 22px -8px ${shieldAccent}55`,
          }}
        >
          <ShieldCoreIcon className="w-4 h-4" style={{ color: shieldAccent }} aria-hidden="true" />
          <span className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-[#F2EFE9]">
            {topology.shieldScore !== null ? `${topology.shieldScore}%` : 'Actif'}
          </span>
          <span className="text-[9px] font-mono uppercase tracking-[0.1em] text-[#8E877C]">
            Bouclier
          </span>
        </button>

        {/* Animated Vertical Optical Spine */}
        <div aria-hidden="true" className="relative w-px h-6 bg-[#24201C] overflow-hidden">
          <span className="absolute inset-x-0 top-0 h-3 bg-gradient-to-b from-transparent via-[#38C693] to-transparent vigilys-spine-impulse" />
        </div>

        <div className="w-full grid grid-cols-2 gap-2.5 border-t border-[#221F1B] pt-3">
          {topology.nodes.map((node) => {
            const Icon = iconForNode(node.kind);
            const accent = toneColor(node.tone);
            return (
              <button
                key={node.id}
                type="button"
                onClick={() => handleNodeActivate(node)}
                className="flex items-center gap-2.5 px-2.5 py-2 rounded-xl border border-[#1E1C19] bg-[#12110F] text-left cursor-pointer active:scale-[0.98] transition-colors hover:border-[#38C693]/40 min-w-0"
              >
                <span
                  aria-hidden="true"
                  className="w-7 h-7 rounded-full bg-[#0E0D0C] border flex items-center justify-center shrink-0"
                  style={{ borderColor: node.tone !== 'ready' ? accent : '#2C2823' }}
                >
                  <Icon
                    className="w-3.5 h-3.5"
                    style={{ color: node.tone !== 'ready' ? accent : '#CFC8BC' }}
                  />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-xs font-medium text-[#F2EFE9] truncate">
                    {node.label}
                  </span>
                  <span
                    className={`block text-[10px] font-mono tabular-nums truncate ${toneTextClass(
                      node.tone
                    )}`}
                  >
                    {node.metric}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
