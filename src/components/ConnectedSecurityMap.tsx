import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Globe,
  KeyRound,
  Radar,
  Shield,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { NavSection, ToolTab } from '../types/security';
import {
  buildConnectedCircuit,
  type CircuitNodeId,
  type CircuitNodeStatus,
} from '../utils/connectedFlow';

interface ConnectedSecurityMapProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
  ipDnsRisk?: 'safe' | 'watch' | 'alert' | null;
  ipDnsChecked?: boolean;
}

const NODE_ICONS: Record<
  CircuitNodeId,
  React.ComponentType<{ className?: string; style?: React.CSSProperties }>
> = {
  accounts: Shield,
  vault: KeyRound,
  network: Globe,
  breaches: Radar,
};

function statusStrokeColor(status: CircuitNodeStatus): string {
  if (status === 'alert') return '#E05A47';
  if (status === 'watch') return '#E8A849';
  if (status === 'good') return '#38C693';
  return '#38C693';
}

function statusTextColor(status: CircuitNodeStatus): string {
  if (status === 'alert') return 'text-[#E05A47]';
  if (status === 'watch') return 'text-[#E8A849]';
  if (status === 'good') return 'text-[#38C693]';
  return 'text-[#9B9488]';
}

/**
 * Seamless interactive living circuit linking Comptes, Clés & Coffre,
 * Tunnel & IP, and Fuites with animated flowing fibers and 1-tap navigation.
 */
export function ConnectedSecurityMap({
  onNavigate,
  ipDnsRisk = null,
  ipDnsChecked = false,
}: ConnectedSecurityMapProps) {
  const { summary, vaultItems, hardwareKeys, radioSilence } = useSecurity();
  const [activeNode, setActiveNode] = useState<CircuitNodeId | null>(null);
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setPrefersReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setPrefersReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const { nodes, links } = useMemo(
    () =>
      buildConnectedCircuit({
        summary,
        vaultItemsCount: vaultItems.length,
        hardwareKeysCount: hardwareKeys.length,
        ipDnsRisk,
        ipDnsChecked,
        radioSilenceActive: radioSilence.active,
      }),
    [summary, vaultItems.length, hardwareKeys.length, ipDnsRisk, ipDnsChecked, radioSilence.active]
  );

  // Node center X coordinates across a 960-wide responsive viewBox (matches 4-col grid centers: 12.5%, 37.5%, 62.5%, 87.5%)
  const nodeX: Record<CircuitNodeId, number> = {
    accounts: 120,
    vault: 360,
    network: 600,
    breaches: 840,
  };

  const isLinkHighlighted = (from: CircuitNodeId, to: CircuitNodeId) =>
    activeNode !== null && (activeNode === from || activeNode === to);

  const isLinkDimmed = (from: CircuitNodeId, to: CircuitNodeId) =>
    activeNode !== null && activeNode !== from && activeNode !== to;

  const activeLinkSummary = useMemo(() => {
    if (!activeNode) return 'Tout est relié en temps réel · cliquez sur un point pour agir';
    const connected = links.filter((l) => l.from === activeNode || l.to === activeNode);
    return connected.map((l) => l.label).join(' · ');
  }, [activeNode, links]);

  return (
    <section
      aria-label="Circuit de protection connecté"
      data-testid="connected-security-map"
      className="relative py-6 sm:py-8"
    >
      {/* Subtle Top Vertical Spine Connector flowing down from the Hero Shield */}
      <div
        aria-hidden="true"
        className="pointer-events-none hidden sm:flex justify-center -mt-6 mb-3"
      >
        <div className="relative w-px h-7 bg-[#221F1B] overflow-hidden">
          <span className="absolute inset-x-0 top-0 h-3 bg-gradient-to-b from-transparent via-[#38C693] to-transparent vigilys-spine-impulse" />
        </div>
      </div>

      {/* Quiet Living Header Line */}
      <div className="flex flex-wrap items-baseline justify-between gap-2 mb-5">
        <h2 className="font-display text-base sm:text-lg font-medium text-[#F2EFE9]">
          Écosystème relié
        </h2>
        <p className="text-xs font-mono text-[#8E877C] transition-opacity duration-200">
          {activeLinkSummary}
        </p>
      </div>

      {/* Desktop & Tablet Living Circuit Canvas */}
      <div className="relative">
        {/* Background Flowing Fiber SVG Layer (aligns precisely with the 4-col orbital icons on sm+) */}
        <svg
          viewBox="0 0 960 142"
          preserveAspectRatio="none"
          aria-hidden="true"
          className="hidden sm:block pointer-events-none absolute inset-x-0 top-0 w-full h-[142px] overflow-visible"
        >
          {/* Base subtle horizontal rail connecting all 4 pillars */}
          <line x1="120" y1="36" x2="840" y2="36" stroke="#1E1C19" strokeWidth="1.5" />

          {/* Lower organic curved bridge linking Comptes directly to Fuites beneath labels */}
          {(() => {
            const bridge = links.find((l) => l.id === 'accounts-breaches');
            if (!bridge) return null;
            const hi = isLinkHighlighted(bridge.from, bridge.to);
            const dim = isLinkDimmed(bridge.from, bridge.to);
            const stroke = statusStrokeColor(bridge.status);
            const arcPath = 'M 120 112 C 260 144, 700 144, 840 112';
            const arcDur = hi ? '2.4s' : '4.2s';
            return (
              <g
                style={{
                  opacity: dim ? 0.14 : hi ? 0.96 : 0.48,
                  transition: 'opacity 240ms cubic-bezier(0.16, 1, 0.3, 1)',
                }}
              >
                <path
                  d={arcPath}
                  fill="none"
                  stroke="#1E1C19"
                  strokeWidth="1.35"
                  strokeLinecap="round"
                />
                <path
                  d={arcPath}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={hi ? '1.85' : '1.15'}
                  strokeOpacity={hi ? '0.88' : '0.52'}
                  strokeLinecap="round"
                  className={hi ? 'vigilys-dash-silk-fast' : 'vigilys-dash-silk'}
                />
                {!prefersReducedMotion && (
                  <g>
                    <ellipse
                      cx="0"
                      cy="0"
                      rx={hi ? '9.5' : '7.5'}
                      ry={hi ? '3' : '2.3'}
                      fill={stroke}
                      fillOpacity="0.26"
                    />
                    <ellipse
                      cx="0.6"
                      cy="0"
                      rx={hi ? '4.4' : '3.4'}
                      ry={hi ? '1.6' : '1.3'}
                      fill={stroke}
                      fillOpacity="0.9"
                    />
                    <ellipse
                      cx="1.2"
                      cy="0"
                      rx="2"
                      ry="0.95"
                      fill="#F2EFE9"
                      fillOpacity="0.92"
                    />
                    <animateMotion
                      dur={arcDur}
                      begin="0.9s"
                      repeatCount="indefinite"
                      rotate="auto"
                      calcMode="spline"
                      keyPoints="0;1"
                      keyTimes="0;1"
                      keySplines="0.42 0.04 0.24 1"
                      path={arcPath}
                    />
                    <animate
                      attributeName="opacity"
                      values="0;0.95;0.95;0"
                      keyTimes="0;0.14;0.84;1"
                      dur={arcDur}
                      begin="0.9s"
                      repeatCount="indefinite"
                    />
                  </g>
                )}
              </g>
            );
          })()}

          {/* Sequential animated silky fiber segments between adjacent pillars */}
          {links
            .filter((l) => l.id !== 'accounts-breaches')
            .map((link, idx) => {
              const x1 = nodeX[link.from] + 28;
              const x2 = nodeX[link.to] - 28;
              const hi = isLinkHighlighted(link.from, link.to);
              const dim = isLinkDimmed(link.from, link.to);
              const stroke = statusStrokeColor(link.status);
              const baseOpacity = link.status === 'ready' ? 0.48 : 0.86;
              const segPath = `M ${x1} 36 L ${x2} 36`;
              const dur = hi ? '1.6s' : '2.9s';
              const delay = `${Number((idx * 0.72).toFixed(2))}s`;

              return (
                <g
                  key={link.id}
                  style={{
                    opacity: dim ? 0.18 : hi ? 1 : baseOpacity,
                    transition: 'opacity 240ms cubic-bezier(0.16, 1, 0.3, 1)',
                  }}
                >
                  <path
                    d={segPath}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={hi ? '2.1' : '1.3'}
                    strokeOpacity={hi ? '0.6' : '0.32'}
                    strokeLinecap="round"
                  />
                  <path
                    d={segPath}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={hi ? '1.8' : '1.2'}
                    strokeOpacity={hi ? '0.95' : '0.62'}
                    strokeLinecap="round"
                    className={hi ? 'vigilys-dash-silk-fast' : 'vigilys-dash-silk'}
                  />
                  {/* Dual-layer tapered optical comet gliding smoothly along the fiber */}
                  {!prefersReducedMotion && (
                    <g>
                      <ellipse
                        cx="0"
                        cy="0"
                        rx={hi ? '10' : '7.8'}
                        ry={hi ? '3.2' : '2.4'}
                        fill={stroke}
                        fillOpacity="0.26"
                      />
                      <ellipse
                        cx="0.6"
                        cy="0"
                        rx={hi ? '4.8' : '3.6'}
                        ry={hi ? '1.7' : '1.35'}
                        fill={stroke}
                        fillOpacity="0.92"
                      />
                      <ellipse
                        cx="1.3"
                        cy="0"
                        rx="2.1"
                        ry="1"
                        fill="#F2EFE9"
                        fillOpacity="0.95"
                      />
                      <animateMotion
                        dur={dur}
                        begin={delay}
                        repeatCount="indefinite"
                        rotate="auto"
                        calcMode="spline"
                        keyPoints="0;1"
                        keyTimes="0;1"
                        keySplines="0.42 0.04 0.24 1"
                        path={segPath}
                      />
                      <animate
                        attributeName="opacity"
                        values="0;1;1;0"
                        keyTimes="0;0.15;0.84;1"
                        dur={dur}
                        begin={delay}
                        repeatCount="indefinite"
                      />
                    </g>
                  )}
                </g>
              );
            })}
        </svg>

        {/* Interactive 4-Node Orbital Row (Responsive 2x2 on mobile, 4-col aligned to fibers on sm+) */}
        <div className="relative z-10 grid grid-cols-2 sm:grid-cols-4 gap-y-5 sm:gap-y-0 sm:gap-x-0">
          {nodes.map((node) => {
            const Icon = NODE_ICONS[node.id];
            const isHovered = activeNode === node.id;
            const isConnected =
              activeNode !== null &&
              links.some(
                (l) =>
                  (l.from === activeNode && l.to === node.id) ||
                  (l.to === activeNode && l.from === node.id)
              );
            const isDimmed = activeNode !== null && !isHovered && !isConnected;
            const accent = statusStrokeColor(node.status);

            return (
              <button
                key={node.id}
                type="button"
                data-testid={node.testId}
                onClick={() => onNavigate(node.targetSection, node.targetTool)}
                onMouseEnter={() => setActiveNode(node.id)}
                onMouseLeave={() => setActiveNode(null)}
                onFocus={() => setActiveNode(node.id)}
                onBlur={() => setActiveNode(null)}
                className={`group relative flex flex-col items-center text-center px-2 py-1 rounded-2xl transition-all duration-200 vigilys-ease-out cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#38C693] ${
                  isDimmed ? 'opacity-45' : 'opacity-100'
                }`}
              >
                {/* Open Orbital Ring Node */}
                <div className="relative w-14 h-14 flex items-center justify-center">
                  {/* Quiet expanding ripple when hovered or in alert */}
                  {(isHovered || node.status === 'alert') && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-0 rounded-full border vigilys-node-ripple"
                      style={{ borderColor: accent }}
                    />
                  )}
                  <span
                    aria-hidden="true"
                    className={`w-12 h-12 rounded-full bg-[#0E0D0C] border flex items-center justify-center transition-transform duration-200 vigilys-ease-out ${
                      isHovered
                        ? 'scale-110'
                        : isConnected
                          ? 'scale-105'
                          : 'group-hover:scale-105'
                    }`}
                    style={{
                      borderColor:
                        isHovered || isConnected || node.status !== 'ready'
                          ? accent
                          : '#2E2A25',
                    }}
                  >
                    <Icon
                      className="w-4 h-4 transition-colors duration-200"
                      style={{
                        color:
                          isHovered || isConnected || node.status !== 'ready'
                            ? accent
                            : '#CFC8BC',
                      }}
                    />
                  </span>
                </div>

                {/* Label + Live Metric */}
                <div className="mt-2.5 flex items-center gap-1">
                  <span className="font-display text-sm sm:text-base font-medium text-[#F2EFE9] group-hover:text-white transition-colors">
                    {node.label}
                  </span>
                  <ArrowUpRight
                    className="w-3.5 h-3.5 text-[#7B756B] group-hover:text-[#38C693] transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                    aria-hidden="true"
                  />
                </div>
                <span
                  className={`text-[11px] font-mono tabular-nums mt-0.5 ${statusTextColor(
                    node.status
                  )}`}
                >
                  {node.shortMetric}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Subtle Bottom Vertical Spine Connector flowing directly into Live IP & DNS Stream */}
      <div
        aria-hidden="true"
        className="pointer-events-none hidden sm:flex justify-center mt-5 -mb-8"
      >
        <div className="relative w-px h-7 bg-[#221F1B] overflow-hidden">
          <span
            className="absolute inset-x-0 top-0 h-3 bg-gradient-to-b from-transparent via-[#38C693] to-transparent vigilys-spine-impulse"
            style={{ animationDelay: '1.8s' }}
          />
        </div>
      </div>
    </section>
  );
}
