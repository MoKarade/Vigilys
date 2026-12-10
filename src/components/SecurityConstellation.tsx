import React, { useState } from 'react';
import {
  Bell,
  Database,
  EyeOff,
  KeyRound,
  Mail,
  Shield,
} from 'lucide-react';
import type { NavSection, SecuritySummary, ToolTab } from '../types/security';

interface SecurityConstellationProps {
  summary: SecuritySummary;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

interface PillarNode {
  id: string;
  label: string;
  value: number | null;
  angleDeg: number;
  target: NavSection;
  tool?: ToolTab;
  icon: React.ComponentType<{ className?: string }>;
}

export function SecurityConstellation({
  summary,
  onNavigate,
}: SecurityConstellationProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const nodes: PillarNode[] = [
    { id: 'google', label: 'Google', value: summary.pillars.google, angleDeg: -90, target: 'connect', icon: Mail },
    { id: 'passwords', label: 'Clés', value: summary.pillars.passwords, angleDeg: -30, target: 'tools', tool: 'passwords', icon: KeyRound },
    { id: 'breaches', label: 'Alertes', value: summary.pillars.breaches, angleDeg: 30, target: 'journal', icon: Bell },
    { id: 'protection', label: 'Bouclier', value: summary.pillars.protection, angleDeg: 90, target: 'tools', tool: 'privacy', icon: Shield },
    { id: 'brokers', label: 'Courtiers', value: summary.pillars.brokers, angleDeg: 150, target: 'tools', tool: 'privacy', icon: Database },
    { id: 'social', label: 'Social', value: summary.pillars.social, angleDeg: 210, target: 'tools', tool: 'privacy', icon: EyeOff },
  ];

  const cx = 130;
  const cy = 130;
  const maxR = 88;
  const polygonPoints = nodes
    .map((n) => {
      const ratio = n.value === null ? 0.18 : Math.max(0.22, n.value / 100);
      const rad = (n.angleDeg * Math.PI) / 180;
      const x = cx + Math.cos(rad) * maxR * ratio;
      const y = cy + Math.sin(rad) * maxR * ratio;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6 sm:gap-8">
      {/* Organic Radar Polygon */}
      <div className="relative w-[224px] h-[224px] shrink-0">
        <svg
          viewBox="0 0 260 260"
          className="w-full h-full overflow-visible"
          role="img"
          aria-label="Radar visuel de vos 6 piliers de sécurité"
        >
          {[0.33, 0.66, 1].map((r) => (
            <circle
              key={r}
              cx={cx}
              cy={cy}
              r={maxR * r}
              fill="none"
              className="stroke-[#E7E1D6] dark:stroke-[#26231F]"
              strokeWidth="1"
              strokeDasharray={r < 1 ? '2 4' : undefined}
            />
          ))}

          <circle
            cx={cx}
            cy={cy}
            r={maxR}
            fill="none"
            className="stroke-[#1F5E43] dark:stroke-[#38C693] vigilys-radar-ring"
            strokeOpacity="0.32"
            strokeWidth="1.5"
            strokeDasharray="48 520"
            style={{ transformOrigin: `${cx}px ${cy}px` }}
          />

          {nodes.map((n) => {
            const rad = (n.angleDeg * Math.PI) / 180;
            const x2 = cx + Math.cos(rad) * maxR;
            const y2 = cy + Math.sin(rad) * maxR;
            const isActive = hoveredId === n.id;
            return (
              <line
                key={n.id}
                x1={cx}
                y1={cy}
                x2={x2}
                y2={y2}
                strokeWidth={isActive ? '1.8' : '1'}
                className={
                  isActive
                    ? 'stroke-[#1F5E43] dark:stroke-[#38C693] vigilys-flow-dash-active'
                    : 'stroke-[#E7E1D6] dark:stroke-[#24211D] transition-colors duration-200'
                }
              />
            );
          })}

          <polygon
            points={polygonPoints}
            className="fill-[#1F5E43]/15 dark:fill-[#38C693]/15 stroke-[#1F5E43] dark:stroke-[#38C693] transition-all duration-500 vigilys-ease-out"
            strokeWidth="2"
            strokeLinejoin="round"
          />

          {nodes.map((n) => {
            const ratio = n.value === null ? 0.18 : Math.max(0.22, n.value / 100);
            const rad = (n.angleDeg * Math.PI) / 180;
            const x = cx + Math.cos(rad) * maxR * ratio;
            const y = cy + Math.sin(rad) * maxR * ratio;
            const lx = cx + Math.cos(rad) * (maxR + 22);
            const ly = cy + Math.sin(rad) * (maxR + 20);
            const isActive = hoveredId === n.id;
            const dotClass =
              n.value === null
                ? 'fill-[#9E968A] dark:fill-[#5E584F]'
                : n.value >= 75
                  ? 'fill-[#1F5E43] dark:fill-[#38C693]'
                  : n.value >= 45
                    ? 'fill-[#8F5A0C] dark:fill-[#E8A849]'
                    : 'fill-[#B83824] dark:fill-[#E05A47]';
            const rippleClass =
              n.value === null
                ? 'stroke-[#9E968A] dark:stroke-[#5E584F]'
                : n.value >= 75
                  ? 'stroke-[#1F5E43] dark:stroke-[#38C693]'
                  : n.value >= 45
                    ? 'stroke-[#8F5A0C] dark:stroke-[#E8A849]'
                    : 'stroke-[#B83824] dark:stroke-[#E05A47]';

            return (
              <g
                key={n.id}
                className="cursor-pointer"
                onMouseEnter={() => setHoveredId(n.id)}
                onMouseLeave={() => setHoveredId(null)}
                onClick={() => onNavigate(n.target, n.tool)}
              >
                {isActive && (
                  <circle
                    cx={x}
                    cy={y}
                    r="10"
                    fill="none"
                    strokeWidth="1.2"
                    className={`${rippleClass} vigilys-node-ripple`}
                    style={{ transformOrigin: `${x}px ${y}px` }}
                  />
                )}
                <circle
                  cx={x}
                  cy={y}
                  r={isActive ? '6' : '4.5'}
                  className={`${dotClass} transition-all duration-200`}
                />
                <text
                  x={lx}
                  y={ly + 3}
                  textAnchor="middle"
                  className={`text-[10px] font-medium transition-colors duration-200 ${
                    isActive
                      ? 'fill-[#1F1D1A] dark:fill-[#F2EFE9]'
                      : 'fill-[#5C554D] dark:fill-[#A39B8F]'
                  }`}
                >
                  {n.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Visual Horizontal Meter Bars */}
      <div className="flex-1 w-full space-y-2.5">
        {nodes.map((n) => {
          const Icon = n.icon;
          const pct = n.value ?? 0;
          const isActive = hoveredId === n.id;
          const isDimmed = hoveredId !== null && !isActive;
          const barColor =
            n.value === null
              ? 'bg-[#D5CEC2] dark:bg-[#332F29]'
              : n.value >= 75
                ? 'bg-[#1F5E43] dark:bg-[#38C693]'
                : n.value >= 45
                  ? 'bg-[#8F5A0C] dark:bg-[#E8A849]'
                  : 'bg-[#B83824] dark:bg-[#E05A47]';
          return (
            <button
              key={n.id}
              type="button"
              onClick={() => onNavigate(n.target, n.tool)}
              onMouseEnter={() => setHoveredId(n.id)}
              onMouseLeave={() => setHoveredId(null)}
              onFocus={() => setHoveredId(n.id)}
              onBlur={() => setHoveredId(null)}
              className={`group w-full text-left flex items-center gap-3 py-1.5 px-2 -mx-2 rounded-xl transition-all duration-200 vigilys-ease-out cursor-pointer ${
                isActive
                  ? 'bg-[#FAF8F4] dark:bg-[#161513]'
                  : 'hover:bg-[#FAF8F4] dark:hover:bg-[#141311]'
              } ${isDimmed ? 'opacity-50' : 'opacity-100'}`}
            >
              <Icon
                className={`w-4 h-4 shrink-0 transition-colors duration-200 ${
                  isActive
                    ? 'text-[#1F5E43] dark:text-[#38C693]'
                    : 'text-[#5C554D] dark:text-[#A39B8F] group-hover:text-[#1F5E43] dark:group-hover:text-[#38C693]'
                }`}
                aria-hidden="true"
              />
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">{n.label}</span>
                  <span className="font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]">
                    {n.value === null ? '—' : `${n.value}%`}
                  </span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-[#EDE7DC] dark:bg-[#1E1C19] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 vigilys-ease-out ${barColor}`}
                    style={{ width: n.value === null ? '8%' : `${Math.max(8, pct)}%` }}
                  />
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
