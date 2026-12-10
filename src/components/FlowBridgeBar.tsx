import React from 'react';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import type { NavSection, ToolTab } from '../types/security';
import { getContextualFlowLinks } from '../utils/connectedFlow';

interface FlowBridgeBarProps {
  activeSection: NavSection;
  activeTool?: ToolTab;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

/**
 * Whisper-thin hairline-integrated contextual flow bar at the bottom of secondary hubs,
 * linking every screen together with an animated flowing fiber so nothing feels isolated.
 */
export function FlowBridgeBar({
  activeSection,
  activeTool,
  onNavigate,
}: FlowBridgeBarProps) {
  const { prev, next } = getContextualFlowLinks(activeSection, activeTool);

  return (
    <nav
      aria-label="Suite du parcours connecté"
      data-testid="flow-bridge-bar"
      className="mt-10 pt-5 border-t border-[#221F1B] flex items-center justify-between gap-4 no-print"
    >
      <button
        type="button"
        onClick={() => onNavigate(prev.targetSection, prev.targetTool)}
        className="group inline-flex items-center gap-2.5 py-2 text-left transition-colors cursor-pointer min-w-0"
      >
        <ArrowLeft
          className="w-4 h-4 text-[#7B756B] group-hover:text-[#38C693] shrink-0 transition-transform duration-200 group-hover:-translate-x-1"
          aria-hidden="true"
        />
        <div className="min-w-0">
          <p className="text-xs font-medium text-[#F2EFE9] group-hover:text-[#38C693] transition-colors truncate">
            {prev.label}
          </p>
          <p className="text-[11px] text-[#7B756B] truncate hidden sm:block">{prev.detail}</p>
        </div>
      </button>

      {/* Subtle animated horizontal fiber connecting previous and next steps */}
      <div className="hidden md:flex flex-1 items-center max-w-xs" aria-hidden="true">
        <svg viewBox="0 0 240 12" className="w-full h-3 overflow-visible">
          <line x1="0" y1="6" x2="240" y2="6" stroke="#1E1C19" strokeWidth="1" />
          <line
            x1="0"
            y1="6"
            x2="240"
            y2="6"
            stroke="#38C693"
            strokeOpacity="0.45"
            strokeWidth="1.25"
            className="vigilys-flow-dash"
          />
          <circle cx="120" cy="6" r="2.5" fill="#38C693" fillOpacity="0.7" />
        </svg>
      </div>

      <button
        type="button"
        onClick={() => onNavigate(next.targetSection, next.targetTool)}
        className="group inline-flex items-center gap-2.5 py-2 text-right transition-colors cursor-pointer min-w-0"
      >
        <div className="min-w-0">
          <p className="text-xs font-medium text-[#F2EFE9] group-hover:text-[#38C693] transition-colors truncate">
            {next.label}
          </p>
          <p className="text-[11px] text-[#7B756B] truncate hidden sm:block">{next.detail}</p>
        </div>
        <ArrowRight
          className="w-4 h-4 text-[#7B756B] group-hover:text-[#38C693] shrink-0 transition-transform duration-200 group-hover:translate-x-1"
          aria-hidden="true"
        />
      </button>
    </nav>
  );
}
