import React, { Suspense, lazy, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  EyeOff,
  FileCheck2,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Shield,
  Wifi,
} from 'lucide-react';
import type { NavSection, ToolTab } from '../../types/security';
import { TOOL_PLAIN_GUIDES } from '../../utils/plainFrench';
import { PlainExplanationCard } from '../PlainExplanationCard';

const PasswordTool = lazy(() =>
  import('../tools/PasswordTool').then((m) => ({ default: m.PasswordTool }))
);
const VaultTool = lazy(() =>
  import('../tools/VaultTool').then((m) => ({ default: m.VaultTool }))
);
const PhishingInspectorTool = lazy(() =>
  import('../PhishingInspectorTool').then((m) => ({ default: m.PhishingInspectorTool }))
);
const NetworkAuditTool = lazy(() =>
  import('../NetworkAuditTool').then((m) => ({ default: m.NetworkAuditTool }))
);
const FileSecurityTool = lazy(() =>
  import('../FileSecurityTool').then((m) => ({ default: m.FileSecurityTool }))
);
const PrivacyTool = lazy(() =>
  import('../tools/PrivacyTool').then((m) => ({ default: m.PrivacyTool }))
);

interface ToolsViewProps {
  activeTool: ToolTab;
  onChangeTool: (tab: ToolTab) => void;
  onNavigate?: (section: NavSection, tool?: ToolTab) => void;
}

const DAILY_TOOL_TABS: Array<{
  id: ToolTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'phishing', label: 'Vérifier un lien', icon: Link2 },
  { id: 'vault', label: 'Codes & coffre', icon: Lock },
  { id: 'passwords', label: 'Mots de passe', icon: KeyRound },
  { id: 'network', label: 'Mes 17 sites', icon: Wifi },
];

const ADVANCED_TOOL_TABS: Array<{
  id: ToolTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'privacy', label: 'Vie privée & courtiers', icon: EyeOff },
  { id: 'files', label: 'Nettoyer un fichier', icon: FileCheck2 },
];

function ToolLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="py-16 flex items-center justify-center gap-2.5 text-xs font-mono text-[var(--text-muted)]"
    >
      <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" aria-hidden="true" />
      <span>Chargement de l’outil…</span>
    </div>
  );
}

export function ToolsView({ activeTool, onChangeTool, onNavigate }: ToolsViewProps) {
  const [showAdvanced, setShowAdvanced] = useState(
    activeTool === 'privacy' || activeTool === 'files'
  );
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const isAdvancedSelected = activeTool === 'privacy' || activeTool === 'files';
  const visibleTabs =
    showAdvanced || isAdvancedSelected
      ? [...DAILY_TOOL_TABS, ...ADVANCED_TOOL_TABS]
      : DAILY_TOOL_TABS;

  const handleTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (
      event.key !== 'ArrowLeft' &&
      event.key !== 'ArrowRight' &&
      event.key !== 'Home' &&
      event.key !== 'End'
    ) {
      return;
    }
    event.preventDefault();
    let nextIdx = idx;
    if (event.key === 'ArrowRight') nextIdx = (idx + 1) % visibleTabs.length;
    else if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + visibleTabs.length) % visibleTabs.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = visibleTabs.length - 1;
    onChangeTool(visibleTabs[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

  const guide = TOOL_PLAIN_GUIDES[activeTool];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-2">
        <div
          role="tablist"
          aria-label="Outils du quotidien"
          className="flex items-center gap-4 sm:gap-5 overflow-x-auto px-1"
        >
          {visibleTabs.map((t, idx) => {
            const Icon = t.icon;
            const selected = activeTool === t.id;
            return (
              <button
                key={t.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`tool-tab-${t.id}`}
                role="tab"
                type="button"
                tabIndex={selected ? 0 : -1}
                aria-selected={selected}
                aria-controls={`tool-panel-${t.id}`}
                onClick={() => onChangeTool(t.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={`relative pb-2 inline-flex items-center gap-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                  selected
                    ? 'text-[var(--text-primary)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t.label}</span>
                {selected && (
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[var(--accent)]"
                  />
                )}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate('connect')}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <Shield className="w-3 h-3 text-[var(--accent)]" aria-hidden="true" />
              <span>Mes comptes</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="inline-flex items-center gap-1 px-3 py-1 rounded-full text-xs font-medium bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <span>{showAdvanced || isAdvancedSelected ? 'Moins d’outils' : 'Plus d’outils'}</span>
            {showAdvanced || isAdvancedSelected ? (
              <ChevronUp className="w-3 h-3" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-3 h-3" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      <PlainExplanationCard
        title={guide.titleFr}
        purpose={guide.purposeFr}
        impact={guide.impactFr}
      />

      <div
        id={`tool-panel-${activeTool}`}
        role="tabpanel"
        aria-labelledby={`tool-tab-${activeTool}`}
      >
        <Suspense fallback={<ToolLoadingFallback />}>
          {activeTool === 'passwords' && <PasswordTool />}
          {activeTool === 'vault' && <VaultTool />}
          {activeTool === 'phishing' && <PhishingInspectorTool />}
          {activeTool === 'network' && <NetworkAuditTool />}
          {activeTool === 'files' && <FileSecurityTool />}
          {activeTool === 'privacy' && <PrivacyTool onSelectTool={onChangeTool} />}
        </Suspense>
      </div>
    </div>
  );
}

export default ToolsView;
