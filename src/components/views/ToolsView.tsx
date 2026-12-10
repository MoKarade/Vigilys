import React, { Suspense, lazy, useRef } from 'react';
import {
  EyeOff,
  FileCheck2,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Wifi,
} from 'lucide-react';
import type { ToolTab } from '../../types/security';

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
}

const TOOL_TABS: Array<{
  id: ToolTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'passwords', label: 'Mots de passe', icon: KeyRound },
  { id: 'vault', label: 'Coffre & 2FA', icon: Lock },
  { id: 'phishing', label: 'Liens & Sites', icon: Link2 },
  { id: 'network', label: 'Réseau & VPN', icon: Wifi },
  { id: 'files', label: 'Fichiers', icon: FileCheck2 },
  { id: 'privacy', label: 'Vie privée', icon: EyeOff },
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

export function ToolsView({ activeTool, onChangeTool }: ToolsViewProps) {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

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
    if (event.key === 'ArrowRight') nextIdx = (idx + 1) % TOOL_TABS.length;
    else if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + TOOL_TABS.length) % TOOL_TABS.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = TOOL_TABS.length - 1;
    onChangeTool(TOOL_TABS[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

  return (
    <div className="space-y-8">
      {/* 6 Flat Accessible Tool Tabs */}
      <div
        role="tablist"
        aria-label="Outils de sécurité"
        className="flex items-center gap-5 sm:gap-6 border-b border-[var(--border-subtle)] overflow-x-auto px-1"
      >
        {TOOL_TABS.map((t, idx) => {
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
              className={`relative pb-3 inline-flex items-center gap-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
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
