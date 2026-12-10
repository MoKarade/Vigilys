import React, { Suspense, lazy, useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { AppTutorialModal } from './components/AppTutorialModal';
import { ErrorBoundary } from './components/ErrorBoundary';
import { FlowBridgeBar } from './components/FlowBridgeBar';
import { Layout } from './components/Layout';
import { DashboardView } from './components/views/DashboardView';
import { SecurityProvider } from './context/SecurityContext';
import type { NavSection, ToolTab } from './types/security';

const ConnectView = lazy(() =>
  import('./components/views/ConnectView').then((m) => ({ default: m.ConnectView }))
);
const ControlCenterView = lazy(() =>
  import('./components/views/ControlCenterView').then((m) => ({ default: m.ControlCenterView }))
);
const JournalView = lazy(() =>
  import('./components/views/JournalView').then((m) => ({ default: m.JournalView }))
);
const ToolsView = lazy(() =>
  import('./components/views/ToolsView').then((m) => ({ default: m.ToolsView }))
);

const HUB_TABS: Array<{ id: 'connect' | 'control' | 'journal'; label: string }> = [
  { id: 'connect', label: 'Mes comptes' },
  { id: 'control', label: 'Accès' },
  { id: 'journal', label: 'Fuites & alertes' },
];

function ViewLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="py-16 flex items-center justify-center gap-2.5 text-xs font-mono text-[var(--text-muted)]"
    >
      <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" aria-hidden="true" />
      <span>Chargement de la vue…</span>
    </div>
  );
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [activeTool, setActiveTool] = useState<ToolTab>('passwords');
  const [tutorialOpen, setTutorialOpen] = useState(false);
  const hubTabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleNavigate = (section: NavSection, tool?: ToolTab) => {
    setActiveSection(section);
    if (tool) setActiveTool(tool);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const isAccountsHub =
    activeSection === 'connect' ||
    activeSection === 'control' ||
    activeSection === 'journal';

  const handleHubKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight' && event.key !== 'Home' && event.key !== 'End') {
      return;
    }
    event.preventDefault();
    let nextIdx = idx;
    if (event.key === 'ArrowRight') nextIdx = (idx + 1) % HUB_TABS.length;
    else if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + HUB_TABS.length) % HUB_TABS.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = HUB_TABS.length - 1;
    const nextTab = HUB_TABS[nextIdx];
    setActiveSection(nextTab.id);
    hubTabRefs.current[nextIdx]?.focus();
  };

  const renderView = () => {
    if (isAccountsHub) {
      return (
        <div className="space-y-6">
          <div
            role="tablist"
            aria-label="Gestion de vos comptes"
            className="flex items-center gap-6 border-b border-[var(--border-subtle)] px-1 overflow-x-auto"
          >
            {HUB_TABS.map((tab, idx) => {
              const selected = activeSection === tab.id;
              return (
                <div key={tab.id} className="flex items-center gap-6 shrink-0">
                  {idx > 0 && (
                    <span
                      aria-hidden="true"
                      className="hidden sm:block w-5 h-px bg-[var(--border-strong)] -mx-3 mb-3"
                    />
                  )}
                  <button
                    ref={(el) => {
                      hubTabRefs.current[idx] = el;
                    }}
                    id={`hub-tab-${tab.id}`}
                    type="button"
                    role="tab"
                    tabIndex={selected ? 0 : -1}
                    aria-selected={selected}
                    aria-controls={`hub-panel-${tab.id}`}
                    onClick={() => setActiveSection(tab.id)}
                    onKeyDown={(e) => handleHubKeyDown(e, idx)}
                    className={`relative pb-3 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                      selected
                        ? 'text-[var(--text-primary)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {selected && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[var(--accent)] vigilys-underline-grow"
                      />
                    )}
                  </button>
                </div>
              );
            })}
          </div>

          <div
            id={`hub-panel-${activeSection}`}
            role="tabpanel"
            aria-labelledby={`hub-tab-${activeSection}`}
            key={activeSection}
            className="vigilys-view-glide"
          >
            <Suspense fallback={<ViewLoadingFallback />}>
              {activeSection === 'connect' && <ConnectView onNavigate={handleNavigate} />}
              {activeSection === 'control' && <ControlCenterView onNavigate={handleNavigate} />}
              {activeSection === 'journal' && <JournalView onNavigate={handleNavigate} />}
            </Suspense>
          </div>

          <FlowBridgeBar
            activeSection={activeSection}
            activeTool={activeTool}
            onNavigate={handleNavigate}
          />
        </div>
      );
    }

    if (activeSection === 'tools') {
      return (
        <div className="vigilys-view-glide">
          <Suspense fallback={<ViewLoadingFallback />}>
            <ToolsView activeTool={activeTool} onChangeTool={setActiveTool} />
          </Suspense>
          <FlowBridgeBar
            activeSection="tools"
            activeTool={activeTool}
            onNavigate={handleNavigate}
          />
        </div>
      );
    }

    return (
      <div key="overview" className="vigilys-view-glide">
        <DashboardView
          onNavigate={handleNavigate}
          onOpenTutorial={() => setTutorialOpen(true)}
        />
      </div>
    );
  };

  return (
    <ErrorBoundary>
      <SecurityProvider>
        <Layout
          activeSection={activeSection}
          onNavigate={handleNavigate}
          onOpenTutorial={() => setTutorialOpen(true)}
        >
          {renderView()}
        </Layout>
        <AppTutorialModal
          open={tutorialOpen}
          onClose={() => setTutorialOpen(false)}
          onNavigate={handleNavigate}
        />
      </SecurityProvider>
    </ErrorBoundary>
  );
}
