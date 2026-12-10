import { useState } from 'react';
import { AppTutorialModal } from './components/AppTutorialModal';
import { ErrorBoundary } from './components/ErrorBoundary';
import { FlowBridgeBar } from './components/FlowBridgeBar';
import { Layout } from './components/Layout';
import { ConnectView } from './components/views/ConnectView';
import { ControlCenterView } from './components/views/ControlCenterView';
import { DashboardView } from './components/views/DashboardView';
import { JournalView } from './components/views/JournalView';
import { ToolsView } from './components/views/ToolsView';
import { SecurityProvider } from './context/SecurityContext';
import type { NavSection, ToolTab } from './types/security';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [activeTool, setActiveTool] = useState<ToolTab>('passwords');
  const [tutorialOpen, setTutorialOpen] = useState(false);

  const handleNavigate = (section: NavSection, tool?: ToolTab) => {
    setActiveSection(section);
    if (tool) setActiveTool(tool);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const isAccountsHub =
    activeSection === 'connect' ||
    activeSection === 'control' ||
    activeSection === 'journal';

  const renderView = () => {
    if (isAccountsHub) {
      return (
        <div className="space-y-6">
          <div
            role="tablist"
            aria-label="Gestion de vos comptes"
            className="flex items-center gap-6 border-b border-[#221F1B] px-1"
          >
            {(
              [
                { id: 'connect', label: 'Mes comptes' },
                { id: 'control', label: 'Accès' },
                { id: 'journal', label: 'Fuites' },
              ] as const
            ).map((tab, idx) => {
              const selected = activeSection === tab.id;
              return (
                <div key={tab.id} className="flex items-center gap-6">
                  {idx > 0 && (
                    <span
                      aria-hidden="true"
                      className="hidden sm:block w-5 h-px bg-[#26231F] -mx-3 mb-3"
                    />
                  )}
                  <button
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setActiveSection(tab.id)}
                    className={`relative pb-3 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      selected ? 'text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#CFC8BC]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {selected && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[#38C693] vigilys-underline-grow"
                      />
                    )}
                  </button>
                </div>
              );
            })}
          </div>

          <div key={activeSection} className="vigilys-view-glide">
            {activeSection === 'connect' && <ConnectView onNavigate={handleNavigate} />}
            {activeSection === 'control' && <ControlCenterView onNavigate={handleNavigate} />}
            {activeSection === 'journal' && <JournalView onNavigate={handleNavigate} />}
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
        <div key={`tools-${activeTool}`} className="vigilys-view-glide">
          <ToolsView activeTool={activeTool} onChangeTool={setActiveTool} />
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
