import React, { Suspense, lazy, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { PlainExplanationCard } from './components/PlainExplanationCard';
import { DashboardView } from './components/views/DashboardView';
import { SecurityProvider } from './context/SecurityContext';
import type { NavSection, ToolTab } from './types/security';
import { TOOL_PLAIN_GUIDES } from './utils/plainFrench';

const JournalView = lazy(() =>
  import('./components/views/JournalView').then((m) => ({ default: m.JournalView }))
);
const PhishingInspectorTool = lazy(() =>
  import('./components/PhishingInspectorTool').then((m) => ({
    default: m.PhishingInspectorTool,
  }))
);

function ViewLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="py-16 flex items-center justify-center gap-2.5 text-xs text-[var(--text-muted)]"
    >
      <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" aria-hidden="true" />
      <span>Chargement…</span>
    </div>
  );
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [activeTool, setActiveTool] = useState<ToolTab>('phishing');

  const handleNavigate = (section: NavSection, tool?: ToolTab) => {
    setActiveSection(section);
    if (tool) setActiveTool(tool);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const renderView = () => {
    if (activeSection === 'journal') {
      return (
        <div key="journal" className="vigilys-view-glide">
          <Suspense fallback={<ViewLoadingFallback />}>
            <JournalView onNavigate={handleNavigate} />
          </Suspense>
        </div>
      );
    }

    if (activeSection === 'tools') {
      const guide = TOOL_PLAIN_GUIDES.phishing;
      return (
        <div key="tools" className="space-y-6 vigilys-view-glide">
          <PlainExplanationCard
            title={guide.titleFr}
            purpose={guide.purposeFr}
            impact={guide.impactFr}
          />
          <Suspense fallback={<ViewLoadingFallback />}>
            <PhishingInspectorTool />
          </Suspense>
        </div>
      );
    }

    return (
      <div key="overview" className="vigilys-view-glide">
        <DashboardView onNavigate={handleNavigate} />
      </div>
    );
  };

  return (
    <ErrorBoundary>
      <SecurityProvider>
        <Layout
          activeSection={activeSection}
          activeTool={activeTool}
          onNavigate={handleNavigate}
        >
          {renderView()}
        </Layout>
      </SecurityProvider>
    </ErrorBoundary>
  );
}
