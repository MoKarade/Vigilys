import React, { Suspense, lazy, useState } from 'react';
import { Loader2, Shield } from 'lucide-react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { GoogleSignInButton } from './components/GoogleSignInButton';
import { Layout } from './components/Layout';
import { PlainExplanationCard } from './components/PlainExplanationCard';
import { DashboardView } from './components/views/DashboardView';
import { SecurityProvider, useSecurity } from './context/SecurityContext';
import { isFirebaseConfigured } from './firebase';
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

function VigilysAuthGate({ children }: { children: React.ReactNode }) {
  const { authReady, user, isSigningIn, authError, signInWithGoogle } = useSecurity();

  if (isFirebaseConfigured && !authReady) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="min-h-screen flex items-center justify-center bg-[#0E0D0C] px-4 text-[#F2EFE9]"
      >
        <div className="flex items-center gap-3 rounded-2xl border border-[#24211D] bg-[#161513] px-5 py-4 text-sm font-medium shadow-xl">
          <Loader2 className="h-4 w-4 animate-spin text-[#38C693]" aria-hidden="true" />
          <span>Vérification de session…</span>
        </div>
      </div>
    );
  }

  if (isFirebaseConfigured && (!user || !user.emailVerified)) {
    return (
      <main className="min-h-screen flex items-center justify-center bg-[#0E0D0C] px-4 py-10 text-[#F2EFE9]">
        <section className="w-full max-w-md rounded-2xl border border-[#24211D] bg-[#161513] p-7 shadow-2xl">
          <div className="mb-5 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#24211D] bg-[#1F1D1A] text-[#38C693]">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-[#F2EFE9]">Vigilys</h1>
              <p className="text-xs font-medium text-[#9E968A]">Enclave sécurité privée</p>
            </div>
          </div>

          <p className="mb-6 text-sm leading-relaxed text-[#CFC8BC]">
            Authentification requise pour accéder à vos alertes, journaux et outils de
            protection.
          </p>

          {authError && (
            <div
              role="alert"
              className="mb-5 rounded-xl border border-[#E05A47]/40 bg-[#E05A47]/10 px-3.5 py-2.5 text-xs leading-relaxed text-[#F5A398]"
            >
              {authError}
            </div>
          )}

          <GoogleSignInButton
            onClick={() => void signInWithGoogle()}
            disabled={isSigningIn}
            label={isSigningIn ? 'Connexion en cours…' : 'Continuer avec Google'}
            fullWidth
          />
        </section>
      </main>
    );
  }

  return <>{children}</>;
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
        <VigilysAuthGate>
          <Layout
            activeSection={activeSection}
            activeTool={activeTool}
            onNavigate={handleNavigate}
          >
            {renderView()}
          </Layout>
        </VigilysAuthGate>
      </SecurityProvider>
    </ErrorBoundary>
  );
}
