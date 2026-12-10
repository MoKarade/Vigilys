import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Compass,
  Download,
  Leaf,
  Lock,
  LogOut,
  Moon,
  Search,
  Shield,
  Sliders,
  Sun,
  WifiOff,
  X,
} from 'lucide-react';
import type { NavSection, ToolTab } from '../types/security';
import { useSecurity } from '../context/SecurityContext';
import { AppLockOverlay } from './AppLockOverlay';
import { GoogleSignInButton } from './GoogleSignInButton';
import { QuickSearchModal } from './QuickSearchModal';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

interface NavItem {
  id: NavSection;
  label: string;
  matches: NavSection[];
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Accueil', matches: ['overview'], icon: Compass },
  { id: 'connect', label: 'Comptes', matches: ['connect', 'control', 'journal'], icon: Shield },
  { id: 'tools', label: 'Outils', matches: ['tools'], icon: Sliders },
];

interface LayoutProps {
  activeSection: NavSection;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
  onOpenTutorial?: () => void;
  children: React.ReactNode;
}

export function Layout({
  activeSection,
  onNavigate,
  onOpenTutorial,
  children,
}: LayoutProps) {
  const {
    user,
    profile,
    summary,
    theme,
    toggleTheme,
    isCloudConnected,
    syncingCloud,
    auditingGoogleServices,
    toasts,
    dismissToast,
    signInWithGoogle,
    signOutAccount,
    lockWorkspaceNow,
    liveAlertBanner,
    dismissLiveAlertBanner,
    openAlertInJournal,
    radioSilence,
    radioSilenceBusy,
    deactivateRadioSilence,
  } = useSecurity();

  const initials = (profile.displayName || profile.email || 'V')
    .trim()
    .slice(0, 1)
    .toUpperCase();

  const [searchOpen, setSearchOpen] = useState(false);
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setInstallPrompt(e as BeforeInstallPromptEvent);
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
    };
  }, []);

  const handleInstallPwa = async () => {
    if (!installPrompt) return;
    try {
      await installPrompt.prompt();
      await installPrompt.userChoice;
    } finally {
      setInstallPrompt(null);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 h-15 bg-[#F6F4EF]/94 dark:bg-[#0E0D0C]/94 backdrop-blur-md border-b border-[var(--border-subtle)]">
        <div className="max-w-6xl mx-auto h-full px-4 sm:px-8 flex items-center justify-between gap-4 sm:gap-8">
          {/* Zone 1: Brand Wordmark */}
          <button
            type="button"
            onClick={() => onNavigate('overview')}
            className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded-lg"
          >
            <span className="w-7 h-7 rounded-full bg-[var(--accent)] text-[var(--accent-contrast)] flex items-center justify-center shrink-0">
              <Leaf className="w-3.5 h-3.5" aria-hidden="true" />
            </span>
            <span className="font-display text-xl font-medium tracking-tight text-[var(--text-primary)]">
              Vigilys
            </span>
          </button>

          {/* Zone 2: Connected Unboxed Text Navigation (Desktop) */}
          <nav
            aria-label="Navigation principale"
            className="hidden md:flex items-center gap-3 h-full"
          >
            {NAV_ITEMS.map((item, idx) => {
              const isActive = item.matches.includes(activeSection);
              const hasAlerts = item.id === 'connect' && summary.activeAlerts > 0;
              return (
                <React.Fragment key={item.id}>
                  {idx > 0 && (
                    <span
                      aria-hidden="true"
                      className="w-5 h-px bg-[var(--border-strong)] shrink-0"
                    />
                  )}
                  <button
                    type="button"
                    onClick={() => onNavigate(item.id)}
                    aria-current={isActive ? 'page' : undefined}
                    className={`relative h-full px-1 inline-flex items-center gap-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                      isActive
                        ? 'text-[var(--text-primary)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <span>{item.label}</span>
                    {hasAlerts && (
                      <span className="text-[11px] font-mono tabular-nums text-[var(--danger)] font-semibold">
                        {summary.activeAlerts}
                      </span>
                    )}
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[var(--accent)] vigilys-underline-grow"
                      />
                    )}
                  </button>
                </React.Fragment>
              );
            })}
          </nav>

          {/* Zone 3: Guide + Theme Toggle + Lock + Account */}
          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            {radioSilence.active && (
              <button
                type="button"
                disabled={radioSilenceBusy}
                onClick={deactivateRadioSilence}
                aria-label="Quitter le Mode Silence Radio"
                title="Mode Silence Radio actif · Cliquer pour rétablir"
                className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--danger)] text-white transition-colors cursor-pointer shrink-0 disabled:opacity-50"
              >
                <WifiOff className="w-4 h-4 shrink-0" aria-hidden="true" />
              </button>
            )}

            {installPrompt && (
              <button
                type="button"
                onClick={() => void handleInstallPwa()}
                aria-label="Installer l'application"
                title="Installer Vigilys sur cet appareil"
                className="h-9 px-2.5 sm:px-3 rounded-full inline-flex items-center gap-1.5 text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">Installer</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              aria-label="Rechercher (Ctrl+K)"
              title="Rechercher (Ctrl+K)"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] transition-colors cursor-pointer shrink-0"
            >
              <Search className="w-4 h-4" aria-hidden="true" />
            </button>

            {onOpenTutorial && (
              <button
                type="button"
                data-testid="open-app-tutorial-btn"
                onClick={onOpenTutorial}
                aria-label="Ouvrir le guide simple de l'application"
                title="Guide pas-à-pas"
                className="h-9 px-2.5 sm:px-3 rounded-full inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <BookOpen className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">Guide</span>
              </button>
            )}

            <button
              type="button"
              data-testid="theme-toggle-btn"
              onClick={() => void toggleTheme()}
              aria-label={theme === 'dark' ? 'Passer en mode clair' : 'Passer en mode sombre'}
              title={theme === 'dark' ? 'Mode clair' : 'Mode sombre'}
              className="w-9 h-9 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] transition-colors cursor-pointer shrink-0"
            >
              {theme === 'dark' ? (
                <Sun className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Moon className="w-4 h-4" aria-hidden="true" />
              )}
            </button>

            <button
              type="button"
              onClick={() => lockWorkspaceNow()}
              aria-label="Verrouiller l'application"
              title="Verrouiller maintenant"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] transition-colors cursor-pointer shrink-0"
            >
              <Lock className="w-4 h-4" aria-hidden="true" />
            </button>

            <span className="h-4 w-px bg-[var(--border-subtle)] mx-0.5" aria-hidden="true" />

            {isCloudConnected ? (
              <div className="flex items-center gap-1">
                {user?.photoURL ? (
                  <img
                    src={user.photoURL}
                    alt={profile.displayName || 'Compte Google'}
                    referrerPolicy="no-referrer"
                    className="w-8 h-8 rounded-full object-cover"
                  />
                ) : (
                  <span className="w-8 h-8 rounded-full bg-[var(--accent)] text-[var(--accent-contrast)] text-xs font-semibold flex items-center justify-center">
                    {initials}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => void signOutAccount()}
                  aria-label="Déconnecter"
                  className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <LogOut className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>
            ) : (
              <GoogleSignInButton
                onClick={() => void signInWithGoogle()}
                disabled={syncingCloud || auditingGoogleServices}
                label="Connecter Google"
                compact
              />
            )}
          </div>
        </div>
      </header>

      {/* Active Radio Silence Emergency Bar */}
      {radioSilence.active && (
        <div
          role="status"
          data-testid="radio-silence-banner"
          className="bg-[#B93822] text-white px-4 py-2.5 text-xs no-print"
        >
          <div className="max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 font-medium">
              <WifiOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                Mode Silence Radio actif{radioSilence.activatedAt ? ` (${radioSilence.activatedAt})` : ''} · Connexions externes coupées et sessions révoquées.
              </span>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('control')}
                className="px-3 py-1 rounded-full bg-white/15 hover:bg-white/25 text-white font-medium cursor-pointer"
              >
                Détails
              </button>
              <button
                type="button"
                onClick={deactivateRadioSilence}
                className="px-3 py-1 rounded-full bg-white text-[#B93822] font-semibold cursor-pointer"
              >
                Rétablir
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Continuous Canvas */}
      <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-8 pt-5 pb-24 md:py-8">
        {children}
      </main>

      {/* Mobile Compact Bottom Dock */}
      <nav
        aria-label="Navigation mobile"
        className="md:hidden fixed bottom-0 inset-x-0 z-30 h-14 bg-[#F6F4EF]/95 dark:bg-[#0E0D0C]/95 backdrop-blur-md border-t border-[var(--border-subtle)] px-2 flex items-center justify-around no-print"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = item.matches.includes(activeSection);
          const hasAlerts = item.id === 'connect' && summary.activeAlerts > 0;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`relative flex flex-col items-center justify-center gap-0.5 min-w-[72px] h-11 rounded-xl text-[11px] font-medium transition-colors cursor-pointer ${
                isActive ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'
              }`}
            >
              <span className="relative inline-flex">
                <Icon className="w-4 h-4" aria-hidden="true" />
                {hasAlerts && (
                  <span
                    aria-label={`${summary.activeAlerts} alerte${summary.activeAlerts > 1 ? 's' : ''} active${summary.activeAlerts > 1 ? 's' : ''}`}
                    className="absolute -top-1.5 -right-2.5 min-w-[16px] h-4 px-1 rounded-full bg-[var(--danger)] text-white text-[10px] font-mono tabular-nums font-semibold flex items-center justify-center leading-none"
                  >
                    {summary.activeAlerts > 99 ? '99+' : summary.activeAlerts}
                  </span>
                )}
              </span>
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Real-Time Live Breach Alert Banner */}
      {liveAlertBanner && (
        <div
          role="alert"
          aria-live="assertive"
          data-testid="live-alert-banner"
          className="fixed top-20 right-4 sm:right-6 z-40 w-[calc(100vw-2rem)] max-w-sm bg-[var(--bg-surface)] border border-[#B93822]/40 dark:border-[#E05A47]/40 rounded-3xl p-4 shadow-xl space-y-3 no-print"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3 min-w-0">
              <span className="w-9 h-9 rounded-full bg-[#B93822]/12 dark:bg-[#E05A47]/15 text-[var(--danger)] flex items-center justify-center shrink-0 mt-0.5">
                <AlertTriangle className="w-4 h-4" aria-hidden="true" />
              </span>
              <div className="min-w-0">
                <p className="text-[10px] font-mono uppercase tracking-wide text-[var(--danger)] font-semibold">
                  Alerte temps réel
                </p>
                <p className="text-sm font-semibold text-[var(--text-primary)] leading-snug mt-0.5">
                  {liveAlertBanner.title}
                </p>
                <p className="text-xs text-[var(--text-muted)] truncate mt-0.5">
                  {liveAlertBanner.source} · {liveAlertBanner.exposedData.slice(0, 2).join(', ')}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={dismissLiveAlertBanner}
              aria-label="Fermer l'alerte"
              className="w-7 h-7 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={dismissLiveAlertBanner}
              className="px-3 py-1.5 rounded-full text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              Ignorer
            </button>
            <button
              type="button"
              onClick={() => {
                if (!liveAlertBanner.id.startsWith('preview_push_')) {
                  openAlertInJournal(liveAlertBanner.id);
                } else {
                  dismissLiveAlertBanner();
                }
                onNavigate('journal');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] cursor-pointer"
            >
              <span>Voir l’enquête</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Subtle Minimal Toast Stack */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-16 md:bottom-6 right-4 sm:right-6 z-50 flex flex-col gap-2 no-print"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className="bg-[#1B1917] dark:bg-[#F2EFE9] text-[#F6F4EF] dark:text-[#0E0D0C] rounded-full px-4 py-2.5 shadow-lg flex items-center gap-3 text-xs font-medium"
            >
              <span>{toast.title}</span>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Fermer"
                className="opacity-70 hover:opacity-100 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          ))}
        </div>
      )}
      <AppLockOverlay />
      <QuickSearchModal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        onNavigate={onNavigate}
      />
    </div>
  );
}
