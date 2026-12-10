import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  AtSign,
  Building2,
  Check,
  ChevronDown,
  Cloud,
  Code2,
  CreditCard,
  ExternalLink,
  FileUp,
  Globe,
  KeyRound,
  Lock,
  LockOpen,
  Mail,
  Minus,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShoppingBag,
  Smartphone,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import type { NavSection, PasswordStrengthTier, ToolTab } from '../../types/security';
import {
  filterAndSortServices,
  summarizeAccountsPortfolio,
  type AccountFilterMode,
} from '../../utils/accountsHub';
import { evaluateSecurityValidation, type RemediationActionId } from '../../utils/cyberSimulation';
import { deduplicateIdentifiers } from '../../utils/monitoring';
import {
  auditPasswordManagerCsv,
  type ZeroKnowledgeImportSummary,
} from '../../utils/passwordImport';
import { findPlatformEntry, getOfficialPlatformSecurityUrl } from '../../utils/platformDirectory';
import { AccountIdentityMesh } from '../AccountIdentityMesh';
import { VisualRing } from '../VisualRing';

interface ConnectViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

interface QuickAppPreset {
  id: string;
  name: string;
  category: string;
  icon: React.ComponentType<{ className?: string }>;
  socialPlatform?: string;
}

const QUICK_APP_PRESETS: QuickAppPreset[] = [
  { id: 'icloud', name: 'Apple iCloud', category: 'Cloud', icon: Cloud },
  { id: 'proton', name: 'Proton', category: 'Messagerie', icon: Shield },
  { id: 'microsoft', name: 'Microsoft', category: 'Compte', icon: Globe },
  { id: 'github', name: 'GitHub', category: 'Dev', icon: Code2 },
  { id: 'banque', name: 'Banque', category: 'Finance', icon: Building2 },
  { id: 'instagram', name: 'Instagram', category: 'Social', icon: Smartphone, socialPlatform: 'Instagram' },
  { id: 'linkedin', name: 'LinkedIn', category: 'Social', icon: Mail, socialPlatform: 'LinkedIn' },
  { id: 'amazon', name: 'Amazon', category: 'Achats', icon: ShoppingBag },
  { id: 'paypal', name: 'PayPal', category: 'Finance', icon: CreditCard },
];

export function ConnectView({ onNavigate }: ConnectViewProps) {
  const {
    profile,
    summary,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    googleServices,
    googleWorkspaceConnected,
    auditingGoogleServices,
    gmailAutoDiscoveryBusy,
    lastGmailAutoDiscoveryAt,
    runGmailAutoDiscovery,
    isCloudConnected,
    syncingCloud,
    signInWithGoogle,
    requestGoogleWorkspaceAccess,
    syncGoogleWorkspaceServices,
    addConnectedService,
    removeConnectedService,
    hardenServicePassword,
    toggleService2FA,
    addMonitoredIdentifier,
    removeMonitoredIdentifier,
    updateUnifiedProfile,
    addSocialPlatformAudit,
    batchImportPasswordAudit,
    pushToast,
  } = useSecurity();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const servicesSectionRef = useRef<HTMLDivElement | null>(null);

  const [importingCsv, setImportingCsv] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [lastImport, setLastImport] = useState<ZeroKnowledgeImportSummary | null>(null);

  const [filterMode, setFilterMode] = useState<AccountFilterMode>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedServiceId, setExpandedServiceId] = useState<string | null>(null);
  const [shieldPulseNonce, setShieldPulseNonce] = useState(0);

  const [showAddAccount, setShowAddAccount] = useState(false);
  const [svcName, setSvcName] = useState('');
  const [svcEmail, setSvcEmail] = useState(profile.email);
  const [svcStrength, setSvcStrength] = useState<PasswordStrengthTier>('fair');
  const [svc2FA, setSvc2FA] = useState(false);

  const [profileNameDraft, setProfileNameDraft] = useState(profile.displayName);
  const [profileEmailDraft, setProfileEmailDraft] = useState(profile.email);
  const [editingProfile, setEditingProfile] = useState(false);
  const [newEmail, setNewEmail] = useState('');

  const monitoredEmails = useMemo(
    () => deduplicateIdentifiers(profile.monitoredIdentifiers),
    [profile.monitoredIdentifiers]
  );

  const portfolio = useMemo(
    () => summarizeAccountsPortfolio(services, googleServices, monitoredEmails.length),
    [services, googleServices, monitoredEmails.length]
  );

  const filteredServices = useMemo(
    () => filterAndSortServices(services, filterMode, searchQuery),
    [services, filterMode, searchQuery]
  );

  const validation = useMemo(
    () =>
      evaluateSecurityValidation({
        profile,
        brokers,
        services,
        alerts,
        socialAudits,
        vaultItems,
        googleServices,
        googleWorkspaceConnected,
      }),
    [profile, brokers, services, alerts, socialAudits, vaultItems, googleServices, googleWorkspaceConnected]
  );

  // Honest 6-point defensive checklist (no fake 1-click remediation of external accounts)
  const checklistControls = useMemo(() => validation.controls.slice(0, 6), [validation.controls]);

  const handleCsvFile = async (file: File | null | undefined) => {
    if (!file) return;
    setImportingCsv(true);
    try {
      const text = await file.text();
      const result = await auditPasswordManagerCsv(text, { checkHibp: true });
      await batchImportPasswordAudit(result);
      setLastImport(result);
    } catch (err) {
      pushToast({
        title: err instanceof Error ? err.message : 'Import CSV impossible',
        severity: 'warning',
      });
    } finally {
      setImportingCsv(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  const handleQuickAppTap = async (preset: QuickAppPreset) => {
    const existing = services.find((s) => s.name.toLowerCase() === preset.name.toLowerCase());
    if (existing) {
      setExpandedServiceId((prev) => (prev === existing.id ? null : existing.id));
      servicesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      return;
    }
    await addConnectedService({
      name: preset.name,
      category: preset.category,
      accountEmail: profile.email || 'Local',
      passwordStrength: 'fair',
      passwordReused: false,
      twoFactorEnabled: false,
      privacyScore: 55,
      breachCount: 0,
      trackersBlocked: 0,
    });
    if (preset.socialPlatform) {
      await addSocialPlatformAudit(preset.socialPlatform);
    }
    setShieldPulseNonce((n) => n + 1);
  };

  const handleQuickAddFromSearch = async () => {
    const cleanName = searchQuery.trim();
    if (!cleanName) return;
    await addConnectedService({
      name: cleanName,
      category: 'Compte',
      accountEmail: profile.email || 'Local',
      passwordStrength: 'fair',
      passwordReused: false,
      twoFactorEnabled: false,
      privacyScore: 55,
      breachCount: 0,
      trackersBlocked: 0,
    });
    setSearchQuery('');
    setFilterMode('all');
    setShieldPulseNonce((n) => n + 1);
  };

  const handleAddAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!svcName.trim()) return;
    await addConnectedService({
      name: svcName.trim(),
      category: 'Compte',
      accountEmail: svcEmail.trim() || profile.email || 'Local',
      passwordStrength: svcStrength,
      passwordReused: false,
      twoFactorEnabled: svc2FA,
      privacyScore: svcStrength === 'strong' && svc2FA ? 90 : svc2FA ? 72 : 50,
      breachCount: 0,
      trackersBlocked: 0,
    });
    setSvcName('');
    setShowAddAccount(false);
    setShieldPulseNonce((n) => n + 1);
  };

  const handleAddEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEmail.trim()) return;
    await addMonitoredIdentifier(newEmail.trim());
    setNewEmail('');
  };

  const handleSaveUnifiedProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    await updateUnifiedProfile({
      displayName: profileNameDraft.trim(),
      email: profileEmailDraft.trim().toLowerCase(),
    });
    setEditingProfile(false);
  };

  const handleChecklistNavigate = async (action?: RemediationActionId) => {
    switch (action) {
      case 'connect_google':
        if (isCloudConnected && !googleWorkspaceConnected) {
          await requestGoogleWorkspaceAccess();
        } else {
          await signInWithGoogle();
        }
        break;
      case 'harden_passwords':
        onNavigate('tools', 'passwords');
        break;
      case 'enable_services_2fa':
        servicesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        break;
      case 'remove_exposed_brokers':
      case 'harden_social_all':
      case 'enable_extension_all':
        onNavigate('tools', 'privacy');
        break;
      case 'resolve_active_alerts':
        onNavigate('journal');
        break;
      case 'open_twofactor':
      case 'enable_account_2fa':
      case 'open_vault':
        onNavigate('tools', 'vault');
        break;
      default:
        onNavigate('tools', 'passwords');
        break;
    }
  };

  const getChecklistGuidance = (
    id: string
  ): { actionLabel: string; action: RemediationActionId } => {
    switch (id) {
      case 'val_google':
        return {
          actionLabel: googleWorkspaceConnected ? 'Synchronisé' : 'Connecter Google',
          action: 'connect_google',
        };
      case 'val_passwords':
        return {
          actionLabel: 'Générateur de mots de passe',
          action: 'harden_passwords',
        };
      case 'val_services_2fa':
        return {
          actionLabel: 'Vérifier mes comptes',
          action: 'enable_services_2fa',
        };
      case 'val_breaches':
        return {
          actionLabel: 'Voir les fuites',
          action: 'resolve_active_alerts',
        };
      case 'val_extension':
        return {
          actionLabel: 'Configurer le bouclier',
          action: 'enable_extension_all',
        };
      case 'val_account_vault':
      default:
        return {
          actionLabel: 'Ouvrir Coffre & 2FA',
          action: 'open_vault',
        };
    }
  };

  const ringValue = summary.globalScore ?? portfolio.averageHealthScore;
  const searchHasExactMatch =
    searchQuery.trim().length > 0 &&
    services.some((s) => s.name.toLowerCase() === searchQuery.trim().toLowerCase());

  return (
    <div className="divide-y divide-[var(--border-subtle)]" data-testid="security-hub-view">
      {/* Hidden Global CSV Input */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".csv,text/csv"
        aria-label="Importer CSV Google Passwords"
        onChange={(e) => void handleCsvFile(e.target.files?.[0])}
        className="sr-only"
      />

      {/* 1. LIVE COMMAND HEADER */}
      <section className="pb-6 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="flex items-center gap-5">
          <VisualRing
            value={ringValue}
            size={92}
            strokeWidth={6}
            sublabel={`${validation.passedCount}/${validation.totalCount}`}
          />
          <div className="space-y-1">
            <h1 className="font-display text-2xl sm:text-3xl font-medium text-[var(--text-primary)]">
              Mes comptes
            </h1>
            <p className="text-xs font-mono tabular-nums text-[var(--text-muted)]">
              Google {portfolio.googleConnectedCount}/{portfolio.googleTotalCount}
              {' · '}
              {portfolio.securedCount}/{portfolio.totalServices} protégé{portfolio.securedCount > 1 ? 's' : ''}
              {' · '}
              {portfolio.monitoredEmailsCount} email{portfolio.monitoredEmailsCount > 1 ? 's' : ''}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {portfolio.needsAttentionCount > 0 && (
            <button
              type="button"
              onClick={() => onNavigate('tools', 'passwords')}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer whitespace-nowrap"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                Renforcer ({portfolio.needsAttentionCount})
              </span>
            </button>
          )}

          {googleWorkspaceConnected && (
            <>
              <button
                type="button"
                onClick={() => void runGmailAutoDiscovery()}
                disabled={gmailAutoDiscoveryBusy}
                title={
                  lastGmailAutoDiscoveryAt
                    ? `Dernier auto-pilote Gmail : ${lastGmailAutoDiscoveryAt}`
                    : 'Découvrir comptes et alertes depuis Gmail'
                }
                className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                <Mail
                  className={`w-3.5 h-3.5 text-[var(--accent)] ${gmailAutoDiscoveryBusy ? 'animate-pulse' : ''}`}
                  aria-hidden="true"
                />
                <span>{gmailAutoDiscoveryBusy ? 'Auto-pilote…' : 'Auto-pilote Gmail'}</span>
              </button>

              <button
                type="button"
                onClick={() => void syncGoogleWorkspaceServices()}
                disabled={auditingGoogleServices}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer whitespace-nowrap"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${auditingGoogleServices ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Synchroniser Google</span>
              </button>
            </>
          )}

          <button
            type="button"
            disabled={importingCsv}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent)] transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <FileUp className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
            <span>{importingCsv ? 'Audit…' : 'Importer CSV'}</span>
          </button>
        </div>
      </section>

      {/* 2. LIVING CENTRAL SHIELD <-> CONNECTED ACCOUNTS CONSTELLATION */}
      <AccountIdentityMesh
        services={services}
        portfolio={portfolio}
        globalScore={ringValue}
        activeAlertsCount={summary.activeAlerts}
        criticalAlertsCount={summary.criticalAlerts}
        googleConnected={googleWorkspaceConnected}
        pulseNonce={shieldPulseNonce}
        onSelectService={(serviceId) => {
          setFilterMode('all');
          setSearchQuery('');
          setExpandedServiceId(serviceId);
          servicesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }}
        onFocusEmails={() => {
          emailInputRef.current?.focus();
          emailInputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }}
        onGoogleAction={() => {
          if (googleWorkspaceConnected) {
            onNavigate('control');
          } else if (isCloudConnected) {
            void requestGoogleWorkspaceAccess();
          } else {
            void signInWithGoogle();
          }
        }}
        onFocusServices={() => {
          servicesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }}
        onOpenBreaches={() => onNavigate('journal')}
      />

      {/* 3. UNIFIED 2-COLUMN LIVE ACCOUNTS WORKSPACE */}
      <section
        ref={servicesSectionRef}
        className="py-7 grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[var(--border-subtle)]"
      >
        {/* LEFT (8 cols): Interactive Services Directory + Suivi manuel */}
        <div className="lg:col-span-8 pb-7 lg:pb-0 lg:pr-8 space-y-5">
          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-[var(--border-subtle)] pb-2 sm:flex-1">
                {(
                  [
                    { id: 'all', label: 'Tous', count: portfolio.totalServices },
                    { id: 'attention', label: 'À renforcer', count: portfolio.needsAttentionCount },
                    { id: 'no2fa', label: 'Sans 2FA', count: portfolio.without2FACount },
                    { id: 'secured', label: 'Protégés', count: portfolio.securedCount },
                  ] as const
                ).map((tab) => {
                  const active = filterMode === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setFilterMode(tab.id)}
                      aria-pressed={active}
                      className={`relative pb-2 -mb-[9px] text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        active
                          ? 'text-[var(--text-primary)]'
                          : 'text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
                      }`}
                    >
                      <span>{tab.label}</span>
                      <span className="ml-1.5 font-mono tabular-nums text-[11px] opacity-75">
                        {tab.count}
                      </span>
                      {active && (
                        <span
                          aria-hidden="true"
                          className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[var(--accent)] vigilys-underline-grow"
                        />
                      )}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={() => setShowAddAccount((v) => !v)}
                aria-expanded={showAddAccount}
                className="self-start sm:self-auto inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent)] transition-colors cursor-pointer shrink-0"
              >
                <Plus className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                <span>{showAddAccount ? 'Fermer' : 'Compte perso'}</span>
              </button>
            </div>

            <p className="text-[11px] text-[var(--text-muted)]">
              Suivi manuel : utilisez les boutons « Marquer fort » / « 2FA vérifiée » après avoir effectué la modification sur le site officiel du service.
            </p>

            {/* Live Search / Instant Add Bar */}
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              <div className="relative flex-1 min-w-0">
                <Search
                  className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Rechercher ou ajouter un service (ex: Netflix, Banque, Steam…)"
                  aria-label="Rechercher ou ajouter un service"
                  data-testid="accounts-search-input"
                  className="w-full pl-9 pr-4 py-2 text-xs rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)] transition-colors"
                />
              </div>
              {searchQuery.trim().length > 0 && !searchHasExactMatch && (
                <button
                  type="button"
                  onClick={() => void handleQuickAddFromSearch()}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Ajouter « {searchQuery.trim().slice(0, 18)} »</span>
                </button>
              )}
            </div>

            {/* Custom Account Form (Collapsible) */}
            {showAddAccount && (
              <form
                onSubmit={(e) => void handleAddAccount(e)}
                className="py-3 border-y border-[var(--border-subtle)] space-y-3 vigilys-view-glide"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={svcName}
                    onChange={(e) => setSvcName(e.target.value)}
                    placeholder="Nom du service (ex. Crédit Agricole, Steam…)"
                    aria-label="Nom du compte"
                    required
                    className="px-3.5 py-2 text-xs rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  />
                  <input
                    type="email"
                    value={svcEmail}
                    onChange={(e) => setSvcEmail(e.target.value)}
                    placeholder="Email associé"
                    aria-label="Email du compte"
                    className="px-3.5 py-2 text-xs rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    {(['weak', 'fair', 'strong'] as const).map((tier) => (
                      <button
                        key={tier}
                        type="button"
                        onClick={() => setSvcStrength(tier)}
                        className={`px-3 py-1 rounded-full text-xs font-medium cursor-pointer transition-colors ${
                          svcStrength === tier
                            ? 'bg-[var(--text-primary)] text-[var(--bg-canvas)]'
                            : 'text-[var(--text-muted)] border border-[var(--border-strong)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        {tier === 'weak' ? 'Faible' : tier === 'fair' ? 'Moyen' : 'Fort'}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setSvc2FA((v) => !v)}
                      aria-pressed={svc2FA}
                      className={`inline-flex items-center gap-1 px-3 py-1 rounded-full text-xs font-medium cursor-pointer transition-colors ${
                        svc2FA
                          ? 'bg-[var(--accent)] text-[var(--accent-contrast)]'
                          : 'text-[var(--text-muted)] border border-[var(--border-strong)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {svc2FA ? <Lock className="w-3 h-3" /> : <LockOpen className="w-3 h-3" />}
                      <span>2FA</span>
                    </button>
                  </div>

                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-full text-xs font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] cursor-pointer"
                  >
                    Enregistrer
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* 1-Tap Quick-Add Service Strip */}
          <div className="space-y-2">
            <p className="text-[11px] font-mono text-[var(--text-muted)]">
              Ajout rapide · cliquez pour suivre un compte
            </p>
            <div className="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-9 border-y border-[var(--border-subtle)] divide-x divide-y sm:divide-y lg:divide-y-0 divide-[var(--border-subtle)]">
              {QUICK_APP_PRESETS.map((preset) => {
                const Icon = preset.icon;
                const connected = services.some(
                  (s) => s.name.toLowerCase() === preset.name.toLowerCase()
                );
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => void handleQuickAppTap(preset)}
                    aria-pressed={connected}
                    data-testid={`quick-app-${preset.id}`}
                    className={`py-3 px-2 flex flex-col items-center gap-1.5 transition-all duration-200 cursor-pointer ${
                      connected
                        ? 'bg-[#0F7A57]/[0.08] dark:bg-[#38C693]/[0.08] text-[var(--accent)]'
                        : 'bg-transparent text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {connected ? (
                      <Check className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                    ) : (
                      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span className="text-[11px] font-medium text-[var(--text-primary)] truncate max-w-full">
                      {preset.name.replace('Apple ', '')}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Live Scored Accounts List with Expandable Inline Security Inspector */}
          {filteredServices.length === 0 ? (
            <div className="py-10 flex flex-col items-center justify-center gap-2 text-center">
              <Shield className="w-5 h-5 text-[var(--text-muted)]" aria-hidden="true" />
              <p className="text-xs text-[var(--text-muted)]">
                {services.length === 0
                  ? 'Cliquez sur un service ci-dessus ou importez votre CSV pour démarrer l’audit.'
                  : 'Aucun compte ne correspond à ce filtre.'}
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-subtle)]" data-testid="accounts-list">
              {filteredServices.map(({ service: svc, health }) => {
                const expanded = expandedServiceId === svc.id;
                const platformEntry = findPlatformEntry(svc.name);
                const officialSecurityUrl =
                  health.officialSecurityUrl || getOfficialPlatformSecurityUrl(svc.name);

                const barTone =
                  health.tier === 'strong'
                    ? 'bg-[var(--accent)]'
                    : health.tier === 'watch'
                      ? 'bg-[#8F5A0C] dark:bg-[#E8A849]'
                      : 'bg-[var(--danger)]';
                const textTone =
                  health.tier === 'strong'
                    ? 'text-[var(--accent)]'
                    : health.tier === 'watch'
                      ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                      : 'text-[var(--danger)]';

                return (
                  <div key={svc.id} className="py-3.5 transition-colors">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      {/* Expandable Service Identity + Live Health Meter */}
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedServiceId((prev) => (prev === svc.id ? null : svc.id))
                        }
                        aria-expanded={expanded}
                        className="flex-1 min-w-0 flex items-center gap-3.5 text-left cursor-pointer group"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-baseline gap-2">
                            <span className="text-sm font-medium text-[var(--text-primary)] truncate">
                              {svc.name}
                            </span>
                            <span className="text-[11px] font-mono text-[var(--text-muted)] hidden sm:inline">
                              {svc.category}
                            </span>
                            <span className={`text-[11px] font-mono tabular-nums ${textTone}`}>
                              {health.score}%
                            </span>
                          </div>

                          <div className="mt-1.5 flex items-center gap-3">
                            <div className="h-1.5 w-24 sm:w-32 bg-[var(--bg-elevated)] rounded-full overflow-hidden shrink-0">
                              <div
                                className={`h-full rounded-full transition-all duration-500 vigilys-ease-out ${barTone}`}
                                style={{ width: `${Math.max(8, health.score)}%` }}
                              />
                            </div>
                            <span className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                              {svc.accountEmail}
                              {svc.passwordReused ? ' · réutilisé' : ''}
                            </span>
                          </div>
                        </div>

                        <ChevronDown
                          className={`w-4 h-4 text-[var(--text-muted)] shrink-0 transition-transform duration-200 ${
                            expanded ? 'rotate-180 text-[var(--accent)]' : ''
                          }`}
                          aria-hidden="true"
                        />
                      </button>

                      {/* Honest Manual Tracking Controls */}
                      <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void hardenServicePassword(svc.id)}
                          aria-label={`Suivi manuel mot de passe ${svc.name}`}
                          title={
                            health.needsPasswordUpgrade
                              ? 'Suivi manuel : marquer le mot de passe comme vérifié/fort'
                              : 'Mot de passe marqué comme fort (suivi manuel)'
                          }
                          className={`h-8 px-2.5 rounded-full inline-flex items-center gap-1.5 text-[11px] font-medium cursor-pointer transition-colors ${
                            !health.needsPasswordUpgrade
                              ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                              : 'bg-[#B93822]/12 dark:bg-[#E05A47]/15 text-[var(--danger)] hover:opacity-85'
                          }`}
                        >
                          <KeyRound className="w-3 h-3" aria-hidden="true" />
                          <span>
                            {health.needsPasswordUpgrade ? 'Marquer vérifié' : 'Clé forte'}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={() => void toggleService2FA(svc.id)}
                          aria-label={`Suivi manuel 2FA pour ${svc.name}`}
                          title="Suivi manuel : basculer l’état 2FA vérifié"
                          className={`h-8 px-2.5 rounded-full inline-flex items-center gap-1.5 text-[11px] font-medium cursor-pointer transition-colors ${
                            svc.twoFactorEnabled
                              ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                              : 'bg-[var(--bg-elevated)] text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                          }`}
                        >
                          {svc.twoFactorEnabled ? (
                            <Lock className="w-3 h-3" aria-hidden="true" />
                          ) : (
                            <LockOpen className="w-3 h-3" aria-hidden="true" />
                          )}
                          <span>{svc.twoFactorEnabled ? '2FA vérifiée' : '2FA'}</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => void removeConnectedService(svc.id)}
                          aria-label={`Supprimer ${svc.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {/* Inline Expandable Security Inspector */}
                    {expanded && (
                      <div
                        data-testid={`account-inspector-${svc.id}`}
                        className="mt-3 pt-3 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs vigilys-view-glide"
                      >
                        <div className="space-y-0.5 min-w-0">
                          <p className={`font-medium ${textTone}`}>
                            {health.statusLabel} · <span className="font-normal text-[var(--text-muted)]">Suivi manuel</span>
                          </p>
                          <p className="text-[var(--text-secondary)]">{health.nextStepLabel}</p>
                        </div>

                        <div className="flex flex-wrap items-center gap-3">
                          {platformEntry?.passwordChangeUrl && health.needsPasswordUpgrade && (
                            <a
                              href={platformEntry.passwordChangeUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] transition-colors"
                            >
                              <span>Changer le mot de passe</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}

                          {platformEntry?.twoFactorUrl && health.needs2FA && (
                            <a
                              href={platformEntry.twoFactorUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:border-[var(--accent)] transition-colors"
                            >
                              <span>Activer la 2FA officielle</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}

                          {officialSecurityUrl && (
                            <a
                              href={officialSecurityUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--accent)] transition-colors"
                            >
                              <span>Page sécurité officielle</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}

                          <button
                            type="button"
                            onClick={() => onNavigate('control')}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                          >
                            <span>Prouver via Gmail</span>
                            <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* RIGHT (4 cols): Unified Identity, Monitored Emails & Zero-Knowledge CSV Import */}
        <div className="lg:col-span-4 pt-7 lg:pt-0 lg:pl-8 divide-y divide-[var(--border-subtle)]">
          {/* Identity & Emails */}
          <div className="pb-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base sm:text-lg font-medium text-[var(--text-primary)]">
                  Identité &amp; Emails ({monitoredEmails.length})
                </h2>
                <p className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5">
                  {syncingCloud
                    ? 'Synchronisation…'
                    : isCloudConnected
                      ? 'Synchronisé Cloud'
                      : 'Local · Google pour sync'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setProfileNameDraft(profile.displayName);
                  setProfileEmailDraft(profile.email);
                  setEditingProfile((v) => !v);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--accent)] transition-colors cursor-pointer"
              >
                <UserCheck className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                <span>{editingProfile ? 'Fermer' : 'Modifier'}</span>
              </button>
            </div>

            {editingProfile ? (
              <form
                onSubmit={(e) => void handleSaveUnifiedProfile(e)}
                className="space-y-2.5 vigilys-view-glide"
              >
                <input
                  type="text"
                  value={profileNameDraft}
                  onChange={(e) => setProfileNameDraft(e.target.value)}
                  placeholder="Nom du profil"
                  aria-label="Nom du profil unique"
                  className="w-full px-3.5 py-2 text-xs rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                />
                <input
                  type="email"
                  value={profileEmailDraft}
                  onChange={(e) => setProfileEmailDraft(e.target.value)}
                  placeholder="Email principal (optionnel)"
                  aria-label="Email principal du profil"
                  className="w-full px-3.5 py-2 text-xs font-mono rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                />
                <button
                  type="submit"
                  className="w-full py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] cursor-pointer"
                >
                  Enregistrer
                </button>
              </form>
            ) : (
              <div className="py-2.5 border-y border-[var(--border-subtle)] flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <p className="font-semibold text-[var(--text-primary)] truncate">
                    {profile.displayName || 'Profil Vigilys'}
                  </p>
                  <p className="font-mono text-[11px] text-[var(--text-muted)] truncate">
                    {profile.email || 'Aucun email principal'}
                  </p>
                </div>
                <span className="text-[11px] font-mono text-[var(--accent)] shrink-0">Actif</span>
              </div>
            )}

            <form onSubmit={(e) => void handleAddEmail(e)} className="flex gap-2">
              <input
                ref={emailInputRef}
                type="email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="Ajouter un email à surveiller"
                aria-label="Ajouter un email à surveiller"
                className="flex-1 min-w-0 px-3.5 py-2 text-xs font-mono rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)]"
              />
              <button
                type="submit"
                aria-label="Ajouter l'email"
                className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 shrink-0 cursor-pointer transition-opacity"
              >
                <Plus className="w-4 h-4" aria-hidden="true" />
              </button>
            </form>

            {monitoredEmails.length === 0 ? (
              <div className="py-3 flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <AtSign className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Surveillez vos emails contre les fuites publiques</span>
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border-subtle)]">
                {monitoredEmails.map((id) => (
                  <li
                    key={id}
                    className="py-2.5 flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-[var(--text-primary)] truncate">{id}</p>
                      <button
                        type="button"
                        onClick={() => onNavigate('journal')}
                        className="text-[10px] font-mono text-[var(--accent)] hover:underline cursor-pointer"
                      >
                        Veille active · voir fuites →
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => void removeMonitoredIdentifier(id)}
                      aria-label={`Supprimer ${id}`}
                      title="Supprimer cet email"
                      className="w-7 h-7 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] transition-colors cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Inline Zero-Knowledge Password Manager CSV Import */}
          <div
            aria-label="Import gestionnaire de mots de passe"
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              void handleCsvFile(e.dataTransfer.files?.[0]);
            }}
            className={`pt-6 space-y-3 transition-colors ${
              dragOver ? 'bg-[#0F7A57]/[0.07] dark:bg-[#38C693]/[0.07] rounded-2xl p-3' : ''
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <KeyRound className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                <h3 className="font-display text-sm font-medium text-[var(--text-primary)]">
                  Audit CSV 100% local
                </h3>
              </div>
              <a
                href="https://passwords.google.com/options"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
              >
                <span>Exporter Google</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
            </div>

            <p className="text-[11px] font-mono text-[var(--text-muted)]">
              Glissez un CSV Chrome, iCloud, Bitwarden ou 1Password · 0 mot de passe stocké
            </p>

            {lastImport && (
              <div className="pt-2 border-t border-[var(--border-subtle)] space-y-1 text-[11px] font-mono">
                <p className="inline-flex items-center gap-1.5 text-[var(--accent)]">
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    {lastImport.source} · {lastImport.importedCount} audités
                  </span>
                </p>
                <p className="tabular-nums text-[var(--text-muted)]">
                  Faibles {lastImport.weakCount} · Réutilisés {lastImport.reusedCount} ·{' '}
                  <span className={lastImport.breachedCount > 0 ? 'text-[var(--danger)]' : ''}>
                    Fuites {lastImport.breachedCount}
                  </span>
                </p>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 4. HONEST 6-POINT DEFENSIVE CHECKLIST (No fake attacks or fake 1-click remediation) */}
      <section aria-label="Liste de contrôle défensive" className="py-7 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Contrôles de protection (6 points)
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              État réel de vos protections locales et de vos comptes enregistrés.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-[var(--text-muted)]">
            {validation.passedCount}/{validation.totalCount} contrôles validés
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {checklistControls.map((ctrl) => {
            const guide = getChecklistGuidance(ctrl.id);
            const toneClass =
              ctrl.status === 'passed'
                ? 'text-[var(--accent)]'
                : ctrl.status === 'warning'
                  ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                  : ctrl.status === 'failed'
                    ? 'text-[var(--danger)]'
                    : 'text-[var(--text-muted)]';

            return (
              <div
                key={ctrl.id}
                className="p-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] flex items-start justify-between gap-3"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <span className={`mt-0.5 shrink-0 ${toneClass}`}>
                    {ctrl.status === 'passed' ? (
                      <Check className="w-4 h-4" aria-hidden="true" />
                    ) : ctrl.status === 'warning' ? (
                      <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                    ) : ctrl.status === 'failed' ? (
                      <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                    ) : (
                      <Minus className="w-4 h-4" aria-hidden="true" />
                    )}
                  </span>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                        {ctrl.title}
                      </p>
                      <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                        {ctrl.metric}
                      </span>
                    </div>
                    {ctrl.status !== 'passed' && (
                      <button
                        type="button"
                        onClick={() => void handleChecklistNavigate(guide.action)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
                      >
                        <span>{guide.actionLabel}</span>
                        <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}

export default ConnectView;
