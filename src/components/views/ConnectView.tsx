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
  Wrench,
  Zap,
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
import { AccountIdentityMesh } from '../AccountIdentityMesh';
import { CyberAttackSimulator } from '../CyberAttackSimulator';
import { GoogleSignInButton } from '../GoogleSignInButton';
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
    isCloudConnected,
    syncingCloud,
    signInWithGoogle,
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
    hardenAllWeakPasswords,
    enableAllServices2FA,
    resolveAllActiveAlerts,
    enableAllExtensionRules,
    removeAllExposedBrokers,
    hardenAllSocialChecks,
    pushToast,
  } = useSecurity();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const servicesSectionRef = useRef<HTMLDivElement | null>(null);

  const [importingCsv, setImportingCsv] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [lastImport, setLastImport] = useState<ZeroKnowledgeImportSummary | null>(null);
  const [securingAll, setSecuringAll] = useState(false);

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

  const handleSecureAllAccounts = async () => {
    setSecuringAll(true);
    try {
      if (portfolio.weakOrReusedCount > 0) {
        await hardenAllWeakPasswords();
      }
      if (portfolio.without2FACount > 0) {
        await enableAllServices2FA();
      }
      setShieldPulseNonce((n) => n + 1);
      pushToast({ title: 'Tous vos comptes ont été renforcés', severity: 'success' });
    } finally {
      setSecuringAll(false);
    }
  };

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

  const handleAction = async (action: RemediationActionId) => {
    switch (action) {
      case 'connect_google':
        await signInWithGoogle();
        break;
      case 'harden_passwords':
        await hardenAllWeakPasswords();
        break;
      case 'enable_services_2fa':
        await enableAllServices2FA();
        break;
      case 'remove_exposed_brokers':
        await removeAllExposedBrokers();
        break;
      case 'resolve_active_alerts':
        await resolveAllActiveAlerts();
        break;
      case 'harden_social_all':
        await hardenAllSocialChecks();
        break;
      case 'enable_extension_all':
        await enableAllExtensionRules();
        break;
      case 'open_twofactor':
      case 'enable_account_2fa':
        onNavigate('tools', 'twofactor');
        break;
      case 'open_vault':
        onNavigate('tools', 'vault');
        break;
      default:
        break;
    }
  };

  const ringValue = summary.globalScore ?? portfolio.averageHealthScore;
  const searchHasExactMatch =
    searchQuery.trim().length > 0 &&
    services.some((s) => s.name.toLowerCase() === searchQuery.trim().toLowerCase());

  return (
    <div className="divide-y divide-[#221F1B]" data-testid="security-hub-view">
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
            <h1 className="font-display text-2xl sm:text-3xl font-medium text-[#F2EFE9]">
              Mes comptes
            </h1>
            <p className="text-xs font-mono tabular-nums text-[#8E877C]">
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
              data-testid="accounts-secure-all-btn"
              disabled={securingAll}
              onClick={() => void handleSecureAllAccounts()}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
            >
              <Zap className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {securingAll
                  ? 'Renforcement...'
                  : `Tout sécuriser (${portfolio.needsAttentionCount})`}
              </span>
            </button>
          )}

          {googleWorkspaceConnected ? (
            <button
              type="button"
              onClick={() => void syncGoogleWorkspaceServices()}
              disabled={auditingGoogleServices}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-medium border border-[#2F2B25] text-[#F2EFE9] hover:bg-[#191815] transition-colors cursor-pointer whitespace-nowrap"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${auditingGoogleServices ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Synchroniser Google</span>
            </button>
          ) : (
            <GoogleSignInButton
              onClick={() => void signInWithGoogle()}
              disabled={auditingGoogleServices}
              label="Connecter Google"
            />
          )}

          <button
            type="button"
            disabled={importingCsv}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#2F2B25] text-[#CFC8BC] hover:text-white hover:border-[#38C693]/50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <FileUp className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
            <span>{importingCsv ? 'Audit...' : 'Importer CSV'}</span>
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
        className="py-7 grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B]"
      >
        {/* LEFT (8 cols): Interactive Services Directory + 1-Tap Quick-Add + Live Health Inspector */}
        <div className="lg:col-span-8 pb-7 lg:pb-0 lg:pr-8 space-y-5">
          {/* Header + Filter Tabs + Search */}
          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-[#221F1B] pb-2 sm:flex-1">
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
                        active ? 'text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#CFC8BC]'
                      }`}
                    >
                      <span>{tab.label}</span>
                      <span className="ml-1.5 font-mono tabular-nums text-[11px] opacity-70">
                        {tab.count}
                      </span>
                      {active && (
                        <span
                          aria-hidden="true"
                          className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[#38C693] vigilys-underline-grow"
                        />
                      )}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={() => setShowAddAccount((v) => !v)}
                className="self-start sm:self-auto inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[#2F2B25] text-[#CFC8BC] hover:text-white hover:border-[#38C693]/50 transition-colors cursor-pointer shrink-0"
              >
                <Plus className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                <span>{showAddAccount ? 'Fermer' : 'Compte perso'}</span>
              </button>
            </div>

            {/* Live Search / Instant Add Bar */}
            <div className="flex items-center gap-2">
              <div className="relative flex-1 min-w-0">
                <Search
                  className="w-3.5 h-3.5 text-[#756E64] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Rechercher ou ajouter un service (ex: Netflix, Banque, Steam...)"
                  aria-label="Rechercher ou ajouter un service"
                  data-testid="accounts-search-input"
                  className="w-full pl-9 pr-4 py-2 text-xs rounded-full border border-[#26231F] bg-[#131210] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693] transition-colors"
                />
              </div>
              {searchQuery.trim().length > 0 && !searchHasExactMatch && (
                <button
                  type="button"
                  onClick={() => void handleQuickAddFromSearch()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer whitespace-nowrap shrink-0"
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
                className="py-3 border-y border-[#221F1B] space-y-3 vigilys-view-glide"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={svcName}
                    onChange={(e) => setSvcName(e.target.value)}
                    placeholder="Nom du service (ex. Crédit Agricole, Steam...)"
                    aria-label="Nom du compte"
                    required
                    className="px-3.5 py-2 text-xs rounded-xl border border-[#26231F] bg-[#131210] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
                  />
                  <input
                    type="email"
                    value={svcEmail}
                    onChange={(e) => setSvcEmail(e.target.value)}
                    placeholder="Email associé"
                    aria-label="Email du compte"
                    className="px-3.5 py-2 text-xs rounded-xl border border-[#26231F] bg-[#131210] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    {(['weak', 'fair', 'strong'] as const).map((tier) => (
                      <button
                        key={tier}
                        type="button"
                        onClick={() => setSvcStrength(tier)}
                        className={`px-3 py-1 rounded-full text-xs font-medium cursor-pointer transition-colors ${
                          svcStrength === tier
                            ? 'bg-[#F2EFE9] text-[#0E0D0C]'
                            : 'text-[#8E877C] border border-[#2A2723] hover:text-[#F2EFE9]'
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
                          ? 'bg-[#38C693] text-[#0E0D0C]'
                          : 'text-[#8E877C] border border-[#2A2723] hover:text-[#F2EFE9]'
                      }`}
                    >
                      {svc2FA ? <Lock className="w-3 h-3" /> : <LockOpen className="w-3 h-3" />}
                      <span>2FA</span>
                    </button>
                  </div>

                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] cursor-pointer"
                  >
                    Enregistrer
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* 1-Tap Quick-Add Service Strip (Hairline-Divided) */}
          <div className="space-y-2">
            <p className="text-[11px] font-mono text-[#7B756B]">
              Ajout rapide en 1 tap · cliquez pour relier ou inspecter
            </p>
            <div className="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-9 border-y border-[#221F1B] divide-x divide-y sm:divide-y lg:divide-y-0 divide-[#221F1B]">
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
                        ? 'bg-[#38C693]/[0.08] text-[#38C693]'
                        : 'bg-transparent text-[#8E877C] hover:bg-[#141311] hover:text-[#F2EFE9]'
                    }`}
                  >
                    {connected ? (
                      <Check className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                    ) : (
                      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span className="text-[11px] font-medium text-[#F2EFE9] truncate max-w-full">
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
              <Shield className="w-5 h-5 text-[#4E4942]" aria-hidden="true" />
              <p className="text-xs text-[#8E877C]">
                {services.length === 0
                  ? 'Cliquez sur un service ci-dessus ou importez votre CSV pour démarrer l’audit.'
                  : 'Aucun compte ne correspond à ce filtre.'}
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[#1D1B18]" data-testid="accounts-list">
              {filteredServices.map(({ service: svc, health }) => {
                const expanded = expandedServiceId === svc.id;
                const barTone =
                  health.tier === 'strong'
                    ? 'bg-[#38C693]'
                    : health.tier === 'watch'
                      ? 'bg-[#E8A849]'
                      : 'bg-[#E05A47]';
                const textTone =
                  health.tier === 'strong'
                    ? 'text-[#38C693]'
                    : health.tier === 'watch'
                      ? 'text-[#E8A849]'
                      : 'text-[#E05A47]';

                return (
                  <div key={svc.id} className="py-3.5 transition-colors">
                    <div className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-3">
                      {/* Expandable Service Identity + Live Health Meter */}
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedServiceId((prev) => (prev === svc.id ? null : svc.id))
                        }
                        aria-expanded={expanded}
                        className="flex-1 min-w-[180px] flex items-center gap-3.5 text-left cursor-pointer group"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-baseline gap-2">
                            <span className="text-sm font-medium text-[#F2EFE9] group-hover:text-white truncate">
                              {svc.name}
                            </span>
                            <span className="text-[11px] font-mono text-[#756E64] hidden sm:inline">
                              {svc.category}
                            </span>
                            <span className={`text-[11px] font-mono tabular-nums ${textTone}`}>
                              {health.score}%
                            </span>
                          </div>

                          <div className="mt-1.5 flex items-center gap-3">
                            <div className="h-1 w-24 sm:w-32 bg-[#1E1C19] rounded-full overflow-hidden shrink-0">
                              <div
                                className={`h-full rounded-full transition-all duration-500 vigilys-ease-out ${barTone}`}
                                style={{ width: `${Math.max(8, health.score)}%` }}
                              />
                            </div>
                            <span className="text-[11px] font-mono text-[#8E877C] truncate">
                              {svc.accountEmail}
                              {svc.passwordReused ? ' · réutilisé' : ''}
                            </span>
                          </div>
                        </div>

                        <ChevronDown
                          className={`w-4 h-4 text-[#756E64] shrink-0 transition-transform duration-200 ${
                            expanded ? 'rotate-180 text-[#38C693]' : ''
                          }`}
                          aria-hidden="true"
                        />
                      </button>

                      {/* Clear Tactile Password & 2FA Controls */}
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void hardenServicePassword(svc.id)}
                          aria-label={`Mot de passe ${svc.name}`}
                          title={
                            health.needsPasswordUpgrade
                              ? 'Renforcer le mot de passe'
                              : 'Mot de passe fort'
                          }
                          className={`h-8 px-2.5 rounded-full inline-flex items-center gap-1.5 text-[11px] font-medium cursor-pointer transition-colors ${
                            !health.needsPasswordUpgrade
                              ? 'bg-[#38C693]/15 text-[#38C693]'
                              : 'bg-[#E05A47]/15 text-[#E05A47] hover:bg-[#E05A47]/25'
                          }`}
                        >
                          <KeyRound className="w-3 h-3" aria-hidden="true" />
                          <span className="hidden sm:inline">
                            {health.needsPasswordUpgrade ? 'Faible' : 'Fort'}
                          </span>
                        </button>

                        <button
                          type="button"
                          onClick={() => void toggleService2FA(svc.id)}
                          aria-label={`Basculer 2FA pour ${svc.name}`}
                          title={svc.twoFactorEnabled ? '2FA active' : 'Activer la 2FA'}
                          className={`h-8 px-2.5 rounded-full inline-flex items-center gap-1.5 text-[11px] font-medium cursor-pointer transition-colors ${
                            svc.twoFactorEnabled
                              ? 'bg-[#38C693]/15 text-[#38C693]'
                              : 'bg-[#1D1B18] text-[#8E877C] hover:text-[#F2EFE9]'
                          }`}
                        >
                          {svc.twoFactorEnabled ? (
                            <Lock className="w-3 h-3" aria-hidden="true" />
                          ) : (
                            <LockOpen className="w-3 h-3" aria-hidden="true" />
                          )}
                          <span>2FA</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => void removeConnectedService(svc.id)}
                          aria-label={`Supprimer ${svc.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#756E64] hover:text-[#E05A47] transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {/* Inline Expandable Security Inspector (Zero Modals, Pure Fluid Flow) */}
                    {expanded && (
                      <div
                        data-testid={`account-inspector-${svc.id}`}
                        className="mt-3 pt-3 border-t border-[#1D1B18] flex flex-wrap items-center justify-between gap-3 text-xs vigilys-view-glide"
                      >
                        <div className="space-y-0.5 min-w-0">
                          <p className={`font-medium ${textTone}`}>{health.statusLabel}</p>
                          <p className="text-[#9B9488]">{health.nextStepLabel}</p>
                        </div>

                        <div className="flex flex-wrap items-center gap-3">
                          {(health.needsPasswordUpgrade || health.needs2FA) && (
                            <button
                              type="button"
                              onClick={async () => {
                                if (health.needsPasswordUpgrade) await hardenServicePassword(svc.id);
                                if (health.needs2FA) await toggleService2FA(svc.id);
                              }}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer"
                            >
                              <Wrench className="w-3 h-3" aria-hidden="true" />
                              <span>Sécuriser ce compte</span>
                            </button>
                          )}

                          {health.officialSecurityUrl && (
                            <a
                              href={health.officialSecurityUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] font-medium text-[#CFC8BC] hover:text-[#38C693] transition-colors"
                            >
                              <span>Sécurité officielle</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}

                          <button
                            type="button"
                            onClick={() => onNavigate('control')}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-[#8E877C] hover:text-[#F2EFE9] transition-colors cursor-pointer"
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
        <div className="lg:col-span-4 pt-7 lg:pt-0 lg:pl-8 divide-y divide-[#221F1B]">
          {/* Identity & Emails */}
          <div className="pb-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base sm:text-lg font-medium text-[#F2EFE9]">
                  Identité &amp; Emails ({monitoredEmails.length})
                </h2>
                <p className="text-[11px] font-mono text-[#8E877C] mt-0.5">
                  {syncingCloud
                    ? 'Synchronisation...'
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
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#CFC8BC] hover:text-[#38C693] transition-colors cursor-pointer"
              >
                <UserCheck className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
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
                  className="w-full px-3.5 py-2 text-xs rounded-xl border border-[#26231F] bg-[#131210] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
                />
                <input
                  type="email"
                  value={profileEmailDraft}
                  onChange={(e) => setProfileEmailDraft(e.target.value)}
                  placeholder="Email principal (optionnel)"
                  aria-label="Email principal du profil"
                  className="w-full px-3.5 py-2 text-xs font-mono rounded-xl border border-[#26231F] bg-[#131210] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
                />
                <button
                  type="submit"
                  className="w-full py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                >
                  Enregistrer
                </button>
              </form>
            ) : (
              <div className="py-2.5 border-y border-[#1D1B18] flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <p className="font-semibold text-[#F2EFE9] truncate">
                    {profile.displayName || 'Profil Vigilys'}
                  </p>
                  <p className="font-mono text-[11px] text-[#8E877C] truncate">
                    {profile.email || 'Aucun email principal'}
                  </p>
                </div>
                <span className="text-[11px] font-mono text-[#38C693] shrink-0">Actif</span>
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
                className="flex-1 min-w-0 px-3.5 py-2 text-xs font-mono rounded-full border border-[#26231F] bg-[#131210] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
              />
              <button
                type="submit"
                aria-label="Ajouter l'email"
                className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[#F2EFE9] hover:bg-white text-[#0E0D0C] shrink-0 cursor-pointer transition-colors"
              >
                <Plus className="w-4 h-4" aria-hidden="true" />
              </button>
            </form>

            {monitoredEmails.length === 0 ? (
              <div className="py-3 flex items-center gap-2 text-xs text-[#7B756B]">
                <AtSign className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Surveillez vos emails contre les fuites Dark Web</span>
              </div>
            ) : (
              <ul className="divide-y divide-[#1C1A17]">
                {monitoredEmails.map((id) => (
                  <li
                    key={id}
                    className="py-2.5 flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-[#F2EFE9] truncate">{id}</p>
                      <button
                        type="button"
                        onClick={() => onNavigate('journal')}
                        className="text-[10px] font-mono text-[#38C693] hover:underline cursor-pointer"
                      >
                        Veille active · voir fuites →
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => void removeMonitoredIdentifier(id)}
                      aria-label={`Supprimer ${id}`}
                      title="Supprimer cet email"
                      className="w-7 h-7 rounded-full inline-flex items-center justify-center text-[#756E64] hover:text-[#E05A47] transition-colors cursor-pointer shrink-0"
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
              dragOver ? 'bg-[#38C693]/[0.07]' : ''
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <KeyRound className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                <h3 className="font-display text-sm font-medium text-[#F2EFE9]">
                  Audit CSV 100% local
                </h3>
              </div>
              <a
                href="https://passwords.google.com/options"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[11px] text-[#8E877C] hover:text-[#F2EFE9] transition-colors"
              >
                <span>Exporter Google</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
            </div>

            <p className="text-[11px] font-mono text-[#7B756B]">
              Glissez un CSV Chrome, iCloud, Bitwarden ou 1Password · 0 mot de passe stocké
            </p>

            {lastImport && (
              <div className="pt-2 border-t border-[#1D1B18] space-y-1 text-[11px] font-mono">
                <p className="inline-flex items-center gap-1.5 text-[#38C693]">
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    {lastImport.source} · {lastImport.importedCount} audités
                  </span>
                </p>
                <p className="tabular-nums text-[#8E877C]">
                  Faibles {lastImport.weakCount} · Réutilisés {lastImport.reusedCount} ·{' '}
                  <span className={lastImport.breachedCount > 0 ? 'text-[#E05A47]' : ''}>
                    Fuites {lastImport.breachedCount}
                  </span>
                </p>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 4. UNIFIED 6-POINT VALIDATION RAIL */}
      <section aria-label="Validation" className="py-7 space-y-4">
        <div className="flex items-baseline justify-between gap-3">
          <h2 className="font-display text-lg font-medium text-[#F2EFE9]">Validation</h2>
          <span className="text-xs font-mono tabular-nums text-[#8E877C]">
            {validation.passedCount}/{validation.totalCount} contrôles validés
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border-y border-[#221F1B] divide-y lg:divide-y-0 divide-x divide-[#221F1B]">
          {validation.controls.map((ctrl) => (
            <div
              key={ctrl.id}
              className="p-4 flex flex-col items-center text-center gap-2 transition-colors hover:bg-[#131210]"
            >
              <span
                className={`w-7 h-7 rounded-full flex items-center justify-center ${
                  ctrl.status === 'passed'
                    ? 'text-[#38C693]'
                    : ctrl.status === 'warning'
                      ? 'text-[#E8A849]'
                      : ctrl.status === 'failed'
                        ? 'text-[#E05A47]'
                        : 'text-[#6E685F]'
                }`}
              >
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

              <div>
                <p className="text-xs font-medium text-[#F2EFE9]">{ctrl.title}</p>
                <p className="text-[11px] font-mono tabular-nums text-[#8E877C] mt-0.5">
                  {ctrl.metric}
                </p>
              </div>

              {ctrl.remediationAction && ctrl.status !== 'passed' && (
                <button
                  type="button"
                  onClick={() => void handleAction(ctrl.remediationAction!)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-[#38C693] hover:text-[#49D3A2] cursor-pointer whitespace-nowrap transition-colors"
                >
                  <Wrench className="w-3 h-3" aria-hidden="true" />
                  <span>{ctrl.remediationLabel}</span>
                </button>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* 5. INTERACTIVE VISUAL CYBERATTACK SHIELD TEST */}
      <div className="pt-7">
        <CyberAttackSimulator onNavigate={onNavigate} />
      </div>
    </div>
  );
}
