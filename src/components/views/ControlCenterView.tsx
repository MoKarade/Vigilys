import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Ban,
  Calendar,
  CheckCircle2,
  CheckSquare,
  ChevronRight,
  ExternalLink,
  Globe,
  HardDrive,
  Laptop,
  Loader2,
  Mail,
  Monitor,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Router,
  ShieldCheck,
  Smartphone,
  Tablet,
  Trash2,
  Users,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import type { NavSection, ToolTab } from '../../types/security';
import {
  ALL_GOOGLE_SCOPE_IDS,
  computeControlCenterSummary,
  DEVICE_QUICK_PRESETS,
  GOOGLE_SCOPE_LABELS,
  probeBrowserPermissions,
  type BrowserPermissionStatus,
  type DeviceCategory,
} from '../../utils/controlCenter';
import { PROOF_TYPE_LABELS_FR } from '../../utils/gmailSecurityProof';
import type { GoogleServiceId } from '../../utils/googleWorkspace';
import { getOfficialPlatformRevocationUrl } from '../../utils/platformDirectory';
import { VisualRing } from '../VisualRing';

interface ControlCenterViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

type ControlTab = 'permissions' | 'devices';

const CONTROL_TABS: Array<{ id: ControlTab; label: string }> = [
  { id: 'permissions', label: 'Autorisations & Preuves' },
  { id: 'devices', label: 'Appareils & sessions' },
];

const GOOGLE_ICONS: Record<GoogleServiceId, React.ComponentType<{ className?: string }>> = {
  gmail: Mail,
  drive: HardDrive,
  calendar: Calendar,
  contacts: Users,
  tasks: CheckSquare,
};

const DEVICE_ICON_MAP: Record<DeviceCategory, React.ComponentType<{ className?: string }>> = {
  browser: Monitor,
  phone: Smartphone,
  laptop: Laptop,
  tablet: Tablet,
  router: Router,
  iot: Wifi,
};

function loadWifiDevicesCount(): number {
  try {
    const raw = localStorage.getItem('vigilys_wifi_devices_v1');
    if (!raw) return 0;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.length : 0;
  } catch {
    return 0;
  }
}

function ToggleSwitch({
  checked,
  label,
  onChange,
}: {
  checked: boolean;
  label: string;
  onChange: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onChange}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
        checked ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-[var(--bg-surface)] transition-transform ${
          checked ? 'translate-x-6' : 'translate-x-1'
        }`}
      />
    </button>
  );
}

export function ControlCenterView({ onNavigate }: ControlCenterViewProps) {
  const {
    profile,
    services,
    isCloudConnected,
    googleServices,
    googleWorkspaceConnected,
    auditingGoogleServices,
    signInWithGoogle,
    requestGoogleWorkspaceAccess,
    monitoringSettings,
    updateMonitoringSettings,
    updateExtensionConfig,
    radioSilence,
    deactivateRadioSilence,
    revokedGoogleScopes,
    revokeAllGoogleAccess,
    managedAppAccess,
    addManagedAppAccess,
    toggleAppPermission,
    revokeAppAccess,
    restoreAppAccess,
    revokeAllAppAccess,
    removeManagedAppAccess,
    externalSecurityProofs,
    verifyingProofService,
    verifyAccountSecurityViaGmail,
    managedDevices,
    addManagedDevice,
    toggleDeviceCap,
    toggleDeviceApp,
    revokeDeviceSession,
    revokeAllOtherDeviceSessions,
    removeManagedDevice,
  } = useSecurity();

  const [tab, setTab] = useState<ControlTab>('permissions');
  const [browserPerms, setBrowserPerms] = useState<BrowserPermissionStatus[]>([]);
  const [refreshingSensors, setRefreshingSensors] = useState(false);
  const [expandedAppId, setExpandedAppId] = useState<string | null>(null);
  const [expandedDeviceId, setExpandedDeviceId] = useState<string | null>(null);
  const [showAddApp, setShowAddApp] = useState(false);
  const [showAddDevice, setShowAddDevice] = useState(false);
  const [wifiIotCount, setWifiIotCount] = useState<number>(() => loadWifiDevicesCount());
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [newAppName, setNewAppName] = useState('');
  const [newAppCategory, setNewAppCategory] = useState('Social');
  const [newDevName, setNewDevName] = useState('');
  const [newDevOs, setNewDevOs] = useState('');

  // Reactive Wi-Fi / IoT device counter on mount, focus, and storage updates
  useEffect(() => {
    const syncWifiCount = () => setWifiIotCount(loadWifiDevicesCount());
    syncWifiCount();
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'vigilys_wifi_devices_v1' || e.key === null) {
        syncWifiCount();
      }
    };
    window.addEventListener('focus', syncWifiCount);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener('focus', syncWifiCount);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const refreshBrowserSensors = async () => {
    setRefreshingSensors(true);
    try {
      const res = await probeBrowserPermissions();
      setBrowserPerms(res);
    } finally {
      setRefreshingSensors(false);
    }
  };

  useEffect(() => {
    let active = true;
    void probeBrowserPermissions().then((res) => {
      if (active) setBrowserPerms(res);
    });
    return () => {
      active = false;
    };
  }, []);

  const connectedGoogleCount = useMemo(
    () => googleServices.filter((g) => g.status === 'connected').length,
    [googleServices]
  );

  const stats = useMemo(
    () =>
      computeControlCenterSummary({
        devices: managedDevices,
        apps: managedAppAccess,
        connectedGoogleScopesCount: connectedGoogleCount,
        revokedGoogleScopesCount: revokedGoogleScopes.filter((id) =>
          googleServices.some((g) => g.id === id && g.status === 'connected')
        ).length,
      }),
    [managedDevices, managedAppAccess, connectedGoogleCount, revokedGoogleScopes, googleServices]
  );

  // Merge services from "Mes comptes" that are not yet tracked in managedAppAccess
  const unlinkedServices = useMemo(
    () =>
      services.filter(
        (s) =>
          !managedAppAccess.some(
            (a) => a.appName.trim().toLowerCase() === s.name.trim().toLowerCase()
          )
      ),
    [services, managedAppAccess]
  );

  const knownAppNames = useMemo(() => {
    const names = new Set<string>(['Vigilys']);
    if (googleWorkspaceConnected) names.add('Google Workspace');
    for (const s of services) names.add(s.name);
    for (const a of managedAppAccess) names.add(a.appName);
    return Array.from(names).slice(0, 10);
  }, [googleWorkspaceConnected, managedAppAccess, services]);

  const handleTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const nextIdx =
      event.key === 'ArrowRight'
        ? (idx + 1) % CONTROL_TABS.length
        : (idx - 1 + CONTROL_TABS.length) % CONTROL_TABS.length;
    setTab(CONTROL_TABS[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

  const handleAddApp = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAppName.trim()) return;
    addManagedAppAccess(newAppName.trim(), newAppCategory);
    setNewAppName('');
    setShowAddApp(false);
  };

  const handleAddDevice = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDevName.trim()) return;
    addManagedDevice(
      newDevName.trim(),
      'laptop',
      newDevOs.trim() || 'Appareil personnel',
      'Session enregistrée'
    );
    setNewDevName('');
    setNewDevOs('');
    setShowAddDevice(false);
  };

  const otherActiveDevicesCount = managedDevices.filter(
    (d) => !d.isCurrent && d.status !== 'revoked'
  ).length;

  return (
    <div className="divide-y divide-[var(--border-subtle)]">
      {/* FOCAL ANCHOR: Radio Silence Status */}
      <section
        aria-label="Mode Silence Radio"
        className={`pb-7 transition-colors ${
          radioSilence.active
            ? 'bg-gradient-to-r from-[#B93822]/[0.08] dark:from-[#E05A47]/[0.10] via-transparent to-transparent rounded-2xl p-4'
            : ''
        }`}
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-8">
          <div className="flex items-center gap-6">
            <div className="relative w-24 h-24 shrink-0 flex items-center justify-center">
              <svg viewBox="0 0 100 100" className="w-full h-full" aria-hidden="true">
                <circle
                  cx="50"
                  cy="50"
                  r="46"
                  fill="none"
                  strokeWidth="1.5"
                  strokeDasharray={radioSilence.active ? undefined : '3 5'}
                  className={
                    radioSilence.active
                      ? 'stroke-[var(--danger)]/40'
                      : 'stroke-[var(--accent)]/30'
                  }
                />
                <circle
                  cx="50"
                  cy="50"
                  r="34"
                  fill="none"
                  strokeWidth="1.5"
                  className={
                    radioSilence.active
                      ? 'stroke-[var(--danger)]/70'
                      : 'stroke-[var(--accent)]/50'
                  }
                />
                <circle
                  cx="50"
                  cy="50"
                  r="22"
                  className={
                    radioSilence.active
                      ? 'fill-[#B93822]/15 dark:fill-[#E05A47]/15'
                      : 'fill-[#0F7A57]/12 dark:fill-[#38C693]/12'
                  }
                />
              </svg>
              {radioSilence.active ? (
                <WifiOff className="w-6 h-6 absolute text-[var(--danger)]" aria-hidden="true" />
              ) : (
                <Radio className="w-6 h-6 absolute text-[var(--accent)]" aria-hidden="true" />
              )}
            </div>

            <div className="space-y-1.5">
              <h1 className="font-display text-2xl sm:text-3xl font-medium text-[var(--text-primary)]">
                {radioSilence.active ? 'Silence Radio actif' : 'Accès & Appareils'}
              </h1>
              <p className="text-xs font-mono tabular-nums text-[var(--text-muted)]">
                {radioSilence.active && radioSilence.receipt
                  ? `Coupé à ${radioSilence.receipt.activatedAt} · ${radioSilence.receipt.revokedDevicesCount} sessions · ${radioSilence.receipt.revokedAppsCount} apps · RAM purgée`
                  : `${stats.totalActivePermissions} accès suivis · ${stats.activeDevices} appareil${stats.activeDevices > 1 ? 's' : ''} · ${connectedGoogleCount}/5 Google`}
              </p>
            </div>
          </div>

          {radioSilence.active && (
            <div className="shrink-0">
              <button
                type="button"
                onClick={deactivateRadioSilence}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-full text-sm font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>Rétablir les connexions</span>
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Clean Minimal Underline Tabs with Arrow Navigation */}
      <div
        role="tablist"
        aria-label="Sections accès et appareils"
        className="flex items-center gap-8 pt-5 px-1"
      >
        {CONTROL_TABS.map((t, idx) => {
          const selected = tab === t.id;
          const count = t.id === 'permissions' ? stats.totalActivePermissions : managedDevices.length;
          return (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              id={`control-tab-${t.id}`}
              type="button"
              role="tab"
              tabIndex={selected ? 0 : -1}
              aria-selected={selected}
              aria-controls={`control-panel-${t.id}`}
              onClick={() => setTab(t.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className={`relative pb-3 text-sm font-medium transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                selected
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <span>{t.label}</span>
              <span className="ml-2 font-mono text-xs tabular-nums text-[var(--text-muted)]">
                {count}
              </span>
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

      {/* TAB 1: GOOGLE WORKSPACE, BROWSER PERMISSIONS & MANUAL APP ACCESS TRACKING */}
      {tab === 'permissions' && (
        <div
          id="control-panel-permissions"
          role="tabpanel"
          aria-labelledby="control-tab-permissions"
          className="divide-y divide-[var(--border-subtle)]"
        >
          {/* Google Workspace Status & OAuth Revocation */}
          <section className="py-7 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                  Google Workspace (optionnel)
                </h2>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">
                  {googleWorkspaceConnected
                    ? 'Accès en lecture seule actif pour Gmail/Drive. Vous pouvez révoquer le jeton local à tout moment.'
                    : 'Autorisez Google Workspace (Gmail & Drive) uniquement si vous souhaitez vérifier vos reçus de sécurité et sauvegarder sur Drive.'}
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs">
                {googleWorkspaceConnected ? (
                  <button
                    type="button"
                    onClick={() => void revokeAllGoogleAccess()}
                    className="text-[var(--danger)] font-medium hover:underline cursor-pointer"
                  >
                    Révoquer jeton
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() =>
                      void (isCloudConnected ? requestGoogleWorkspaceAccess() : signInWithGoogle())
                    }
                    disabled={auditingGoogleServices}
                    className="px-4 py-1.5 rounded-full font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] transition-colors cursor-pointer disabled:opacity-50"
                  >
                    {auditingGoogleServices
                      ? 'Connexion…'
                      : isCloudConnected
                        ? 'Autoriser Gmail & Drive'
                        : 'Connecter Google'}
                  </button>
                )}
                <a
                  href="https://myaccount.google.com/permissions"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <span>Portail Google</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
              {ALL_GOOGLE_SCOPE_IDS.map((scopeId) => {
                const Icon = GOOGLE_ICONS[scopeId];
                const meta = GOOGLE_SCOPE_LABELS[scopeId];
                const service = googleServices.find((g) => g.id === scopeId);
                const isConnected = service?.status === 'connected';
                const isRevoked =
                  isConnected && (revokedGoogleScopes.includes(scopeId) || radioSilence.active);
                const active = isConnected && !isRevoked;

                return (
                  <div
                    key={scopeId}
                    className="flex flex-col items-center gap-2.5 py-3 px-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                  >
                    <VisualRing
                      value={active ? 100 : isRevoked ? 15 : null}
                      size={56}
                      strokeWidth={4.5}
                      icon={
                        <Icon
                          className={`w-4 h-4 ${
                            active
                              ? 'text-[var(--accent)]'
                              : isRevoked
                                ? 'text-[var(--danger)]'
                                : 'text-[var(--text-muted)]'
                          }`}
                          aria-hidden="true"
                        />
                      }
                    />
                    <div className="text-center">
                      <p className="text-xs font-medium text-[var(--text-primary)]">
                        {meta.name.replace('Google ', '')}
                      </p>
                      <p
                        className={`text-[11px] font-mono ${
                          active
                            ? 'text-[var(--accent)]'
                            : isRevoked
                              ? 'text-[var(--danger)]'
                              : 'text-[var(--text-muted)]'
                        }`}
                      >
                        {active ? 'Actif' : isRevoked ? 'Coupé' : 'Non autorisé'}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Browser Permissions + Automation Switches */}
          <section className="py-7 grid grid-cols-1 lg:grid-cols-12 gap-8">
            <div className="lg:col-span-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                  Capteurs navigateur
                </h2>
                <button
                  type="button"
                  onClick={() => void refreshBrowserSensors()}
                  disabled={refreshingSensors}
                  className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)] hover:text-[var(--accent)] transition-colors cursor-pointer"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${refreshingSensors ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>Actualiser</span>
                </button>
              </div>
              <div className="divide-y divide-[var(--border-subtle)]">
                {browserPerms.map((bp) => {
                  const stateLabel =
                    bp.state === 'granted'
                      ? 'Accordé'
                      : bp.state === 'denied'
                        ? 'Bloqué'
                        : bp.state === 'prompt'
                          ? 'Sur demande'
                          : 'Non géré';
                  const tone =
                    bp.state === 'granted'
                      ? 'text-[var(--accent)]'
                      : bp.state === 'denied'
                        ? 'text-[var(--danger)]'
                        : 'text-[var(--text-muted)]';
                  return (
                    <div key={bp.name} className="py-2.5 flex items-center justify-between text-xs">
                      <span className="font-medium text-[var(--text-primary)]">{bp.label}</span>
                      <span className={`font-mono ${tone}`}>{stateLabel}</span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="lg:col-span-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-8 space-y-4">
              <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                Préférences locales
              </h2>
              <div className="divide-y divide-[var(--border-subtle)]">
                {[
                  {
                    label: 'Sync automatique',
                    sub: 'Actualise Google en arrière-plan (si connecté)',
                    checked: monitoringSettings.autoSyncEnabled && !radioSilence.active,
                    onChange: () =>
                      updateMonitoringSettings({
                        autoSyncEnabled: !monitoringSettings.autoSyncEnabled,
                      }),
                  },
                  {
                    label: 'Vérifications périodiques',
                    sub: 'Fuites publiques & DNS à intervalle régulier',
                    checked: monitoringSettings.autoScanEnabled && !radioSilence.active,
                    onChange: () =>
                      updateMonitoringSettings({
                        autoScanEnabled: !monitoringSettings.autoScanEnabled,
                      }),
                  },
                  {
                    label: 'Règles de l’extension anti-traqueurs',
                    sub: 'Prépare votre configuration Chrome/Edge MV3',
                    checked: profile.extensionEnabled,
                    onChange: () =>
                      void updateExtensionConfig({ extensionEnabled: !profile.extensionEnabled }),
                  },
                ].map((item) => (
                  <div key={item.label} className="py-3 flex items-center justify-between gap-4">
                    <div>
                      <p className="text-xs font-medium text-[var(--text-primary)]">{item.label}</p>
                      <p className="text-[11px] text-[var(--text-muted)]">{item.sub}</p>
                    </div>
                    <ToggleSwitch
                      checked={item.checked}
                      label={item.label}
                      onChange={item.onChange}
                    />
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Applications — Suivi manuel des autorisations + Preuve Gmail */}
          <section className="py-7 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                  Suivi manuel des autorisations ({managedAppAccess.length})
                </h2>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">
                  Journalisez les accès accordés sur vos sites tiers et ouvrez leurs pages officielles de révocation. Si Gmail Workspace est autorisé, Vigilys vérifie vos reçus de sécurité.
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs">
                {managedAppAccess.some((a) => a.status !== 'revoked') && (
                  <button
                    type="button"
                    onClick={revokeAllAppAccess}
                    className="text-[var(--danger)] font-medium hover:underline cursor-pointer"
                  >
                    Tout marquer révoqué
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowAddApp((v) => !v)}
                  aria-expanded={showAddApp}
                  className="inline-flex items-center gap-1 font-medium text-[var(--accent)] hover:underline cursor-pointer"
                >
                  {showAddApp ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                  <span>{showAddApp ? 'Fermer' : 'Ajouter'}</span>
                </button>
              </div>
            </div>

            {unlinkedServices.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-[var(--text-muted)]">Depuis Mes comptes :</span>
                {unlinkedServices.slice(0, 6).map((svc) => (
                  <button
                    key={svc.id}
                    type="button"
                    onClick={() => addManagedAppAccess(svc.name, svc.category)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--accent)] cursor-pointer"
                  >
                    <Plus className="w-3 h-3 text-[var(--accent)]" aria-hidden="true" />
                    <span>{svc.name}</span>
                  </button>
                ))}
              </div>
            )}

            {showAddApp && (
              <form
                onSubmit={handleAddApp}
                className="flex flex-col sm:flex-row gap-2 pb-4 border-b border-[var(--border-subtle)]"
              >
                <input
                  type="text"
                  value={newAppName}
                  onChange={(e) => setNewAppName(e.target.value)}
                  placeholder="Nom du service (ex: Instagram, GitHub, Spotify, Apple)"
                  aria-label="Nom de l'application à suivre"
                  className="flex-1 px-4 py-2 text-xs rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)]"
                />
                <select
                  value={newAppCategory}
                  onChange={(e) => setNewAppCategory(e.target.value)}
                  aria-label="Catégorie de l'application"
                  className="px-4 py-2 text-xs rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                >
                  <option value="Social">Social</option>
                  <option value="Application">Application</option>
                  <option value="Cloud">Cloud</option>
                  <option value="Dev">Dev</option>
                  <option value="Finance">Finance</option>
                </select>
                <button
                  type="submit"
                  className="px-5 py-2 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 transition-opacity cursor-pointer"
                >
                  Ajouter au suivi
                </button>
              </form>
            )}

            {managedAppAccess.length === 0 ? (
              <div className="py-10 flex flex-col items-center gap-3 text-center text-[var(--text-muted)]">
                <Globe className="w-5 h-5" aria-hidden="true" />
                <p className="text-xs max-w-md">
                  Ajoutez Instagram, GitHub ou tout autre compte pour suivre vos permissions manuellement, accéder aux liens officiels de révocation et vérifier vos reçus Gmail.
                </p>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                  {['Instagram', 'GitHub', 'Apple'].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() =>
                        addManagedAppAccess(preset, preset === 'Instagram' ? 'Social' : 'Cloud')
                      }
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:border-[var(--accent)] transition-colors cursor-pointer"
                    >
                      <Plus className="w-3 h-3 text-[var(--accent)]" aria-hidden="true" />
                      <span>{preset}</span>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-subtle)]">
                {managedAppAccess.map((app) => {
                  const expanded = expandedAppId === app.id;
                  const grantedCount = app.permissions.filter((p) => p.granted).length;
                  const proofKey = app.appName.trim().toLowerCase();
                  const proof = externalSecurityProofs[proofKey];
                  const isVerifying = verifyingProofService === proofKey;
                  const officialRevokeUrl =
                    getOfficialPlatformRevocationUrl(app.appName) || app.revocationUrl;

                  return (
                    <div key={app.id} className="py-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <button
                          type="button"
                          onClick={() => setExpandedAppId(expanded ? null : app.id)}
                          aria-expanded={expanded}
                          className="flex-1 min-w-[200px] flex items-center gap-4 text-left cursor-pointer"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                                {app.appName}
                              </p>
                              {proof?.verified && (
                                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[var(--accent)] shrink-0">
                                  <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>Prouvé</span>
                                </span>
                              )}
                            </div>
                            <p className="text-[11px] text-[var(--text-muted)] font-mono tabular-nums mt-0.5">
                              <span
                                className={
                                  app.status === 'revoked'
                                    ? 'text-[var(--danger)]'
                                    : 'text-[var(--accent)]'
                                }
                              >
                                {app.status === 'revoked'
                                  ? 'Marqué révoqué'
                                  : `${grantedCount}/${app.permissions.length} accès`}
                              </span>
                              {' · '}
                              {app.category}
                            </p>
                          </div>

                          <div
                            className="hidden md:flex items-center gap-1 shrink-0"
                            aria-hidden="true"
                          >
                            {app.permissions.map((p) => (
                              <span
                                key={p.key}
                                className={`h-2 w-5 rounded-full transition-colors ${
                                  p.granted ? 'bg-[var(--accent)]' : 'bg-[var(--bg-elevated)]'
                                }`}
                              />
                            ))}
                          </div>

                          <ChevronRight
                            className={`w-4 h-4 text-[var(--text-muted)] shrink-0 transition-transform ${
                              expanded ? 'rotate-90' : ''
                            }`}
                            aria-hidden="true"
                          />
                        </button>

                        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              if (!googleWorkspaceConnected) {
                                void (isCloudConnected
                                  ? requestGoogleWorkspaceAccess()
                                  : signInWithGoogle());
                              } else {
                                void verifyAccountSecurityViaGmail(app.appName);
                              }
                            }}
                            disabled={isVerifying}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--accent)] transition-colors cursor-pointer disabled:opacity-50"
                          >
                            {isVerifying ? (
                              <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                            ) : (
                              <Mail className="w-3 h-3" aria-hidden="true" />
                            )}
                            <span>
                              {googleWorkspaceConnected ? 'Prouver via Gmail' : 'Activer preuve Gmail'}
                            </span>
                          </button>

                          {app.status === 'revoked' ? (
                            <button
                              type="button"
                              onClick={() => restoreAppAccess(app.id)}
                              aria-label={`Réactiver le suivi ${app.appName}`}
                              title="Marquer les accès comme actifs"
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] hover:opacity-85 transition-opacity cursor-pointer"
                            >
                              <RotateCcw className="w-3 h-3" aria-hidden="true" />
                              <span>Réactiver</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => revokeAppAccess(app.id)}
                              aria-label={`Marquer ${app.appName} comme révoqué`}
                              title="Marquer comme révoqué (suivi manuel)"
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--danger)] hover:bg-[#B93822]/12 dark:hover:bg-[#E05A47]/15 transition-colors cursor-pointer"
                            >
                              <Ban className="w-4 h-4" aria-hidden="true" />
                            </button>
                          )}

                          <a
                            href={officialRevokeUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label={`Révoquer sur le site officiel ${app.appName}`}
                            title="Page officielle de révocation"
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-full text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--accent)] border border-[var(--border-subtle)]"
                          >
                            <span>Site officiel</span>
                            <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          </a>
                          <button
                            type="button"
                            onClick={() => removeManagedAppAccess(app.id)}
                            aria-label={`Supprimer ${app.appName}`}
                            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      {proof && (
                        <div
                          className={`rounded-2xl p-3.5 border text-xs space-y-1.5 ${
                            proof.verified
                              ? 'bg-[#0F7A57]/[0.07] dark:bg-[#121D18] border-[var(--accent)]/40'
                              : 'bg-[var(--bg-surface)] border-[var(--border-subtle)]'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span
                              className={`font-medium ${
                                proof.verified
                                  ? 'text-[var(--accent)]'
                                  : 'text-[#8F5A0C] dark:text-[#E8A849]'
                              }`}
                            >
                              {proof.verified
                                ? `Preuve Gmail authentifiée (${proof.matchedCount} reçu${proof.matchedCount > 1 ? 's' : ''} · ${proof.senderDomain})`
                                : `Aucun reçu de sécurité détecté (${proof.senderDomain})`}
                            </span>
                            {proof.latestDate && (
                              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                                {proof.latestDate}
                              </span>
                            )}
                          </div>
                          {proof.proofTypes.length > 0 && (
                            <p className="font-mono text-[11px] text-[var(--text-secondary)]">
                              Preuves détectées :{' '}
                              {proof.proofTypes.map((t) => PROOF_TYPE_LABELS_FR[t]).join(' · ')}
                            </p>
                          )}
                          {proof.latestSubject && (
                            <p className="text-[11px] text-[var(--text-muted)] truncate">
                              Objet : « {proof.latestSubject} »
                            </p>
                          )}
                          <p className="text-[11px] text-[var(--text-muted)]">{proof.explanation}</p>
                        </div>
                      )}

                      {expanded && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-2.5 pt-2 pl-1">
                          {app.permissions.map((perm) => (
                            <div
                              key={perm.key}
                              className="flex items-center justify-between gap-3 py-1"
                            >
                              <span className="text-xs text-[var(--text-secondary)]">
                                {perm.label}
                              </span>
                              <ToggleSwitch
                                checked={perm.granted}
                                label={`${perm.label} pour ${app.appName}`}
                                onChange={() => toggleAppPermission(app.id, perm.key)}
                              />
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: CONNECTED DEVICES & MANUAL SESSION CHECKLIST */}
      {tab === 'devices' && (
        <section
          id="control-panel-devices"
          role="tabpanel"
          aria-labelledby="control-tab-devices"
          className="py-7 space-y-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                Appareils &amp; suivi manuel ({managedDevices.length})
              </h2>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                Gardez une liste de vos appareils et ouvrez les portails officiels pour déconnecter un appareil perdu.
              </p>
              {wifiIotCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('tools', 'network')}
                  className="text-xs text-[var(--accent)] hover:underline cursor-pointer mt-1"
                >
                  + {wifiIotCount} objet{wifiIotCount > 1 ? 's' : ''} Réseau &amp; IoT →
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs">
              {otherActiveDevicesCount > 0 && (
                <button
                  type="button"
                  onClick={revokeAllOtherDeviceSessions}
                  className="text-[var(--danger)] font-medium hover:underline cursor-pointer"
                >
                  Marquer révoqués ({otherActiveDevicesCount})
                </button>
              )}
              <a
                href="https://myaccount.google.com/device-activity"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <span>Appareils Google</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
              <button
                type="button"
                onClick={() => setShowAddDevice((v) => !v)}
                aria-expanded={showAddDevice}
                className="inline-flex items-center gap-1 font-medium text-[var(--accent)] hover:underline cursor-pointer"
              >
                {showAddDevice ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                <span>{showAddDevice ? 'Fermer' : 'Appareil'}</span>
              </button>
            </div>
          </div>

          {showAddDevice && (
            <div className="pb-5 border-b border-[var(--border-subtle)] space-y-3">
              <div className="flex flex-wrap gap-2">
                {DEVICE_QUICK_PRESETS.map((preset) => (
                  <button
                    key={preset.name}
                    type="button"
                    onClick={() => {
                      addManagedDevice(
                        preset.name,
                        preset.category,
                        preset.osLabel,
                        preset.browserOrClient,
                        preset.revocationUrl
                      );
                      setShowAddDevice(false);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:border-[var(--accent)] cursor-pointer"
                  >
                    <Plus className="w-3 h-3 text-[var(--accent)]" aria-hidden="true" />
                    <span>{preset.name}</span>
                  </button>
                ))}
              </div>
              <form onSubmit={handleAddDevice} className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  value={newDevName}
                  onChange={(e) => setNewDevName(e.target.value)}
                  placeholder="Nom de votre appareil (ex: Pixel 9)"
                  aria-label="Nom de l'appareil"
                  className="flex-1 px-4 py-2 text-xs rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)]"
                />
                <input
                  type="text"
                  value={newDevOs}
                  onChange={(e) => setNewDevOs(e.target.value)}
                  placeholder="Système (ex: iOS, Windows)"
                  aria-label="Système de l'appareil"
                  className="sm:w-48 px-4 py-2 text-xs rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[var(--accent)]"
                />
                <button
                  type="submit"
                  className="px-5 py-2 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 cursor-pointer"
                >
                  Ajouter appareil
                </button>
              </form>
            </div>
          )}

          <div className="divide-y divide-[var(--border-subtle)]">
            {managedDevices.map((dev) => {
              const Icon = DEVICE_ICON_MAP[dev.category] || Monitor;
              const expanded = expandedDeviceId === dev.id;
              const allowedCaps = dev.capabilities.filter((c) => c.allowed).length;
              const ratioPct = Math.round((allowedCaps / dev.capabilities.length) * 100);
              const statusText =
                dev.status === 'revoked'
                  ? 'Marqué révoqué'
                  : dev.status === 'restricted'
                    ? 'Restreint'
                    : 'Actif';

              return (
                <div key={dev.id} className="py-4 space-y-4">
                  <div className="flex items-center justify-between gap-4">
                    <button
                      type="button"
                      onClick={() => setExpandedDeviceId(expanded ? null : dev.id)}
                      aria-expanded={expanded}
                      aria-label={expanded ? `Réduire ${dev.name}` : `Contrôler ${dev.name}`}
                      className="flex-1 min-w-0 flex items-center gap-4 text-left cursor-pointer"
                    >
                      <VisualRing
                        value={dev.status === 'revoked' ? 0 : Math.max(20, ratioPct)}
                        size={52}
                        strokeWidth={4}
                        icon={
                          <Icon
                            className={`w-4 h-4 ${
                              dev.status === 'revoked'
                                ? 'text-[var(--danger)]'
                                : 'text-[var(--accent)]'
                            }`}
                            aria-hidden="true"
                          />
                        }
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                          {dev.name}
                        </p>
                        <p className="text-xs font-mono text-[var(--text-muted)] truncate mt-0.5">
                          {dev.isCurrent ? 'Session actuelle · ' : ''}
                          <span
                            className={
                              dev.status === 'revoked'
                                ? 'text-[var(--danger)]'
                                : 'text-[var(--accent)]'
                            }
                          >
                            {statusText}
                          </span>
                          {' · '}
                          {dev.osLabel} · {allowedCaps}/{dev.capabilities.length} accès
                        </p>
                      </div>
                      <ChevronRight
                        className={`w-4 h-4 text-[var(--text-muted)] shrink-0 transition-transform ${
                          expanded ? 'rotate-90' : ''
                        }`}
                        aria-hidden="true"
                      />
                    </button>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {dev.revocationUrl && (
                        <a
                          href={dev.revocationUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          aria-label={`Ouvrir la page officielle pour ${dev.name}`}
                          title="Page officielle de gestion des appareils"
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--accent)]"
                        >
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        </a>
                      )}
                      {!dev.isCurrent && dev.status !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => revokeDeviceSession(dev.id)}
                          aria-label={`Marquer ${dev.name} comme révoqué`}
                          title="Marquer cette session comme révoquée (suivi manuel)"
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--danger)] hover:bg-[#B93822]/12 dark:hover:bg-[#E05A47]/15 cursor-pointer"
                        >
                          <Ban className="w-4 h-4" aria-hidden="true" />
                        </button>
                      )}
                      {!dev.isCurrent && (
                        <button
                          type="button"
                          onClick={() => removeManagedDevice(dev.id)}
                          aria-label={`Retirer ${dev.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>

                  {expanded && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pl-2 sm:pl-16 pt-2">
                      <div className="space-y-2.5">
                        <p className="text-xs font-medium text-[var(--text-muted)]">
                          Autorisations (suivi manuel)
                        </p>
                        <div className="space-y-2">
                          {dev.capabilities.map((cap) => (
                            <div
                              key={cap.id}
                              className="flex items-center justify-between gap-3 py-0.5"
                            >
                              <span className="text-xs text-[var(--text-primary)]">{cap.label}</span>
                              <ToggleSwitch
                                checked={cap.allowed}
                                label={`${cap.label} sur ${dev.name}`}
                                onChange={() => toggleDeviceCap(dev.id, cap.id)}
                              />
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-2.5">
                        <p className="text-xs font-medium text-[var(--text-muted)]">
                          Applications autorisées
                        </p>
                        <div className="space-y-2">
                          {knownAppNames.map((appName) => {
                            const allowed = dev.allowedApps.includes(appName);
                            return (
                              <div
                                key={appName}
                                className="flex items-center justify-between gap-3 py-0.5"
                              >
                                <span className="text-xs text-[var(--text-primary)]">{appName}</span>
                                <ToggleSwitch
                                  checked={allowed}
                                  label={`${appName} sur ${dev.name}`}
                                  onChange={() => toggleDeviceApp(dev.id, appName)}
                                />
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}

export default ControlCenterView;
