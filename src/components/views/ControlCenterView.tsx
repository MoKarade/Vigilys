import React, { useEffect, useMemo, useState } from 'react';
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
import { VisualRing } from '../VisualRing';

interface ControlCenterViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

type ControlTab = 'permissions' | 'devices';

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
        checked ? 'bg-[#38C693]' : 'bg-[#2E2A25]'
      }`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-[#0E0D0C] transition-transform ${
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
    googleServices,
    googleWorkspaceConnected,
    auditingGoogleServices,
    signInWithGoogle,
    monitoringSettings,
    updateMonitoringSettings,
    updateExtensionConfig,
    radioSilence,
    deactivateRadioSilence,
    revokedGoogleScopes,
    toggleGoogleScopeAccess,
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

  const [newAppName, setNewAppName] = useState('');
  const [newAppCategory, setNewAppCategory] = useState('Social');
  const [newDevName, setNewDevName] = useState('');
  const [newDevOs, setNewDevOs] = useState('');

  const wifiIotCount = useMemo(() => loadWifiDevicesCount(), []);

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

  const knownAppNames = useMemo(() => {
    const names = new Set<string>(['Vigilys']);
    if (googleWorkspaceConnected) names.add('Google Workspace');
    for (const s of services) names.add(s.name);
    for (const a of managedAppAccess) names.add(a.appName);
    return Array.from(names).slice(0, 10);
  }, [googleWorkspaceConnected, managedAppAccess, services]);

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
    addManagedDevice(newDevName.trim(), 'laptop', newDevOs.trim() || 'Appareil personnel', 'Session active');
    setNewDevName('');
    setNewDevOs('');
    setShowAddDevice(false);
  };

  const otherActiveDevicesCount = managedDevices.filter(
    (d) => !d.isCurrent && d.status !== 'revoked'
  ).length;

  return (
    <div className="divide-y divide-[#221F1B]">
      {/* FOCAL ANCHOR: Visual Radio Silence Radar & Status */}
      <section
        aria-label="Mode Silence Radio"
        className={`pb-7 transition-colors ${
          radioSilence.active
            ? 'bg-gradient-to-r from-[#E05A47]/[0.10] via-transparent to-transparent'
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
                  className={radioSilence.active ? 'stroke-[#E05A47]/40' : 'stroke-[#38C693]/25'}
                />
                <circle
                  cx="50"
                  cy="50"
                  r="34"
                  fill="none"
                  strokeWidth="1.5"
                  className={radioSilence.active ? 'stroke-[#E05A47]/70' : 'stroke-[#38C693]/45'}
                />
                <circle
                  cx="50"
                  cy="50"
                  r="22"
                  className={radioSilence.active ? 'fill-[#E05A47]/15' : 'fill-[#38C693]/12'}
                />
              </svg>
              {radioSilence.active ? (
                <WifiOff className="w-6 h-6 absolute text-[#E05A47]" aria-hidden="true" />
              ) : (
                <Radio className="w-6 h-6 absolute text-[#38C693]" aria-hidden="true" />
              )}
            </div>

            <div className="space-y-1.5">
              <h1 className="font-display text-2xl sm:text-3xl font-medium text-[#F2EFE9]">
                {radioSilence.active ? 'Silence Radio actif' : 'Centre de contrôle'}
              </h1>
              <p className="text-xs font-mono tabular-nums text-[#9B9488]">
                {radioSilence.active && radioSilence.receipt
                  ? `Coupé à ${radioSilence.receipt.activatedAt} · ${radioSilence.receipt.revokedDevicesCount} sessions · ${radioSilence.receipt.revokedAppsCount} apps · RAM purgée`
                  : `${stats.totalActivePermissions} accès actifs · ${stats.activeDevices} appareil${stats.activeDevices > 1 ? 's' : ''} · ${connectedGoogleCount}/5 Google`}
              </p>
            </div>
          </div>

          {radioSilence.active && (
            <div className="shrink-0">
              <button
                type="button"
                onClick={deactivateRadioSilence}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-full text-sm font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>Rétablir les connexions</span>
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Clean Minimal Underline Tabs */}
      <div
        role="tablist"
        aria-label="Sections du centre de contrôle"
        className="flex items-center gap-8 pt-5 px-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'permissions'}
          onClick={() => setTab('permissions')}
          className={`relative pb-3 text-sm font-medium transition-colors cursor-pointer ${
            tab === 'permissions' ? 'text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#F2EFE9]'
          }`}
        >
          <span>Autorisations &amp; Preuves</span>
          <span className="ml-2 font-mono text-xs tabular-nums text-[#8E877C]">
            {stats.totalActivePermissions}
          </span>
          {tab === 'permissions' && (
            <span
              aria-hidden="true"
              className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[#38C693]"
            />
          )}
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={tab === 'devices'}
          onClick={() => setTab('devices')}
          className={`relative pb-3 text-sm font-medium transition-colors cursor-pointer ${
            tab === 'devices' ? 'text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#F2EFE9]'
          }`}
        >
          <span>Appareils &amp; sessions</span>
          <span className="ml-2 font-mono text-xs tabular-nums text-[#8E877C]">
            {managedDevices.length}
          </span>
          {tab === 'devices' && (
            <span
              aria-hidden="true"
              className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[#38C693]"
            />
          )}
        </button>
      </div>

      {/* TAB 1: VISUAL PERMISSIONS MATRIX & EXTERNAL SECURITY PROOFS */}
      {tab === 'permissions' && (
        <div className="divide-y divide-[#221F1B]">
          {/* 5 Clickable Visual Orbs for Google Workspace */}
          <section className="py-7 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                  Google Workspace
                </h2>
                <p className="text-xs text-[#9B9488] mt-0.5">
                  {googleWorkspaceConnected
                    ? 'Cliquez sur un service pour couper ou réactiver son accès en direct.'
                    : 'Connectez votre compte Google pour auditer et révoquer chaque accès en un clic.'}
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs">
                {googleWorkspaceConnected ? (
                  <button
                    type="button"
                    onClick={() => void revokeAllGoogleAccess()}
                    className="text-[#E05A47] font-medium hover:underline cursor-pointer"
                  >
                    Révoquer jeton
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => void signInWithGoogle()}
                    disabled={auditingGoogleServices}
                    className="px-4 py-1.5 rounded-full font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
                  >
                    {auditingGoogleServices ? 'Connexion...' : 'Connecter Google'}
                  </button>
                )}
                <a
                  href="https://myaccount.google.com/permissions"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-[#9B9488] hover:text-[#F2EFE9]"
                >
                  <span>Tiers Google</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </div>

            <div className="grid grid-cols-3 sm:grid-cols-5 gap-4">
              {ALL_GOOGLE_SCOPE_IDS.map((scopeId) => {
                const Icon = GOOGLE_ICONS[scopeId];
                const meta = GOOGLE_SCOPE_LABELS[scopeId];
                const service = googleServices.find((g) => g.id === scopeId);
                const isConnected = service?.status === 'connected';
                const isRevoked =
                  isConnected && (revokedGoogleScopes.includes(scopeId) || radioSilence.active);
                const active = isConnected && !isRevoked;

                return (
                  <button
                    key={scopeId}
                    type="button"
                    onClick={() => {
                      if (!googleWorkspaceConnected) {
                        void signInWithGoogle();
                      } else {
                        toggleGoogleScopeAccess(scopeId);
                      }
                    }}
                    aria-pressed={active}
                    className="group flex flex-col items-center gap-2.5 py-2.5 rounded-2xl hover:bg-[#1F1D1A] transition-colors cursor-pointer"
                  >
                    <VisualRing
                      value={active ? 100 : isRevoked ? 15 : null}
                      size={60}
                      strokeWidth={4.5}
                      icon={
                        <Icon
                          className={`w-4 h-4 ${
                            active
                              ? 'text-[#38C693]'
                              : isRevoked
                                ? 'text-[#E05A47]'
                                : 'text-[#8E877C]'
                          }`}
                          aria-hidden="true"
                        />
                      }
                    />
                    <div className="text-center">
                      <p className="text-xs font-medium text-[#F2EFE9]">
                        {meta.name.replace('Google ', '')}
                      </p>
                      <p
                        className={`text-[11px] font-mono ${
                          active
                            ? 'text-[#38C693]'
                            : isRevoked
                              ? 'text-[#E05A47]'
                              : 'text-[#8E877C]'
                        }`}
                      >
                        {active ? 'Actif' : isRevoked ? 'Coupé' : 'Connecter'}
                      </p>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Clean Visual Split: Browser Permissions Meter + 3 Tactile Automation Switches */}
          <section className="py-7 grid grid-cols-1 lg:grid-cols-12 gap-8">
            {/* Left: Live Browser Sensors */}
            <div className="lg:col-span-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                  Capteurs navigateur
                </h2>
                <button
                  type="button"
                  onClick={() => void refreshBrowserSensors()}
                  disabled={refreshingSensors}
                  className="inline-flex items-center gap-1.5 text-xs text-[#9B9488] hover:text-[#38C693] transition-colors cursor-pointer"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${refreshingSensors ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  <span>Actualiser</span>
                </button>
              </div>
              <div className="divide-y divide-[#26231F]">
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
                      ? 'text-[#38C693]'
                      : bp.state === 'denied'
                        ? 'text-[#E05A47]'
                        : 'text-[#8E877C]';
                  return (
                    <div key={bp.name} className="py-2.5 flex items-center justify-between text-xs">
                      <span className="font-medium text-[#F2EFE9]">{bp.label}</span>
                      <span className={`font-mono ${tone}`}>{stateLabel}</span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Right: Tactile Automation Switches */}
            <div className="lg:col-span-6 lg:border-l lg:border-[#26231F] lg:pl-8 space-y-4">
              <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                Flux automatiques
              </h2>
              <div className="divide-y divide-[#26231F]">
                {[
                  {
                    label: 'Sync automatique',
                    sub: 'Actualise Google en arrière-plan',
                    checked: monitoringSettings.autoSyncEnabled && !radioSilence.active,
                    onChange: () =>
                      updateMonitoringSettings({
                        autoSyncEnabled: !monitoringSettings.autoSyncEnabled,
                      }),
                  },
                  {
                    label: 'Scans périodiques',
                    sub: 'Fuites XposedOrNot & DNS à intervalle régulier',
                    checked: monitoringSettings.autoScanEnabled && !radioSilence.active,
                    onChange: () =>
                      updateMonitoringSettings({
                        autoScanEnabled: !monitoringSettings.autoScanEnabled,
                      }),
                  },
                  {
                    label: 'Bouclier anti-traqueurs',
                    sub: 'Blocage publicitaire et empreinte',
                    checked: profile.extensionEnabled,
                    onChange: () =>
                      void updateExtensionConfig({ extensionEnabled: !profile.extensionEnabled }),
                  },
                ].map((item) => (
                  <div key={item.label} className="py-3 flex items-center justify-between gap-4">
                    <div>
                      <p className="text-xs font-medium text-[#F2EFE9]">{item.label}</p>
                      <p className="text-[11px] text-[#8E877C]">{item.sub}</p>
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

          {/* Applications — Visual 6-Segment Permission Bars + Zero-Trust Gmail Security Proof */}
          <section className="py-7 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                  Applications &amp; Preuve de sécurisation ({managedAppAccess.length})
                </h2>
                <p className="text-xs text-[#9B9488] mt-0.5">
                  Sans jamais demander vos mots de passe (ex: Instagram), Vigilys prouve vos
                  modifications 2FA / mot de passe via les reçus officiels authentifiés dans Gmail.
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs">
                {managedAppAccess.some((a) => a.status !== 'revoked') && (
                  <button
                    type="button"
                    onClick={revokeAllAppAccess}
                    className="text-[#E05A47] font-medium hover:underline cursor-pointer"
                  >
                    Tout révoquer
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowAddApp((v) => !v)}
                  className="inline-flex items-center gap-1 font-medium text-[#38C693] hover:underline cursor-pointer"
                >
                  {showAddApp ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                  <span>{showAddApp ? 'Fermer' : 'Ajouter'}</span>
                </button>
              </div>
            </div>

            {showAddApp && (
              <form
                onSubmit={handleAddApp}
                className="flex flex-col sm:flex-row gap-2 pb-4 border-b border-[#26231F]"
              >
                <input
                  type="text"
                  value={newAppName}
                  onChange={(e) => setNewAppName(e.target.value)}
                  placeholder="Nom du service (ex: Instagram, GitHub, Spotify, Apple)"
                  aria-label="Nom de l'application à contrôler"
                  className="flex-1 px-4 py-2 text-xs rounded-full border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
                />
                <select
                  value={newAppCategory}
                  onChange={(e) => setNewAppCategory(e.target.value)}
                  aria-label="Catégorie de l'application"
                  className="px-4 py-2 text-xs rounded-full border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
                >
                  <option value="Social">Social</option>
                  <option value="Application">Application</option>
                  <option value="Cloud">Cloud</option>
                  <option value="Dev">Dev</option>
                  <option value="Finance">Finance</option>
                </select>
                <button
                  type="submit"
                  className="px-5 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white transition-colors cursor-pointer"
                >
                  Ajouter app
                </button>
              </form>
            )}

            {managedAppAccess.length === 0 ? (
              <div className="py-10 flex flex-col items-center gap-3 text-center text-[#9B9488]">
                <Globe className="w-5 h-5" aria-hidden="true" />
                <p className="text-xs max-w-md">
                  Ajoutez Instagram, GitHub ou tout autre compte ici pour contrôler ses autorisations
                  et vérifier sa sécurisation via vos reçus officiels Gmail.
                </p>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                  {['Instagram', 'GitHub', 'Apple'].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => addManagedAppAccess(preset, preset === 'Instagram' ? 'Social' : 'Cloud')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium bg-[#12110F] border border-[#2E2A25] text-[#F2EFE9] hover:border-[#38C693] transition-colors cursor-pointer"
                    >
                      <Plus className="w-3 h-3 text-[#38C693]" aria-hidden="true" />
                      <span>{preset}</span>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="divide-y divide-[#26231F]">
                {managedAppAccess.map((app) => {
                  const expanded = expandedAppId === app.id;
                  const grantedCount = app.permissions.filter((p) => p.granted).length;
                  const proofKey = app.appName.trim().toLowerCase();
                  const proof = externalSecurityProofs[proofKey];
                  const isVerifying = verifyingProofService === proofKey;

                  return (
                    <div key={app.id} className="py-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <button
                          type="button"
                          onClick={() => setExpandedAppId(expanded ? null : app.id)}
                          className="flex-1 min-w-[200px] flex items-center gap-4 text-left cursor-pointer"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <p className="text-sm font-medium text-[#F2EFE9] truncate">
                                {app.appName}
                              </p>
                              {proof?.verified && (
                                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#38C693] shrink-0">
                                  <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>Prouvé</span>
                                </span>
                              )}
                            </div>
                            <p className="text-[11px] text-[#8E877C] font-mono tabular-nums mt-0.5">
                              <span
                                className={
                                  app.status === 'revoked' ? 'text-[#E05A47]' : 'text-[#38C693]'
                                }
                              >
                                {app.status === 'revoked'
                                  ? 'Révoqué'
                                  : `${grantedCount}/${app.permissions.length} accès`}
                              </span>
                              {' · '}
                              {app.category}
                            </p>
                          </div>

                          {/* 6-Segment Visual Permission Meter */}
                          <div
                            className="hidden md:flex items-center gap-1 shrink-0"
                            aria-hidden="true"
                          >
                            {app.permissions.map((p) => (
                              <span
                                key={p.key}
                                className={`h-2 w-5 rounded-full transition-colors ${
                                  p.granted ? 'bg-[#38C693]' : 'bg-[#26231F]'
                                }`}
                              />
                            ))}
                          </div>

                          <ChevronRight
                            className={`w-4 h-4 text-[#8E877C] shrink-0 transition-transform ${
                              expanded ? 'rotate-90' : ''
                            }`}
                            aria-hidden="true"
                          />
                        </button>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => void verifyAccountSecurityViaGmail(app.appName)}
                            disabled={isVerifying}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#3A352E] text-[#CFC8BC] hover:border-[#38C693] hover:text-[#38C693] transition-colors cursor-pointer disabled:opacity-50"
                          >
                            {isVerifying ? (
                              <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                            ) : (
                              <Mail className="w-3 h-3" aria-hidden="true" />
                            )}
                            <span>Prouver via Gmail</span>
                          </button>

                          {app.status === 'revoked' ? (
                            <button
                              type="button"
                              onClick={() => restoreAppAccess(app.id)}
                              aria-label={`Réactiver ${app.appName}`}
                              title="Réactiver les accès"
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#38C693]/15 text-[#38C693] hover:bg-[#38C693]/25 transition-colors cursor-pointer"
                            >
                              <RotateCcw className="w-3 h-3" aria-hidden="true" />
                              <span>Réactiver</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => revokeAppAccess(app.id)}
                              aria-label={`Révoquer ${app.appName}`}
                              title="Révoquer tous les accès"
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#E05A47] hover:bg-[#E05A47]/15 transition-colors cursor-pointer"
                            >
                              <Ban className="w-4 h-4" aria-hidden="true" />
                            </button>
                          )}

                          <a
                            href={app.revocationUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            aria-label={`Ouvrir ${app.appName}`}
                            title="Page officielle de sécurité"
                            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#F2EFE9]"
                          >
                            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                          </a>
                          <button
                            type="button"
                            onClick={() => removeManagedAppAccess(app.id)}
                            aria-label={`Supprimer ${app.appName}`}
                            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#756E64] hover:text-[#E05A47] cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      {/* Real Gmail Cryptographic Receipt Proof Card */}
                      {proof && (
                        <div
                          className={`rounded-2xl p-3.5 border text-xs space-y-1.5 ${
                            proof.verified
                              ? 'bg-[#121D18] border-[#38C693]/35'
                              : 'bg-[#12110F] border-[#2A2723]'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span
                              className={`font-medium ${
                                proof.verified ? 'text-[#38C693]' : 'text-[#E8A849]'
                              }`}
                            >
                              {proof.verified
                                ? `Preuve Gmail authentifiée (${proof.matchedCount} reçu${proof.matchedCount > 1 ? 's' : ''} · ${proof.senderDomain})`
                                : `Aucun reçu de sécurité détecté (${proof.senderDomain})`}
                            </span>
                            {proof.latestDate && (
                              <span className="font-mono text-[11px] text-[#8E877C]">
                                {proof.latestDate}
                              </span>
                            )}
                          </div>
                          {proof.proofTypes.length > 0 && (
                            <p className="font-mono text-[11px] text-[#CFC8BC]">
                              Preuves détectées :{' '}
                              {proof.proofTypes.map((t) => PROOF_TYPE_LABELS_FR[t]).join(' · ')}
                            </p>
                          )}
                          {proof.latestSubject && (
                            <p className="text-[11px] text-[#9B9488] truncate">
                              Objet : « {proof.latestSubject} »
                            </p>
                          )}
                          <p className="text-[11px] text-[#9B9488]">{proof.explanation}</p>
                        </div>
                      )}

                      {expanded && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-2.5 pt-2 pl-1">
                          {app.permissions.map((perm) => (
                            <div
                              key={perm.key}
                              className="flex items-center justify-between gap-3 py-1"
                            >
                              <span className="text-xs text-[#CFC8BC]">{perm.label}</span>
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

      {/* TAB 2: CONNECTED DEVICES & SESSIONS */}
      {tab === 'devices' && (
        <section className="py-7 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                Appareils connectés ({managedDevices.length})
              </h2>
              {wifiIotCount > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('tools', 'network')}
                  className="text-xs text-[#38C693] hover:underline cursor-pointer mt-0.5"
                >
                  + {wifiIotCount} objet{wifiIotCount > 1 ? 's' : ''} Réseau &amp; IoT →
                </button>
              )}
            </div>

            <div className="flex items-center gap-4 text-xs">
              {otherActiveDevicesCount > 0 && (
                <button
                  type="button"
                  onClick={revokeAllOtherDeviceSessions}
                  className="text-[#E05A47] font-medium hover:underline cursor-pointer"
                >
                  Révoquer les autres ({otherActiveDevicesCount})
                </button>
              )}
              <a
                href="https://myaccount.google.com/device-activity"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[#9B9488] hover:text-[#F2EFE9]"
              >
                <span>Google</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
              <button
                type="button"
                onClick={() => setShowAddDevice((v) => !v)}
                className="inline-flex items-center gap-1 font-medium text-[#38C693] hover:underline cursor-pointer"
              >
                {showAddDevice ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                <span>{showAddDevice ? 'Fermer' : 'Appareil'}</span>
              </button>
            </div>
          </div>

          {showAddDevice && (
            <div className="pb-5 border-b border-[#26231F] space-y-3">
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
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium bg-[#12110F] border border-[#2E2A25] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer"
                  >
                    <Plus className="w-3 h-3 text-[#38C693]" aria-hidden="true" />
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
                  className="flex-1 px-4 py-2 text-xs rounded-full border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
                />
                <input
                  type="text"
                  value={newDevOs}
                  onChange={(e) => setNewDevOs(e.target.value)}
                  placeholder="Système (ex: iOS, Windows)"
                  aria-label="Système de l'appareil"
                  className="sm:w-48 px-4 py-2 text-xs rounded-full border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
                />
                <button
                  type="submit"
                  className="px-5 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white cursor-pointer"
                >
                  Ajouter appareil
                </button>
              </form>
            </div>
          )}

          <div className="divide-y divide-[#26231F]">
            {managedDevices.map((dev) => {
              const Icon = DEVICE_ICON_MAP[dev.category] || Monitor;
              const expanded = expandedDeviceId === dev.id;
              const allowedCaps = dev.capabilities.filter((c) => c.allowed).length;
              const ratioPct = Math.round((allowedCaps / dev.capabilities.length) * 100);
              const statusText =
                dev.status === 'revoked'
                  ? 'Révoqué'
                  : dev.status === 'restricted'
                    ? 'Restreint'
                    : 'Actif';

              return (
                <div key={dev.id} className="py-4 space-y-4">
                  <div className="flex items-center justify-between gap-4">
                    <button
                      type="button"
                      onClick={() => setExpandedDeviceId(expanded ? null : dev.id)}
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
                              dev.status === 'revoked' ? 'text-[#E05A47]' : 'text-[#38C693]'
                            }`}
                            aria-hidden="true"
                          />
                        }
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium text-[#F2EFE9] truncate">{dev.name}</p>
                        <p className="text-xs font-mono text-[#9B9488] truncate mt-0.5">
                          {dev.isCurrent ? 'Session actuelle · ' : ''}
                          <span
                            className={
                              dev.status === 'revoked' ? 'text-[#E05A47]' : 'text-[#38C693]'
                            }
                          >
                            {statusText}
                          </span>
                          {' · '}
                          {dev.osLabel} · {allowedCaps}/{dev.capabilities.length} accès
                        </p>
                      </div>
                      <ChevronRight
                        className={`w-4 h-4 text-[#8E877C] shrink-0 transition-transform ${
                          expanded ? 'rotate-90' : ''
                        }`}
                        aria-hidden="true"
                      />
                    </button>

                    <div className="flex items-center gap-1 shrink-0">
                      {!dev.isCurrent && dev.status !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => revokeDeviceSession(dev.id)}
                          aria-label={`Révoquer ${dev.name}`}
                          title="Révoquer cette session"
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#E05A47] hover:bg-[#E05A47]/15 cursor-pointer"
                        >
                          <Ban className="w-4 h-4" aria-hidden="true" />
                        </button>
                      )}
                      {!dev.isCurrent && (
                        <button
                          type="button"
                          onClick={() => removeManagedDevice(dev.id)}
                          aria-label={`Retirer ${dev.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#756E64] hover:text-[#E05A47] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>

                  {expanded && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pl-2 sm:pl-16 pt-2">
                      <div className="space-y-2.5">
                        <p className="text-xs font-medium text-[#9B9488]">Autorisations</p>
                        <div className="space-y-2">
                          {dev.capabilities.map((cap) => (
                            <div
                              key={cap.id}
                              className="flex items-center justify-between gap-3 py-0.5"
                            >
                              <span className="text-xs text-[#F2EFE9]">{cap.label}</span>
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
                        <p className="text-xs font-medium text-[#9B9488]">Applications autorisées</p>
                        <div className="space-y-2">
                          {knownAppNames.map((appName) => {
                            const allowed = dev.allowedApps.includes(appName);
                            return (
                              <div
                                key={appName}
                                className="flex items-center justify-between gap-3 py-0.5"
                              >
                                <span className="text-xs text-[#F2EFE9]">{appName}</span>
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
