/**
 * Unified Control Center Engine (Suivi manuel & verrouillage local):
 * - Emergency "Mode Silence Radio" local session lockdown (OAuth/Firebase sign-out + RAM purge)
 * - Manual Access Tracking for third-party apps & real Browser Permissions API checks
 * - Connected Devices manual tracking checklist (real current browser session + user-logged devices)
 *   Note: Third-party services/devices require manual revocation on their official portals.
 */

import { secureRandomId } from './hardening';
import type { GoogleServiceId } from './googleWorkspace';

export type PermissionKey =
  | 'email'
  | 'files'
  | 'contacts'
  | 'location'
  | 'camera_mic'
  | 'background_sync';

export interface AppPermissionGrant {
  key: PermissionKey;
  label: string;
  granted: boolean;
}

export interface ManagedAppAccess {
  id: string;
  appName: string;
  category: string;
  accountEmail: string;
  status: 'active' | 'restricted' | 'revoked';
  permissions: AppPermissionGrant[];
  revocationUrl: string;
  lastUpdated: string;
}

export type BrowserPermissionState = 'granted' | 'denied' | 'prompt' | 'unsupported';

export interface BrowserPermissionStatus {
  name: 'notifications' | 'geolocation' | 'camera' | 'microphone' | 'clipboard-read';
  label: string;
  state: BrowserPermissionState;
}

export type DeviceCategory = 'browser' | 'phone' | 'laptop' | 'tablet' | 'router' | 'iot';
export type DeviceSessionStatus = 'active' | 'restricted' | 'revoked';

export interface DeviceCapabilityControl {
  id: 'google' | 'vault' | 'cloud_sync' | 'location' | 'notifications' | 'local_network';
  label: string;
  allowed: boolean;
}

export interface ManagedDeviceSession {
  id: string;
  name: string;
  category: DeviceCategory;
  osLabel: string;
  browserOrClient: string;
  locationHint: string;
  isCurrent: boolean;
  status: DeviceSessionStatus;
  lastActiveAt: string;
  allowedApps: string[];
  capabilities: DeviceCapabilityControl[];
  revocationUrl?: string;
}

export interface RadioSilenceReceipt {
  activatedAt: string;
  oauthTokenRevoked: boolean;
  firebaseSignedOut: boolean;
  revokedDevicesCount: number;
  revokedAppsCount: number;
  revokedGoogleScopesCount: number;
  backgroundSyncHalted: boolean;
  ramPurged: boolean;
}

export interface RadioSilenceState {
  active: boolean;
  activatedAt: string | null;
  receipt: RadioSilenceReceipt | null;
}

export const ALL_GOOGLE_SCOPE_IDS: GoogleServiceId[] = [
  'gmail',
  'drive',
  'calendar',
  'contacts',
  'tasks',
];

export const GOOGLE_SCOPE_LABELS: Record<
  GoogleServiceId,
  { name: string; scope: string; description: string }
> = {
  gmail: {
    name: 'Gmail',
    scope: 'gmail.readonly',
    description: 'Lecture seule des alertes de sécurité',
  },
  drive: {
    name: 'Google Drive',
    scope: 'drive.metadata.readonly',
    description: 'Métadonnées des fichiers partagés',
  },
  calendar: {
    name: 'Google Calendar',
    scope: 'calendar.readonly',
    description: 'Visibilité des agendas',
  },
  contacts: {
    name: 'Google Contacts',
    scope: 'contacts.readonly',
    description: 'Volume du carnet synchronisé',
  },
  tasks: {
    name: 'Google Tasks',
    scope: 'tasks.readonly',
    description: 'Listes de tâches actives',
  },
};

export const DEVICE_QUICK_PRESETS: Array<{
  name: string;
  category: DeviceCategory;
  osLabel: string;
  browserOrClient: string;
  revocationUrl?: string;
}> = [
  {
    name: 'iPhone / Smartphone',
    category: 'phone',
    osLabel: 'iOS / Android',
    browserOrClient: 'App mobile & navigateur',
    revocationUrl: 'https://myaccount.google.com/device-activity',
  },
  {
    name: 'MacBook / PC Portable',
    category: 'laptop',
    osLabel: 'macOS / Windows',
    browserOrClient: 'Chrome / Safari',
    revocationUrl: 'https://myaccount.google.com/device-activity',
  },
  {
    name: 'iPad / Tablette',
    category: 'tablet',
    osLabel: 'iPadOS / Android',
    browserOrClient: 'Tablette personnelle',
    revocationUrl: 'https://account.apple.com/account/manage',
  },
  {
    name: 'Poste de travail / Bureau',
    category: 'browser',
    osLabel: 'Navigateur secondaire',
    browserOrClient: 'Session Web',
    revocationUrl: 'https://github.com/settings/sessions',
  },
];

const APP_REVOCATION_URLS: Record<string, string> = {
  google: 'https://myaccount.google.com/permissions',
  gmail: 'https://myaccount.google.com/permissions',
  github: 'https://github.com/settings/applications',
  apple: 'https://account.apple.com/account/manage',
  icloud: 'https://account.apple.com/account/manage',
  microsoft: 'https://account.microsoft.com/privacy/app-access',
  instagram: 'https://accountscenter.instagram.com/info_and_permissions/',
  linkedin: 'https://www.linkedin.com/mypreferences/d/data-privacy-permitted-services',
  proton: 'https://account.proton.me/u/0/mail/security',
  discord: 'https://discord.com/channels/@me',
  amazon: 'https://www.amazon.fr/ap/adam',
};

export function getAppRevocationUrl(appName: string): string {
  const lower = appName.trim().toLowerCase();
  for (const [key, url] of Object.entries(APP_REVOCATION_URLS)) {
    if (lower.includes(key)) return url;
  }
  return 'https://myaccount.google.com/permissions';
}

export function createDefaultAppPermissions(category: string): AppPermissionGrant[] {
  const isSocial = /social/i.test(category);
  const isCloud = /cloud|messagerie|compte|dev/i.test(category);
  return [
    { key: 'email', label: 'Identité & e-mail', granted: true },
    { key: 'files', label: 'Fichiers & stockage', granted: isCloud },
    { key: 'contacts', label: 'Contacts', granted: isSocial || isCloud },
    { key: 'location', label: 'Localisation', granted: isSocial },
    { key: 'camera_mic', label: 'Caméra & micro', granted: false },
    { key: 'background_sync', label: 'Sync arrière-plan', granted: true },
  ];
}

export function createDefaultDeviceCapabilities(
  allAllowed = true
): DeviceCapabilityControl[] {
  return [
    { id: 'google', label: 'Compte Google', allowed: allAllowed },
    { id: 'vault', label: 'Coffre chiffré', allowed: allAllowed },
    { id: 'cloud_sync', label: 'Sync Cloud', allowed: allAllowed },
    { id: 'location', label: 'Localisation', allowed: false },
    { id: 'notifications', label: 'Notifications', allowed: allAllowed },
    { id: 'local_network', label: 'Réseau local', allowed: allAllowed },
  ];
}

export function createManagedAppAccess(
  appName: string,
  category: string,
  accountEmail = ''
): ManagedAppAccess {
  return {
    id: secureRandomId('perm'),
    appName: appName.trim().slice(0, 60) || 'Application',
    category: category.trim().slice(0, 32) || 'Service',
    accountEmail: accountEmail.trim().slice(0, 100),
    status: 'active',
    permissions: createDefaultAppPermissions(category),
    revocationUrl: getAppRevocationUrl(appName),
    lastUpdated: new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }),
  };
}

export function toggleManagedAppPermission(
  apps: readonly ManagedAppAccess[],
  appId: string,
  permKey: PermissionKey
): ManagedAppAccess[] {
  const nowLabel = new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return apps.map((app) => {
    if (app.id !== appId) return app;
    const nextPerms = app.permissions.map((p) =>
      p.key === permKey ? { ...p, granted: !p.granted } : p
    );
    const grantedCount = nextPerms.filter((p) => p.granted).length;
    const nextStatus: ManagedAppAccess['status'] =
      grantedCount === 0
        ? 'revoked'
        : grantedCount < nextPerms.length
          ? 'restricted'
          : 'active';
    return {
      ...app,
      permissions: nextPerms,
      status: nextStatus,
      lastUpdated: nowLabel,
    };
  });
}

export function revokeSingleAppAccess(
  apps: readonly ManagedAppAccess[],
  appId: string
): ManagedAppAccess[] {
  const nowLabel = new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return apps.map((app) =>
    app.id === appId
      ? {
          ...app,
          status: 'revoked',
          permissions: app.permissions.map((p) => ({ ...p, granted: false })),
          lastUpdated: nowLabel,
        }
      : app
  );
}

export function revokeAllAppsAccess(apps: readonly ManagedAppAccess[]): ManagedAppAccess[] {
  const nowLabel = new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return apps.map((app) => ({
    ...app,
    status: 'revoked',
    permissions: app.permissions.map((p) => ({ ...p, granted: false })),
    lastUpdated: nowLabel,
  }));
}

export function restoreSingleAppAccess(
  apps: readonly ManagedAppAccess[],
  appId: string
): ManagedAppAccess[] {
  const nowLabel = new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return apps.map((app) =>
    app.id === appId
      ? {
          ...app,
          status: 'active',
          permissions: createDefaultAppPermissions(app.category),
          lastUpdated: nowLabel,
        }
      : app
  );
}

/**
 * Detects real hardware/browser metadata for the user's current active session (zero fake data).
 */
export function detectCurrentBrowserSession(
  uaOverride?: string,
  platformOverride?: string,
  tzOverride?: string
): ManagedDeviceSession {
  const ua =
    uaOverride ?? (typeof navigator !== 'undefined' ? navigator.userAgent : 'Navigateur local');
  const platform =
    platformOverride ?? (typeof navigator !== 'undefined' ? navigator.platform : '');

  let osLabel = 'Système local';
  if (/Mac OS X|Macintosh/i.test(ua) || /Mac/i.test(platform)) osLabel = 'macOS';
  else if (/iPhone|iPad|iPod/i.test(ua)) osLabel = 'iOS / iPadOS';
  else if (/Android/i.test(ua)) osLabel = 'Android';
  else if (/Windows/i.test(ua)) osLabel = 'Windows';
  else if (/Linux/i.test(ua)) osLabel = 'Linux';

  let browserOrClient = 'Navigateur Web';
  if (/Edg\//i.test(ua)) browserOrClient = 'Microsoft Edge';
  else if (/Chrome\//i.test(ua) && !/Edg\//i.test(ua)) browserOrClient = 'Chrome / Chromium';
  else if (/Firefox\//i.test(ua)) browserOrClient = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browserOrClient = 'Safari';

  const tz =
    tzOverride ??
    (typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : 'Local');

  return {
    id: 'current_browser_session',
    name: 'Cet appareil (session actuelle)',
    category: /iPhone|Android/i.test(ua) ? 'phone' : 'browser',
    osLabel,
    browserOrClient,
    locationHint: tz || 'Session locale',
    isCurrent: true,
    status: 'active',
    lastActiveAt: 'En cours',
    allowedApps: ['Vigilys'],
    capabilities: createDefaultDeviceCapabilities(true),
  };
}

export function createManagedDevice(
  name: string,
  category: DeviceCategory,
  osLabel: string,
  browserOrClient: string,
  allowedApps: string[] = [],
  revocationUrl?: string
): ManagedDeviceSession {
  return {
    id: secureRandomId('dev'),
    name: name.trim().slice(0, 60) || 'Appareil',
    category,
    osLabel: osLabel.trim().slice(0, 40) || 'Appareil',
    browserOrClient: browserOrClient.trim().slice(0, 48) || 'Client',
    locationHint: 'Suivi manuel',
    isCurrent: false,
    status: 'active',
    lastActiveAt: new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }),
    allowedApps: allowedApps.slice(0, 12),
    capabilities: createDefaultDeviceCapabilities(true),
    revocationUrl: revocationUrl || 'https://myaccount.google.com/device-activity',
  };
}

export function toggleDeviceCapability(
  devices: readonly ManagedDeviceSession[],
  deviceId: string,
  capabilityId: DeviceCapabilityControl['id']
): ManagedDeviceSession[] {
  return devices.map((dev) => {
    if (dev.id !== deviceId) return dev;
    const nextCaps = dev.capabilities.map((c) =>
      c.id === capabilityId ? { ...c, allowed: !c.allowed } : c
    );
    const allowedCount = nextCaps.filter((c) => c.allowed).length;
    const nextStatus: DeviceSessionStatus =
      allowedCount === 0
        ? 'revoked'
        : allowedCount < nextCaps.length
          ? 'restricted'
          : 'active';
    return {
      ...dev,
      capabilities: nextCaps,
      status: dev.isCurrent && nextStatus === 'revoked' ? 'restricted' : nextStatus,
    };
  });
}

export function toggleDeviceAllowedApp(
  devices: readonly ManagedDeviceSession[],
  deviceId: string,
  appName: string
): ManagedDeviceSession[] {
  return devices.map((dev) => {
    if (dev.id !== deviceId) return dev;
    const has = dev.allowedApps.includes(appName);
    return {
      ...dev,
      allowedApps: has
        ? dev.allowedApps.filter((a) => a !== appName)
        : [...dev.allowedApps, appName],
    };
  });
}

export function revokeSingleDevice(
  devices: readonly ManagedDeviceSession[],
  deviceId: string
): ManagedDeviceSession[] {
  return devices.map((dev) =>
    dev.id === deviceId
      ? {
          ...dev,
          status: 'revoked',
          allowedApps: [],
          capabilities: dev.capabilities.map((c) => ({ ...c, allowed: false })),
        }
      : dev
  );
}

export function revokeAllOtherDevices(
  devices: readonly ManagedDeviceSession[]
): ManagedDeviceSession[] {
  return devices.map((dev) =>
    dev.isCurrent
      ? dev
      : {
          ...dev,
          status: 'revoked',
          allowedApps: [],
          capabilities: dev.capabilities.map((c) => ({ ...c, allowed: false })),
        }
  );
}

/**
 * Pure Radio Silence transformation: marks external devices/apps as closed in the local
 * manual tracking checklist and records local OAuth/Firebase sign-out metrics.
 * (Remote revocation on external platforms must be performed manually on their portals.)
 */
export function applyRadioSilenceToControlState(input: {
  devices: readonly ManagedDeviceSession[];
  apps: readonly ManagedAppAccess[];
  activeGoogleScopes: readonly GoogleServiceId[];
  oauthTokenRevoked: boolean;
  firebaseSignedOut: boolean;
}): {
  devices: ManagedDeviceSession[];
  apps: ManagedAppAccess[];
  revokedGoogleScopes: GoogleServiceId[];
  receipt: RadioSilenceReceipt;
} {
  const revokedDevicesCount = input.devices.filter((d) => !d.isCurrent && d.status !== 'revoked').length;
  const revokedAppsCount = input.apps.filter((a) => a.status !== 'revoked').length;

  const nextDevices = input.devices.map((d) =>
    d.isCurrent
      ? {
          ...d,
          status: 'restricted' as DeviceSessionStatus,
          capabilities: d.capabilities.map((c) => ({ ...c, allowed: false })),
        }
      : {
          ...d,
          status: 'revoked' as DeviceSessionStatus,
          allowedApps: [],
          capabilities: d.capabilities.map((c) => ({ ...c, allowed: false })),
        }
  );

  const nextApps = revokeAllAppsAccess(input.apps);
  const activatedAt = new Date().toLocaleTimeString('fr-FR', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });

  return {
    devices: nextDevices,
    apps: nextApps,
    revokedGoogleScopes: [...ALL_GOOGLE_SCOPE_IDS],
    receipt: {
      activatedAt,
      oauthTokenRevoked: input.oauthTokenRevoked,
      firebaseSignedOut: input.firebaseSignedOut,
      revokedDevicesCount,
      revokedAppsCount,
      revokedGoogleScopesCount: input.activeGoogleScopes.length,
      backgroundSyncHalted: true,
      ramPurged: true,
    },
  };
}

/**
 * Queries real live browser permissions via navigator.permissions.query (non-invasive, never prompts).
 */
export async function probeBrowserPermissions(): Promise<BrowserPermissionStatus[]> {
  const targets: Array<{
    name: BrowserPermissionStatus['name'];
    label: string;
  }> = [
    { name: 'notifications', label: 'Notifications' },
    { name: 'geolocation', label: 'Localisation' },
    { name: 'camera', label: 'Caméra' },
    { name: 'microphone', label: 'Microphone' },
    { name: 'clipboard-read', label: 'Presse-papiers' },
  ];

  if (typeof navigator === 'undefined' || !navigator.permissions?.query) {
    return targets.map((t) => ({ ...t, state: 'unsupported' }));
  }

  return Promise.all(
    targets.map(async (t) => {
      try {
        const res = await navigator.permissions.query({
          name: t.name as PermissionName,
        });
        const state: BrowserPermissionState =
          res.state === 'granted' || res.state === 'denied' || res.state === 'prompt'
            ? res.state
            : 'unsupported';
        return { ...t, state };
      } catch {
        return { ...t, state: 'unsupported' as BrowserPermissionState };
      }
    })
  );
}

export function computeControlCenterSummary(input: {
  devices: readonly ManagedDeviceSession[];
  apps: readonly ManagedAppAccess[];
  connectedGoogleScopesCount: number;
  revokedGoogleScopesCount: number;
}) {
  const activeDevices = input.devices.filter((d) => d.status !== 'revoked').length;
  const revokedDevices = input.devices.filter((d) => d.status === 'revoked').length;
  const activeAppPermissions = input.apps.reduce(
    (sum, a) => sum + a.permissions.filter((p) => p.granted).length,
    0
  );
  const totalAppPermissions = input.apps.reduce((sum, a) => sum + a.permissions.length, 0);
  const activeGoogleScopes = Math.max(
    0,
    input.connectedGoogleScopesCount - input.revokedGoogleScopesCount
  );

  return {
    activeDevices,
    revokedDevices,
    totalDevices: input.devices.length,
    activeAppPermissions,
    totalAppPermissions,
    activeGoogleScopes,
    totalActivePermissions: activeAppPermissions + activeGoogleScopes,
  };
}
