import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { signOut, type User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc, updateDoc } from 'firebase/firestore';
import { INITIAL_ALERTS, LOCAL_OWNER_ID } from '../data/seedData';
import {
  auth,
  db,
  getGoogleAccessToken,
  handleFirestoreError,
  isFirebaseConfigured,
  OperationType,
  revokeGoogleAccessToken,
} from '../firebase';
import type { AlertStatus, ConnectedService, SecurityAlert } from '../types/security';
import {
  ALL_GOOGLE_SCOPE_IDS,
  applyRadioSilenceToControlState,
  createManagedAppAccess,
  createManagedDevice,
  detectCurrentBrowserSession,
  restoreSingleAppAccess,
  revokeAllAppsAccess,
  revokeAllOtherDevices,
  revokeSingleAppAccess,
  revokeSingleDevice,
  toggleDeviceAllowedApp,
  toggleDeviceCapability,
  toggleManagedAppPermission,
  type DeviceCapabilityControl,
  type DeviceCategory,
  type ManagedAppAccess,
  type ManagedDeviceSession,
  type PermissionKey,
  type RadioSilenceState,
} from '../utils/controlCenter';
import {
  verifyExternalAccountSecurityViaGmail,
  type ExternalAccountSecurityProof,
} from '../utils/gmailSecurityProof';
import type { GoogleServiceId } from '../utils/googleWorkspace';
import { sanitizePlainText, secureRandomId } from '../utils/hardening';
import {
  computeNextScanTimestamp,
  DEFAULT_MONITORING_SETTINGS,
  detectNewLiveAlerts,
  getNotificationPermissionSafe,
  playSubtleAlertChime,
  requestBrowserPushPermissionSafe,
  sendBrowserPushNotification,
  type AutoScanIntervalMinutes,
  type BrowserPushPermission,
  type MonitoringSettings,
} from '../utils/monitoring';
import { useLockSecurity } from './LockSecurityContext';
import { useToastUi } from './ToastUiContext';
import {
  deleteControlCenterItemFromCloud,
  loadControlCenterFromCloud,
  loadExternalProofsFromCloud,
  syncControlCenterAppToCloud,
  syncControlCenterDeviceToCloud,
  syncExternalProofToCloud,
} from '../utils/cloudRegistriesSync';

const LOCAL_STORAGE_KEY = 'vigilys_human_v2';
const MONITORING_STORAGE_KEY = 'vigilys_monitoring_v1';
const RADIO_SILENCE_STORAGE_KEY = 'vigilys_radio_silence_v1';
const MANAGED_APPS_STORAGE_KEY = 'vigilys_managed_apps_v1';
const MANAGED_DEVICES_STORAGE_KEY = 'vigilys_managed_devices_v1';
const REVOKED_GOOGLE_SCOPES_KEY = 'vigilys_revoked_google_scopes_v1';
const EXTERNAL_PROOFS_STORAGE_KEY = 'vigilys_external_proofs_v1';

function formatDateTimeFr(date: Date = new Date()): string {
  const d = date.toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
  const t = date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return `${d} · ${t}`;
}

function readInitialLocalAlerts(): SecurityAlert[] {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (raw && raw.length <= 2_000_000) {
      const parsed = JSON.parse(raw) as { alerts?: unknown };
      if (Array.isArray(parsed.alerts)) {
        return (parsed.alerts as SecurityAlert[]).slice(0, 40);
      }
    }
  } catch {
    // ignore
  }
  return INITIAL_ALERTS;
}

export interface MonitoringAuthBridge {
  isCloudConnected: boolean;
  user: User | null;
  services: ConnectedService[];
  profileEmail: string;
  monitoredIdentifiers: string[];
  realtimeAlertsEnabled: boolean;
  activeGoogleScopes: GoogleServiceId[];
  updateNotificationPrefs?: (prefs: {
    weeklyDigestEnabled?: boolean;
    realtimeAlertsEnabled?: boolean;
  }) => Promise<void>;
  onGoogleWorkspaceReset?: () => void;
}

export interface MonitoringAlertsContextValue {
  alerts: SecurityAlert[];
  setAlerts: React.Dispatch<React.SetStateAction<SecurityAlert[]>>;
  seenAlertIdsRef: React.MutableRefObject<Set<string>>;
  monitoringSettings: MonitoringSettings;
  setMonitoringSettings: React.Dispatch<React.SetStateAction<MonitoringSettings>>;
  pushPermission: BrowserPushPermission;
  liveAlertBanner: SecurityAlert | null;
  focusedAlertId: string | null;
  radioSilence: RadioSilenceState;
  setRadioSilence: React.Dispatch<React.SetStateAction<RadioSilenceState>>;
  radioSilenceBusy: boolean;
  revokedGoogleScopes: GoogleServiceId[];
  setRevokedGoogleScopes: React.Dispatch<React.SetStateAction<GoogleServiceId[]>>;
  managedDevices: ManagedDeviceSession[];
  managedAppAccess: ManagedAppAccess[];
  setManagedAppAccess: React.Dispatch<React.SetStateAction<ManagedAppAccess[]>>;
  externalSecurityProofs: Record<string, ExternalAccountSecurityProof>;
  verifyingProofService: string | null;
  updateAlertStatus: (alertId: string, status: AlertStatus) => Promise<void>;
  resolveAllActiveAlerts: () => Promise<number>;
  logPasswordBreachAlert: (label: string, count: number) => Promise<void>;
  dismissLiveAlertBanner: () => void;
  openAlertInJournal: (alertId: string) => void;
  clearFocusedAlertId: () => void;
  updateMonitoringSettings: (
    patch: Partial<
      Pick<
        MonitoringSettings,
        | 'autoSyncEnabled'
        | 'autoScanEnabled'
        | 'autoScanIntervalMinutes'
        | 'pushEnabled'
        | 'soundEnabled'
      >
    >
  ) => void;
  requestPushPermission: () => Promise<BrowserPushPermission>;
  triggerTestPushAlert: () => void;
  activateRadioSilence: () => Promise<void>;
  deactivateRadioSilence: () => void;
  revokeAllGoogleAccess: () => Promise<void>;
  addManagedAppAccess: (appName: string, category: string, accountEmail?: string) => void;
  toggleAppPermission: (appId: string, key: PermissionKey) => void;
  revokeAppAccess: (appId: string) => void;
  restoreAppAccess: (appId: string) => void;
  revokeAllAppAccess: () => void;
  removeManagedAppAccess: (appId: string) => void;
  verifyAccountSecurityViaGmail: (
    serviceName: string
  ) => Promise<{ ok: boolean; needsReauth?: boolean; proof?: ExternalAccountSecurityProof }>;
  addManagedDevice: (
    name: string,
    category: DeviceCategory,
    osLabel: string,
    browserOrClient: string,
    revocationUrl?: string
  ) => void;
  toggleDeviceCap: (deviceId: string, capId: DeviceCapabilityControl['id']) => void;
  toggleDeviceApp: (deviceId: string, appName: string) => void;
  revokeDeviceSession: (deviceId: string) => void;
  revokeAllOtherDeviceSessions: () => void;
  removeManagedDevice: (deviceId: string) => void;
  syncMonitoringAuthBridge: (bridge: MonitoringAuthBridge) => void;
}

const MonitoringAlertsContext = createContext<MonitoringAlertsContextValue | null>(null);

export function MonitoringAlertsProvider({ children }: { children: React.ReactNode }) {
  const { pushToast } = useToastUi();
  const { setVaultSessionPassphrase } = useLockSecurity();

  const [alerts, setAlerts] = useState<SecurityAlert[]>(() => readInitialLocalAlerts());
  const seenAlertIdsRef = useRef<Set<string>>(new Set(alerts.map((a) => a.id)));

  const [monitoringSettings, setMonitoringSettings] = useState<MonitoringSettings>(() => {
    try {
      const raw = localStorage.getItem(MONITORING_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<MonitoringSettings>;
        const interval: AutoScanIntervalMinutes =
          parsed.autoScanIntervalMinutes === 15 || parsed.autoScanIntervalMinutes === 360
            ? parsed.autoScanIntervalMinutes
            : 60;
        return {
          ...DEFAULT_MONITORING_SETTINGS,
          ...parsed,
          autoScanIntervalMinutes: interval,
        };
      }
    } catch {
      // ignore
    }
    return DEFAULT_MONITORING_SETTINGS;
  });

  const [pushPermission, setPushPermission] = useState<BrowserPushPermission>(() =>
    getNotificationPermissionSafe()
  );
  const [liveAlertBanner, setLiveAlertBanner] = useState<SecurityAlert | null>(null);
  const [focusedAlertId, setFocusedAlertId] = useState<string | null>(null);

  const [radioSilenceBusy, setRadioSilenceBusy] = useState(false);
  const [radioSilence, setRadioSilence] = useState<RadioSilenceState>(() => {
    try {
      const raw = localStorage.getItem(RADIO_SILENCE_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<RadioSilenceState>;
        return {
          active: Boolean(parsed.active),
          activatedAt: parsed.activatedAt ?? null,
          receipt: parsed.receipt ?? null,
        };
      }
    } catch {
      // ignore
    }
    return { active: false, activatedAt: null, receipt: null };
  });

  const [revokedGoogleScopes, setRevokedGoogleScopes] = useState<GoogleServiceId[]>(() => {
    try {
      const raw = localStorage.getItem(REVOKED_GOOGLE_SCOPES_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed.filter((x): x is GoogleServiceId => ALL_GOOGLE_SCOPE_IDS.includes(x));
        }
      }
    } catch {
      // ignore
    }
    return [];
  });

  const [managedAppAccess, setManagedAppAccess] = useState<ManagedAppAccess[]>(() => {
    try {
      const raw = localStorage.getItem(MANAGED_APPS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed.slice(0, 50);
      }
    } catch {
      // ignore
    }
    return [];
  });

  const [managedDevices, setManagedDevices] = useState<ManagedDeviceSession[]>(() => {
    const currentSession = detectCurrentBrowserSession();
    try {
      const raw = localStorage.getItem(MANAGED_DEVICES_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as ManagedDeviceSession[];
        if (Array.isArray(parsed)) {
          const savedCurrent = parsed.find((d) => d.isCurrent);
          const others = parsed.filter((d) => !d.isCurrent).slice(0, 30);
          return [
            savedCurrent
              ? {
                  ...currentSession,
                  status: savedCurrent.status,
                  capabilities: savedCurrent.capabilities,
                  allowedApps: savedCurrent.allowedApps,
                }
              : currentSession,
            ...others,
          ];
        }
      }
    } catch {
      // ignore
    }
    return [currentSession];
  });

  const [externalSecurityProofs, setExternalSecurityProofs] = useState<
    Record<string, ExternalAccountSecurityProof>
  >(() => {
    try {
      const raw = localStorage.getItem(EXTERNAL_PROOFS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') return parsed;
      }
    } catch {
      // ignore
    }
    return {};
  });
  const [verifyingProofService, setVerifyingProofService] = useState<string | null>(null);

  const [bridgeMeta, setBridgeMeta] = useState<{
    realtimeAlertsEnabled: boolean;
    profileEmail: string;
    monitoredIdentifiers: string[];
  }>({
    realtimeAlertsEnabled: true,
    profileEmail: '',
    monitoredIdentifiers: [],
  });

  const bridgeRef = useRef<MonitoringAuthBridge>({
    isCloudConnected: false,
    user: null,
    services: [],
    profileEmail: '',
    monitoredIdentifiers: [],
    realtimeAlertsEnabled: true,
    activeGoogleScopes: [],
  });
  const hydratedCloudUidRef = useRef<string | null>(null);

  const syncMonitoringAuthBridge = useCallback((bridge: MonitoringAuthBridge) => {
    bridgeRef.current = bridge;
    if (bridge.isCloudConnected && bridge.user && db && hydratedCloudUidRef.current !== bridge.user.uid) {
      const uid = bridge.user.uid;
      const firestore = db;
      hydratedCloudUidRef.current = uid;
      void loadExternalProofsFromCloud(firestore, uid)
        .then((cloudProofs) => {
          setExternalSecurityProofs((prev) => {
            const merged = { ...prev, ...cloudProofs };
            for (const [k, v] of Object.entries(prev)) {
              if (!cloudProofs[k]) {
                void syncExternalProofToCloud(firestore, uid, v).catch(() => {});
              }
            }
            return merged;
          });
        })
        .catch(() => {});
      void loadControlCenterFromCloud(firestore, uid)
        .then(({ apps, devices }) => {
          if (apps.length > 0) {
            setManagedAppAccess((prev) => {
              const byId = new Map<string, ManagedAppAccess>();
              for (const a of apps) byId.set(a.id, a);
              for (const a of prev) {
                if (!byId.has(a.id)) {
                  byId.set(a.id, a);
                  void syncControlCenterAppToCloud(firestore, uid, a).catch(() => {});
                }
              }
              return Array.from(byId.values()).slice(0, 50);
            });
          } else {
            setManagedAppAccess((prev) => {
              for (const a of prev) {
                void syncControlCenterAppToCloud(firestore, uid, a).catch(() => {});
              }
              return prev;
            });
          }
          if (devices.length > 0) {
            setManagedDevices((prev) => {
              const byId = new Map<string, ManagedDeviceSession>();
              for (const d of devices) byId.set(d.id, d);
              for (const d of prev) {
                if (!byId.has(d.id)) {
                  byId.set(d.id, d);
                  void syncControlCenterDeviceToCloud(firestore, uid, d).catch(() => {});
                }
              }
              return Array.from(byId.values()).slice(0, 30);
            });
          } else {
            setManagedDevices((prev) => {
              for (const d of prev) {
                void syncControlCenterDeviceToCloud(firestore, uid, d).catch(() => {});
              }
              return prev;
            });
          }
        })
        .catch(() => {});
    } else if (!bridge.isCloudConnected) {
      hydratedCloudUidRef.current = null;
    }
    setBridgeMeta((prev) => {
      if (
        prev.realtimeAlertsEnabled === bridge.realtimeAlertsEnabled &&
        prev.profileEmail === bridge.profileEmail &&
        prev.monitoredIdentifiers === bridge.monitoredIdentifiers
      ) {
        return prev;
      }
      return {
        realtimeAlertsEnabled: bridge.realtimeAlertsEnabled,
        profileEmail: bridge.profileEmail,
        monitoredIdentifiers: bridge.monitoredIdentifiers,
      };
    });
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(MONITORING_STORAGE_KEY, JSON.stringify(monitoringSettings));
    } catch {
      // ignore
    }
  }, [monitoringSettings]);

  useEffect(() => {
    try {
      localStorage.setItem(EXTERNAL_PROOFS_STORAGE_KEY, JSON.stringify(externalSecurityProofs));
    } catch {
      // ignore
    }
  }, [externalSecurityProofs]);

  useEffect(() => {
    try {
      localStorage.setItem(RADIO_SILENCE_STORAGE_KEY, JSON.stringify(radioSilence));
    } catch {
      // ignore
    }
  }, [radioSilence]);

  useEffect(() => {
    try {
      localStorage.setItem(REVOKED_GOOGLE_SCOPES_KEY, JSON.stringify(revokedGoogleScopes));
    } catch {
      // ignore
    }
  }, [revokedGoogleScopes]);

  useEffect(() => {
    try {
      localStorage.setItem(MANAGED_APPS_STORAGE_KEY, JSON.stringify(managedAppAccess));
    } catch {
      // ignore
    }
    const { isCloudConnected, user } = bridgeRef.current;
    if (isCloudConnected && user && db && hydratedCloudUidRef.current === user.uid) {
      for (const app of managedAppAccess.slice(0, 30)) {
        void syncControlCenterAppToCloud(db, user.uid, app).catch(() => {});
      }
    }
  }, [managedAppAccess]);

  useEffect(() => {
    try {
      localStorage.setItem(MANAGED_DEVICES_STORAGE_KEY, JSON.stringify(managedDevices));
    } catch {
      // ignore
    }
    const { isCloudConnected, user } = bridgeRef.current;
    if (isCloudConnected && user && db && hydratedCloudUidRef.current === user.uid) {
      for (const dev of managedDevices.slice(0, 20)) {
        void syncControlCenterDeviceToCloud(db, user.uid, dev).catch(() => {});
      }
    }
  }, [managedDevices]);

  // Real-time alert watcher: fires instant in-app banner + browser Push on every genuinely new alert
  useEffect(() => {
    const fresh = detectNewLiveAlerts(seenAlertIdsRef.current, alerts);
    for (const a of alerts) {
      seenAlertIdsRef.current.add(a.id);
    }
    if (fresh.length === 0 || !bridgeMeta.realtimeAlertsEnabled) return;

    const latest = fresh[0];
    setLiveAlertBanner(latest);
    if (monitoringSettings.soundEnabled) {
      playSubtleAlertChime();
    }
    if (monitoringSettings.pushEnabled && getNotificationPermissionSafe() === 'granted') {
      sendBrowserPushNotification(
        `Vigilys · ${latest.title}`,
        `${latest.source} — ${latest.exposedData.slice(0, 2).join(', ') || 'Vérification requise'}`
      );
    }
  }, [
    alerts,
    bridgeMeta.realtimeAlertsEnabled,
    monitoringSettings.pushEnabled,
    monitoringSettings.soundEnabled,
  ]);

  const updateAlertStatus = useCallback(
    async (alertId: string, status: AlertStatus) => {
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status } : a)));
      const { isCloudConnected, user } = bridgeRef.current;
      if (isCloudConnected && user && db && !alertId.startsWith('real_')) {
        const path = `users/${user.uid}/alerts/${alertId}`;
        try {
          await updateDoc(doc(db, 'users', user.uid, 'alerts', alertId), {
            status,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
      pushToast({ title: 'Alerte résolue', severity: 'success' });
    },
    [pushToast]
  );

  const resolveAllActiveAlerts = useCallback(async () => {
    const targets = alerts.filter((a) => a.status !== 'resolved');
    if (targets.length === 0) return 0;
    setAlerts((prev) =>
      prev.map((a) => (a.status !== 'resolved' ? { ...a, status: 'resolved' } : a))
    );
    const { isCloudConnected, user } = bridgeRef.current;
    if (isCloudConnected && user && db) {
      await Promise.all(
        targets
          .filter((a) => !a.id.startsWith('real_'))
          .map(async (a) => {
            const path = `users/${user.uid}/alerts/${a.id}`;
            try {
              await updateDoc(doc(db!, 'users', user.uid, 'alerts', a.id), {
                status: 'resolved',
                updatedAt: serverTimestamp(),
              });
            } catch (error) {
              handleFirestoreError(error, OperationType.UPDATE, path);
            }
          })
      );
    }
    pushToast({ title: `${targets.length} alertes clôturées`, severity: 'success' });
    return targets.length;
  }, [alerts, pushToast]);

  const logPasswordBreachAlert = useCallback(async (label: string, count: number) => {
    const id = secureRandomId('alt');
    const { isCloudConnected, user } = bridgeRef.current;
    const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
    const created: SecurityAlert = {
      id,
      ownerId,
      title: `Mot de passe exposé (${count.toLocaleString('fr-FR')}×)`,
      source: 'Have I Been Pwned',
      identifier: label || 'Test mot de passe',
      severity: 'critical',
      category: 'password',
      exposedData: ['Empreinte SHA-1'],
      status: 'active',
      detectedAt: formatDateTimeFr(),
      remediation: 'Remplacez ce mot de passe immédiatement.',
    };
    setAlerts((prev) => [created, ...prev]);
    if (isCloudConnected && user && db) {
      const path = `users/${user.uid}/alerts/${id}`;
      try {
        const { id: _ignore, ...docData } = created;
        await setDoc(doc(db, 'users', user.uid, 'alerts', id), {
          ...docData,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } catch (error) {
        handleFirestoreError(error, OperationType.CREATE, path);
      }
    }
  }, []);

  const dismissLiveAlertBanner = useCallback(() => setLiveAlertBanner(null), []);
  const clearFocusedAlertId = useCallback(() => setFocusedAlertId(null), []);
  const openAlertInJournal = useCallback((alertId: string) => {
    setFocusedAlertId(alertId);
    setLiveAlertBanner(null);
  }, []);

  const updateMonitoringSettings = useCallback(
    (
      patch: Partial<
        Pick<
          MonitoringSettings,
          | 'autoSyncEnabled'
          | 'autoScanEnabled'
          | 'autoScanIntervalMinutes'
          | 'pushEnabled'
          | 'soundEnabled'
        >
      >
    ) => {
      setMonitoringSettings((prev) => {
        const nextInterval = patch.autoScanIntervalMinutes ?? prev.autoScanIntervalMinutes;
        const nextAutoScanEnabled = patch.autoScanEnabled ?? prev.autoScanEnabled;
        const shouldResetSchedule =
          patch.autoScanIntervalMinutes !== undefined ||
          (patch.autoScanEnabled === true && !prev.autoScanEnabled);
        return {
          ...prev,
          ...patch,
          nextAutoScanAtMs: nextAutoScanEnabled
            ? shouldResetSchedule || !prev.nextAutoScanAtMs
              ? computeNextScanTimestamp(Date.now(), nextInterval)
              : prev.nextAutoScanAtMs
            : null,
        };
      });
    },
    []
  );

  const requestPushPermission = useCallback(async () => {
    const perm = await requestBrowserPushPermissionSafe();
    setPushPermission(perm);
    if (perm === 'granted') {
      setMonitoringSettings((prev) => ({ ...prev, pushEnabled: true }));
      void bridgeRef.current.updateNotificationPrefs?.({ realtimeAlertsEnabled: true });
      sendBrowserPushNotification(
        'Vigilys · Alertes temps réel actives',
        'Vous serez prévenu instantanément en cas de nouvelle fuite détectée.'
      );
      pushToast({ title: 'Notifications Push activées', severity: 'success' });
    } else if (perm === 'denied') {
      setMonitoringSettings((prev) => ({ ...prev, pushEnabled: false }));
      pushToast({ title: 'Push bloqué · alertes in-app actives', severity: 'info' });
    } else {
      setMonitoringSettings((prev) => ({ ...prev, pushEnabled: false }));
      pushToast({ title: 'Alertes temps réel in-app actives', severity: 'info' });
    }
    return perm;
  }, [pushToast]);

  const triggerTestPushAlert = useCallback(() => {
    const previewAlert: SecurityAlert = {
      id: `preview_push_${Date.now()}`,
      ownerId: LOCAL_OWNER_ID,
      title: 'Alerte temps réel prête',
      source: 'Surveillance Vigilys',
      identifier:
        bridgeMeta.profileEmail || bridgeMeta.monitoredIdentifiers[0] || 'Votre espace',
      severity: 'high',
      status: 'active',
      category: 'breach',
      detectedAt: formatDateTimeFr(),
      exposedData: ['Notification instantanée'],
      remediation: 'Les vraies fuites déclencheront cette alerte automatiquement.',
    };
    setLiveAlertBanner(previewAlert);
    if (monitoringSettings.soundEnabled) {
      playSubtleAlertChime();
    }
    if (monitoringSettings.pushEnabled && getNotificationPermissionSafe() === 'granted') {
      sendBrowserPushNotification(
        'Vigilys · Test d’alerte temps réel',
        'Vos notifications push instantanées fonctionnent.'
      );
    }
  }, [
    bridgeMeta.monitoredIdentifiers,
    bridgeMeta.profileEmail,
    monitoringSettings.pushEnabled,
    monitoringSettings.soundEnabled,
  ]);

  const activateRadioSilence = useCallback(async () => {
    setRadioSilenceBusy(true);
    try {
      // 1. Real Google OAuth 2.0 revocation + RAM token wipe
      const oauthRes = await revokeGoogleAccessToken();

      // 2. Real Firebase Auth session sign-out
      let firebaseSignedOut = false;
      if (isFirebaseConfigured && auth?.currentUser) {
        try {
          await signOut(auth);
          firebaseSignedOut = true;
        } catch {
          // ignore
        }
      }

      // 3. Disconnect Google Workspace view + halt all automated background network sync/scans
      const activeGoogleIds = bridgeRef.current.activeGoogleScopes.filter(
        (id) => !revokedGoogleScopes.includes(id)
      );
      bridgeRef.current.onGoogleWorkspaceReset?.();
      setMonitoringSettings((prev) => ({
        ...prev,
        autoSyncEnabled: false,
        autoScanEnabled: false,
        pushEnabled: false,
        nextAutoScanAtMs: null,
      }));
      setLiveAlertBanner(null);

      // 4. Purge ephemeral RAM secrets + wipe clipboard
      setVaultSessionPassphrase(null);
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText('');
        }
      } catch {
        // clipboard may reject without focus
      }

      // 5. Revoke all remote devices & external app permissions atomically
      const result = applyRadioSilenceToControlState({
        devices: managedDevices,
        apps: managedAppAccess,
        activeGoogleScopes: activeGoogleIds,
        oauthTokenRevoked: oauthRes.hadToken,
        firebaseSignedOut,
      });

      setManagedDevices(result.devices);
      setManagedAppAccess(result.apps);
      setRevokedGoogleScopes(result.revokedGoogleScopes);
      setRadioSilence({
        active: true,
        activatedAt: result.receipt.activatedAt,
        receipt: result.receipt,
      });

      // 6. Log timestamped forensic receipt in Journal
      const receiptAlert: SecurityAlert = {
        id: secureRandomId('alt'),
        ownerId: LOCAL_OWNER_ID,
        title: 'Mode Silence Radio activé — accès externes coupés',
        source: 'Contrôle Vigilys',
        identifier: bridgeRef.current.profileEmail || 'Session locale',
        severity: 'high',
        category: 'tracker',
        exposedData: [
          `${result.receipt.revokedDevicesCount} sessions révoquées`,
          `${result.receipt.revokedAppsCount} apps coupées`,
          oauthRes.hadToken ? 'Jeton Google révoqué' : 'Mode hors-ligne forcé',
        ],
        status: 'resolved',
        detectedAt: formatDateTimeFr(),
        remediation: 'Toutes les connexions externes ont été coupées et la RAM purgée.',
      };
      seenAlertIdsRef.current.add(receiptAlert.id);
      setAlerts((prev) => [receiptAlert, ...prev].slice(0, 40));

      pushToast({
        title: 'Silence Radio actif · Toutes connexions coupées',
        severity: 'warning',
      });
    } finally {
      setRadioSilenceBusy(false);
    }
  }, [
    managedAppAccess,
    managedDevices,
    pushToast,
    revokedGoogleScopes,
    setVaultSessionPassphrase,
  ]);

  const deactivateRadioSilence = useCallback(() => {
    setRadioSilence((prev) => ({
      ...prev,
      active: false,
    }));
    setManagedDevices((prev) =>
      prev.map((d) =>
        d.isCurrent
          ? {
              ...d,
              status: 'active',
              capabilities: d.capabilities.map((c) =>
                c.id === 'location' ? c : { ...c, allowed: true }
              ),
            }
          : d
      )
    );
    pushToast({
      title: 'Silence Radio désactivé · vous pouvez reconnecter vos services',
      severity: 'success',
    });
  }, [pushToast]);

  const revokeAllGoogleAccess = useCallback(async () => {
    await revokeGoogleAccessToken();
    bridgeRef.current.onGoogleWorkspaceReset?.();
    setRevokedGoogleScopes([...ALL_GOOGLE_SCOPE_IDS]);
    pushToast({ title: 'Jeton Google OAuth révoqué · 5 accès coupés', severity: 'warning' });
  }, [pushToast]);

  const addManagedAppAccess = useCallback(
    (appName: string, category: string, accountEmail = '') => {
      const cleanName = sanitizePlainText(appName, 60);
      if (!cleanName) return;
      const item = createManagedAppAccess(
        cleanName,
        sanitizePlainText(category || 'Application', 32),
        sanitizePlainText(accountEmail || bridgeRef.current.profileEmail, 100)
      );
      setManagedAppAccess((prev) => [item, ...prev].slice(0, 50));
      pushToast({ title: `${item.appName} ajouté aux autorisations`, severity: 'info' });
    },
    [pushToast]
  );

  const toggleAppPermission = useCallback((appId: string, key: PermissionKey) => {
    setManagedAppAccess((prev) => toggleManagedAppPermission(prev, appId, key));
  }, []);

  const revokeAppAccess = useCallback(
    (appId: string) => {
      setManagedAppAccess((prev) => revokeSingleAppAccess(prev, appId));
      pushToast({ title: 'Accès de l’application révoqué', severity: 'warning' });
    },
    [pushToast]
  );

  const restoreAppAccess = useCallback(
    (appId: string) => {
      setManagedAppAccess((prev) => restoreSingleAppAccess(prev, appId));
      pushToast({ title: 'Autorisations de l’application rétablies', severity: 'success' });
    },
    [pushToast]
  );

  const revokeAllAppAccess = useCallback(() => {
    setManagedAppAccess((prev) => revokeAllAppsAccess(prev));
    pushToast({ title: 'Toutes les autorisations d’apps révoquées', severity: 'warning' });
  }, [pushToast]);

  const removeManagedAppAccess = useCallback((appId: string) => {
    setManagedAppAccess((prev) => prev.filter((a) => a.id !== appId));
    const { isCloudConnected, user } = bridgeRef.current;
    if (isCloudConnected && user && db) {
      void deleteControlCenterItemFromCloud(db, user.uid, appId).catch(() => {});
    }
  }, []);

  const verifyAccountSecurityViaGmail = useCallback(
    async (serviceName: string) => {
      const token = getGoogleAccessToken();
      if (!token) {
        pushToast({
          title: 'Connectez Gmail pour vérifier les reçus de sécurité officiels',
          severity: 'warning',
        });
        return { ok: false, needsReauth: true };
      }
      const normalizedService = serviceName.trim().toLowerCase();
      setVerifyingProofService(normalizedService);
      try {
        const res = await verifyExternalAccountSecurityViaGmail(token, serviceName);
        if (res.authError) {
          return { ok: false, needsReauth: true };
        }
        setExternalSecurityProofs((prev) => ({
          ...prev,
          [res.proof.normalizedKey]: res.proof,
        }));
        const { isCloudConnected, user } = bridgeRef.current;
        if (isCloudConnected && user && db) {
          void syncExternalProofToCloud(db, user.uid, res.proof).catch(() => {});
        }
        pushToast({
          title: res.proof.verified
            ? `Preuve Gmail vérifiée pour ${serviceName}`
            : `Aucun reçu 2FA/mot de passe trouvé pour ${serviceName}`,
          severity: res.proof.verified ? 'success' : 'info',
        });
        return { ok: true, proof: res.proof };
      } finally {
        setVerifyingProofService(null);
      }
    },
    [pushToast]
  );

  const addManagedDevice = useCallback(
    (
      name: string,
      category: DeviceCategory,
      osLabel: string,
      browserOrClient: string,
      revocationUrl?: string
    ) => {
      const cleanName = sanitizePlainText(name, 60);
      if (!cleanName) return;
      const defaultApps = bridgeRef.current.services.slice(0, 4).map((s) => s.name);
      const item = createManagedDevice(
        cleanName,
        category,
        sanitizePlainText(osLabel, 40),
        sanitizePlainText(browserOrClient, 48),
        defaultApps.length > 0 ? defaultApps : ['Vigilys'],
        revocationUrl
      );
      setManagedDevices((prev) => [prev[0], item, ...prev.slice(1)].slice(0, 30));
      pushToast({ title: `${item.name} ajouté aux appareils`, severity: 'info' });
    },
    [pushToast]
  );

  const toggleDeviceCap = useCallback(
    (deviceId: string, capId: DeviceCapabilityControl['id']) => {
      setManagedDevices((prev) => toggleDeviceCapability(prev, deviceId, capId));
    },
    []
  );

  const toggleDeviceApp = useCallback((deviceId: string, appName: string) => {
    setManagedDevices((prev) => toggleDeviceAllowedApp(prev, deviceId, appName));
  }, []);

  const revokeDeviceSession = useCallback(
    (deviceId: string) => {
      setManagedDevices((prev) => revokeSingleDevice(prev, deviceId));
      pushToast({ title: 'Session de l’appareil révoquée', severity: 'warning' });
    },
    [pushToast]
  );

  const revokeAllOtherDeviceSessions = useCallback(() => {
    setManagedDevices((prev) => revokeAllOtherDevices(prev));
    pushToast({ title: 'Toutes les autres sessions révoquées', severity: 'warning' });
  }, [pushToast]);

  const removeManagedDevice = useCallback((deviceId: string) => {
    setManagedDevices((prev) => prev.filter((d) => d.isCurrent || d.id !== deviceId));
    const { isCloudConnected, user } = bridgeRef.current;
    if (isCloudConnected && user && db) {
      void deleteControlCenterItemFromCloud(db, user.uid, deviceId).catch(() => {});
    }
  }, []);

  const value = useMemo<MonitoringAlertsContextValue>(
    () => ({
      alerts,
      setAlerts,
      seenAlertIdsRef,
      monitoringSettings,
      setMonitoringSettings,
      pushPermission,
      liveAlertBanner,
      focusedAlertId,
      radioSilence,
      setRadioSilence,
      radioSilenceBusy,
      revokedGoogleScopes,
      setRevokedGoogleScopes,
      managedDevices,
      managedAppAccess,
      setManagedAppAccess,
      externalSecurityProofs,
      verifyingProofService,
      updateAlertStatus,
      resolveAllActiveAlerts,
      logPasswordBreachAlert,
      dismissLiveAlertBanner,
      openAlertInJournal,
      clearFocusedAlertId,
      updateMonitoringSettings,
      requestPushPermission,
      triggerTestPushAlert,
      activateRadioSilence,
      deactivateRadioSilence,
      revokeAllGoogleAccess,
      addManagedAppAccess,
      toggleAppPermission,
      revokeAppAccess,
      restoreAppAccess,
      revokeAllAppAccess,
      removeManagedAppAccess,
      verifyAccountSecurityViaGmail,
      addManagedDevice,
      toggleDeviceCap,
      toggleDeviceApp,
      revokeDeviceSession,
      revokeAllOtherDeviceSessions,
      removeManagedDevice,
      syncMonitoringAuthBridge,
    }),
    [
      alerts,
      monitoringSettings,
      pushPermission,
      liveAlertBanner,
      focusedAlertId,
      radioSilence,
      setRadioSilence,
      radioSilenceBusy,
      revokedGoogleScopes,
      managedDevices,
      managedAppAccess,
      externalSecurityProofs,
      verifyingProofService,
      updateAlertStatus,
      resolveAllActiveAlerts,
      logPasswordBreachAlert,
      dismissLiveAlertBanner,
      openAlertInJournal,
      clearFocusedAlertId,
      updateMonitoringSettings,
      requestPushPermission,
      triggerTestPushAlert,
      activateRadioSilence,
      deactivateRadioSilence,
      revokeAllGoogleAccess,
      addManagedAppAccess,
      toggleAppPermission,
      revokeAppAccess,
      restoreAppAccess,
      revokeAllAppAccess,
      removeManagedAppAccess,
      verifyAccountSecurityViaGmail,
      addManagedDevice,
      toggleDeviceCap,
      toggleDeviceApp,
      revokeDeviceSession,
      revokeAllOtherDeviceSessions,
      removeManagedDevice,
      syncMonitoringAuthBridge,
    ]
  );

  return (
    <MonitoringAlertsContext.Provider value={value}>
      {children}
    </MonitoringAlertsContext.Provider>
  );
}

export function useMonitoringAlerts(): MonitoringAlertsContextValue {
  const ctx = useContext(MonitoringAlertsContext);
  if (!ctx) throw new Error('useMonitoringAlerts doit être utilisé dans MonitoringAlertsProvider');
  return ctx;
}
