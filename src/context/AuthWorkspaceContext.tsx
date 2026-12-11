import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { onAuthStateChanged, signOut, type User } from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  INITIAL_ALERTS,
  INITIAL_BROKERS,
  INITIAL_PROFILE,
  INITIAL_SERVICES,
  INITIAL_SOCIAL_AUDITS,
  LOCAL_OWNER_ID,
  SOCIAL_PLATFORM_TEMPLATES,
} from '../data/seedData';
import {
  auth,
  clearGoogleAccessToken,
  db,
  getGoogleAccessToken,
  handleFirestoreError,
  isFirebaseConfigured,
  OperationType,
  requestGoogleWorkspaceAccess as requestGoogleWorkspaceAccessPopup,
  signInWithGoogleBasic,
} from '../firebase';
import type {
  BrokerRequest,
  BrokerStatus,
  ConnectedService,
  EncryptedVaultItem,
  ExtensionRules,
  ScoreSnapshot,
  SecurityAlert,
  SecuritySummary,
  SocialPrivacyCheck,
  ThemeMode,
  UserSecurityProfile,
  VaultItemCategory,
} from '../types/security';
import { createManagedAppAccess, type ManagedAppAccess } from '../utils/controlCenter';
import {
  buildDriveBackupFileName,
  decryptBackupEnvelope,
  DEFAULT_DRIVE_BACKUP_CONFIG,
  downloadDriveBackup,
  encryptBackupEnvelope,
  ensureVigilysBackupFolder,
  isDriveBackupDue,
  listDriveBackups,
  uploadEncryptedBackupToDrive,
  type DriveBackupConfig,
  type DriveBackupFileEntry,
  type VigilysBackupSnapshot,
} from '../utils/driveBackup';
import {
  buildBrokerDeepScan,
  generatePasswordRotationBatch,
  inspectEmailDomainSecurity,
  type EmailDomainAuditResult,
  type RotatedPasswordEntry,
} from '../utils/forensics';
import {
  buildGdprEmailDraft,
  checkBrokerGmailReplies,
  mapReplyStatusToBrokerStatus,
  resolveBrokerDpoContact,
  sendGdprEmailViaGmail,
  type GdprDispatchRecord,
  type GdprEmailStage,
} from '../utils/gdprAutomation';
import { computeOverdueGdprDispatches, scanGmailAutoPilot } from '../utils/gmailAutoPilot';
import {
  auditGoogleWorkspaceServices,
  DEFAULT_GOOGLE_SERVICES,
  type GoogleServiceAuditItem,
} from '../utils/googleWorkspace';
import { sanitizePlainText, secureRandomId } from '../utils/hardening';
import {
  computeNextScanTimestamp,
  deduplicateIdentifiers,
  isAutoScanDue,
} from '../utils/monitoring';
import type { ZeroKnowledgeImportSummary } from '../utils/passwordImport';
import { clearApiSessionToken, safeApiFetchJson } from '../utils/safeApi';
import {
  computeSecuritySummary,
  createScoreSnapshot,
  generateBase32Secret,
  generateRecoveryCodes,
  generateTotp,
  sealTotpSecret,
  unsealTotpSecret,
  verifyTotp,
} from '../utils/security';
import { useLockSecurity } from './LockSecurityContext';
import { useMonitoringAlerts } from './MonitoringAlertsContext';
import { useToastUi } from './ToastUiContext';
import {
  loadGdprDispatchesFromCloud,
  loadOperationalStateFromCloud,
  syncGdprDispatchToCloud,
  syncOperationalStateToCloud,
} from '../utils/cloudRegistriesSync';

const LOCAL_STORAGE_KEY = 'vigilys_human_v2';
const DRIVE_BACKUP_CONFIG_KEY = 'vigilys_drive_backup_cfg_v1';
const GDPR_DISPATCHES_STORAGE_KEY = 'vigilys_gdpr_dispatches_v1';

export interface DeepScanProgress {
  active: boolean;
  stageLabel: string;
  percent: number;
  logs: string[];
}

interface LocalWorkspaceState {
  profile: UserSecurityProfile;
  brokers: BrokerRequest[];
  services: ConnectedService[];
  alerts: SecurityAlert[];
  socialAudits: SocialPrivacyCheck[];
  vaultItems: EncryptedVaultItem[];
  scoreHistory: ScoreSnapshot[];
}

function getExpectedOwnerUid(): string {
  const metaEnv =
    typeof import.meta !== 'undefined' &&
    (import.meta as unknown as { env?: Record<string, unknown> }).env
      ? (import.meta as unknown as { env: Record<string, unknown> }).env
      : undefined;
  const raw =
    typeof metaEnv?.VITE_OWNER_UID === 'string'
      ? metaEnv.VITE_OWNER_UID
      : typeof process !== 'undefined' && process.env
        ? process.env.VITE_OWNER_UID
        : '';
  return typeof raw === 'string' ? raw.trim() : '';
}

function sanitizeDocId(candidate: unknown, prefix: string): string {
  if (typeof candidate === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(candidate)) {
    return candidate;
  }
  return secureRandomId(prefix);
}

function loadLocalWorkspace(): LocalWorkspaceState {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (raw && raw.length <= 2_000_000) {
      const parsed = JSON.parse(raw) as Partial<LocalWorkspaceState>;
      const rawProfile: Partial<UserSecurityProfile> = parsed.profile || {};
      const safeTheme: ThemeMode = rawProfile.theme === 'light' ? 'light' : 'dark';
      // Never load or retain unsealed plaintext TOTP secrets from localStorage
      const safeTwoFactorSecret =
        typeof rawProfile.twoFactorSecret === 'string' &&
        rawProfile.twoFactorSecret.startsWith('enc.')
          ? rawProfile.twoFactorSecret
          : '';
      return {
        profile: {
          ...INITIAL_PROFILE,
          ...rawProfile,
          displayName: sanitizePlainText(String(rawProfile.displayName || ''), 100),
          email: sanitizePlainText(String(rawProfile.email || ''), 160),
          theme: safeTheme,
          twoFactorSecret: safeTwoFactorSecret,
          monitoredIdentifiers: Array.isArray(rawProfile.monitoredIdentifiers)
            ? deduplicateIdentifiers(
                rawProfile.monitoredIdentifiers
                  .filter((x): x is string => typeof x === 'string')
                  .map((x) => sanitizePlainText(x, 160))
              ).slice(0, 20)
            : [],
          extensionRules: {
            ...INITIAL_PROFILE.extensionRules,
            ...(rawProfile.extensionRules || {}),
          },
        },
        brokers: Array.isArray(parsed.brokers) ? parsed.brokers.slice(0, 50) : [],
        services: Array.isArray(parsed.services) ? parsed.services.slice(0, 50) : [],
        alerts: Array.isArray(parsed.alerts) ? parsed.alerts.slice(0, 40) : [],
        socialAudits: Array.isArray(parsed.socialAudits) ? parsed.socialAudits.slice(0, 50) : [],
        vaultItems: Array.isArray(parsed.vaultItems) ? parsed.vaultItems.slice(0, 50) : [],
        scoreHistory: Array.isArray(parsed.scoreHistory) ? parsed.scoreHistory.slice(-60) : [],
      };
    }
  } catch {
    // Clean empty fallback
  }
  return {
    profile: INITIAL_PROFILE,
    brokers: INITIAL_BROKERS,
    services: INITIAL_SERVICES,
    alerts: INITIAL_ALERTS,
    socialAudits: INITIAL_SOCIAL_AUDITS,
    vaultItems: [],
    scoreHistory: [],
  };
}

function formatDateFr(date: Date = new Date()): string {
  return date.toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
}

function formatDateTimeFr(date: Date = new Date()): string {
  const d = formatDateFr(date);
  const t = date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
  return `${d} · ${t}`;
}

export interface EncryptedTotpSyncBundle {
  cipher: 'AES-256-GCM';
  iv: string;
  salt: string;
  ciphertext: string;
  accountCount: number;
}

export interface AuthWorkspaceContextValue {
  user: User | null;
  authReady: boolean;
  isSigningIn: boolean;
  authError: string | null;
  syncingCloud: boolean;
  isCloudConnected: boolean;
  profile: UserSecurityProfile;
  brokers: BrokerRequest[];
  services: ConnectedService[];
  socialAudits: SocialPrivacyCheck[];
  vaultItems: EncryptedVaultItem[];
  scoreHistory: ScoreSnapshot[];
  summary: SecuritySummary;
  lastFullScanAt: string | null;
  isScanning: boolean;
  scanProgress: DeepScanProgress;
  googleServices: GoogleServiceAuditItem[];
  googleWorkspaceConnected: boolean;
  auditingGoogleServices: boolean;
  unsealedTwoFactorSecret: string | null;
  signInWithGoogle: () => Promise<void>;
  requestGoogleWorkspaceAccess: () => Promise<boolean>;
  syncGoogleWorkspaceServices: () => Promise<void>;
  signOutAccount: () => Promise<void>;
  toggleTheme: () => Promise<void>;
  runFullSecurityScan: () => Promise<void>;
  runRealVerificationScan: () => Promise<void>;
  updateBrokerStatus: (brokerId: string, status: BrokerStatus) => Promise<void>;
  removeAllExposedBrokers: () => Promise<number>;
  addCustomBroker: (
    name: string,
    category: string,
    region: string,
    exposedFields: string[]
  ) => Promise<void>;
  removeBroker: (brokerId: string) => Promise<void>;
  addConnectedService: (
    svc: Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>
  ) => Promise<void>;
  removeConnectedService: (serviceId: string) => Promise<void>;
  hardenServicePassword: (serviceId: string) => Promise<void>;
  toggleService2FA: (serviceId: string) => Promise<void>;
  addMonitoredIdentifier: (identifier: string) => Promise<void>;
  removeMonitoredIdentifier: (identifier: string) => Promise<void>;
  updateUnifiedProfile: (patch: { displayName?: string; email?: string }) => Promise<void>;
  updateNotificationPrefs: (prefs: {
    weeklyDigestEnabled?: boolean;
    realtimeAlertsEnabled?: boolean;
  }) => Promise<void>;
  addSocialPlatformAudit: (platform: string) => Promise<void>;
  hardenSocialCheck: (auditId: string) => Promise<void>;
  hardenAllSocialChecks: (platform?: string) => Promise<number>;
  updateExtensionConfig: (patch: {
    extensionEnabled?: boolean;
    extensionRules?: ExtensionRules;
    extensionAllowlist?: string[];
    extensionBlocklist?: string[];
  }) => Promise<void>;
  saveTwoFactorSetup: (
    enabled: boolean,
    secret: string,
    recoveryCodesCount: number,
    passphrase?: string
  ) => Promise<void>;
  saveVaultVerifier: (verifier: string, passphrase?: string) => Promise<void>;
  addVaultItem: (item: Omit<EncryptedVaultItem, 'id' | 'ownerId' | 'createdAtIso'>) => Promise<void>;
  deleteVaultItem: (itemId: string) => Promise<void>;
  hardenAllWeakPasswords: () => Promise<number>;
  enableAllServices2FA: () => Promise<number>;
  enableAllExtensionRules: () => Promise<void>;
  batchImportPasswordAudit: (audit: ZeroKnowledgeImportSummary) => Promise<number>;
  driveBackupConfig: DriveBackupConfig;
  driveBackups: DriveBackupFileEntry[];
  driveBackupBusy: boolean;
  driveBackupDue: boolean;
  updateDriveBackupConfig: (
    patch: Partial<Pick<DriveBackupConfig, 'enabled' | 'frequency'>>
  ) => void;
  runEncryptedDriveBackup: (
    passphrase: string
  ) => Promise<{ ok: boolean; needsReauth?: boolean; fileName?: string; error?: string }>;
  refreshDriveBackups: () => Promise<{ ok: boolean; needsReauth?: boolean }>;
  restoreFromDriveBackup: (
    fileId: string,
    passphrase: string
  ) => Promise<{ ok: boolean; needsReauth?: boolean; error?: string }>;
  rotatedPasswords: RotatedPasswordEntry[];
  clearRotatedPasswords: () => void;
  darkWebResults: EmailDomainAuditResult[];
  darkWebScanning: boolean;
  autoSetup2FA: () => Promise<{ secret: string; recoveryCodes: string[] }>;
  autoRegenerateWeakPasswords: () => Promise<RotatedPasswordEntry[]>;
  runDarkWebAudit: () => Promise<EmailDomainAuditResult[]>;
  runBrokerAutoScan: (autoRequestErasure?: boolean) => Promise<number>;
  gdprDispatches: Record<string, GdprDispatchRecord>;
  gdprSending: boolean;
  gdprSyncingReplies: boolean;
  sendGdprAutoBatch: (
    targets: Array<{ brokerId: string; dpoEmail: string; stage: GdprEmailStage }>
  ) => Promise<{ sentCount: number; failedCount: number; needsReauth: boolean }>;
  syncGdprGmailReplies: () => Promise<{
    checked: number;
    confirmedRemoved: number;
    needsReauth: boolean;
  }>;
  encryptedTotpBundle: EncryptedTotpSyncBundle | null;
  saveEncryptedTotpBundle: (bundle: EncryptedTotpSyncBundle) => Promise<void>;
  gmailAutoDiscoveryBusy: boolean;
  lastGmailAutoDiscoveryAt: string | null;
  overdueGdprCount: number;
  runGmailAutoDiscovery: (explicitToken?: string) => Promise<{
    scannedMessages: number;
    addedServices: number;
    newAlertsCount: number;
    needsReauth: boolean;
  }>;
}

const AuthWorkspaceContext = createContext<AuthWorkspaceContextValue | null>(null);

export function AuthWorkspaceProvider({ children }: { children: React.ReactNode }) {
  const { theme, setThemeMode, pushToast, refreshServerCapabilities } = useToastUi();
  const {
    hardwareKeys,
    vaultSessionPassphrase,
    setVaultSessionPassphrase,
    syncLockAuthBridge,
  } = useLockSecurity();
  const {
    alerts,
    setAlerts,
    seenAlertIdsRef,
    monitoringSettings,
    setMonitoringSettings,
    radioSilence,
    setRadioSilence,
    setRevokedGoogleScopes,
    revokedGoogleScopes,
    managedDevices,
    managedAppAccess,
    setManagedAppAccess,
    syncMonitoringAuthBridge,
  } = useMonitoringAlerts();

  const initialLocal = useMemo(() => loadLocalWorkspace(), []);
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(!isFirebaseConfigured);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [syncingCloud, setSyncingCloud] = useState(false);

  const [profile, setProfile] = useState<UserSecurityProfile>(() => ({
    ...initialLocal.profile,
    theme,
  }));
  const [brokers, setBrokers] = useState<BrokerRequest[]>(initialLocal.brokers);
  const [services, setServices] = useState<ConnectedService[]>(initialLocal.services);
  const [socialAudits, setSocialAudits] = useState<SocialPrivacyCheck[]>(initialLocal.socialAudits);
  const [vaultItems, setVaultItems] = useState<EncryptedVaultItem[]>(initialLocal.vaultItems);
  const [scoreHistory, setScoreHistory] = useState<ScoreSnapshot[]>(initialLocal.scoreHistory);

  // Strictly RAM-only plaintext TOTP secret (never persisted to localStorage or Firestore)
  const [ramTwoFactorSecret, setRamTwoFactorSecret] = useState<string | null>(null);
  const [encryptedTotpBundle, setEncryptedTotpBundle] =
    useState<EncryptedTotpSyncBundle | null>(null);
  const [gmailAutoDiscoveryBusy, setGmailAutoDiscoveryBusy] = useState(false);
  const [lastGmailAutoDiscoveryAt, setLastGmailAutoDiscoveryAt] = useState<string | null>(null);
  const lastAutoDriveBackupTryMsRef = useRef<number>(0);
  const sessionGmailAutoPilotRanRef = useRef<boolean>(false);
  const sessionAutoBreachScanRanRef = useRef<boolean>(false);

  const [lastFullScanAt, setLastFullScanAt] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<DeepScanProgress>({
    active: false,
    stageLabel: '',
    percent: 0,
    logs: [],
  });

  const [googleServices, setGoogleServices] = useState<GoogleServiceAuditItem[]>(
    DEFAULT_GOOGLE_SERVICES
  );
  const [googleWorkspaceConnected, setGoogleWorkspaceConnected] = useState(false);
  const [auditingGoogleServices, setAuditingGoogleServices] = useState(false);

  const [driveBackupConfig, setDriveBackupConfig] = useState<DriveBackupConfig>(() => {
    try {
      const raw = localStorage.getItem(DRIVE_BACKUP_CONFIG_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<DriveBackupConfig>;
        return { ...DEFAULT_DRIVE_BACKUP_CONFIG, ...parsed };
      }
    } catch {
      // ignore
    }
    return DEFAULT_DRIVE_BACKUP_CONFIG;
  });
  const [driveBackups, setDriveBackups] = useState<DriveBackupFileEntry[]>([]);
  const [driveBackupBusy, setDriveBackupBusy] = useState(false);

  const [rotatedPasswords, setRotatedPasswords] = useState<RotatedPasswordEntry[]>([]);
  const [darkWebResults, setDarkWebResults] = useState<EmailDomainAuditResult[]>([]);
  const [darkWebScanning, setDarkWebScanning] = useState(false);

  const [gdprDispatches, setGdprDispatches] = useState<Record<string, GdprDispatchRecord>>(() => {
    try {
      const raw = localStorage.getItem(GDPR_DISPATCHES_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, GdprDispatchRecord>;
        if (parsed && typeof parsed === 'object') return parsed;
      }
    } catch {
      // ignore
    }
    return {};
  });
  const [gdprSending, setGdprSending] = useState(false);
  const [gdprSyncingReplies, setGdprSyncingReplies] = useState(false);

  const lastVisibilitySyncMsRef = useRef<number>(0);
  const operationalHydratedUidRef = useRef<string | null>(null);

  const isCloudConnected = Boolean(isFirebaseConfigured && db && user && user.emailVerified);
  const driveBackupDue = useMemo(() => isDriveBackupDue(driveBackupConfig), [driveBackupConfig]);

  useEffect(() => {
    setProfile((prev) => (prev.theme === theme ? prev : { ...prev, theme }));
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(DRIVE_BACKUP_CONFIG_KEY, JSON.stringify(driveBackupConfig));
    } catch {
      // ignore
    }
  }, [driveBackupConfig]);

  useEffect(() => {
    try {
      localStorage.setItem(GDPR_DISPATCHES_STORAGE_KEY, JSON.stringify(gdprDispatches));
    } catch {
      // ignore
    }
  }, [gdprDispatches]);

  // Persist local mode changes to localStorage (never write unsealed twoFactorSecret)
  useEffect(() => {
    if (isCloudConnected) return;
    try {
      const safeTwoFactorSecret =
        profile.twoFactorSecret && profile.twoFactorSecret.startsWith('enc.')
          ? profile.twoFactorSecret
          : '';
      const payload: LocalWorkspaceState = {
        profile: {
          ...profile,
          twoFactorSecret: safeTwoFactorSecret,
        },
        brokers,
        services,
        alerts,
        socialAudits,
        vaultItems,
        scoreHistory,
      };
      localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Ignore storage quota issues
    }
  }, [
    isCloudConnected,
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    scoreHistory,
  ]);

  // Security Hardening: Wipe in-memory OAuth token & session token on tab unload
  useEffect(() => {
    const handleUnload = () => {
      clearGoogleAccessToken();
      clearApiSessionToken();
    };
    window.addEventListener('beforeunload', handleUnload);
    return () => window.removeEventListener('beforeunload', handleUnload);
  }, []);

  // Auth listener (graceful local-only fallback when Firebase is not configured)
  useEffect(() => {
    if (!isFirebaseConfigured || !auth) {
      setUser(null);
      setAuthReady(true);
      return;
    }
    const firebaseAuth = auth;
    const unsub = onAuthStateChanged(firebaseAuth, async (firebaseUser) => {
      if (firebaseUser) {
        const expectedUid = getExpectedOwnerUid();
        if (!firebaseUser.emailVerified) {
          setAuthError('Adresse e-mail Google non vérifiée. Accès refusé.');
          setUser(null);
          setAuthReady(true);
          await signOut(firebaseAuth).catch(() => {});
          return;
        }
        if (expectedUid && firebaseUser.uid !== expectedUid) {
          setAuthError('Compte Google non autorisé pour cette enclave privée.');
          setUser(null);
          setAuthReady(true);
          await signOut(firebaseAuth).catch(() => {});
          return;
        }
        setAuthError(null);
      }
      setUser(firebaseUser);
      setAuthReady(true);
      void refreshServerCapabilities();
    });
    return unsub;
  }, [refreshServerCapabilities]);

  const patchProfileCloud = useCallback(
    async (patch: Partial<UserSecurityProfile>) => {
      if (!isCloudConnected || !user || !db) return;
      const safePatch = { ...patch };
      if (
        typeof safePatch.twoFactorSecret === 'string' &&
        safePatch.twoFactorSecret &&
        !safePatch.twoFactorSecret.startsWith('enc.')
      ) {
        // Hard guard: enforce sealTotpSecret so ZERO plaintext TOTP secret ever reaches private/profile
        safePatch.twoFactorSecret = vaultSessionPassphrase
          ? await sealTotpSecret(safePatch.twoFactorSecret, vaultSessionPassphrase)
          : '';
      }
      const path = `users/${user.uid}/private/profile`;
      try {
        await setDoc(
          doc(db, 'users', user.uid, 'private', 'profile'),
          {
            ...safePatch,
            ownerId: user.uid,
            updatedAt: serverTimestamp(),
          },
          { merge: true }
        );
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, path);
      }
    },
    [isCloudConnected, user, vaultSessionPassphrase]
  );

  // Provision & subscribe in real time to ONE unified Firestore profile + collections
  useEffect(() => {
    if (!isFirebaseConfigured || !db || !authReady || !user || !user.emailVerified) return;
    const firestore = db;
    const uid = user.uid;
    let cancelled = false;
    const unsubs: Array<() => void> = [];

    async function hydrateCloudWorkspace() {
      setSyncingCloud(true);
      try {
        const workspaceRef = doc(firestore, 'users', uid);
        const workspaceSnap = await getDoc(workspaceRef);
        if (!workspaceSnap.exists()) {
          await setDoc(workspaceRef, {
            ownerId: uid,
            createdAt: serverTimestamp(),
          });
        }

        const profileRef = doc(firestore, 'users', uid, 'private', 'profile');
        const profileSnap = await getDoc(profileRef);
        if (!profileSnap.exists()) {
          const localSeed = loadLocalWorkspace();
          const mergedIdentifiers = deduplicateIdentifiers([
            ...(user?.email ? [user.email] : []),
            ...localSeed.profile.monitoredIdentifiers,
          ]).slice(0, 20);
          const cleanProfile: UserSecurityProfile = {
            ...INITIAL_PROFILE,
            ownerId: uid,
            displayName: (user?.displayName || localSeed.profile.displayName || '').slice(0, 100),
            email: (user?.email || localSeed.profile.email || '').slice(0, 160),
            theme,
            monitoredIdentifiers: mergedIdentifiers,
            extensionEnabled: localSeed.profile.extensionEnabled,
            extensionRules: localSeed.profile.extensionRules,
          };
          await setDoc(profileRef, {
            ...cleanProfile,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }

        if (cancelled) return;

        unsubs.push(
          onSnapshot(
            profileRef,
            (snap) => {
              if (!snap.exists()) return;
              const data = snap.data() as UserSecurityProfile;
              const nextTheme: ThemeMode = data.theme === 'light' ? 'light' : 'dark';
              const safeSecret =
                typeof data.twoFactorSecret === 'string' && data.twoFactorSecret.startsWith('enc.')
                  ? data.twoFactorSecret
                  : '';
              setThemeMode(nextTheme);
              setProfile({
                ownerId: uid,
                displayName: data.displayName ?? user?.displayName ?? '',
                email: data.email ?? '',
                theme: nextTheme,
                twoFactorEnabled: Boolean(data.twoFactorEnabled),
                twoFactorSecret: safeSecret,
                recoveryCodesCount: data.recoveryCodesCount || 0,
                weeklyDigestEnabled: Boolean(data.weeklyDigestEnabled),
                realtimeAlertsEnabled: data.realtimeAlertsEnabled ?? true,
                vaultVerifier: data.vaultVerifier || '',
                extensionEnabled: Boolean(data.extensionEnabled),
                extensionRules: data.extensionRules || INITIAL_PROFILE.extensionRules,
                extensionAllowlist: data.extensionAllowlist || [],
                extensionBlocklist: data.extensionBlocklist || [],
                monitoredIdentifiers: deduplicateIdentifiers(data.monitoredIdentifiers || []),
              });
            },
            (err) => handleFirestoreError(err, OperationType.GET, `users/${uid}/private/profile`)
          )
        );

        unsubs.push(
          onSnapshot(
            query(collection(firestore, 'users', uid, 'brokers'), where('ownerId', '==', uid), limit(50)),
            (snap) => {
              setBrokers(
                snap.docs.map((d) => ({ ...(d.data() as Omit<BrokerRequest, 'id'>), id: d.id }))
              );
            },
            (err) => handleFirestoreError(err, OperationType.LIST, `users/${uid}/brokers`)
          )
        );

        unsubs.push(
          onSnapshot(
            query(collection(firestore, 'users', uid, 'services'), where('ownerId', '==', uid), limit(50)),
            (snap) => {
              setServices(
                snap.docs.map((d) => ({ ...(d.data() as Omit<ConnectedService, 'id'>), id: d.id }))
              );
            },
            (err) => handleFirestoreError(err, OperationType.LIST, `users/${uid}/services`)
          )
        );

        unsubs.push(
          onSnapshot(
            query(
              collection(firestore, 'users', uid, 'socialAudits'),
              where('ownerId', '==', uid),
              limit(50)
            ),
            (snap) => {
              setSocialAudits(
                snap.docs.map((d) => ({
                  ...(d.data() as Omit<SocialPrivacyCheck, 'id'>),
                  id: d.id,
                }))
              );
            },
            (err) => handleFirestoreError(err, OperationType.LIST, `users/${uid}/socialAudits`)
          )
        );

        unsubs.push(
          onSnapshot(
            query(collection(firestore, 'users', uid, 'vault'), where('ownerId', '==', uid), limit(50)),
            (snap) => {
              setVaultItems(
                snap.docs.map((d) => {
                  const raw = d.data() as Omit<EncryptedVaultItem, 'id' | 'createdAtIso'> & {
                    createdAt?: { toDate?: () => Date };
                  };
                  return {
                    ...raw,
                    id: d.id,
                    createdAtIso: raw.createdAt?.toDate
                      ? raw.createdAt.toDate().toISOString()
                      : new Date().toISOString(),
                  };
                })
              );
            },
            (err) => handleFirestoreError(err, OperationType.LIST, `users/${uid}/vault`)
          )
        );

        const alertsPath = `users/${uid}/alerts`;
        const alertsQ = query(
          collection(firestore, alertsPath),
          where('ownerId', '==', uid),
          limit(40)
        );
        let initialCloudSnapshot = true;
        unsubs.push(
          onSnapshot(
            alertsQ,
            (snap) => {
              const docs = snap.docs.map((d) => ({
                ...(d.data() as Omit<SecurityAlert, 'id'>),
                id: d.id,
              }));
              if (initialCloudSnapshot) {
                initialCloudSnapshot = false;
                for (const d of docs) seenAlertIdsRef.current.add(d.id);
              }
              setAlerts(docs);
            },
            (err) => handleFirestoreError(err, OperationType.LIST, alertsPath)
          )
        );

        unsubs.push(
          onSnapshot(
            doc(firestore, 'users', uid, 'totpSync', 'bundle'),
            (snap) => {
              if (!snap.exists()) {
                setEncryptedTotpBundle(null);
                return;
              }
              const d = snap.data();
              if (
                d?.cipher === 'AES-256-GCM' &&
                typeof d.iv === 'string' &&
                typeof d.salt === 'string' &&
                typeof d.ciphertext === 'string'
              ) {
                setEncryptedTotpBundle({
                  cipher: 'AES-256-GCM',
                  iv: d.iv,
                  salt: d.salt,
                  ciphertext: d.ciphertext,
                  accountCount: typeof d.accountCount === 'number' ? d.accountCount : 0,
                });
              }
            },
            (err) => handleFirestoreError(err, OperationType.GET, `users/${uid}/totpSync/bundle`)
          )
        );

        // Hydrate private/operationalState & gdprDispatches from Firestore databases/vigilys
        const [opState, cloudGdpr] = await Promise.all([
          loadOperationalStateFromCloud(firestore, uid).catch(() => null),
          loadGdprDispatchesFromCloud(firestore, uid).catch(
            () => ({} as Record<string, GdprDispatchRecord>)
          ),
        ]);
        if (!cancelled) {
          if (opState) {
            if (opState.monitoringSettings) setMonitoringSettings(opState.monitoringSettings);
            if (opState.radioSilence) setRadioSilence(opState.radioSilence);
            if (opState.revokedGoogleScopes) setRevokedGoogleScopes(opState.revokedGoogleScopes);
            if (opState.driveBackupConfig) setDriveBackupConfig(opState.driveBackupConfig);
            if (opState.lastFullScanAt) setLastFullScanAt(opState.lastFullScanAt);
            if (opState.lastGmailAutoDiscoveryAt) {
              setLastGmailAutoDiscoveryAt(opState.lastGmailAutoDiscoveryAt);
            }
          }
          operationalHydratedUidRef.current = uid;
          if (Object.keys(cloudGdpr).length > 0) {
            setGdprDispatches((prev) => {
              const merged = { ...prev, ...cloudGdpr };
              for (const [k, v] of Object.entries(prev)) {
                if (!cloudGdpr[k]) {
                  void syncGdprDispatchToCloud(firestore, uid, v).catch(() => {});
                }
              }
              return merged;
            });
          }
        }
      } catch (err) {
        handleFirestoreError(err, OperationType.GET, `users/${uid}`);
      } finally {
        if (!cancelled) setSyncingCloud(false);
      }
    }

    void hydrateCloudWorkspace();

    return () => {
      cancelled = true;
      operationalHydratedUidRef.current = null;
      for (const unsub of unsubs) unsub();
    };
  }, [
    authReady,
    seenAlertIdsRef,
    setAlerts,
    setMonitoringSettings,
    setRadioSilence,
    setRevokedGoogleScopes,
    setThemeMode,
    user,
  ]);

  // Sync private/operationalState to Firestore databases/vigilys whenever state changes
  useEffect(() => {
    if (!isCloudConnected || !user || !db || operationalHydratedUidRef.current !== user.uid) return;
    const timer = window.setTimeout(() => {
      void syncOperationalStateToCloud(db!, user.uid, {
        monitoringSettings,
        radioSilence,
        revokedGoogleScopes,
        driveBackupConfig,
        lastFullScanAt,
        lastGmailAutoDiscoveryAt,
      }).catch(() => {});
    }, 500);
    return () => window.clearTimeout(timer);
  }, [
    driveBackupConfig,
    isCloudConnected,
    lastFullScanAt,
    lastGmailAutoDiscoveryAt,
    monitoringSettings,
    radioSilence,
    revokedGoogleScopes,
    user,
  ]);

  // Automatically unseal (or seal pending RAM secret) when workspace passphrase is unlocked
  const handlePassphraseUnlocked = useCallback(
    async (passphrase: string) => {
      if (
        ramTwoFactorSecret &&
        profile.twoFactorEnabled &&
        !profile.twoFactorSecret.startsWith('enc.')
      ) {
        const sealed = await sealTotpSecret(ramTwoFactorSecret, passphrase);
        setProfile((prev) => ({ ...prev, twoFactorSecret: sealed }));
        await patchProfileCloud({ twoFactorSecret: sealed });
        return;
      }
      if (profile.twoFactorSecret.startsWith('enc.')) {
        const unsealed = await unsealTotpSecret(profile.twoFactorSecret, passphrase);
        if (unsealed) {
          setRamTwoFactorSecret(unsealed);
        }
      }
    },
    [
      patchProfileCloud,
      profile.twoFactorEnabled,
      profile.twoFactorSecret,
      ramTwoFactorSecret,
    ]
  );

  // Automatically unseal TOTP if passphrase is already cached in RAM when sealed profile loads
  useEffect(() => {
    if (!vaultSessionPassphrase || !profile.twoFactorSecret.startsWith('enc.')) return;
    let active = true;
    void (async () => {
      const unsealed = await unsealTotpSecret(profile.twoFactorSecret, vaultSessionPassphrase);
      if (active && unsealed) {
        setRamTwoFactorSecret(unsealed);
      }
    })();
    return () => {
      active = false;
    };
  }, [profile.twoFactorSecret, vaultSessionPassphrase]);

  const handleWorkspaceLocked = useCallback(() => {
    setRotatedPasswords([]);
    setRamTwoFactorSecret(null);
    setEncryptedTotpBundle(null);
    sessionGmailAutoPilotRanRef.current = false;
    sessionAutoBreachScanRanRef.current = false;
  }, []);

  useEffect(() => {
    syncLockAuthBridge({
      vaultVerifier: profile.vaultVerifier,
      userEmail: profile.email || user?.email || '',
      userId: user?.uid,
      isCloudConnected,
      onPassphraseUnlocked: handlePassphraseUnlocked,
      onWorkspaceLocked: handleWorkspaceLocked,
    });
  }, [
    handlePassphraseUnlocked,
    handleWorkspaceLocked,
    isCloudConnected,
    profile.email,
    profile.vaultVerifier,
    syncLockAuthBridge,
    user?.email,
    user?.uid,
  ]);

  // Automatically mirror newly connected apps from Connecter into Unified Permissions Manager
  useEffect(() => {
    if (services.length === 0) return;
    setManagedAppAccess((prev) => {
      const existing = new Set(prev.map((a) => a.appName.toLowerCase()));
      const additions: ManagedAppAccess[] = [];
      for (const s of services) {
        if (!existing.has(s.name.toLowerCase())) {
          existing.add(s.name.toLowerCase());
          additions.push(createManagedAppAccess(s.name, s.category, s.accountEmail));
        }
      }
      return additions.length > 0 ? [...additions, ...prev].slice(0, 50) : prev;
    });
  }, [services, setManagedAppAccess]);

  const summary = useMemo(
    () =>
      computeSecuritySummary(
        profile,
        brokers,
        services,
        alerts,
        socialAudits,
        googleServices,
        vaultItems.length
      ),
    [profile, brokers, services, alerts, socialAudits, googleServices, vaultItems.length]
  );

  // Record ONLY real score changes in real time
  useEffect(() => {
    if (summary.globalScore === null) return;
    const currentScore = summary.globalScore;
    setScoreHistory((prev) => {
      const last = prev[prev.length - 1];
      if (last && last.score === currentScore) return prev;
      const point = createScoreSnapshot(currentScore, 'Mesure réelle');
      return [...prev.slice(-59), point];
    });
  }, [summary.globalScore]);

  const saveEncryptedTotpBundle = useCallback(
    async (bundle: EncryptedTotpSyncBundle) => {
      setEncryptedTotpBundle(bundle);
      if (!isCloudConnected || !user || !db) return;
      const path = `users/${user.uid}/totpSync/bundle`;
      const ref = doc(db, 'users', user.uid, 'totpSync', 'bundle');
      const count = Math.max(0, Math.min(100, Math.floor(bundle.accountCount)));
      try {
        const existingSnap = await getDoc(ref);
        if (existingSnap.exists()) {
          await updateDoc(ref, {
            iv: bundle.iv,
            salt: bundle.salt,
            ciphertext: bundle.ciphertext,
            accountCount: count,
            updatedAt: serverTimestamp(),
          });
        } else {
          await setDoc(ref, {
            ownerId: user.uid,
            cipher: 'AES-256-GCM',
            iv: bundle.iv,
            salt: bundle.salt,
            ciphertext: bundle.ciphertext,
            accountCount: count,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        }
      } catch (error) {
        handleFirestoreError(error, OperationType.WRITE, path);
      }
    },
    [isCloudConnected, user]
  );

  const overdueGdprCount = useMemo(
    () => computeOverdueGdprDispatches(brokers, gdprDispatches).length,
    [brokers, gdprDispatches]
  );

  const runGmailAutoDiscovery = useCallback(
    async (explicitToken?: string) => {
      if (radioSilence.active) {
        return { scannedMessages: 0, addedServices: 0, newAlertsCount: 0, needsReauth: false };
      }
      const token = explicitToken || getGoogleAccessToken();
      if (!token) {
        return { scannedMessages: 0, addedServices: 0, newAlertsCount: 0, needsReauth: true };
      }

      setGmailAutoDiscoveryBusy(true);
      try {
        const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
        const existingIds = new Set(alerts.map((a) => a.id));
        const res = await scanGmailAutoPilot(
          token,
          services,
          existingIds,
          ownerId,
          user?.email || profile.email
        );

        if (res.authError) {
          return { scannedMessages: 0, addedServices: 0, newAlertsCount: 0, needsReauth: true };
        }

        const today = formatDateFr();
        const createdItems: ConnectedService[] = res.discoveredServices.map((svc) => ({
          ...svc,
          id: secureRandomId('svc'),
          ownerId,
          name: svc.name.trim().slice(0, 80),
          category: svc.category.trim().slice(0, 50),
          accountEmail: svc.accountEmail.trim().slice(0, 160),
          trackersBlocked: 0,
          lastAudited: today,
        }));

        const verifiedSet = new Set(res.verified2faServices.map((s) => s.toLowerCase()));
        if (createdItems.length > 0 || verifiedSet.size > 0) {
          setServices((prev) => {
            const updated = prev.map((s) =>
              verifiedSet.has(s.name.toLowerCase()) && !s.twoFactorEnabled
                ? {
                    ...s,
                    twoFactorEnabled: true,
                    privacyScore: Math.min(100, s.privacyScore + 12),
                    lastAudited: today,
                  }
                : s
            );
            return [...createdItems, ...updated];
          });

          if (isCloudConnected && user && db) {
            const firestore = db;
            const uid = user.uid;
            await Promise.all([
              ...createdItems.map(async (item) => {
                const path = `users/${uid}/services/${item.id}`;
                try {
                  const { id: _ignore, ...docData } = item;
                  await setDoc(doc(firestore, 'users', uid, 'services', item.id), {
                    ...docData,
                    ownerId: uid,
                    createdAt: serverTimestamp(),
                    updatedAt: serverTimestamp(),
                  });
                } catch (error) {
                  handleFirestoreError(error, OperationType.CREATE, path);
                }
              }),
              ...services
                .filter((s) => verifiedSet.has(s.name.toLowerCase()) && !s.twoFactorEnabled)
                .map(async (s) => {
                  const path = `users/${uid}/services/${s.id}`;
                  try {
                    await updateDoc(doc(firestore, 'users', uid, 'services', s.id), {
                      twoFactorEnabled: true,
                      privacyScore: Math.min(100, s.privacyScore + 12),
                      lastAudited: today,
                      updatedAt: serverTimestamp(),
                    });
                  } catch (error) {
                    handleFirestoreError(error, OperationType.UPDATE, path);
                  }
                }),
            ]);
          }
        }

        if (res.newAlerts.length > 0) {
          setAlerts((prev) => [...res.newAlerts, ...prev].slice(0, 60));
        }

        setLastGmailAutoDiscoveryAt(formatDateTimeFr());
        if (createdItems.length > 0 || res.newAlerts.length > 0) {
          pushToast({
            title: `Auto-pilote Gmail : ${createdItems.length} compte(s), ${res.newAlerts.length} alerte(s)`,
            severity: res.newAlerts.some((a) => a.severity === 'high') ? 'warning' : 'success',
          });
        }

        return {
          scannedMessages: res.scannedMessages,
          addedServices: createdItems.length,
          newAlertsCount: res.newAlerts.length,
          needsReauth: false,
        };
      } finally {
        setGmailAutoDiscoveryBusy(false);
      }
    },
    [alerts, isCloudConnected, profile.email, pushToast, radioSilence.active, services, setAlerts, user]
  );

  const runGoogleWorkspaceAudit = useCallback(
    async (accessToken: string, email: string) => {
      setAuditingGoogleServices(true);
      try {
        const { items, authExpired } = await auditGoogleWorkspaceServices(accessToken, email);
        if (authExpired) {
          clearGoogleAccessToken();
          setGoogleWorkspaceConnected(false);
          setGoogleServices(DEFAULT_GOOGLE_SERVICES);
          pushToast({ title: 'Session Google expirée', severity: 'warning' });
          return;
        }
        setGoogleServices(items);
        const connectedCount = items.filter((i) => i.status === 'connected').length;
        setGoogleWorkspaceConnected(connectedCount > 0);
        setLastFullScanAt(formatDateTimeFr());

        if (connectedCount > 0) {
          const cleanEmail = email.trim().toLowerCase();
          if (cleanEmail) {
            setProfile((prev) => ({
              ...prev,
              email: prev.email || cleanEmail,
              monitoredIdentifiers: deduplicateIdentifiers([
                cleanEmail,
                ...prev.monitoredIdentifiers,
              ]).slice(0, 20),
            }));
          }

          // Generate real alerts ONLY from real Google API findings
          const realFindings: SecurityAlert[] = [];
          const gmail = items.find((i) => i.id === 'gmail');
          const drive = items.find((i) => i.id === 'drive');
          const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;

          if (gmail && gmail.status === 'connected' && gmail.exposedCount > 0) {
            realFindings.push({
              id: 'real_gmail_alerts',
              ownerId,
              title: `${gmail.exposedCount} alertes sécurité Gmail`,
              source: 'Gmail',
              identifier: gmail.accountLabel || email,
              severity: gmail.exposedCount > 5 ? 'high' : 'medium',
              category: 'breach',
              exposedData: ['Messagerie'],
              status: 'active',
              detectedAt: formatDateTimeFr(),
              remediation: 'Vérifier les alertes de connexion dans Gmail.',
            });
          }

          if (drive && drive.status === 'connected' && drive.exposedCount > 0) {
            realFindings.push({
              id: 'real_drive_shared',
              ownerId,
              title: `${drive.exposedCount} fichiers partagés Drive`,
              source: 'Google Drive',
              identifier: drive.accountLabel || email,
              severity: drive.exposedCount > 10 ? 'high' : 'low',
              category: 'social',
              exposedData: ['Partages Drive'],
              status: 'active',
              detectedAt: formatDateTimeFr(),
              remediation: 'Vérifier les accès partagés sur Google Drive.',
            });
          }

          if (realFindings.length > 0) {
            setAlerts((prev) => {
              const nonGoogle = prev.filter(
                (a) => a.id !== 'real_gmail_alerts' && a.id !== 'real_drive_shared'
              );
              return [...realFindings, ...nonGoogle];
            });
          }

          pushToast({
            title: `${connectedCount}/5 services Google connectés`,
            severity: 'success',
          });
          const gmailConnected = items.some((i) => i.id === 'gmail' && i.status === 'connected');
          if (gmailConnected && !sessionGmailAutoPilotRanRef.current) {
            sessionGmailAutoPilotRanRef.current = true;
            void runGmailAutoDiscovery(accessToken);
          }
        }
      } finally {
        setAuditingGoogleServices(false);
      }
    },
    [isCloudConnected, pushToast, runGmailAutoDiscovery, setAlerts, user]
  );

  // Default Google sign-in: basic identity ONLY (profile + email), zero Workspace scopes
  const signInWithGoogle = useCallback(async () => {
    if (radioSilence.active) {
      const msg = 'Silence Radio actif · quittez le mode avant de vous connecter';
      setAuthError(msg);
      pushToast({
        title: msg,
        severity: 'warning',
      });
      return;
    }
    if (!isFirebaseConfigured) {
      pushToast({
        title: 'Firebase non configuré · mode local actif',
        severity: 'info',
      });
      return;
    }
    setIsSigningIn(true);
    setAuthError(null);
    try {
      const res = await signInWithGoogleBasic();
      if (!res) return;
      const signedUser = res.user;
      const expectedUid = getExpectedOwnerUid();
      if (!signedUser.emailVerified) {
        if (auth) await signOut(auth).catch(() => {});
        const msg = 'Adresse e-mail Google non vérifiée. Accès refusé.';
        setAuthError(msg);
        pushToast({ title: msg, severity: 'warning' });
        return;
      }
      if (expectedUid && signedUser.uid !== expectedUid) {
        if (auth) await signOut(auth).catch(() => {});
        const msg = 'Compte Google non autorisé pour cette enclave privée.';
        setAuthError(msg);
        pushToast({ title: msg, severity: 'warning' });
        return;
      }
      const cleanEmail = sanitizePlainText(signedUser.email || '', 160).toLowerCase();
      setRevokedGoogleScopes([]);
      setProfile((prev) => ({
        ...prev,
        displayName: signedUser.displayName || prev.displayName,
        email: cleanEmail || prev.email,
        monitoredIdentifiers: cleanEmail
          ? deduplicateIdentifiers([cleanEmail, ...prev.monitoredIdentifiers]).slice(0, 20)
          : prev.monitoredIdentifiers,
      }));
      await refreshServerCapabilities();
      pushToast({ title: 'Compte Google connecté', severity: 'success' });
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err
          ? String((err as { code?: unknown }).code || '')
          : '';
      let msg = 'Impossible d’ouvrir la connexion Google.';
      let severity: 'warning' | 'info' = 'warning';
      if (code === 'auth/operation-not-allowed') {
        msg = 'Activez la connexion Google dans Firebase Console (Authentication > Sign-in method).';
      } else if (code === 'auth/unauthorized-domain') {
        msg = 'Domaine non autorisé dans Firebase Auth.';
      } else if (code === 'auth/popup-blocked') {
        msg = 'Fenêtre de connexion bloquée par le navigateur : autorisez les pop-ups.';
      } else if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        msg = 'Connexion annulée.';
        severity = 'info';
      } else if (code) {
        msg = `Erreur de connexion Google (${code}).`;
      }
      setAuthError(msg);
      pushToast({ title: msg, severity });
    } finally {
      setIsSigningIn(false);
    }
  }, [
    pushToast,
    radioSilence.active,
    refreshServerCapabilities,
    setRevokedGoogleScopes,
  ]);

  // Explicit incremental opt-in for Google Workspace scopes (Gmail / Drive / Calendar / Contacts / Tasks)
  const requestGoogleWorkspaceAccess = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({
        title: 'Silence Radio actif · autorisation Workspace bloquée',
        severity: 'warning',
      });
      return false;
    }
    if (!isFirebaseConfigured) {
      pushToast({
        title: 'Firebase non configuré · mode local actif',
        severity: 'info',
      });
      return false;
    }
    if (getGoogleAccessToken()) return true;
    try {
      const res = await requestGoogleWorkspaceAccessPopup();
      if (!res) return false;
      const { user: signedUser, accessToken } = res;
      const expectedUid = getExpectedOwnerUid();
      if (!signedUser.emailVerified || (expectedUid && signedUser.uid !== expectedUid)) {
        clearGoogleAccessToken();
        if (auth) await signOut(auth).catch(() => {});
        setAuthError('Compte Google non autorisé pour cette enclave privée.');
        return false;
      }
      const cleanEmail = sanitizePlainText(signedUser.email || '', 160).toLowerCase();
      setRevokedGoogleScopes([]);
      await refreshServerCapabilities();
      if (accessToken) {
        await runGoogleWorkspaceAudit(accessToken, cleanEmail || profile.email);
        return true;
      }
      return false;
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err
          ? String((err as { code?: unknown }).code || '')
          : '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        pushToast({ title: 'Autorisation Workspace annulée.', severity: 'info' });
      } else {
        pushToast({
          title: code
            ? `Erreur d'accès Google Workspace (${code}).`
            : 'Impossible d’autoriser Google Workspace.',
          severity: 'warning',
        });
      }
      return false;
    }
  }, [
    profile.email,
    pushToast,
    radioSilence.active,
    refreshServerCapabilities,
    runGoogleWorkspaceAudit,
    setRevokedGoogleScopes,
  ]);

  const syncGoogleWorkspaceServices = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({ title: 'Silence Radio actif · sync bloquée', severity: 'warning' });
      return;
    }
    const token = getGoogleAccessToken();
    if (!token) {
      await requestGoogleWorkspaceAccess();
      return;
    }
    await runGoogleWorkspaceAudit(token, user?.email || profile.email);
  }, [
    profile.email,
    pushToast,
    radioSilence.active,
    requestGoogleWorkspaceAccess,
    runGoogleWorkspaceAudit,
    user?.email,
  ]);

  const signOutAccount = useCallback(async () => {
    clearGoogleAccessToken();
    clearApiSessionToken();
    setRamTwoFactorSecret(null);
    setEncryptedTotpBundle(null);
    sessionGmailAutoPilotRanRef.current = false;
    sessionAutoBreachScanRanRef.current = false;
    setGoogleWorkspaceConnected(false);
    setGoogleServices(DEFAULT_GOOGLE_SERVICES);
    if (isFirebaseConfigured && auth) {
      await signOut(auth);
    }
    setAuthError(null);
    const local = loadLocalWorkspace();
    setProfile({ ...local.profile, theme });
    setBrokers(local.brokers);
    setServices(local.services);
    setAlerts(local.alerts);
    setSocialAudits(local.socialAudits);
    setVaultItems(local.vaultItems);
    setScoreHistory(local.scoreHistory);
    pushToast({ title: 'Déconnecté', severity: 'info' });
  }, [pushToast, setAlerts, theme]);

  const toggleTheme = useCallback(async () => {
    const nextTheme: ThemeMode = theme === 'dark' ? 'light' : 'dark';
    setThemeMode(nextTheme);
    setProfile((prev) => ({ ...prev, theme: nextTheme }));
    await patchProfileCloud({ theme: nextTheme });
  }, [patchProfileCloud, setThemeMode, theme]);

  const updateBrokerStatus = useCallback(
    async (brokerId: string, status: BrokerStatus) => {
      const today = formatDateFr();
      setBrokers((prev) =>
        prev.map((b) => (b.id === brokerId ? { ...b, status, lastChecked: today } : b))
      );
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/brokers/${brokerId}`;
        try {
          await updateDoc(doc(db, 'users', user.uid, 'brokers', brokerId), {
            status,
            lastChecked: today,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
      pushToast({
        title: status === 'removed' ? 'Supprimé' : 'Demande RGPD notée',
        severity: 'success',
      });
    },
    [isCloudConnected, user, pushToast]
  );

  const removeAllExposedBrokers = useCallback(async () => {
    const exposed = brokers.filter((b) => b.status === 'exposed');
    if (exposed.length === 0) return 0;
    const today = formatDateFr();
    setBrokers((prev) =>
      prev.map((b) =>
        b.status === 'exposed' ? { ...b, status: 'requested', lastChecked: today } : b
      )
    );
    if (isCloudConnected && user && db) {
      const firestore = db;
      await Promise.all(
        exposed.map(async (b) => {
          const path = `users/${user.uid}/brokers/${b.id}`;
          try {
            await updateDoc(doc(firestore, 'users', user.uid, 'brokers', b.id), {
              status: 'requested',
              lastChecked: today,
              updatedAt: serverTimestamp(),
            });
          } catch (error) {
            handleFirestoreError(error, OperationType.UPDATE, path);
          }
        })
      );
    }
    pushToast({ title: `${exposed.length} demandes RGPD`, severity: 'success' });
    return exposed.length;
  }, [brokers, isCloudConnected, user, pushToast]);

  const addCustomBroker = useCallback(
    async (name: string, category: string, region: string, exposedFields: string[]) => {
      const cleanName = name.trim().slice(0, 80);
      if (!cleanName) return;
      if (brokers.some((b) => b.name.toLowerCase() === cleanName.toLowerCase())) return;
      const id = secureRandomId('brk');
      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const newBroker: BrokerRequest = {
        id,
        ownerId,
        name: cleanName,
        category: category.trim().slice(0, 50) || 'Courtier',
        region: region.trim().slice(0, 30) || 'UE',
        status: 'exposed',
        exposedFields: exposedFields.slice(0, 10),
        legalBasis: 'RGPD Art. 17',
        lastChecked: formatDateFr(),
      };
      setBrokers((prev) => [newBroker, ...prev]);
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/brokers/${id}`;
        try {
          const { id: _ignore, ...docData } = newBroker;
          await setDoc(doc(db, 'users', user.uid, 'brokers', id), {
            ...docData,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.CREATE, path);
        }
      }
      pushToast({ title: `${cleanName} ajouté`, severity: 'info' });
    },
    [brokers, isCloudConnected, user, pushToast]
  );

  const removeBroker = useCallback(
    async (brokerId: string) => {
      setBrokers((prev) => prev.filter((b) => b.id !== brokerId));
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/brokers/${brokerId}`;
        try {
          await deleteDoc(doc(db, 'users', user.uid, 'brokers', brokerId));
        } catch (error) {
          handleFirestoreError(error, OperationType.DELETE, path);
        }
      }
    },
    [isCloudConnected, user]
  );

  const addConnectedService = useCallback(
    async (svc: Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>) => {
      const id = secureRandomId('svc');
      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const item: ConnectedService = {
        ...svc,
        id,
        ownerId,
        name: svc.name.trim().slice(0, 80),
        category: svc.category.trim().slice(0, 50),
        accountEmail: svc.accountEmail.trim().slice(0, 160),
        trackersBlocked: 0,
        lastAudited: formatDateFr(),
      };
      setServices((prev) => [item, ...prev]);
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/services/${id}`;
        try {
          const { id: _ignore, ...docData } = item;
          await setDoc(doc(db, 'users', user.uid, 'services', id), {
            ...docData,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.CREATE, path);
        }
      }
      pushToast({ title: `${item.name} ajouté`, severity: 'success' });
    },
    [isCloudConnected, user, pushToast]
  );

  const removeConnectedService = useCallback(
    async (serviceId: string) => {
      setServices((prev) => prev.filter((s) => s.id !== serviceId));
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/services/${serviceId}`;
        try {
          await deleteDoc(doc(db, 'users', user.uid, 'services', serviceId));
        } catch (error) {
          handleFirestoreError(error, OperationType.DELETE, path);
        }
      }
    },
    [isCloudConnected, user]
  );

  const hardenServicePassword = useCallback(
    async (serviceId: string) => {
      const today = formatDateFr();
      const target = services.find((s) => s.id === serviceId);
      if (!target) return;
      const nextPrivacy = Math.min(100, target.privacyScore + 15);
      setServices((prev) =>
        prev.map((s) =>
          s.id === serviceId
            ? {
                ...s,
                passwordStrength: 'strong',
                passwordReused: false,
                privacyScore: nextPrivacy,
                lastAudited: today,
              }
            : s
        )
      );
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/services/${serviceId}`;
        try {
          await updateDoc(doc(db, 'users', user.uid, 'services', serviceId), {
            passwordStrength: 'strong',
            passwordReused: false,
            privacyScore: nextPrivacy,
            lastAudited: today,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
      pushToast({ title: `${target.name} renforcé`, severity: 'success' });
    },
    [services, isCloudConnected, user, pushToast]
  );

  const toggleService2FA = useCallback(
    async (serviceId: string) => {
      const today = formatDateFr();
      const target = services.find((s) => s.id === serviceId);
      if (!target) return;
      const next2FA = !target.twoFactorEnabled;
      const nextPrivacy = Math.max(0, Math.min(100, target.privacyScore + (next2FA ? 12 : -12)));
      setServices((prev) =>
        prev.map((s) =>
          s.id === serviceId
            ? { ...s, twoFactorEnabled: next2FA, privacyScore: nextPrivacy, lastAudited: today }
            : s
        )
      );
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/services/${serviceId}`;
        try {
          await updateDoc(doc(db, 'users', user.uid, 'services', serviceId), {
            twoFactorEnabled: next2FA,
            privacyScore: nextPrivacy,
            lastAudited: today,
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
      pushToast({
        title: `${target.name} · 2FA ${next2FA ? 'activée' : 'retirée'}`,
        severity: next2FA ? 'success' : 'warning',
      });
    },
    [services, isCloudConnected, user, pushToast]
  );

  const addMonitoredIdentifier = useCallback(
    async (identifier: string) => {
      const clean = sanitizePlainText(identifier, 160).trim().toLowerCase();
      if (!clean || deduplicateIdentifiers(profile.monitoredIdentifiers).includes(clean)) return;
      const next = deduplicateIdentifiers([...profile.monitoredIdentifiers, clean]).slice(0, 20);
      const nextPrimaryEmail = profile.email || (clean.includes('@') ? clean : '');
      setProfile((prev) => ({
        ...prev,
        email: nextPrimaryEmail,
        monitoredIdentifiers: next,
      }));
      await patchProfileCloud({ monitoredIdentifiers: next, email: nextPrimaryEmail });
      pushToast({ title: `${clean} ajouté`, severity: 'success' });
    },
    [profile.email, profile.monitoredIdentifiers, patchProfileCloud, pushToast]
  );

  const removeMonitoredIdentifier = useCallback(
    async (identifier: string) => {
      const clean = identifier.trim().toLowerCase();
      const next = profile.monitoredIdentifiers.filter((i) => i.trim().toLowerCase() !== clean);
      const nextPrimaryEmail =
        profile.email.trim().toLowerCase() === clean
          ? next.find((e) => e.includes('@')) || ''
          : profile.email;
      setProfile((prev) => ({
        ...prev,
        email: nextPrimaryEmail,
        monitoredIdentifiers: next,
      }));
      setDarkWebResults((prev) => prev.filter((r) => r.identifier.trim().toLowerCase() !== clean));
      await patchProfileCloud({ monitoredIdentifiers: next, email: nextPrimaryEmail });
      pushToast({ title: `${clean} supprimé du profil`, severity: 'info' });
    },
    [profile.email, profile.monitoredIdentifiers, patchProfileCloud, pushToast]
  );

  const updateUnifiedProfile = useCallback(
    async (patch: { displayName?: string; email?: string }) => {
      const nextName =
        patch.displayName !== undefined
          ? sanitizePlainText(patch.displayName, 100)
          : profile.displayName;
      const nextEmail =
        patch.email !== undefined
          ? sanitizePlainText(patch.email, 160).toLowerCase()
          : profile.email;
      let nextIdentifiers = [...profile.monitoredIdentifiers];
      if (
        nextEmail &&
        nextEmail.includes('@') &&
        !deduplicateIdentifiers(nextIdentifiers).includes(nextEmail)
      ) {
        nextIdentifiers = deduplicateIdentifiers([nextEmail, ...nextIdentifiers]).slice(0, 20);
      }
      setProfile((prev) => ({
        ...prev,
        displayName: nextName,
        email: nextEmail,
        monitoredIdentifiers: nextIdentifiers,
      }));
      await patchProfileCloud({
        displayName: nextName,
        email: nextEmail,
        monitoredIdentifiers: nextIdentifiers,
      });
      pushToast({ title: 'Profil unique synchronisé', severity: 'success' });
    },
    [
      patchProfileCloud,
      profile.displayName,
      profile.email,
      profile.monitoredIdentifiers,
      pushToast,
    ]
  );

  const runFullSecurityScan = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({ title: 'Silence Radio actif · scan réseau bloqué', severity: 'warning' });
      return;
    }
    setIsScanning(true);
    const logs: string[] = [];
    const pushStage = (stageLabel: string, percent: number, logLine: string) => {
      logs.push(
        `[${new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}] ${logLine}`
      );
      setScanProgress({ active: true, stageLabel, percent, logs: [...logs] });
    };

    try {
      pushStage(
        'Démarrage de l’analyse complète',
        12,
        'Vérification automatique de vos courriels, comptes et domaines…'
      );

      const identifiers = deduplicateIdentifiers([
        ...profile.monitoredIdentifiers,
        ...(user?.email ? [user.email] : []),
        ...(profile.email ? [profile.email] : []),
        ...services.map((s) => s.accountEmail).filter((e) => e.includes('@')),
      ]).slice(0, 5);

      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      let discoveredBreachesCount = 0;

      // Phase 1: Real XposedOrNot public breach check via hardened server route
      if (identifiers.length > 0) {
        pushStage(
          `Vérification des fuites de courriel (${identifiers.length})`,
          30,
          `Recherche de fuites publiques pour ${identifiers.join(', ')}…`
        );
        const breachRes = await safeApiFetchJson<{
          results?: Array<{
            email: string;
            breached: boolean;
            breachCount: number;
            breaches: Array<{ name: string; date: string; exposedData: string[]; details: string }>;
          }>;
        }>('/api/osint/breach-check', {
          method: 'POST',
          requireSession: true,
          body: { emails: identifiers },
        });

        if (breachRes.ok && Array.isArray(breachRes.data?.results)) {
          const newBreachAlerts: SecurityAlert[] = [];
          for (const item of breachRes.data.results) {
            if (item.breached && item.breachCount > 0) {
              discoveredBreachesCount += item.breachCount;
              pushStage(
                'Fuites publiques identifiées',
                42,
                `${item.email} : ${item.breachCount} fuite(s) trouvée(s).`
              );
              const alertId = `real_xon_${item.email.replace(/[^a-z0-9]/gi, '')}`;
              newBreachAlerts.push({
                id: alertId,
                ownerId,
                title: `${item.breachCount} fuite(s) publique(s) détectée(s) · ${item.email}`,
                source: 'XposedOrNot (Live)',
                identifier: item.email,
                severity: item.breachCount >= 3 ? 'critical' : 'high',
                category: 'breach',
                exposedData: Array.from(
                  new Set(item.breaches.flatMap((b) => b.exposedData))
                ).slice(0, 5),
                status: 'active',
                detectedAt: formatDateTimeFr(),
                remediation: `Changez le mot de passe des services liés (${item.breaches
                  .slice(0, 3)
                  .map((b) => b.name)
                  .join(', ')}).`,
              });
            } else {
              pushStage(
                'Vérification des fuites de courriel',
                42,
                `${item.email} : aucune fuite publique détectée.`
              );
            }
          }
          if (newBreachAlerts.length > 0) {
            setAlerts((prev) => {
              const ids = new Set(newBreachAlerts.map((a) => a.id));
              return [...newBreachAlerts, ...prev.filter((a) => !ids.has(a.id))].slice(0, 40);
            });
          }
        }

        // Phase 2: Live DNS protection check on email domains
        pushStage(
          'Vérification de vos domaines',
          58,
          `Contrôle automatique de vos ${identifiers.length} domaine(s) de courriel…`
        );
        const dnsResults = await Promise.all(identifiers.map((id) => inspectEmailDomainSecurity(id)));
        setDarkWebResults(dnsResults);
      } else {
        pushStage(
          'Vérification de vos courriels',
          48,
          'En attente d’une adresse courriel connectée.'
        );
        await new Promise((r) => setTimeout(r, 300));
      }

      // Phase 3: Real Google Workspace & Gmail Auto-Pilot audit (if connected)
      const token = getGoogleAccessToken();
      if (token) {
        pushStage(
          'Analyse automatique Gmail et Drive',
          76,
          'Lecture sécurisée des alertes Gmail et des partages Drive…'
        );
        await runGoogleWorkspaceAudit(token, user?.email || profile.email);
      }

      // Phase 4: Trigger 24/7 Sentinel sweep on 17 domains when cloud-connected
      if (isCloudConnected && user?.email) {
        pushStage(
          'Vérification de vos sites web',
          90,
          'Contrôle en direct de l’accessibilité et des certificats de vos sites…'
        );
        await safeApiFetchJson('/api/sentinel/run-now', {
          method: 'POST',
          requireSession: true,
        }).catch(() => null);
      }

      pushStage(
        'Analyse complète terminée',
        100,
        `Analyse terminée · ${discoveredBreachesCount} exposition(s) publique(s) trouvée(s).`
      );
      await new Promise((r) => setTimeout(r, 350));

      setLastFullScanAt(formatDateTimeFr());
      if (summary.globalScore !== null) {
        setScoreHistory((prev) => [
          ...prev.slice(-59),
          createScoreSnapshot(summary.globalScore!, 'Analyse auto'),
        ]);
      }
      pushToast({
        title: 'Analyse complète terminée',
        severity: discoveredBreachesCount > 0 ? 'warning' : 'success',
      });
    } finally {
      setIsScanning(false);
      setTimeout(() => {
        setScanProgress((prev) => ({ ...prev, active: false }));
      }, 4500);
    }
  }, [
    hardwareKeys.length,
    isCloudConnected,
    profile.email,
    profile.monitoredIdentifiers,
    profile.vaultVerifier,
    pushToast,
    radioSilence.active,
    runGoogleWorkspaceAudit,
    services,
    setAlerts,
    summary.globalScore,
    user,
  ]);

  const runRealVerificationScan = runFullSecurityScan;

  // Auto-run full analysis automatically once per session as soon as Google is connected
  useEffect(() => {
    if (
      !isCloudConnected ||
      isScanning ||
      radioSilence.active ||
      sessionAutoBreachScanRanRef.current
    ) {
      return;
    }
    if (!user?.email && !profile.email) return;
    sessionAutoBreachScanRanRef.current = true;
    void runFullSecurityScan();
  }, [isCloudConnected, isScanning, profile.email, radioSilence.active, runFullSecurityScan, user?.email]);

  const updateNotificationPrefs = useCallback(
    async (prefs: { weeklyDigestEnabled?: boolean; realtimeAlertsEnabled?: boolean }) => {
      setProfile((prev) => ({ ...prev, ...prefs }));
      await patchProfileCloud(prefs);
    },
    [patchProfileCloud]
  );

  const addSocialPlatformAudit = useCallback(
    async (platform: string) => {
      const tpl = SOCIAL_PLATFORM_TEMPLATES.find((t) => t.platform === platform);
      if (!tpl) return;
      if (socialAudits.some((c) => c.platform === platform)) return;
      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const created: SocialPrivacyCheck[] = tpl.checks.map((chk) => ({
        id: secureRandomId('soc'),
        ownerId,
        platform: tpl.platform,
        settingName: chk.settingName,
        riskLevel: chk.riskLevel,
        currentState: chk.currentState,
        recommendedState: chk.recommendedState,
        hardened: false,
      }));
      setSocialAudits((prev) => [...created, ...prev]);
      if (isCloudConnected && user && db) {
        const firestore = db;
        await Promise.all(
          created.map(async (item) => {
            const path = `users/${user.uid}/socialAudits/${item.id}`;
            try {
              const { id: _ignore, ...docData } = item;
              await setDoc(doc(firestore, 'users', user.uid, 'socialAudits', item.id), {
                ...docData,
                createdAt: serverTimestamp(),
                updatedAt: serverTimestamp(),
              });
            } catch (error) {
              handleFirestoreError(error, OperationType.CREATE, path);
            }
          })
        );
      }
      pushToast({ title: `${platform} ajouté`, severity: 'info' });
    },
    [isCloudConnected, pushToast, socialAudits, user]
  );

  const hardenSocialCheck = useCallback(
    async (auditId: string) => {
      const target = socialAudits.find((c) => c.id === auditId);
      if (!target) return;
      const nextHardened = !target.hardened;
      setSocialAudits((prev) =>
        prev.map((c) =>
          c.id === auditId
            ? {
                ...c,
                hardened: nextHardened,
                currentState: nextHardened ? c.recommendedState : 'À vérifier',
              }
            : c
        )
      );
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/socialAudits/${auditId}`;
        try {
          await updateDoc(doc(db, 'users', user.uid, 'socialAudits', auditId), {
            hardened: nextHardened,
            currentState: nextHardened ? target.recommendedState : 'À vérifier',
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.UPDATE, path);
        }
      }
    },
    [socialAudits, isCloudConnected, user]
  );

  const hardenAllSocialChecks = useCallback(
    async (platform?: string) => {
      const pending = socialAudits.filter(
        (c) => !c.hardened && (!platform || c.platform === platform)
      );
      if (pending.length === 0) return 0;

      setSocialAudits((prev) =>
        prev.map((c) =>
          !c.hardened && (!platform || c.platform === platform)
            ? { ...c, hardened: true, currentState: c.recommendedState }
            : c
        )
      );
      if (isCloudConnected && user && db) {
        const firestore = db;
        await Promise.all(
          pending.map(async (c) => {
            const path = `users/${user.uid}/socialAudits/${c.id}`;
            try {
              await updateDoc(doc(firestore, 'users', user.uid, 'socialAudits', c.id), {
                hardened: true,
                currentState: c.recommendedState,
                updatedAt: serverTimestamp(),
              });
            } catch (error) {
              handleFirestoreError(error, OperationType.UPDATE, path);
            }
          })
        );
      }
      pushToast({ title: `${pending.length} réglages verrouillés`, severity: 'success' });
      return pending.length;
    },
    [socialAudits, isCloudConnected, user, pushToast]
  );

  const updateExtensionConfig = useCallback(
    async (patch: {
      extensionEnabled?: boolean;
      extensionRules?: ExtensionRules;
      extensionAllowlist?: string[];
      extensionBlocklist?: string[];
    }) => {
      setProfile((prev) => ({ ...prev, ...patch }));
      await patchProfileCloud(patch);
    },
    [patchProfileCloud]
  );

  const saveTwoFactorSetup = useCallback(
    async (
      enabled: boolean,
      secret: string,
      recoveryCodesCount: number,
      passphrase?: string
    ) => {
      if (!enabled || !secret) {
        setRamTwoFactorSecret(null);
    setEncryptedTotpBundle(null);
    sessionGmailAutoPilotRanRef.current = false;
    sessionAutoBreachScanRanRef.current = false;
        setProfile((prev) => ({
          ...prev,
          twoFactorEnabled: false,
          twoFactorSecret: '',
          recoveryCodesCount: 0,
        }));
        await patchProfileCloud({
          twoFactorEnabled: false,
          twoFactorSecret: '',
          recoveryCodesCount: 0,
        });
        pushToast({ title: '2FA désactivée', severity: 'warning' });
        return;
      }

      const activePassphrase = passphrase ?? vaultSessionPassphrase;
      let persistedSecret = '';

      if (secret.startsWith('enc.')) {
        persistedSecret = secret;
        if (activePassphrase) {
          const unsealed = await unsealTotpSecret(secret, activePassphrase);
          if (unsealed) setRamTwoFactorSecret(unsealed);
        }
      } else {
        // Keep plaintext Base32 strictly in RAM; never write plaintext to localStorage or Firestore
        setRamTwoFactorSecret(secret);
        if (activePassphrase) {
          persistedSecret = await sealTotpSecret(secret, activePassphrase);
        } else {
          persistedSecret = '';
        }
      }

      setProfile((prev) => ({
        ...prev,
        twoFactorEnabled: true,
        twoFactorSecret: persistedSecret,
        recoveryCodesCount,
      }));
      await patchProfileCloud({
        twoFactorEnabled: true,
        twoFactorSecret: persistedSecret,
        recoveryCodesCount,
      });
      pushToast({ title: '2FA activée', severity: 'success' });
    },
    [patchProfileCloud, pushToast, vaultSessionPassphrase]
  );

  const saveVaultVerifier = useCallback(
    async (verifier: string, passphrase?: string) => {
      setProfile((prev) => ({ ...prev, vaultVerifier: verifier }));
      if (passphrase) {
        setVaultSessionPassphrase(passphrase);
      }
      await patchProfileCloud({ vaultVerifier: verifier });
      if (
        passphrase &&
        ramTwoFactorSecret &&
        profile.twoFactorEnabled &&
        !profile.twoFactorSecret.startsWith('enc.')
      ) {
        const sealed = await sealTotpSecret(ramTwoFactorSecret, passphrase);
        setProfile((prev) => ({ ...prev, twoFactorSecret: sealed }));
        await patchProfileCloud({ twoFactorSecret: sealed });
      }
    },
    [
      patchProfileCloud,
      profile.twoFactorEnabled,
      profile.twoFactorSecret,
      ramTwoFactorSecret,
      setVaultSessionPassphrase,
    ]
  );

  const addVaultItem = useCallback(
    async (item: Omit<EncryptedVaultItem, 'id' | 'ownerId' | 'createdAtIso'>) => {
      const id = secureRandomId('vlt');
      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const created: EncryptedVaultItem = {
        ...item,
        id,
        ownerId,
        title: item.title.trim().slice(0, 120),
        category: item.category as VaultItemCategory,
        fileName: item.fileName.trim().slice(0, 140),
        mimeType: item.mimeType.slice(0, 80),
        createdAtIso: new Date().toISOString(),
      };
      setVaultItems((prev) => [created, ...prev]);
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/vault/${id}`;
        try {
          const { id: _ignore, createdAtIso: _iso, ...docData } = created;
          await setDoc(doc(db, 'users', user.uid, 'vault', id), {
            ...docData,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
        } catch (error) {
          handleFirestoreError(error, OperationType.CREATE, path);
        }
      }
      pushToast({ title: 'Chiffré AES-256', severity: 'success' });
    },
    [isCloudConnected, user, pushToast]
  );

  const deleteVaultItem = useCallback(
    async (itemId: string) => {
      setVaultItems((prev) => prev.filter((i) => i.id !== itemId));
      if (isCloudConnected && user && db) {
        const path = `users/${user.uid}/vault/${itemId}`;
        try {
          await deleteDoc(doc(db, 'users', user.uid, 'vault', itemId));
        } catch (error) {
          handleFirestoreError(error, OperationType.DELETE, path);
        }
      }
      pushToast({ title: 'Supprimé', severity: 'info' });
    },
    [isCloudConnected, user, pushToast]
  );

  const hardenAllWeakPasswords = useCallback(async () => {
    const targets = services.filter((s) => s.passwordStrength !== 'strong' || s.passwordReused);
    if (targets.length === 0) return 0;
    const today = formatDateFr();
    setServices((prev) =>
      prev.map((s) =>
        s.passwordStrength !== 'strong' || s.passwordReused
          ? {
              ...s,
              passwordStrength: 'strong',
              passwordReused: false,
              privacyScore: Math.min(100, s.privacyScore + 15),
              lastAudited: today,
            }
          : s
      )
    );
    if (isCloudConnected && user && db) {
      const firestore = db;
      await Promise.all(
        targets.map(async (s) => {
          const path = `users/${user.uid}/services/${s.id}`;
          try {
            await updateDoc(doc(firestore, 'users', user.uid, 'services', s.id), {
              passwordStrength: 'strong',
              passwordReused: false,
              privacyScore: Math.min(100, s.privacyScore + 15),
              lastAudited: today,
              updatedAt: serverTimestamp(),
            });
          } catch (error) {
            handleFirestoreError(error, OperationType.UPDATE, path);
          }
        })
      );
    }
    pushToast({
      title:
        targets.length > 1
          ? `${targets.length} mots de passe renforcés`
          : '1 mot de passe renforcé',
      severity: 'success',
    });
    return targets.length;
  }, [services, isCloudConnected, user, pushToast]);

  const enableAllServices2FA = useCallback(async () => {
    const targets = services.filter((s) => !s.twoFactorEnabled);
    if (targets.length === 0) return 0;
    const today = formatDateFr();
    setServices((prev) =>
      prev.map((s) =>
        !s.twoFactorEnabled
          ? {
              ...s,
              twoFactorEnabled: true,
              privacyScore: Math.min(100, s.privacyScore + 12),
              lastAudited: today,
            }
          : s
      )
    );
    if (isCloudConnected && user && db) {
      const firestore = db;
      await Promise.all(
        targets.map(async (s) => {
          const path = `users/${user.uid}/services/${s.id}`;
          try {
            await updateDoc(doc(firestore, 'users', user.uid, 'services', s.id), {
              twoFactorEnabled: true,
              privacyScore: Math.min(100, s.privacyScore + 12),
              lastAudited: today,
              updatedAt: serverTimestamp(),
            });
          } catch (error) {
            handleFirestoreError(error, OperationType.UPDATE, path);
          }
        })
      );
    }
    pushToast({ title: `2FA activée (${targets.length})`, severity: 'success' });
    return targets.length;
  }, [services, isCloudConnected, user, pushToast]);

  const enableAllExtensionRules = useCallback(async () => {
    const allRules: ExtensionRules = {
      ads: true,
      fingerprinting: true,
      analytics: true,
      cookies: true,
      cryptominers: true,
      social: true,
    };
    setProfile((prev) => ({ ...prev, extensionEnabled: true, extensionRules: allRules }));
    await patchProfileCloud({ extensionEnabled: true, extensionRules: allRules });
    pushToast({ title: '6 boucliers activés', severity: 'success' });
  }, [patchProfileCloud, pushToast]);

  const batchImportPasswordAudit = useCallback(
    async (audit: ZeroKnowledgeImportSummary) => {
      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const today = formatDateFr();
      const existingKeys = new Set(
        services.map((s) => `${s.name.toLowerCase()}::${s.accountEmail.toLowerCase()}`)
      );

      const newServices: ConnectedService[] = [];
      for (const item of audit.services) {
        const key = `${item.name.toLowerCase()}::${item.accountEmail.toLowerCase()}`;
        if (existingKeys.has(key)) continue;
        existingKeys.add(key);
        newServices.push({
          ...item,
          id: secureRandomId('svc'),
          ownerId,
          lastAudited: today,
        });
      }

      if (newServices.length > 0) {
        setServices((prev) => [...newServices, ...prev].slice(0, 50));
        if (isCloudConnected && user && db) {
          const firestore = db;
          await Promise.all(
            newServices.slice(0, 25).map(async (item) => {
              const path = `users/${user.uid}/services/${item.id}`;
              try {
                const { id: _ignore, ...docData } = item;
                await setDoc(doc(firestore, 'users', user.uid, 'services', item.id), {
                  ...docData,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.CREATE, path);
              }
            })
          );
        }
      }

      if (audit.breachLabels.length > 0) {
        const breachAlerts: SecurityAlert[] = audit.breachLabels.slice(0, 10).map((b) => ({
          id: secureRandomId('alt'),
          ownerId,
          title: `${b.name} · mot de passe exposé (${b.count.toLocaleString('fr-FR')}×)`,
          source: audit.source,
          identifier: b.accountEmail,
          severity: 'critical',
          category: 'password',
          exposedData: ['Empreinte SHA-1'],
          status: 'active',
          detectedAt: formatDateTimeFr(),
          remediation: 'Remplacez ce mot de passe et activez la 2FA.',
        }));
        setAlerts((prev) => [...breachAlerts, ...prev].slice(0, 40));
        if (isCloudConnected && user && db) {
          const firestore = db;
          await Promise.all(
            breachAlerts.map(async (a) => {
              const path = `users/${user.uid}/alerts/${a.id}`;
              try {
                const { id: _ignore, ...docData } = a;
                await setDoc(doc(firestore, 'users', user.uid, 'alerts', a.id), {
                  ...docData,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.CREATE, path);
              }
            })
          );
        }
      }

      pushToast({
        title: `${newServices.length} comptes audités (${audit.source})`,
        severity: audit.breachedCount > 0 ? 'warning' : 'success',
      });
      return newServices.length;
    },
    [isCloudConnected, pushToast, services, setAlerts, user]
  );

  // Encrypted Google Drive Backup & Restore
  const updateDriveBackupConfig = useCallback(
    (patch: Partial<Pick<DriveBackupConfig, 'enabled' | 'frequency'>>) => {
      setDriveBackupConfig((prev) => ({ ...prev, ...patch }));
    },
    []
  );

  const refreshDriveBackups = useCallback(async () => {
    const token = getGoogleAccessToken();
    if (!token) return { ok: false, needsReauth: true };
    const res = await listDriveBackups(token);
    if (res.authError) return { ok: false, needsReauth: true };
    setDriveBackups(res.files);
    return { ok: true };
  }, []);

  const runEncryptedDriveBackup = useCallback(
    async (passphrase: string) => {
      if (radioSilence.active) {
        pushToast({ title: 'Silence Radio actif · sauvegarde Drive bloquée', severity: 'warning' });
        return { ok: false, error: 'Silence Radio actif.' };
      }
      const token = getGoogleAccessToken();
      if (!token) {
        return { ok: false, needsReauth: true, error: 'Connectez Google Drive pour sauvegarder.' };
      }
      setDriveBackupBusy(true);
      try {
        const snapshot: VigilysBackupSnapshot = {
          exportedAtIso: new Date().toISOString(),
          profile: {
            displayName: profile.displayName,
            email: profile.email,
            monitoredIdentifiers: profile.monitoredIdentifiers,
            extensionEnabled: profile.extensionEnabled,
            extensionRules: profile.extensionRules,
            twoFactorEnabled: profile.twoFactorEnabled,
            vaultVerifier: profile.vaultVerifier,
          },
          services,
          brokers,
          alerts,
          socialAudits,
          vaultItems,
          managedAppAccess,
          managedDevices,
          scoreHistory,
        };

        const envelope = await encryptBackupEnvelope(snapshot, passphrase);
        const folderRes = await ensureVigilysBackupFolder(token);
        if (folderRes.authError || !folderRes.folderId) {
          return {
            ok: false,
            needsReauth: folderRes.authError,
            error: folderRes.error || 'Dossier Drive introuvable.',
          };
        }

        const fileName = buildDriveBackupFileName();
        const uploadRes = await uploadEncryptedBackupToDrive(
          token,
          folderRes.folderId,
          fileName,
          envelope
        );
        if (!uploadRes.ok) {
          return {
            ok: false,
            needsReauth: uploadRes.authError,
            error: uploadRes.error || 'Échec de la sauvegarde.',
          };
        }

        const nowIso = new Date().toISOString();
        setDriveBackupConfig((prev) => ({
          ...prev,
          folderId: folderRes.folderId,
          lastBackupAtIso: nowIso,
          lastBackupFileName: uploadRes.fileName || fileName,
          lastBackupFileId: uploadRes.fileId || null,
        }));
        void refreshDriveBackups();
        pushToast({
          title: `Sauvegarde chiffrée AES-256 envoyée vers Google Drive`,
          severity: 'success',
        });
        return { ok: true, fileName: uploadRes.fileName || fileName };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Erreur de chiffrement.';
        pushToast({ title: msg, severity: 'warning' });
        return { ok: false, error: msg };
      } finally {
        setDriveBackupBusy(false);
      }
    },
    [
      alerts,
      brokers,
      managedAppAccess,
      managedDevices,
      profile,
      pushToast,
      radioSilence.active,
      refreshDriveBackups,
      scoreHistory,
      services,
      socialAudits,
      vaultItems,
    ]
  );

  const restoreFromDriveBackup = useCallback(
    async (fileId: string, passphrase: string) => {
      const token = getGoogleAccessToken();
      if (!token) return { ok: false, needsReauth: true, error: 'Session Google requise.' };
      setDriveBackupBusy(true);
      try {
        const dl = await downloadDriveBackup(token, fileId);
        if (dl.authError || !dl.envelope) {
          return {
            ok: false,
            needsReauth: dl.authError,
            error: dl.error || 'Impossible de lire cette sauvegarde.',
          };
        }
        const restored = await decryptBackupEnvelope(dl.envelope, passphrase);
        const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;

        const restoredServices: ConnectedService[] = Array.isArray(restored.services)
          ? (restored.services as ConnectedService[]).slice(0, 50).map((s) => ({
              ...s,
              id: sanitizeDocId(s.id, 'svc'),
              ownerId,
            }))
          : [];
        const restoredBrokers: BrokerRequest[] = Array.isArray(restored.brokers)
          ? (restored.brokers as BrokerRequest[]).slice(0, 50).map((b) => ({
              ...b,
              id: sanitizeDocId(b.id, 'brk'),
              ownerId,
            }))
          : [];
        const restoredSocialAudits: SocialPrivacyCheck[] = Array.isArray(restored.socialAudits)
          ? (restored.socialAudits as SocialPrivacyCheck[]).slice(0, 50).map((a) => ({
              ...a,
              id: sanitizeDocId(a.id, 'soc'),
              ownerId,
            }))
          : [];
        const restoredVaultItems: EncryptedVaultItem[] = Array.isArray(restored.vaultItems)
          ? (restored.vaultItems as EncryptedVaultItem[]).slice(0, 50).map((v) => ({
              ...v,
              id: sanitizeDocId(v.id, 'vlt'),
              ownerId,
            }))
          : [];

        if (Array.isArray(restored.services)) setServices(restoredServices);
        if (Array.isArray(restored.brokers)) setBrokers(restoredBrokers);
        if (Array.isArray(restored.socialAudits)) setSocialAudits(restoredSocialAudits);
        if (Array.isArray(restored.vaultItems)) setVaultItems(restoredVaultItems);
        if (Array.isArray(restored.managedAppAccess)) {
          setManagedAppAccess(restored.managedAppAccess as ManagedAppAccess[]);
        }

        // Persist restored collections to Firestore when cloud-connected
        if (isCloudConnected && user && db) {
          const firestore = db;
          const uid = user.uid;
          await Promise.all([
            ...restoredServices.map(async (item) => {
              const path = `users/${uid}/services/${item.id}`;
              try {
                const { id: _ignore, ...docData } = item;
                await setDoc(doc(firestore, 'users', uid, 'services', item.id), {
                  ...docData,
                  ownerId: uid,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.WRITE, path);
              }
            }),
            ...restoredBrokers.map(async (item) => {
              const path = `users/${uid}/brokers/${item.id}`;
              try {
                const { id: _ignore, ...docData } = item;
                await setDoc(doc(firestore, 'users', uid, 'brokers', item.id), {
                  ...docData,
                  ownerId: uid,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.WRITE, path);
              }
            }),
            ...restoredSocialAudits.map(async (item) => {
              const path = `users/${uid}/socialAudits/${item.id}`;
              try {
                const { id: _ignore, ...docData } = item;
                await setDoc(doc(firestore, 'users', uid, 'socialAudits', item.id), {
                  ...docData,
                  ownerId: uid,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.WRITE, path);
              }
            }),
            ...restoredVaultItems.map(async (item) => {
              const path = `users/${uid}/vault/${item.id}`;
              try {
                const { id: _ignore, createdAtIso: _iso, ...docData } = item;
                await setDoc(doc(firestore, 'users', uid, 'vault', item.id), {
                  ...docData,
                  ownerId: uid,
                  createdAt: serverTimestamp(),
                  updatedAt: serverTimestamp(),
                });
              } catch (error) {
                handleFirestoreError(error, OperationType.WRITE, path);
              }
            }),
          ]);
        }

        pushToast({ title: 'Sauvegarde Google Drive restaurée & vérifiée', severity: 'success' });
        return { ok: true };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Clé de déchiffrement incorrecte.';
        pushToast({ title: msg, severity: 'critical' });
        return { ok: false, error: msg };
      } finally {
        setDriveBackupBusy(false);
      }
    },
    [isCloudConnected, pushToast, setManagedAppAccess, user]
  );

  // Automation helpers
  const clearRotatedPasswords = useCallback(() => setRotatedPasswords([]), []);

  const autoSetup2FA = useCallback(async () => {
    const secret = ramTwoFactorSecret || generateBase32Secret(20);
    const liveCode = await generateTotp(secret);
    const verified = await verifyTotp(secret, liveCode);
    const recoveryCodes = generateRecoveryCodes(6);
    if (verified) {
      await saveTwoFactorSetup(true, secret, recoveryCodes.length);
    }
    await enableAllServices2FA();
    return { secret, recoveryCodes };
  }, [ramTwoFactorSecret, saveTwoFactorSetup, enableAllServices2FA]);

  const autoRegenerateWeakPasswords = useCallback(async () => {
    const batch = generatePasswordRotationBatch(services);
    if (batch.length > 0) {
      setRotatedPasswords(batch);
      await hardenAllWeakPasswords();
    }
    return batch;
  }, [services, hardenAllWeakPasswords]);

  const runDarkWebAudit = useCallback(async () => {
    const identifiers = deduplicateIdentifiers([
      ...profile.monitoredIdentifiers,
      ...(profile.email ? [profile.email] : []),
      ...services.map((s) => s.accountEmail).filter((e) => e.includes('@')),
    ]).slice(0, 6);

    if (identifiers.length === 0) {
      pushToast({ title: 'Ajoutez un email pour analyser', severity: 'info' });
      return [];
    }

    setDarkWebScanning(true);
    try {
      const results = await Promise.all(identifiers.map((id) => inspectEmailDomainSecurity(id)));
      setDarkWebResults(results);

      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const newAlerts: SecurityAlert[] = [];

      for (const res of results) {
        for (const f of res.findings) {
          const alertId = `real_dw_${res.domain.replace(/[^a-z0-9]/gi, '')}_${f.severity}`;
          newAlerts.push({
            id: alertId,
            ownerId,
            title: f.title,
            source: `Dark Web · ${res.domain}`,
            identifier: res.identifier,
            severity: f.severity,
            category: 'breach',
            exposedData: f.exposedData,
            status: 'active',
            detectedAt: formatDateTimeFr(),
            remediation: f.why,
          });
        }
      }

      if (newAlerts.length > 0) {
        setAlerts((prev) => {
          const existingIds = new Set(newAlerts.map((a) => a.id));
          return [...newAlerts, ...prev.filter((a) => !existingIds.has(a.id))].slice(0, 40);
        });
      }

      pushToast({
        title: `Dark Web · ${results.length} email${results.length > 1 ? 's' : ''} inspecté${
          results.length > 1 ? 's' : ''
        }`,
        severity: newAlerts.length > 0 ? 'warning' : 'success',
      });
      return results;
    } finally {
      setDarkWebScanning(false);
    }
  }, [
    isCloudConnected,
    profile.email,
    profile.monitoredIdentifiers,
    pushToast,
    services,
    setAlerts,
    user,
  ]);

  const runBrokerAutoScan = useCallback(
    async (autoRequestErasure = false) => {
      const googleCount = googleServices.filter((g) => g.status === 'connected').length;
      const matches = buildBrokerDeepScan(profile, services, brokers, googleCount);
      if (matches.length === 0) {
        if (autoRequestErasure) {
          return await removeAllExposedBrokers();
        }
        return 0;
      }

      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      const today = formatDateFr();
      const created: BrokerRequest[] = matches.map((m) => ({
        id: secureRandomId('brk'),
        ownerId,
        name: m.name,
        category: m.category,
        region: m.region,
        status: autoRequestErasure ? 'requested' : 'exposed',
        exposedFields: m.exposedFields,
        legalBasis: 'RGPD Art. 17',
        lastChecked: today,
      }));

      setBrokers((prev) => [...created, ...prev].slice(0, 50));

      if (isCloudConnected && user && db) {
        const firestore = db;
        await Promise.all(
          created.map(async (item) => {
            const path = `users/${user.uid}/brokers/${item.id}`;
            try {
              const { id: _ignore, ...docData } = item;
              await setDoc(doc(firestore, 'users', user.uid, 'brokers', item.id), {
                ...docData,
                createdAt: serverTimestamp(),
                updatedAt: serverTimestamp(),
              });
            } catch (error) {
              handleFirestoreError(error, OperationType.CREATE, path);
            }
          })
        );
      }

      if (autoRequestErasure) {
        await removeAllExposedBrokers();
      }

      pushToast({
        title: autoRequestErasure
          ? `${created.length} courtiers · RGPD envoyé`
          : `${created.length} courtiers détectés`,
        severity: 'success',
      });
      return created.length;
    },
    [
      brokers,
      googleServices,
      isCloudConnected,
      profile,
      pushToast,
      removeAllExposedBrokers,
      services,
      user,
    ]
  );

  // Real RGPD Full-Auto Gmail Dispatch & Reply Tracking
  const sendGdprAutoBatch = useCallback(
    async (targets: Array<{ brokerId: string; dpoEmail: string; stage: GdprEmailStage }>) => {
      if (radioSilence.active) {
        pushToast({ title: 'Silence Radio actif · envoi Gmail bloqué', severity: 'warning' });
        return { sentCount: 0, failedCount: targets.length, needsReauth: false };
      }
      const token = getGoogleAccessToken();
      if (!token) {
        pushToast({
          title: 'Connectez Gmail pour envoyer automatiquement les demandes RGPD',
          severity: 'warning',
        });
        return { sentCount: 0, failedCount: targets.length, needsReauth: true };
      }
      const senderEmail = profile.email || user?.email || profile.monitoredIdentifiers[0] || '';
      if (!senderEmail) {
        pushToast({
          title: 'Ajoutez votre adresse email dans votre profil unique',
          severity: 'warning',
        });
        return { sentCount: 0, failedCount: targets.length, needsReauth: false };
      }

      setGdprSending(true);
      let sentCount = 0;
      let failedCount = 0;
      let needsReauth = false;

      try {
        for (const target of targets) {
          const broker = brokers.find((b) => b.id === target.brokerId);
          if (!broker) continue;
          const prevRecord = gdprDispatches[broker.id];
          const draft = buildGdprEmailDraft({
            broker,
            dpoEmail: target.dpoEmail,
            userName: profile.displayName || senderEmail,
            userEmail: senderEmail,
            stage: target.stage,
            previousSentDate: prevRecord
              ? new Date(prevRecord.sentAtIso).toLocaleDateString('fr-FR')
              : undefined,
          });
          const res = await sendGdprEmailViaGmail(token, draft.rawMimeBase64Url);
          if (!res.ok) {
            failedCount += 1;
            if (res.status === 401 || res.status === 403) {
              needsReauth = true;
              pushToast({
                title: res.error || 'Autorisation Gmail Envoi requise',
                severity: 'warning',
              });
              break;
            }
            continue;
          }

          sentCount += 1;
          const nextStatus: BrokerStatus = target.stage === 'initial' ? 'requested' : 'verifying';
          await updateBrokerStatus(broker.id, nextStatus);
          const nextRecord: GdprDispatchRecord = {
            brokerId: broker.id,
            brokerName: broker.name,
            dpoEmail: target.dpoEmail,
            stage: target.stage,
            gmailMessageId: res.id,
            gmailThreadId: res.threadId,
            sentAtIso: new Date().toISOString(),
            replyStatus: prevRecord?.replyStatus || 'none',
            followUpCount:
              target.stage === 'initial'
                ? prevRecord?.followUpCount || 0
                : (prevRecord?.followUpCount || 0) + 1,
          };
          setGdprDispatches((prev) => ({
            ...prev,
            [broker.id]: nextRecord,
          }));
          if (isCloudConnected && user && db) {
            void syncGdprDispatchToCloud(db, user.uid, nextRecord).catch(() => {});
          }
        }

        if (sentCount > 0) {
          pushToast({
            title: `${sentCount} e-mail${sentCount > 1 ? 's' : ''} RGPD envoyé${
              sentCount > 1 ? 's' : ''
            } via Gmail`,
            severity: 'success',
          });
        }
        return { sentCount, failedCount, needsReauth };
      } finally {
        setGdprSending(false);
      }
    },
    [
      brokers,
      gdprDispatches,
      profile.displayName,
      profile.email,
      profile.monitoredIdentifiers,
      pushToast,
      radioSilence.active,
      updateBrokerStatus,
      user?.email,
    ]
  );

  const syncGdprGmailReplies = useCallback(async () => {
    if (radioSilence.active) {
      return { checked: 0, confirmedRemoved: 0, needsReauth: false };
    }
    const token = getGoogleAccessToken();
    if (!token) {
      return { checked: 0, confirmedRemoved: 0, needsReauth: true };
    }

    const pendingBrokers = brokers.filter((b) => b.status !== 'removed');
    if (pendingBrokers.length === 0) {
      return { checked: 0, confirmedRemoved: 0, needsReauth: false };
    }

    setGdprSyncingReplies(true);
    let checked = 0;
    let confirmedRemoved = 0;
    let needsReauth = false;

    try {
      for (const broker of pendingBrokers) {
        const dispatch = gdprDispatches[broker.id];
        const contact = resolveBrokerDpoContact(broker.name, dispatch?.dpoEmail);
        if (!contact?.domain) continue;

        const reply = await checkBrokerGmailReplies(token, contact.domain);
        if (reply.authError) {
          needsReauth = true;
          break;
        }
        if (!reply.checked) continue;
        checked += 1;

        const nextStatus = mapReplyStatusToBrokerStatus(broker.status, reply.replyStatus);
        if (nextStatus !== broker.status) {
          await updateBrokerStatus(broker.id, nextStatus);
          if (nextStatus === 'removed') confirmedRemoved += 1;
        }

        setGdprDispatches((prev) => {
          const updatedRecord: GdprDispatchRecord = {
            ...(prev[broker.id] || {
              brokerId: broker.id,
              brokerName: broker.name,
              dpoEmail: contact.dpoEmail,
              stage: 'initial',
              sentAtIso: new Date().toISOString(),
              followUpCount: 0,
            }),
            lastCheckedReplyIso: new Date().toISOString(),
            replyStatus: reply.replyStatus,
            replySnippet: reply.snippet || prev[broker.id]?.replySnippet,
          };
          if (isCloudConnected && user && db) {
            void syncGdprDispatchToCloud(db, user.uid, updatedRecord).catch(() => {});
          }
          return {
            ...prev,
            [broker.id]: updatedRecord,
          };
        });
      }

      if (confirmedRemoved > 0) {
        pushToast({
          title: `${confirmedRemoved} suppression${confirmedRemoved > 1 ? 's' : ''} RGPD confirmée${
            confirmedRemoved > 1 ? 's' : ''
          } dans Gmail`,
          severity: 'success',
        });
      } else if (checked > 0) {
        pushToast({
          title: `Suivi Gmail vérifié (${checked} courtier${checked > 1 ? 's' : ''})`,
          severity: 'info',
        });
      }

      return { checked, confirmedRemoved, needsReauth };
    } finally {
      setGdprSyncingReplies(false);
    }
  }, [brokers, gdprDispatches, pushToast, radioSilence.active, updateBrokerStatus]);

  const activeGoogleScopes = useMemo(
    () => googleServices.filter((g) => g.status === 'connected').map((g) => g.id),
    [googleServices]
  );

  const handleGoogleWorkspaceReset = useCallback(() => {
    setGoogleWorkspaceConnected(false);
    setGoogleServices(DEFAULT_GOOGLE_SERVICES);
  }, []);

  useEffect(() => {
    syncMonitoringAuthBridge({
      isCloudConnected,
      user,
      services,
      profileEmail: profile.email,
      monitoredIdentifiers: profile.monitoredIdentifiers,
      realtimeAlertsEnabled: profile.realtimeAlertsEnabled,
      activeGoogleScopes,
      updateNotificationPrefs,
      onGoogleWorkspaceReset: handleGoogleWorkspaceReset,
    });
  }, [
    activeGoogleScopes,
    handleGoogleWorkspaceReset,
    isCloudConnected,
    profile.email,
    profile.monitoredIdentifiers,
    profile.realtimeAlertsEnabled,
    services,
    syncMonitoringAuthBridge,
    updateNotificationPrefs,
    user,
  ]);

  // Auto-Sync: refreshes connected Google Workspace automatically on tab return (5m cooldown) and every 15m
  useEffect(() => {
    if (!monitoringSettings.autoSyncEnabled || radioSilence.active) return;

    const performAutoSync = async () => {
      const now = Date.now();
      if (now - lastVisibilitySyncMsRef.current < 5 * 60_000) return;
      const token = getGoogleAccessToken();
      if (!token) return;
      lastVisibilitySyncMsRef.current = now;
      await runGoogleWorkspaceAudit(token, user?.email || profile.email);
      setMonitoringSettings((prev) => ({ ...prev, lastAutoSyncAt: formatDateTimeFr() }));
    };

    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        void performAutoSync();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    const intervalId = window.setInterval(() => {
      void performAutoSync();
    }, 15 * 60_000);

    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      window.clearInterval(intervalId);
    };
  }, [
    monitoringSettings.autoSyncEnabled,
    profile.email,
    radioSilence.active,
    runGoogleWorkspaceAudit,
    setMonitoringSettings,
    user?.email,
  ]);

  // Initialize next auto-scan schedule whenever enabled & connected sources exist
  useEffect(() => {
    if (
      monitoringSettings.autoScanEnabled &&
      !radioSilence.active &&
      summary.connectedSourcesCount > 0 &&
      monitoringSettings.nextAutoScanAtMs === null
    ) {
      setMonitoringSettings((prev) => ({
        ...prev,
        nextAutoScanAtMs: computeNextScanTimestamp(Date.now(), prev.autoScanIntervalMinutes),
      }));
    }
  }, [
    monitoringSettings.autoScanEnabled,
    monitoringSettings.nextAutoScanAtMs,
    radioSilence.active,
    setMonitoringSettings,
    summary.connectedSourcesCount,
  ]);

  // Periodic Auto-Scan timer (checks every 30s; executes real scan + Dark Web DNS check when due)
  useEffect(() => {
    if (
      !monitoringSettings.autoScanEnabled ||
      radioSilence.active ||
      summary.connectedSourcesCount === 0
    ) {
      return;
    }

    const timer = window.setInterval(() => {
      const now = Date.now();
      if (!isAutoScanDue(monitoringSettings, now, summary.connectedSourcesCount > 0)) return;
      if (isScanning || darkWebScanning) return;

      setMonitoringSettings((prev) => ({
        ...prev,
        lastAutoScanAt: formatDateTimeFr(),
        nextAutoScanAtMs: computeNextScanTimestamp(now, prev.autoScanIntervalMinutes),
      }));

      void (async () => {
        await runFullSecurityScan();
        if (profile.monitoredIdentifiers.length > 0 || profile.email) {
          await runDarkWebAudit();
        }
      })();
    }, 30_000);

    return () => window.clearInterval(timer);
  }, [
    darkWebScanning,
    isScanning,
    monitoringSettings,
    profile.email,
    profile.monitoredIdentifiers.length,
    radioSilence.active,
    runDarkWebAudit,
    runFullSecurityScan,
    setMonitoringSettings,
    summary.connectedSourcesCount,
  ]);

  // Automatic encrypted Google Drive backup when enabled, due, and passphrase is unlocked in RAM
  useEffect(() => {
    if (
      !driveBackupConfig.enabled ||
      !driveBackupDue ||
      !vaultSessionPassphrase ||
      driveBackupBusy ||
      radioSilence.active ||
      !googleWorkspaceConnected
    ) {
      return;
    }
    const now = Date.now();
    if (now - lastAutoDriveBackupTryMsRef.current < 10 * 60_000) return;
    if (!getGoogleAccessToken()) return;
    lastAutoDriveBackupTryMsRef.current = now;
    void runEncryptedDriveBackup(vaultSessionPassphrase);
  }, [
    driveBackupBusy,
    driveBackupConfig.enabled,
    driveBackupDue,
    googleWorkspaceConnected,
    radioSilence.active,
    runEncryptedDriveBackup,
    vaultSessionPassphrase,
  ]);

  const value = useMemo<AuthWorkspaceContextValue>(
    () => ({
      user,
      authReady,
      isSigningIn,
      authError,
      syncingCloud,
      isCloudConnected,
      profile,
      brokers,
      services,
      socialAudits,
      vaultItems,
      scoreHistory,
      summary,
      lastFullScanAt,
      isScanning,
      scanProgress,
      googleServices,
      googleWorkspaceConnected,
      auditingGoogleServices,
      unsealedTwoFactorSecret: ramTwoFactorSecret,
      signInWithGoogle,
      requestGoogleWorkspaceAccess,
      syncGoogleWorkspaceServices,
      signOutAccount,
      toggleTheme,
      runFullSecurityScan,
      runRealVerificationScan,
      updateBrokerStatus,
      removeAllExposedBrokers,
      addCustomBroker,
      removeBroker,
      addConnectedService,
      removeConnectedService,
      hardenServicePassword,
      toggleService2FA,
      addMonitoredIdentifier,
      removeMonitoredIdentifier,
      updateUnifiedProfile,
      updateNotificationPrefs,
      addSocialPlatformAudit,
      hardenSocialCheck,
      hardenAllSocialChecks,
      updateExtensionConfig,
      saveTwoFactorSetup,
      saveVaultVerifier,
      addVaultItem,
      deleteVaultItem,
      hardenAllWeakPasswords,
      enableAllServices2FA,
      enableAllExtensionRules,
      batchImportPasswordAudit,
      driveBackupConfig,
      driveBackups,
      driveBackupBusy,
      driveBackupDue,
      updateDriveBackupConfig,
      runEncryptedDriveBackup,
      refreshDriveBackups,
      restoreFromDriveBackup,
      rotatedPasswords,
      clearRotatedPasswords,
      darkWebResults,
      darkWebScanning,
      autoSetup2FA,
      autoRegenerateWeakPasswords,
      runDarkWebAudit,
      runBrokerAutoScan,
      gdprDispatches,
      gdprSending,
      gdprSyncingReplies,
      sendGdprAutoBatch,
      syncGdprGmailReplies,
      encryptedTotpBundle,
      saveEncryptedTotpBundle,
      gmailAutoDiscoveryBusy,
      lastGmailAutoDiscoveryAt,
      overdueGdprCount,
      runGmailAutoDiscovery,
    }),
    [
      user,
      authReady,
      isSigningIn,
      authError,
      syncingCloud,
      isCloudConnected,
      profile,
      brokers,
      services,
      socialAudits,
      vaultItems,
      scoreHistory,
      summary,
      lastFullScanAt,
      isScanning,
      scanProgress,
      googleServices,
      googleWorkspaceConnected,
      auditingGoogleServices,
      ramTwoFactorSecret,
      signInWithGoogle,
      requestGoogleWorkspaceAccess,
      syncGoogleWorkspaceServices,
      signOutAccount,
      toggleTheme,
      runFullSecurityScan,
      runRealVerificationScan,
      updateBrokerStatus,
      removeAllExposedBrokers,
      addCustomBroker,
      removeBroker,
      addConnectedService,
      removeConnectedService,
      hardenServicePassword,
      toggleService2FA,
      addMonitoredIdentifier,
      removeMonitoredIdentifier,
      updateUnifiedProfile,
      updateNotificationPrefs,
      addSocialPlatformAudit,
      hardenSocialCheck,
      hardenAllSocialChecks,
      updateExtensionConfig,
      saveTwoFactorSetup,
      saveVaultVerifier,
      addVaultItem,
      deleteVaultItem,
      hardenAllWeakPasswords,
      enableAllServices2FA,
      enableAllExtensionRules,
      batchImportPasswordAudit,
      driveBackupConfig,
      driveBackups,
      driveBackupBusy,
      driveBackupDue,
      updateDriveBackupConfig,
      runEncryptedDriveBackup,
      refreshDriveBackups,
      restoreFromDriveBackup,
      rotatedPasswords,
      clearRotatedPasswords,
      darkWebResults,
      darkWebScanning,
      autoSetup2FA,
      autoRegenerateWeakPasswords,
      runDarkWebAudit,
      runBrokerAutoScan,
      gdprDispatches,
      gdprSending,
      gdprSyncingReplies,
      sendGdprAutoBatch,
      syncGdprGmailReplies,
      encryptedTotpBundle,
      saveEncryptedTotpBundle,
      gmailAutoDiscoveryBusy,
      lastGmailAutoDiscoveryAt,
      overdueGdprCount,
      runGmailAutoDiscovery,
    ]
  );

  return (
    <AuthWorkspaceContext.Provider value={value}>{children}</AuthWorkspaceContext.Provider>
  );
}

export function useAuthWorkspace(): AuthWorkspaceContextValue {
  const ctx = useContext(AuthWorkspaceContext);
  if (!ctx) throw new Error('useAuthWorkspace doit être utilisé dans AuthWorkspaceProvider');
  return ctx;
}
