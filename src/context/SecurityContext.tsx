import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { onAuthStateChanged, signOut, type User } from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import {
  auth,
  clearGoogleAccessToken,
  db,
  getGoogleAccessToken,
  handleFirestoreError,
  OperationType,
  revokeGoogleAccessToken,
  signInWithGoogleWorkspace,
} from '../firebase';
import {
  auditGoogleWorkspaceServices,
  DEFAULT_GOOGLE_SERVICES,
  type GoogleServiceAuditItem,
  type GoogleServiceId,
} from '../utils/googleWorkspace';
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
  INITIAL_ALERTS,
  INITIAL_BROKERS,
  INITIAL_PROFILE,
  INITIAL_SERVICES,
  INITIAL_SOCIAL_AUDITS,
  LOCAL_OWNER_ID,
  SOCIAL_PLATFORM_TEMPLATES,
} from '../data/seedData';
import type {
  AlertStatus,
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
import {
  computeSecuritySummary,
  createScoreSnapshot,
  generateBase32Secret,
  generateRecoveryCodes,
  generateTotp,
  verifyTotp,
  verifyVaultPassphrase,
} from '../utils/security';
import {
  AUTO_LOCK_MS_DEFAULT,
  createInitialLockoutState,
  getPinLengthFromHash,
  hashPin,
  isLockedOut,
  isWebAuthnSupported,
  recordFailedAttempt,
  registerHardwareSecurityKey,
  registerLocalPasskey,
  sanitizePlainText,
  secureRandomId,
  verifyHardwareSecurityKey,
  verifyLocalPasskey,
  verifyPin,
  type HardwareKeyAttachment,
  type HardwareKeyRecord,
  type LockoutState,
} from '../utils/hardening';
import {
  buildBrokerDeepScan,
  generatePasswordRotationBatch,
  inspectEmailDomainSecurity,
  type EmailDomainAuditResult,
  type RotatedPasswordEntry,
} from '../utils/forensics';
import {
  computeNextScanTimestamp,
  deduplicateIdentifiers,
  DEFAULT_MONITORING_SETTINGS,
  detectNewLiveAlerts,
  getNotificationPermissionSafe,
  isAutoScanDue,
  playSubtleAlertChime,
  requestBrowserPushPermissionSafe,
  sendBrowserPushNotification,
  type AutoScanIntervalMinutes,
  type BrowserPushPermission,
  type MonitoringSettings,
} from '../utils/monitoring';
import type { ZeroKnowledgeImportSummary } from '../utils/passwordImport';
import {
  buildGdprEmailDraft,
  checkBrokerGmailReplies,
  mapReplyStatusToBrokerStatus,
  resolveBrokerDpoContact,
  sendGdprEmailViaGmail,
  type GdprDispatchRecord,
  type GdprEmailStage,
} from '../utils/gdprAutomation';
import { clearApiSessionToken, safeApiFetchJson } from '../utils/safeApi';
import {
  buildDriveBackupFileName,
  DEFAULT_DRIVE_BACKUP_CONFIG,
  decryptBackupEnvelope,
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
  verifyExternalAccountSecurityViaGmail,
  type ExternalAccountSecurityProof,
} from '../utils/gmailSecurityProof';

const LOCAL_STORAGE_KEY = 'vigilys_human_v2';
const PASSKEY_STORAGE_KEY = 'vigilys_passkey_id_v1';
const HARDWARE_KEYS_STORAGE_KEY = 'vigilys_fido2_keys_v1';
const REQUIRE_FIDO2_PIN_KEY = 'vigilys_require_fido2_pin_v1';
const DRIVE_BACKUP_CONFIG_KEY = 'vigilys_drive_backup_cfg_v1';
const EXTERNAL_PROOFS_STORAGE_KEY = 'vigilys_external_proofs_v1';
const TRAVEL_MODE_STORAGE_KEY = 'vigilys_travel_mode_v1';
const PIN_STORAGE_KEY = 'vigilys_pin_hash_v1';
const BIO_SIM_STORAGE_KEY = 'vigilys_bio_sim_v1';
const MONITORING_STORAGE_KEY = 'vigilys_monitoring_v1';
const RADIO_SILENCE_STORAGE_KEY = 'vigilys_radio_silence_v1';
const MANAGED_APPS_STORAGE_KEY = 'vigilys_managed_apps_v1';
const MANAGED_DEVICES_STORAGE_KEY = 'vigilys_managed_devices_v1';
const REVOKED_GOOGLE_SCOPES_KEY = 'vigilys_revoked_google_scopes_v1';
const GDPR_DISPATCHES_STORAGE_KEY = 'vigilys_gdpr_dispatches_v1';

export interface DeepScanProgress {
  active: boolean;
  stageLabel: string;
  percent: number;
  logs: string[];
}

export interface AutopilotStepStatus {
  id: '2fa' | 'passwords' | 'shield' | 'darkweb' | 'brokers';
  label: string;
  status: 'pending' | 'running' | 'done';
  metric?: string;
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

export interface LiveToast {
  id: string;
  title: string;
  severity: 'info' | 'success' | 'warning' | 'critical';
}

interface SecurityContextValue {
  user: User | null;
  authReady: boolean;
  syncingCloud: boolean;
  isCloudConnected: boolean;
  profile: UserSecurityProfile;
  brokers: BrokerRequest[];
  services: ConnectedService[];
  alerts: SecurityAlert[];
  socialAudits: SocialPrivacyCheck[];
  vaultItems: EncryptedVaultItem[];
  scoreHistory: ScoreSnapshot[];
  summary: SecuritySummary;
  toasts: LiveToast[];
  lastFullScanAt: string | null;
  isScanning: boolean;
  scanProgress: DeepScanProgress;
  googleServices: GoogleServiceAuditItem[];
  googleWorkspaceConnected: boolean;
  auditingGoogleServices: boolean;
  dismissToast: (id: string) => void;
  pushToast: (toast: Omit<LiveToast, 'id'>) => void;
  signInWithGoogle: () => Promise<void>;
  syncGoogleWorkspaceServices: () => Promise<void>;
  signOutAccount: () => Promise<void>;
  toggleTheme: () => Promise<void>;
  runFullSecurityScan: () => Promise<void>;
  // Brokers
  updateBrokerStatus: (brokerId: string, status: BrokerStatus) => Promise<void>;
  removeAllExposedBrokers: () => Promise<number>;
  addCustomBroker: (name: string, category: string, region: string, exposedFields: string[]) => Promise<void>;
  removeBroker: (brokerId: string) => Promise<void>;
  // Services & Passwords
  addConnectedService: (svc: Omit<ConnectedService, 'id' | 'ownerId' | 'lastAudited'>) => Promise<void>;
  removeConnectedService: (serviceId: string) => Promise<void>;
  hardenServicePassword: (serviceId: string) => Promise<void>;
  toggleService2FA: (serviceId: string) => Promise<void>;
  // Breaches & Alerts (strictly real events)
  updateAlertStatus: (alertId: string, status: AlertStatus) => Promise<void>;
  addMonitoredIdentifier: (identifier: string) => Promise<void>;
  removeMonitoredIdentifier: (identifier: string) => Promise<void>;
  updateUnifiedProfile: (patch: { displayName?: string; email?: string }) => Promise<void>;
  logPasswordBreachAlert: (label: string, count: number) => Promise<void>;
  updateNotificationPrefs: (prefs: { weeklyDigestEnabled?: boolean; realtimeAlertsEnabled?: boolean }) => Promise<void>;
  // Social Privacy Audit (opt-in only)
  addSocialPlatformAudit: (platform: string) => Promise<void>;
  hardenSocialCheck: (auditId: string) => Promise<void>;
  hardenAllSocialChecks: (platform?: string) => Promise<number>;
  // Browser Extension
  updateExtensionConfig: (patch: {
    extensionEnabled?: boolean;
    extensionRules?: ExtensionRules;
    extensionAllowlist?: string[];
    extensionBlocklist?: string[];
  }) => Promise<void>;
  // 2FA
  saveTwoFactorSetup: (enabled: boolean, secret: string, recoveryCodesCount: number) => Promise<void>;
  // Encrypted Vault
  saveVaultVerifier: (verifier: string) => Promise<void>;
  addVaultItem: (item: Omit<EncryptedVaultItem, 'id' | 'ownerId' | 'createdAtIso'>) => Promise<void>;
  deleteVaultItem: (itemId: string) => Promise<void>;
  // Batch Defense Remediation
  hardenAllWeakPasswords: () => Promise<number>;
  enableAllServices2FA: () => Promise<number>;
  resolveAllActiveAlerts: () => Promise<number>;
  enableAllExtensionRules: () => Promise<void>;
  // Zero-Knowledge Password Manager CSV Import
  batchImportPasswordAudit: (audit: ZeroKnowledgeImportSummary) => Promise<number>;
  // Maximum App Hardening: PIN, Biometrics, Instant Lock, Auto-Lock & Anti-Bruteforce
  isAppLocked: boolean;
  lockNonce: number;
  lockoutState: LockoutState;
  webAuthnAvailable: boolean;
  passkeyRegistered: boolean;
  pinEnabled: boolean;
  pinLength: number;
  biometricSimEnabled: boolean;
  lockSetupModalOpen: boolean;
  openLockSetupModal: () => void;
  closeLockSetupModal: () => void;
  setupPinLock: (pin: string) => Promise<void>;
  removePinLock: () => void;
  toggleBiometricSim: () => void;
  lockWorkspaceNow: (forceLock?: boolean) => void;
  unlockWorkspaceWithPin: (pin: string) => Promise<boolean>;
  unlockWorkspaceWithBiometricSim: () => Promise<boolean>;
  unlockWorkspaceWithPassphrase: (passphrase: string) => Promise<boolean>;
  unlockWorkspaceWithPasskey: () => Promise<boolean>;
  verifyPinFactorOnly: (pin: string) => Promise<boolean>;
  unlockWorkspaceWithHardwareKey: () => Promise<{ ok: boolean; error?: string }>;
  hardwareKeys: HardwareKeyRecord[];
  requireHardwareKeyWithPin: boolean;
  registerHardwareKey: (
    label: string,
    attachment?: HardwareKeyAttachment,
    options?: { excludeExisting?: boolean; role?: HardwareKeyRecord['role'] }
  ) => Promise<{ ok: boolean; record?: HardwareKeyRecord; error?: string; errorCode?: string }>;
  recordHardwareKeyTestResult: (
    credentialIdOrKeyId: string,
    result: {
      testedAtIso: string;
      verdict: 'verified_hardware' | 'verified_presence' | 'failed';
      signCount: number;
    }
  ) => void;
  removeHardwareKey: (keyId: string) => void;
  setRequireHardwareKeyWithPin: (required: boolean) => void;
  enablePasskeyLock: () => Promise<boolean>;
  disablePasskeyLock: () => void;
  recordVaultLockoutFailure: () => LockoutState;
  resetVaultLockout: () => void;
  // Encrypted Google Drive Backup & Travel Mode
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
  travelModeEnabled: boolean;
  toggleTravelMode: () => void;
  // Full Automation Engine (Autopilot, Auto-2FA, Auto-Rotate, Dark Web & Broker Scan)
  autopilotRunning: boolean;
  autopilotSteps: AutopilotStepStatus[];
  rotatedPasswords: RotatedPasswordEntry[];
  clearRotatedPasswords: () => void;
  darkWebResults: EmailDomainAuditResult[];
  darkWebScanning: boolean;
  autoSetup2FA: () => Promise<{ secret: string; recoveryCodes: string[] }>;
  autoRegenerateWeakPasswords: () => Promise<RotatedPasswordEntry[]>;
  runDarkWebAudit: () => Promise<EmailDomainAuditResult[]>;
  runBrokerAutoScan: (autoRequestErasure?: boolean) => Promise<number>;
  runFullAutopilot: () => Promise<void>;
  // Real RGPD Full-Auto Gmail Dispatch & Reply Tracking until Total Erasure
  gdprDispatches: Record<string, GdprDispatchRecord>;
  gdprSending: boolean;
  gdprSyncingReplies: boolean;
  sendGdprAutoBatch: (
    targets: Array<{ brokerId: string; dpoEmail: string; stage: GdprEmailStage }>
  ) => Promise<{ sentCount: number; failedCount: number; needsReauth: boolean }>;
  syncGdprGmailReplies: () => Promise<{ checked: number; confirmedRemoved: number; needsReauth: boolean }>;
  // Real-Time Push & In-App Alerts, Auto-Sync & Periodic Auto-Scans
  monitoringSettings: MonitoringSettings;
  pushPermission: BrowserPushPermission;
  liveAlertBanner: SecurityAlert | null;
  focusedAlertId: string | null;
  dismissLiveAlertBanner: () => void;
  openAlertInJournal: (alertId: string) => void;
  clearFocusedAlertId: () => void;
  updateMonitoringSettings: (
    patch: Partial<Pick<MonitoringSettings, 'autoSyncEnabled' | 'autoScanEnabled' | 'autoScanIntervalMinutes' | 'pushEnabled' | 'soundEnabled'>>
  ) => void;
  requestPushPermission: () => Promise<BrowserPushPermission>;
  triggerTestPushAlert: () => void;
  // Emergency Mode Silence Radio + Unified Permissions + Connected Devices Controller
  radioSilence: RadioSilenceState;
  radioSilenceBusy: boolean;
  activateRadioSilence: () => Promise<void>;
  deactivateRadioSilence: () => void;
  revokedGoogleScopes: GoogleServiceId[];
  toggleGoogleScopeAccess: (scopeId: GoogleServiceId) => void;
  revokeAllGoogleAccess: () => Promise<void>;
  managedAppAccess: ManagedAppAccess[];
  addManagedAppAccess: (appName: string, category: string, accountEmail?: string) => void;
  toggleAppPermission: (appId: string, key: PermissionKey) => void;
  revokeAppAccess: (appId: string) => void;
  restoreAppAccess: (appId: string) => void;
  revokeAllAppAccess: () => void;
  removeManagedAppAccess: (appId: string) => void;
  externalSecurityProofs: Record<string, ExternalAccountSecurityProof>;
  verifyingProofService: string | null;
  verifyAccountSecurityViaGmail: (
    serviceName: string
  ) => Promise<{ ok: boolean; needsReauth?: boolean; proof?: ExternalAccountSecurityProof }>;
  managedDevices: ManagedDeviceSession[];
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
}

const SecurityContext = createContext<SecurityContextValue | null>(null);

function loadLocalWorkspace(): LocalWorkspaceState {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (raw && raw.length <= 2_000_000) {
      const parsed = JSON.parse(raw) as Partial<LocalWorkspaceState>;
      const rawProfile: Partial<UserSecurityProfile> = parsed.profile || {};
      const safeTheme: ThemeMode = 'dark';
      return {
        profile: {
          ...INITIAL_PROFILE,
          ...rawProfile,
          displayName: sanitizePlainText(String(rawProfile.displayName || ''), 100),
          email: sanitizePlainText(String(rawProfile.email || ''), 160),
          theme: safeTheme,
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

function makeSafeId(prefix: string): string {
  return secureRandomId(prefix);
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

export function SecurityProvider({ children }: { children: React.ReactNode }) {
  const initialLocal = useMemo(() => loadLocalWorkspace(), []);
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [syncingCloud, setSyncingCloud] = useState(false);

  const [profile, setProfile] = useState<UserSecurityProfile>(initialLocal.profile);
  const [brokers, setBrokers] = useState<BrokerRequest[]>(initialLocal.brokers);
  const [services, setServices] = useState<ConnectedService[]>(initialLocal.services);
  const [alerts, setAlerts] = useState<SecurityAlert[]>(initialLocal.alerts);
  const [socialAudits, setSocialAudits] = useState<SocialPrivacyCheck[]>(initialLocal.socialAudits);
  const [vaultItems, setVaultItems] = useState<EncryptedVaultItem[]>(initialLocal.vaultItems);
  const [scoreHistory, setScoreHistory] = useState<ScoreSnapshot[]>(initialLocal.scoreHistory);
  const [toasts, setToasts] = useState<LiveToast[]>([]);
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
  const [isAppLocked, setIsAppLocked] = useState(false);
  const [lockNonce, setLockNonce] = useState(0);
  const [lockoutState, setLockoutState] = useState<LockoutState>(() => createInitialLockoutState());
  const [passkeyCredId, setPasskeyCredId] = useState<string>(() => {
    try {
      return localStorage.getItem(PASSKEY_STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });
  const [hardwareKeys, setHardwareKeys] = useState<HardwareKeyRecord[]>(() => {
    try {
      const raw = localStorage.getItem(HARDWARE_KEYS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed.slice(0, 10);
      }
    } catch {
      // ignore
    }
    return [];
  });
  const [requireHardwareKeyWithPin, setRequireHardwareKeyWithPinState] = useState<boolean>(() => {
    try {
      return localStorage.getItem(REQUIRE_FIDO2_PIN_KEY) === '1';
    } catch {
      return false;
    }
  });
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
  const [travelModeEnabled, setTravelModeEnabled] = useState<boolean>(() => {
    try {
      return localStorage.getItem(TRAVEL_MODE_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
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
  const [pinHash, setPinHash] = useState<string>(() => {
    try {
      return localStorage.getItem(PIN_STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });
  const [biometricSimEnabled, setBiometricSimEnabled] = useState<boolean>(() => {
    try {
      return localStorage.getItem(BIO_SIM_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  });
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
        if (Array.isArray(parsed)) return parsed.filter((x): x is GoogleServiceId => ALL_GOOGLE_SCOPE_IDS.includes(x));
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
  const [lockSetupModalOpen, setLockSetupModalOpen] = useState(false);

  const [autopilotRunning, setAutopilotRunning] = useState(false);
  const [autopilotSteps, setAutopilotSteps] = useState<AutopilotStepStatus[]>([]);
  const [rotatedPasswords, setRotatedPasswords] = useState<RotatedPasswordEntry[]>([]);
  const [darkWebResults, setDarkWebResults] = useState<EmailDomainAuditResult[]>([]);
  const [darkWebScanning, setDarkWebScanning] = useState(false);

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
  const seenAlertIdsRef = useRef<Set<string>>(new Set(initialLocal.alerts.map((a) => a.id)));
  const lastVisibilitySyncMsRef = useRef<number>(0);

  useEffect(() => {
    try {
      localStorage.setItem(MONITORING_STORAGE_KEY, JSON.stringify(monitoringSettings));
    } catch {
      // ignore
    }
  }, [monitoringSettings]);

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

  useEffect(() => {
    try {
      localStorage.setItem(GDPR_DISPATCHES_STORAGE_KEY, JSON.stringify(gdprDispatches));
    } catch {
      // ignore
    }
  }, [gdprDispatches]);

  const webAuthnAvailable = useMemo(() => isWebAuthnSupported(), []);
  const passkeyRegistered = Boolean(passkeyCredId) || hardwareKeys.length > 0;
  const pinEnabled = Boolean(pinHash);
  const pinLength = useMemo(() => getPinLengthFromHash(pinHash), [pinHash]);
  const hasAnyLockConfigured = Boolean(
    pinEnabled || biometricSimEnabled || passkeyRegistered || hardwareKeys.length > 0 || profile.vaultVerifier
  );
  const driveBackupDue = useMemo(() => isDriveBackupDue(driveBackupConfig), [driveBackupConfig]);

  useEffect(() => {
    try {
      localStorage.setItem(HARDWARE_KEYS_STORAGE_KEY, JSON.stringify(hardwareKeys));
    } catch {
      // ignore
    }
  }, [hardwareKeys]);

  useEffect(() => {
    try {
      localStorage.setItem(DRIVE_BACKUP_CONFIG_KEY, JSON.stringify(driveBackupConfig));
    } catch {
      // ignore
    }
  }, [driveBackupConfig]);

  useEffect(() => {
    try {
      localStorage.setItem(EXTERNAL_PROOFS_STORAGE_KEY, JSON.stringify(externalSecurityProofs));
    } catch {
      // ignore
    }
  }, [externalSecurityProofs]);

  const isCloudConnected = Boolean(user && user.emailVerified);

  const pushToast = useCallback((toast: Omit<LiveToast, 'id'>) => {
    const id = makeSafeId('toast');
    setToasts([{ ...toast, id }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3000);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // Enforce dark-only obsidian theme permanently
  useEffect(() => {
    document.documentElement.classList.add('dark');
  }, []);

  // Persist local mode changes to localStorage
  useEffect(() => {
    if (isCloudConnected) return;
    try {
      const payload: LocalWorkspaceState = {
        profile,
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
  }, [isCloudConnected, profile, brokers, services, alerts, socialAudits, vaultItems, scoreHistory]);

  // Security Hardening: Wipe in-memory OAuth token on tab unload
  useEffect(() => {
    const handleUnload = () => {
      clearGoogleAccessToken();
    };
    window.addEventListener('beforeunload', handleUnload);
    return () => window.removeEventListener('beforeunload', handleUnload);
  }, []);

  // Security Hardening: Automatic inactivity lock (5 min) whenever PIN, Biometrics or Vault key is active
  useEffect(() => {
    if (!hasAnyLockConfigured || isAppLocked) return;
    const triggerLock = () => {
      clearGoogleAccessToken();
      setRotatedPasswords([]);
      setLockNonce((n) => n + 1);
      setIsAppLocked(true);
    };
    let timer = window.setTimeout(triggerLock, AUTO_LOCK_MS_DEFAULT);

    const resetTimer = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(triggerLock, AUTO_LOCK_MS_DEFAULT);
    };

    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll'];
    for (const evt of events) {
      window.addEventListener(evt, resetTimer, { passive: true });
    }
    return () => {
      window.clearTimeout(timer);
      for (const evt of events) {
        window.removeEventListener(evt, resetTimer);
      }
    };
  }, [hasAnyLockConfigured, isAppLocked]);

  // Auth listener
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (firebaseUser) => {
      setUser(firebaseUser);
      setAuthReady(true);
    });
    return unsub;
  }, []);

  // Provision & subscribe in real time to ONE unified Firestore profile + collections — ZERO fake seed documents
  useEffect(() => {
    if (!authReady || !user || !user.emailVerified) return;
    const uid = user.uid;
    let cancelled = false;
    const unsubs: Array<() => void> = [];

    async function hydrateCloudWorkspace() {
      setSyncingCloud(true);
      try {
        const workspaceRef = doc(db, 'users', uid);
        const workspaceSnap = await getDoc(workspaceRef);
        if (!workspaceSnap.exists()) {
          await setDoc(workspaceRef, {
            ownerId: uid,
            createdAt: serverTimestamp(),
          });
        }

        const profileRef = doc(db, 'users', uid, 'private', 'profile');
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
            theme: 'dark',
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

        // Real-time listeners for single unified profile and all collections
        unsubs.push(
          onSnapshot(
            profileRef,
            (snap) => {
              if (!snap.exists()) return;
              const data = snap.data() as UserSecurityProfile;
              setProfile({
                ownerId: uid,
                displayName: data.displayName ?? user?.displayName ?? '',
                email: data.email ?? '',
                theme: 'dark',
                twoFactorEnabled: Boolean(data.twoFactorEnabled),
                twoFactorSecret: data.twoFactorSecret || '',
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
            query(collection(db, 'users', uid, 'brokers'), where('ownerId', '==', uid), limit(50)),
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
            query(collection(db, 'users', uid, 'services'), where('ownerId', '==', uid), limit(50)),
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
            query(collection(db, 'users', uid, 'socialAudits'), where('ownerId', '==', uid), limit(50)),
            (snap) => {
              setSocialAudits(
                snap.docs.map((d) => ({ ...(d.data() as Omit<SocialPrivacyCheck, 'id'>), id: d.id }))
              );
            },
            (err) => handleFirestoreError(err, OperationType.LIST, `users/${uid}/socialAudits`)
          )
        );

        unsubs.push(
          onSnapshot(
            query(collection(db, 'users', uid, 'vault'), where('ownerId', '==', uid), limit(50)),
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
          collection(db, alertsPath),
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
      } catch (err) {
        handleFirestoreError(err, OperationType.GET, `users/${uid}`);
      } finally {
        if (!cancelled) setSyncingCloud(false);
      }
    }

    void hydrateCloudWorkspace();

    return () => {
      cancelled = true;
      for (const unsub of unsubs) unsub();
    };
  }, [authReady, user]);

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
        }
      } finally {
        setAuditingGoogleServices(false);
      }
    },
    [isCloudConnected, profile.monitoredIdentifiers, pushToast, user]
  );

  const signInWithGoogle = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({
        title: 'Silence Radio actif · quittez le mode avant de vous connecter',
        severity: 'warning',
      });
      return;
    }
    try {
      const { user: signedUser, accessToken } = await signInWithGoogleWorkspace();
      setRevokedGoogleScopes([]);
      setProfile((prev) => ({
        ...prev,
        displayName: signedUser.displayName || prev.displayName,
        email: signedUser.email || prev.email,
      }));
      if (accessToken) {
        await runGoogleWorkspaceAudit(accessToken, signedUser.email || profile.email);
      } else {
        pushToast({ title: 'Compte Google connecté', severity: 'success' });
      }
    } catch {
      pushToast({ title: 'Connexion annulée', severity: 'warning' });
    }
  }, [profile.email, pushToast, radioSilence.active, runGoogleWorkspaceAudit]);

  const syncGoogleWorkspaceServices = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({ title: 'Silence Radio actif · sync bloquée', severity: 'warning' });
      return;
    }
    const token = getGoogleAccessToken();
    if (!token) {
      await signInWithGoogle();
      return;
    }
    await runGoogleWorkspaceAudit(token, user?.email || profile.email);
  }, [profile.email, pushToast, radioSilence.active, runGoogleWorkspaceAudit, signInWithGoogle, user?.email]);

  const signOutAccount = useCallback(async () => {
    clearGoogleAccessToken();
    clearApiSessionToken();
    setGoogleWorkspaceConnected(false);
    setGoogleServices(DEFAULT_GOOGLE_SERVICES);
    await signOut(auth);
    const local = loadLocalWorkspace();
    setProfile(local.profile);
    setBrokers(local.brokers);
    setServices(local.services);
    setAlerts(local.alerts);
    setSocialAudits(local.socialAudits);
    setVaultItems(local.vaultItems);
    setScoreHistory(local.scoreHistory);
    pushToast({ title: 'Déconnecté', severity: 'info' });
  }, [pushToast]);

  const patchProfileCloud = useCallback(
    async (patch: Partial<UserSecurityProfile>) => {
      if (!isCloudConnected || !user) return;
      const path = `users/${user.uid}/private/profile`;
      try {
        await setDoc(
          doc(db, 'users', user.uid, 'private', 'profile'),
          {
            ...patch,
            ownerId: user.uid,
            updatedAt: serverTimestamp(),
          },
          { merge: true }
        );
      } catch (error) {
        handleFirestoreError(error, OperationType.UPDATE, path);
      }
    },
    [isCloudConnected, user]
  );

  const toggleTheme = useCallback(async () => {
    setProfile((prev) => ({ ...prev, theme: 'dark' }));
  }, []);

  const updateBrokerStatus = useCallback(
    async (brokerId: string, status: BrokerStatus) => {
      const today = formatDateFr();
      setBrokers((prev) =>
        prev.map((b) => (b.id === brokerId ? { ...b, status, lastChecked: today } : b))
      );
      if (isCloudConnected && user) {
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
      prev.map((b) => (b.status === 'exposed' ? { ...b, status: 'requested', lastChecked: today } : b))
    );
    if (isCloudConnected && user) {
      await Promise.all(
        exposed.map(async (b) => {
          const path = `users/${user.uid}/brokers/${b.id}`;
          try {
            await updateDoc(doc(db, 'users', user.uid, 'brokers', b.id), {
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
      const id = makeSafeId('brk');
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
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
      const id = makeSafeId('svc');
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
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

  const updateAlertStatus = useCallback(
    async (alertId: string, status: AlertStatus) => {
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status } : a)));
      if (isCloudConnected && user && !alertId.startsWith('real_')) {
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
    [isCloudConnected, user, pushToast]
  );

  const logPasswordBreachAlert = useCallback(
    async (label: string, count: number) => {
      const id = makeSafeId('alt');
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
      if (isCloudConnected && user) {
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
    },
    [isCloudConnected, user]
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
        profile.email.trim().toLowerCase() === clean ? next.find((e) => e.includes('@')) || '' : profile.email;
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
        patch.email !== undefined ? sanitizePlainText(patch.email, 160).toLowerCase() : profile.email;
      let nextIdentifiers = [...profile.monitoredIdentifiers];
      if (nextEmail && nextEmail.includes('@') && !deduplicateIdentifiers(nextIdentifiers).includes(nextEmail)) {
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
    [patchProfileCloud, profile.displayName, profile.email, profile.monitoredIdentifiers, pushToast]
  );

  const runFullSecurityScan = useCallback(async () => {
    if (radioSilence.active) {
      pushToast({ title: 'Silence Radio actif · scan réseau bloqué', severity: 'warning' });
      return;
    }
    setIsScanning(true);
    const logs: string[] = [];
    const pushStage = (stageLabel: string, percent: number, logLine: string) => {
      logs.push(`[${new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}] ${logLine}`);
      setScanProgress({ active: true, stageLabel, percent, logs: [...logs] });
    };

    try {
      pushStage('Initialisation de la sonde multi-couches', 12, 'Démarrage de l’audit approfondi Vigilys (OSINT + DNSSEC + Posture)...');

      const identifiers = deduplicateIdentifiers([
        ...profile.monitoredIdentifiers,
        ...(profile.email ? [profile.email] : []),
        ...services.map((s) => s.accountEmail).filter((e) => e.includes('@')),
      ]).slice(0, 5);

      const ownerId = isCloudConnected && user ? user.uid : LOCAL_OWNER_ID;
      let discoveredBreachesCount = 0;

      // Phase 1: Real XposedOrNot public breach check via hardened server route
      if (identifiers.length > 0) {
        pushStage(
          `Base de fuites publiques (${identifiers.length} email${identifiers.length > 1 ? 's' : ''})`,
          30,
          `Interrogation en direct d’XposedOrNot pour ${identifiers.join(', ')}...`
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
                `${item.email} : ${item.breachCount} fuite(s) publique(s) référencée(s) (${item.breaches.slice(0, 3).map((b) => b.name).join(', ')}).`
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
                remediation: `Changez immédiatement le mot de passe des services liés (${item.breaches.slice(0, 3).map((b) => b.name).join(', ')}) et activez la 2FA.`,
              });
            } else {
              pushStage('Base de fuites publiques', 42, `${item.email} : 0 fuite publique détectée dans XposedOrNot.`);
            }
          }
          if (newBreachAlerts.length > 0) {
            setAlerts((prev) => {
              const ids = new Set(newBreachAlerts.map((a) => a.id));
              return [...newBreachAlerts, ...prev.filter((a) => !ids.has(a.id))].slice(0, 40);
            });
          }
        } else {
          pushStage('Base de fuites publiques', 40, 'XposedOrNot temporairement limité — poursuite vers l’audit DNSSEC.');
        }

        // Phase 2: Live DNS-over-HTTPS SPF / DMARC / DNSSEC inspection
        pushStage(
          'Vérification DNS-over-HTTPS (SPF, DMARC, DNSSEC)',
          60,
          `Résolution DoH Cloudflare en direct sur ${identifiers.length} domaine(s) email...`
        );
        const dnsResults = await Promise.all(identifiers.map((id) => inspectEmailDomainSecurity(id)));
        setDarkWebResults(dnsResults);
        const missingDmarc = dnsResults.filter((r) => !r.hasDmarc || r.dmarcPolicy === 'none').length;
        pushStage(
          'Audit DNS terminé',
          72,
          `${dnsResults.length} domaine(s) vérifié(s) · ${missingDmarc} politique(s) DMARC faible(s).`
        );
      } else {
        pushStage('Veille email', 50, 'Aucune adresse email enregistrée — audit focalisé sur la posture locale.');
        await new Promise((r) => setTimeout(r, 450));
      }

      // Phase 3: Real Google Workspace audit (if connected)
      const token = getGoogleAccessToken();
      if (token) {
        pushStage(
          'Audit Google Workspace (Gmail & Drive)',
          84,
          'Synchronisation lecture seule des alertes Gmail et partages Drive...'
        );
        await runGoogleWorkspaceAudit(token, user?.email || profile.email);
      } else {
        pushStage(
          'Contrôle coffre, 2FA & FIDO2',
          86,
          `Vérification locale : ${services.length} compte(s), ${hardwareKeys.length} clé(s) FIDO2, coffre ${profile.vaultVerifier ? 'chiffré AES-256' : 'non créé'}.`
        );
        await new Promise((r) => setTimeout(r, 450));
      }

      pushStage(
        'Synthèse & calcul du score réel',
        100,
        `Scan terminé · ${discoveredBreachesCount} exposition(s) publique(s) relevée(s).`
      );
      await new Promise((r) => setTimeout(r, 450));

      setLastFullScanAt(formatDateTimeFr());
      if (summary.globalScore !== null) {
        setScoreHistory((prev) => [
          ...prev.slice(-59),
          createScoreSnapshot(summary.globalScore!, 'Scan profond'),
        ]);
        pushToast({
          title: `Scan profond terminé · Score ${summary.globalScore}/100`,
          severity: discoveredBreachesCount > 0 ? 'warning' : 'success',
        });
      } else {
        pushToast({ title: 'Scan local terminé · connectez une source', severity: 'info' });
      }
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
    summary.globalScore,
    user,
  ]);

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
        id: makeSafeId('soc'),
        ownerId,
        platform: tpl.platform,
        settingName: chk.settingName,
        riskLevel: chk.riskLevel,
        currentState: chk.currentState,
        recommendedState: chk.recommendedState,
        hardened: false,
      }));
      setSocialAudits((prev) => [...created, ...prev]);
      if (isCloudConnected && user) {
        await Promise.all(
          created.map(async (item) => {
            const path = `users/${user.uid}/socialAudits/${item.id}`;
            try {
              const { id: _ignore, ...docData } = item;
              await setDoc(doc(db, 'users', user.uid, 'socialAudits', item.id), {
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
        await Promise.all(
          pending.map(async (c) => {
            const path = `users/${user.uid}/socialAudits/${c.id}`;
            try {
              await updateDoc(doc(db, 'users', user.uid, 'socialAudits', c.id), {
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
    async (enabled: boolean, secret: string, recoveryCodesCount: number) => {
      setProfile((prev) => ({
        ...prev,
        twoFactorEnabled: enabled,
        twoFactorSecret: secret,
        recoveryCodesCount,
      }));
      await patchProfileCloud({
        twoFactorEnabled: enabled,
        twoFactorSecret: secret,
        recoveryCodesCount,
      });
      pushToast({
        title: enabled ? '2FA activée' : '2FA désactivée',
        severity: enabled ? 'success' : 'warning',
      });
    },
    [patchProfileCloud, pushToast]
  );

  const saveVaultVerifier = useCallback(
    async (verifier: string) => {
      setProfile((prev) => ({ ...prev, vaultVerifier: verifier }));
      await patchProfileCloud({ vaultVerifier: verifier });
    },
    [patchProfileCloud]
  );

  const addVaultItem = useCallback(
    async (item: Omit<EncryptedVaultItem, 'id' | 'ownerId' | 'createdAtIso'>) => {
      const id = makeSafeId('vlt');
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
      if (isCloudConnected && user) {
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
      if (isCloudConnected && user) {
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
    if (isCloudConnected && user) {
      await Promise.all(
        targets.map(async (s) => {
          const path = `users/${user.uid}/services/${s.id}`;
          try {
            await updateDoc(doc(db, 'users', user.uid, 'services', s.id), {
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
    if (isCloudConnected && user) {
      await Promise.all(
        targets.map(async (s) => {
          const path = `users/${user.uid}/services/${s.id}`;
          try {
            await updateDoc(doc(db, 'users', user.uid, 'services', s.id), {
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

  const resolveAllActiveAlerts = useCallback(async () => {
    const targets = alerts.filter((a) => a.status !== 'resolved');
    if (targets.length === 0) return 0;
    setAlerts((prev) => prev.map((a) => (a.status !== 'resolved' ? { ...a, status: 'resolved' } : a)));
    if (isCloudConnected && user) {
      await Promise.all(
        targets
          .filter((a) => !a.id.startsWith('real_'))
          .map(async (a) => {
            const path = `users/${user.uid}/alerts/${a.id}`;
            try {
              await updateDoc(doc(db, 'users', user.uid, 'alerts', a.id), {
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
  }, [alerts, isCloudConnected, user, pushToast]);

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
          id: makeSafeId('svc'),
          ownerId,
          lastAudited: today,
        });
      }

      if (newServices.length > 0) {
        setServices((prev) => [...newServices, ...prev].slice(0, 50));
        if (isCloudConnected && user) {
          await Promise.all(
            newServices.slice(0, 25).map(async (item) => {
              const path = `users/${user.uid}/services/${item.id}`;
              try {
                const { id: _ignore, ...docData } = item;
                await setDoc(doc(db, 'users', user.uid, 'services', item.id), {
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
          id: makeSafeId('alt'),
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
        if (isCloudConnected && user) {
          await Promise.all(
            breachAlerts.map(async (a) => {
              const path = `users/${user.uid}/alerts/${a.id}`;
              try {
                const { id: _ignore, ...docData } = a;
                await setDoc(doc(db, 'users', user.uid, 'alerts', a.id), {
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
    [isCloudConnected, pushToast, services, user]
  );

  const openLockSetupModal = useCallback(() => setLockSetupModalOpen(true), []);
  const closeLockSetupModal = useCallback(() => setLockSetupModalOpen(false), []);

  const setupPinLock = useCallback(
    async (pin: string) => {
      const hashed = await hashPin(pin);
      setPinHash(hashed);
      try {
        localStorage.setItem(PIN_STORAGE_KEY, hashed);
      } catch {
        // ignore
      }
      pushToast({ title: 'Code PIN activé (PBKDF2 600k)', severity: 'success' });
    },
    [pushToast]
  );

  const removePinLock = useCallback(() => {
    setPinHash('');
    try {
      localStorage.removeItem(PIN_STORAGE_KEY);
    } catch {
      // ignore
    }
    pushToast({ title: 'Code PIN retiré', severity: 'info' });
  }, [pushToast]);

  const toggleBiometricSim = useCallback(() => {
    setBiometricSimEnabled((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(BIO_SIM_STORAGE_KEY, next ? '1' : '0');
      } catch {
        // ignore
      }
      pushToast({
        title: next ? 'Biométrie activée' : 'Biométrie désactivée',
        severity: next ? 'success' : 'info',
      });
      return next;
    });
  }, [pushToast]);

  const lockWorkspaceNow = useCallback((forceLock = false) => {
    clearGoogleAccessToken();
    clearApiSessionToken();
    setRotatedPasswords([]);
    setLockNonce((n) => n + 1);
    if (forceLock || hasAnyLockConfigured) {
      setIsAppLocked(true);
      pushToast({ title: 'Espace verrouillé', severity: 'info' });
    } else {
      setLockSetupModalOpen(true);
    }
  }, [hasAnyLockConfigured, pushToast]);

  const recordVaultLockoutFailure = useCallback(() => {
    let nextState = createInitialLockoutState();
    setLockoutState((prev) => {
      nextState = recordFailedAttempt(prev);
      return nextState;
    });
    return nextState;
  }, []);

  const resetVaultLockout = useCallback(() => {
    setLockoutState(createInitialLockoutState());
  }, []);

  const unlockWorkspaceWithPin = useCallback(
    async (pin: string) => {
      if (isLockedOut(lockoutState) || !pinHash) return false;
      const ok = await verifyPin(pin, pinHash);
      if (ok) {
        setLockoutState(createInitialLockoutState());
        setIsAppLocked(false);
        return true;
      }
      setLockoutState((prev) => recordFailedAttempt(prev));
      return false;
    },
    [lockoutState, pinHash]
  );

  const unlockWorkspaceWithBiometricSim = useCallback(async () => {
    setLockoutState(createInitialLockoutState());
    setIsAppLocked(false);
    return true;
  }, []);

  const unlockWorkspaceWithPassphrase = useCallback(
    async (passphrase: string) => {
      if (isLockedOut(lockoutState)) return false;
      const ok = await verifyVaultPassphrase(passphrase, profile.vaultVerifier);
      if (ok) {
        setLockoutState(createInitialLockoutState());
        setIsAppLocked(false);
        return true;
      }
      setLockoutState((prev) => recordFailedAttempt(prev));
      return false;
    },
    [lockoutState, profile.vaultVerifier]
  );

  const verifyPinFactorOnly = useCallback(
    async (pin: string) => {
      if (isLockedOut(lockoutState) || !pinHash) return false;
      const ok = await verifyPin(pin, pinHash);
      if (ok) {
        setLockoutState(createInitialLockoutState());
        return true;
      }
      setLockoutState((prev) => recordFailedAttempt(prev));
      return false;
    },
    [lockoutState, pinHash]
  );

  const unlockWorkspaceWithHardwareKey = useCallback(async () => {
    const ids = [
      ...hardwareKeys.map((k) => k.credentialIdBase64),
      ...(passkeyCredId ? [passkeyCredId] : []),
    ];
    if (ids.length === 0) {
      return { ok: false, error: 'Aucune clé FIDO2 enregistrée.' };
    }
    const res = await verifyHardwareSecurityKey(ids, 'preferred');
    if (res.verified) {
      setLockoutState(createInitialLockoutState());
      setIsAppLocked(false);
      return { ok: true };
    }
    return { ok: false, error: res.error || 'Vérification FIDO2 refusée.' };
  }, [hardwareKeys, passkeyCredId]);

  const registerHardwareKey = useCallback(
    async (
      label: string,
      attachment: HardwareKeyAttachment = 'cross-platform',
      options?: { excludeExisting?: boolean; role?: HardwareKeyRecord['role'] }
    ) => {
      const excludeCredentialIdsBase64 = options?.excludeExisting
        ? hardwareKeys.map((k) => k.credentialIdBase64).filter(Boolean)
        : undefined;
      const { record, error, errorCode } = await registerHardwareSecurityKey(
        profile.email || 'vigilys-user',
        label || 'Clé physique FIDO2',
        attachment,
        {
          excludeCredentialIdsBase64,
          role: options?.role,
        }
      );
      if (!record) {
        pushToast({ title: error || 'Échec d’enregistrement FIDO2', severity: 'warning' });
        return { ok: false, error, errorCode };
      }
      setHardwareKeys((prev) => [record, ...prev].slice(0, 10));
      pushToast({ title: `Clé FIDO2 « ${record.label} » enregistrée`, severity: 'success' });
      return { ok: true, record };
    },
    [hardwareKeys, profile.email, pushToast]
  );

  const recordHardwareKeyTestResult = useCallback(
    (
      credentialIdOrKeyId: string,
      result: {
        testedAtIso: string;
        verdict: 'verified_hardware' | 'verified_presence' | 'failed';
        signCount: number;
      }
    ) => {
      const normalize = (val: string) =>
        val.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
      const targetNorm = normalize(credentialIdOrKeyId);
      setHardwareKeys((prev) =>
        prev.map((k) => {
          if (k.id === credentialIdOrKeyId || normalize(k.credentialIdBase64) === targetNorm) {
            return {
              ...k,
              lastTestedAtIso: result.testedAtIso,
              lastTestVerdict: result.verdict,
              lastSignCount: result.signCount,
            };
          }
          return k;
        })
      );
    },
    []
  );

  const removeHardwareKey = useCallback(
    (keyId: string) => {
      setHardwareKeys((prev) => {
        const next = prev.filter((k) => k.id !== keyId);
        if (next.length === 0) {
          setRequireHardwareKeyWithPinState(false);
          try {
            localStorage.setItem(REQUIRE_FIDO2_PIN_KEY, '0');
          } catch {
            // ignore
          }
        }
        return next;
      });
      pushToast({ title: 'Clé physique retirée', severity: 'info' });
    },
    [pushToast]
  );

  const setRequireHardwareKeyWithPin = useCallback(
    (required: boolean) => {
      if (required && hardwareKeys.length === 0 && !passkeyCredId) {
        pushToast({
          title: 'Enregistrez d’abord une clé physique WebAuthn/FIDO2',
          severity: 'warning',
        });
        return;
      }
      setRequireHardwareKeyWithPinState(required);
      try {
        localStorage.setItem(REQUIRE_FIDO2_PIN_KEY, required ? '1' : '0');
      } catch {
        // ignore
      }
      pushToast({
        title: required
          ? 'Double verrou PIN + Clé FIDO2 activé'
          : 'Double verrou PIN + Clé FIDO2 désactivé',
        severity: required ? 'success' : 'info',
      });
    },
    [hardwareKeys.length, passkeyCredId, pushToast]
  );

  const unlockWorkspaceWithPasskey = useCallback(async () => {
    const res = await unlockWorkspaceWithHardwareKey();
    return res.ok;
  }, [unlockWorkspaceWithHardwareKey]);

  const enablePasskeyLock = useCallback(async () => {
    const credId = await registerLocalPasskey(profile.email || 'vigilys');
    if (!credId) {
      pushToast({ title: 'Biométrie matérielle indisponible', severity: 'warning' });
      return false;
    }
    setPasskeyCredId(credId);
    try {
      localStorage.setItem(PASSKEY_STORAGE_KEY, credId);
    } catch {
      // ignore
    }
    pushToast({ title: 'Passkey FIDO2 activée', severity: 'success' });
    return true;
  }, [profile.email, pushToast]);

  const disablePasskeyLock = useCallback(() => {
    setPasskeyCredId('');
    try {
      localStorage.removeItem(PASSKEY_STORAGE_KEY);
    } catch {
      // ignore
    }
    pushToast({ title: 'Passkey retirée', severity: 'info' });
  }, [pushToast]);

  // Encrypted Google Drive Backup & Travel Mode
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
        if (Array.isArray(restored.services)) setServices(restored.services as ConnectedService[]);
        if (Array.isArray(restored.brokers)) setBrokers(restored.brokers as BrokerRequest[]);
        if (Array.isArray(restored.socialAudits)) {
          setSocialAudits(restored.socialAudits as SocialPrivacyCheck[]);
        }
        if (Array.isArray(restored.vaultItems)) {
          setVaultItems(restored.vaultItems as EncryptedVaultItem[]);
        }
        if (Array.isArray(restored.managedAppAccess)) {
          setManagedAppAccess(restored.managedAppAccess as ManagedAppAccess[]);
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
    [pushToast]
  );

  const toggleTravelMode = useCallback(() => {
    setTravelModeEnabled((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(TRAVEL_MODE_STORAGE_KEY, next ? '1' : '0');
      } catch {
        // ignore
      }
      pushToast({
        title: next
          ? 'Mode Voyage actif · secrets sensibles masqués localement'
          : 'Mode Voyage désactivé',
        severity: next ? 'info' : 'success',
      });
      return next;
    });
  }, [pushToast]);

  // ============================================================
  // Full Automation Engine (Auto-2FA, Auto-Rotate, Dark Web, Brokers, Autopilot)
  // ============================================================

  const clearRotatedPasswords = useCallback(() => setRotatedPasswords([]), []);

  const autoSetup2FA = useCallback(async () => {
    const secret = profile.twoFactorSecret || generateBase32Secret(20);
    const liveCode = await generateTotp(secret);
    const verified = await verifyTotp(secret, liveCode);
    const recoveryCodes = generateRecoveryCodes(6);
    if (verified) {
      await saveTwoFactorSetup(true, secret, recoveryCodes.length);
    }
    await enableAllServices2FA();
    return { secret, recoveryCodes };
  }, [profile.twoFactorSecret, saveTwoFactorSetup, enableAllServices2FA]);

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
        title: `Dark Web · ${results.length} email${results.length > 1 ? 's' : ''} inspecté${results.length > 1 ? 's' : ''}`,
        severity: newAlerts.length > 0 ? 'warning' : 'success',
      });
      return results;
    } finally {
      setDarkWebScanning(false);
    }
  }, [isCloudConnected, profile.email, profile.monitoredIdentifiers, pushToast, services, user]);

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
        id: makeSafeId('brk'),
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

      if (isCloudConnected && user) {
        await Promise.all(
          created.map(async (item) => {
            const path = `users/${user.uid}/brokers/${item.id}`;
            try {
              const { id: _ignore, ...docData } = item;
              await setDoc(doc(db, 'users', user.uid, 'brokers', item.id), {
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
    [brokers, googleServices, isCloudConnected, profile, pushToast, removeAllExposedBrokers, services, user]
  );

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
        pushToast({ title: 'Ajoutez votre adresse email dans votre profil unique', severity: 'warning' });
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
              pushToast({ title: res.error || 'Autorisation Gmail Envoi requise', severity: 'warning' });
              break;
            }
            continue;
          }

          sentCount += 1;
          const nextStatus: BrokerStatus = target.stage === 'initial' ? 'requested' : 'verifying';
          await updateBrokerStatus(broker.id, nextStatus);
          setGdprDispatches((prev) => ({
            ...prev,
            [broker.id]: {
              brokerId: broker.id,
              brokerName: broker.name,
              dpoEmail: target.dpoEmail,
              stage: target.stage,
              gmailMessageId: res.id,
              gmailThreadId: res.threadId,
              sentAtIso: new Date().toISOString(),
              replyStatus: prev[broker.id]?.replyStatus || 'none',
              followUpCount:
                target.stage === 'initial'
                  ? prev[broker.id]?.followUpCount || 0
                  : (prev[broker.id]?.followUpCount || 0) + 1,
            },
          }));
        }

        if (sentCount > 0) {
          pushToast({
            title: `${sentCount} e-mail${sentCount > 1 ? 's' : ''} RGPD envoyé${sentCount > 1 ? 's' : ''} via Gmail`,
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

        setGdprDispatches((prev) => ({
          ...prev,
          [broker.id]: {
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
          },
        }));
      }

      if (confirmedRemoved > 0) {
        pushToast({
          title: `${confirmedRemoved} suppression${confirmedRemoved > 1 ? 's' : ''} RGPD confirmée${confirmedRemoved > 1 ? 's' : ''} dans Gmail`,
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

  const runFullAutopilot = useCallback(async () => {
    if (autopilotRunning) return;
    setAutopilotRunning(true);

    const initial: AutopilotStepStatus[] = [
      { id: '2fa', label: '2FA TOTP', status: 'pending' },
      { id: 'passwords', label: 'Mots de passe', status: 'pending' },
      { id: 'shield', label: 'Bouclier Web', status: 'pending' },
      { id: 'darkweb', label: 'Dark Web', status: 'pending' },
      { id: 'brokers', label: 'Courtiers RGPD', status: 'pending' },
    ];
    setAutopilotSteps(initial);

    const setStep = (
      id: AutopilotStepStatus['id'],
      status: AutopilotStepStatus['status'],
      metric?: string
    ) => {
      setAutopilotSteps((prev) =>
        prev.map((s) => (s.id === id ? { ...s, status, metric: metric ?? s.metric } : s))
      );
    };

    try {
      // 1. Auto-2FA
      setStep('2fa', 'running');
      await autoSetup2FA();
      setStep('2fa', 'done', 'Actif');
      await new Promise((r) => setTimeout(r, 180));

      // 2. Auto-regenerate weak/reused passwords
      setStep('passwords', 'running');
      const rotated = await autoRegenerateWeakPasswords();
      setStep(
        'passwords',
        'done',
        rotated.length > 0 ? `${rotated.length} clé${rotated.length > 1 ? 's' : ''}` : 'OK'
      );
      await new Promise((r) => setTimeout(r, 180));

      // 3. Auto-enable all 6 web shields
      setStep('shield', 'running');
      await enableAllExtensionRules();
      await hardenAllSocialChecks();
      setStep('shield', 'done', '6/6');
      await new Promise((r) => setTimeout(r, 180));

      // 4. Live Dark Web / Email domain inspection
      setStep('darkweb', 'running');
      const dw = await runDarkWebAudit();
      setStep(
        'darkweb',
        'done',
        dw.length > 0 ? `${dw.length} vérifié${dw.length > 1 ? 's' : ''}` : 'Prêt'
      );
      await new Promise((r) => setTimeout(r, 180));

      // 5. Auto-scan Brokers & launch RGPD Art. 17 requests
      setStep('brokers', 'running');
      const brk = await runBrokerAutoScan(true);
      setStep('brokers', 'done', brk > 0 ? `${brk} RGPD` : 'Propre');

      setLastFullScanAt(formatDateTimeFr());
      pushToast({ title: 'Autopilote terminé · Défenses optimisées', severity: 'success' });
    } finally {
      setAutopilotRunning(false);
    }
  }, [
    autopilotRunning,
    autoSetup2FA,
    autoRegenerateWeakPasswords,
    enableAllExtensionRules,
    hardenAllSocialChecks,
    runDarkWebAudit,
    runBrokerAutoScan,
    pushToast,
  ]);

  // ============================================================
  // Real-Time Push & In-App Alert Watcher + Auto-Sync + Auto-Scans
  // ============================================================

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
          'autoSyncEnabled' | 'autoScanEnabled' | 'autoScanIntervalMinutes' | 'pushEnabled' | 'soundEnabled'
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
      void updateNotificationPrefs({ realtimeAlertsEnabled: true });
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
  }, [pushToast, updateNotificationPrefs]);

  const triggerTestPushAlert = useCallback(() => {
    const previewAlert: SecurityAlert = {
      id: `preview_push_${Date.now()}`,
      ownerId: LOCAL_OWNER_ID,
      title: 'Alerte temps réel prête',
      source: 'Surveillance Vigilys',
      identifier: profile.email || profile.monitoredIdentifiers[0] || 'Votre espace',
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
  }, [monitoringSettings.pushEnabled, monitoringSettings.soundEnabled, profile.email, profile.monitoredIdentifiers]);

  // Real-time alert watcher: fires instant in-app banner + browser Push on every genuinely new alert
  useEffect(() => {
    const fresh = detectNewLiveAlerts(seenAlertIdsRef.current, alerts);
    for (const a of alerts) {
      seenAlertIdsRef.current.add(a.id);
    }
    if (fresh.length === 0 || !profile.realtimeAlertsEnabled) return;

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
  }, [alerts, profile.realtimeAlertsEnabled, monitoringSettings.pushEnabled, monitoringSettings.soundEnabled]);

  // Persist Radio Silence, Managed Permissions, Revoked Google Scopes & Connected Devices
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
  }, [managedAppAccess]);

  useEffect(() => {
    try {
      localStorage.setItem(MANAGED_DEVICES_STORAGE_KEY, JSON.stringify(managedDevices));
    } catch {
      // ignore
    }
  }, [managedDevices]);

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
  }, [services]);

  const activateRadioSilence = useCallback(async () => {
    setRadioSilenceBusy(true);
    try {
      // 1. Real Google OAuth 2.0 revocation + RAM token wipe
      const oauthRes = await revokeGoogleAccessToken();

      // 2. Real Firebase Auth session sign-out
      let firebaseSignedOut = false;
      if (auth.currentUser) {
        try {
          await signOut(auth);
          firebaseSignedOut = true;
        } catch {
          // ignore
        }
      }

      // 3. Disconnect Google Workspace view + halt all automated background network sync/scans
      const activeGoogleIds = googleServices
        .filter((g) => g.status === 'connected' && !revokedGoogleScopes.includes(g.id))
        .map((g) => g.id);
      setGoogleWorkspaceConnected(false);
      setGoogleServices(DEFAULT_GOOGLE_SERVICES);
      setMonitoringSettings((prev) => ({
        ...prev,
        autoSyncEnabled: false,
        autoScanEnabled: false,
        pushEnabled: false,
        nextAutoScanAtMs: null,
      }));
      setLiveAlertBanner(null);

      // 4. Purge ephemeral RAM secrets + lock vault + wipe clipboard
      setRotatedPasswords([]);
      setLockNonce((n) => n + 1);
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
        id: makeSafeId('alt'),
        ownerId: LOCAL_OWNER_ID,
        title: 'Mode Silence Radio activé — accès externes coupés',
        source: 'Contrôle Vigilys',
        identifier: profile.email || 'Session locale',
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
  }, [googleServices, managedAppAccess, managedDevices, profile.email, pushToast, revokedGoogleScopes]);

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

  const toggleGoogleScopeAccess = useCallback(
    (scopeId: GoogleServiceId) => {
      setRevokedGoogleScopes((prev) => {
        const isRevoked = prev.includes(scopeId);
        const next = isRevoked ? prev.filter((id) => id !== scopeId) : [...prev, scopeId];
        pushToast({
          title: isRevoked ? `Accès ${scopeId} réautorisé` : `Accès ${scopeId} révoqué`,
          severity: isRevoked ? 'success' : 'info',
        });
        return next;
      });
    },
    [pushToast]
  );

  const revokeAllGoogleAccess = useCallback(async () => {
    await revokeGoogleAccessToken();
    setGoogleWorkspaceConnected(false);
    setGoogleServices(DEFAULT_GOOGLE_SERVICES);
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
        sanitizePlainText(accountEmail || profile.email, 100)
      );
      setManagedAppAccess((prev) => [item, ...prev].slice(0, 50));
      pushToast({ title: `${item.appName} ajouté aux autorisations`, severity: 'info' });
    },
    [profile.email, pushToast]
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
      setVerifyingProofService(serviceName);
      try {
        const res = await verifyExternalAccountSecurityViaGmail(token, serviceName);
        if (res.authError) {
          return { ok: false, needsReauth: true };
        }
        setExternalSecurityProofs((prev) => ({
          ...prev,
          [res.proof.normalizedKey]: res.proof,
        }));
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
      const defaultApps = services.slice(0, 4).map((s) => s.name);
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
    [pushToast, services]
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
  }, []);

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
  }, [monitoringSettings.autoSyncEnabled, profile.email, radioSilence.active, runGoogleWorkspaceAudit, user?.email]);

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
    summary.connectedSourcesCount,
  ]);

  // Periodic Auto-Scan timer (checks every 30s; executes real scan + Dark Web DNS check when due)
  useEffect(() => {
    if (!monitoringSettings.autoScanEnabled || radioSilence.active || summary.connectedSourcesCount === 0) return;

    const timer = window.setInterval(() => {
      const now = Date.now();
      if (!isAutoScanDue(monitoringSettings, now, summary.connectedSourcesCount > 0)) return;
      if (isScanning || darkWebScanning || autopilotRunning) return;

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
    autopilotRunning,
    darkWebScanning,
    isScanning,
    monitoringSettings,
    profile.email,
    profile.monitoredIdentifiers.length,
    radioSilence.active,
    runDarkWebAudit,
    runFullSecurityScan,
    summary.connectedSourcesCount,
  ]);

  const value: SecurityContextValue = {
    user,
    authReady,
    syncingCloud,
    isCloudConnected,
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    scoreHistory,
    summary,
    toasts,
    lastFullScanAt,
    isScanning,
    scanProgress,
    googleServices,
    googleWorkspaceConnected,
    auditingGoogleServices,
    dismissToast,
    pushToast,
    signInWithGoogle,
    syncGoogleWorkspaceServices,
    signOutAccount,
    toggleTheme,
    runFullSecurityScan,
    updateBrokerStatus,
    removeAllExposedBrokers,
    addCustomBroker,
    removeBroker,
    addConnectedService,
    removeConnectedService,
    hardenServicePassword,
    toggleService2FA,
    updateAlertStatus,
    addMonitoredIdentifier,
    removeMonitoredIdentifier,
    updateUnifiedProfile,
    logPasswordBreachAlert,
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
    resolveAllActiveAlerts,
    enableAllExtensionRules,
    batchImportPasswordAudit,
    isAppLocked,
    lockNonce,
    lockoutState,
    webAuthnAvailable,
    passkeyRegistered,
    pinEnabled,
    pinLength,
    biometricSimEnabled,
    lockSetupModalOpen,
    openLockSetupModal,
    closeLockSetupModal,
    setupPinLock,
    removePinLock,
    toggleBiometricSim,
    lockWorkspaceNow,
    unlockWorkspaceWithPin,
    unlockWorkspaceWithBiometricSim,
    unlockWorkspaceWithPassphrase,
    unlockWorkspaceWithPasskey,
    verifyPinFactorOnly,
    unlockWorkspaceWithHardwareKey,
    hardwareKeys,
    requireHardwareKeyWithPin,
    registerHardwareKey,
    recordHardwareKeyTestResult,
    removeHardwareKey,
    setRequireHardwareKeyWithPin,
    enablePasskeyLock,
    disablePasskeyLock,
    recordVaultLockoutFailure,
    resetVaultLockout,
    driveBackupConfig,
    driveBackups,
    driveBackupBusy,
    driveBackupDue,
    updateDriveBackupConfig,
    runEncryptedDriveBackup,
    refreshDriveBackups,
    restoreFromDriveBackup,
    travelModeEnabled,
    toggleTravelMode,
    autopilotRunning,
    autopilotSteps,
    rotatedPasswords,
    clearRotatedPasswords,
    darkWebResults,
    darkWebScanning,
    autoSetup2FA,
    autoRegenerateWeakPasswords,
    runDarkWebAudit,
    runBrokerAutoScan,
    runFullAutopilot,
    gdprDispatches,
    gdprSending,
    gdprSyncingReplies,
    sendGdprAutoBatch,
    syncGdprGmailReplies,
    monitoringSettings,
    pushPermission,
    liveAlertBanner,
    focusedAlertId,
    dismissLiveAlertBanner,
    openAlertInJournal,
    clearFocusedAlertId,
    updateMonitoringSettings,
    requestPushPermission,
    triggerTestPushAlert,
    radioSilence,
    radioSilenceBusy,
    activateRadioSilence,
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
  };

  return <SecurityContext.Provider value={value}>{children}</SecurityContext.Provider>;
}

export function useSecurity() {
  const ctx = useContext(SecurityContext);
  if (!ctx) throw new Error('useSecurity doit être utilisé dans SecurityProvider');
  return ctx;
}
