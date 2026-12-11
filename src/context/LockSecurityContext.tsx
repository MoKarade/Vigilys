import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { clearGoogleAccessToken, db } from '../firebase';
import {
  deleteHardwareKeyFromCloud,
  loadHardwareKeysFromCloud,
  syncHardwareKeyToCloud,
} from '../utils/cloudRegistriesSync';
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
  verifyHardwareSecurityKey,
  verifyPin,
  type HardwareKeyAttachment,
  type HardwareKeyRecord,
  type LockoutState,
} from '../utils/hardening';
import { clearApiSessionToken } from '../utils/safeApi';
import { verifyVaultPassphrase } from '../utils/security';
import { useToastUi } from './ToastUiContext';

const LOCAL_STORAGE_KEY = 'vigilys_human_v2';
const PASSKEY_STORAGE_KEY = 'vigilys_passkey_id_v1';
const HARDWARE_KEYS_STORAGE_KEY = 'vigilys_fido2_keys_v1';
const REQUIRE_FIDO2_PIN_KEY = 'vigilys_require_fido2_pin_v1';
const TRAVEL_MODE_STORAGE_KEY = 'vigilys_travel_mode_v1';
const PIN_STORAGE_KEY = 'vigilys_pin_hash_v1';
const LOCK_STATE_STORAGE_KEY = 'vigilys_locked_v1';

export interface LockAuthBridge {
  vaultVerifier: string;
  userEmail: string;
  userId?: string;
  isCloudConnected?: boolean;
  onPassphraseUnlocked?: (passphrase: string) => Promise<void> | void;
  onWorkspaceLocked?: () => void;
}

export interface LockSecurityContextValue {
  isAppLocked: boolean;
  lockNonce: number;
  lockoutState: LockoutState;
  webAuthnAvailable: boolean;
  passkeyRegistered: boolean;
  pinEnabled: boolean;
  pinLength: number;
  lockSetupModalOpen: boolean;
  hardwareKeys: HardwareKeyRecord[];
  requireHardwareKeyWithPin: boolean;
  travelModeEnabled: boolean;
  vaultSessionPassphrase: string | null;
  setVaultSessionPassphrase: (passphrase: string | null) => void;
  openLockSetupModal: () => void;
  closeLockSetupModal: () => void;
  setupPinLock: (pin: string) => Promise<void>;
  removePinLock: () => void;
  lockWorkspaceNow: (forceLock?: boolean) => void;
  unlockWorkspaceWithPin: (pin: string) => Promise<boolean>;
  unlockWorkspaceWithPassphrase: (passphrase: string) => Promise<boolean>;
  unlockWorkspaceWithPasskey: () => Promise<boolean>;
  verifyPinFactorOnly: (pin: string) => Promise<boolean>;
  unlockWorkspaceWithHardwareKey: () => Promise<{ ok: boolean; error?: string }>;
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
  toggleTravelMode: () => void;
  syncLockAuthBridge: (bridge: LockAuthBridge) => void;
}

const LockSecurityContext = createContext<LockSecurityContextValue | null>(null);

function readInitialVaultVerifier(): string {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (!raw || raw.length > 2_000_000) return '';
    const parsed = JSON.parse(raw) as { profile?: { vaultVerifier?: unknown } };
    return typeof parsed?.profile?.vaultVerifier === 'string' ? parsed.profile.vaultVerifier : '';
  } catch {
    return '';
  }
}

function readPersistedLockFlag(): boolean {
  try {
    return localStorage.getItem(LOCK_STATE_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writePersistedLockFlag(locked: boolean): void {
  try {
    localStorage.setItem(LOCK_STATE_STORAGE_KEY, locked ? '1' : '0');
  } catch {
    // ignore storage errors
  }
}

export function LockSecurityProvider({ children }: { children: React.ReactNode }) {
  const { pushToast } = useToastUi();

  const [pinHash, setPinHash] = useState<string>(() => {
    try {
      return localStorage.getItem(PIN_STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });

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

  const [travelModeEnabled, setTravelModeEnabled] = useState<boolean>(() => {
    try {
      return localStorage.getItem(TRAVEL_MODE_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  });

  const [hasVaultVerifier, setHasVaultVerifier] = useState<boolean>(() =>
    Boolean(readInitialVaultVerifier())
  );

  const [isAppLocked, setIsAppLockedState] = useState<boolean>(() => {
    const initialHasLock = Boolean(
      (typeof localStorage !== 'undefined' && localStorage.getItem(PIN_STORAGE_KEY)) ||
        (typeof localStorage !== 'undefined' && localStorage.getItem(PASSKEY_STORAGE_KEY)) ||
        readInitialVaultVerifier() ||
        (() => {
          try {
            const raw = localStorage.getItem(HARDWARE_KEYS_STORAGE_KEY);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) && parsed.length > 0;
          } catch {
            return false;
          }
        })()
    );
    return initialHasLock && readPersistedLockFlag();
  });

  const [lockNonce, setLockNonce] = useState(0);
  const [lockoutState, setLockoutState] = useState<LockoutState>(() => createInitialLockoutState());
  const [lockSetupModalOpen, setLockSetupModalOpen] = useState(false);

  // Strictly RAM-only vault passphrase cache; wiped immediately on lock/inactivity/silence
  const [vaultSessionPassphrase, setVaultSessionPassphrase] = useState<string | null>(null);

  const bridgeRef = useRef<LockAuthBridge>({
    vaultVerifier: readInitialVaultVerifier(),
    userEmail: '',
  });
  const hydratedCloudUidRef = useRef<string | null>(null);

  const setAppLocked = useCallback((locked: boolean) => {
    setIsAppLockedState(locked);
    writePersistedLockFlag(locked);
  }, []);

  const syncLockAuthBridge = useCallback(
    (bridge: LockAuthBridge) => {
      bridgeRef.current = bridge;
      const nextHasVerifier = Boolean(bridge.vaultVerifier);
      setHasVaultVerifier(nextHasVerifier);
      if (nextHasVerifier && readPersistedLockFlag()) {
        setIsAppLockedState(true);
      }
      if (bridge.isCloudConnected && bridge.userId && db && hydratedCloudUidRef.current !== bridge.userId) {
        const uid = bridge.userId;
        const firestore = db;
        hydratedCloudUidRef.current = uid;
        void loadHardwareKeysFromCloud(firestore, uid)
          .then((cloudKeys) => {
            setHardwareKeys((prev) => {
              const byId = new Map<string, HardwareKeyRecord>();
              for (const k of cloudKeys) byId.set(k.id, k);
              for (const k of prev) {
                if (!byId.has(k.id)) {
                  byId.set(k.id, k);
                  void syncHardwareKeyToCloud(firestore, uid, k).catch(() => {});
                }
              }
              return Array.from(byId.values()).slice(0, 10);
            });
          })
          .catch(() => {});
      } else if (!bridge.isCloudConnected) {
        hydratedCloudUidRef.current = null;
      }
    },
    []
  );

  const webAuthnAvailable = useMemo(() => isWebAuthnSupported(), []);
  const passkeyRegistered = Boolean(passkeyCredId) || hardwareKeys.length > 0;
  const pinEnabled = Boolean(pinHash);
  const pinLength = useMemo(() => getPinLengthFromHash(pinHash), [pinHash]);
  const hasAnyLockConfigured = Boolean(
    pinEnabled || passkeyRegistered || hardwareKeys.length > 0 || hasVaultVerifier
  );

  useEffect(() => {
    if (!hasAnyLockConfigured && isAppLocked) {
      setAppLocked(false);
    }
  }, [hasAnyLockConfigured, isAppLocked, setAppLocked]);

  useEffect(() => {
    try {
      localStorage.setItem(HARDWARE_KEYS_STORAGE_KEY, JSON.stringify(hardwareKeys));
    } catch {
      // ignore
    }
  }, [hardwareKeys]);

  // Security Hardening: Automatic inactivity lock (5 min) whenever PIN, FIDO2, or Vault key is active
  useEffect(() => {
    if (!hasAnyLockConfigured || isAppLocked) return;
    const triggerLock = () => {
      clearGoogleAccessToken();
      clearApiSessionToken();
      setVaultSessionPassphrase(null);
      bridgeRef.current.onWorkspaceLocked?.();
      setLockNonce((n) => n + 1);
      setAppLocked(true);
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
  }, [hasAnyLockConfigured, isAppLocked, setAppLocked]);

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

  const lockWorkspaceNow = useCallback(
    (forceLock = false) => {
      clearGoogleAccessToken();
      clearApiSessionToken();
      setVaultSessionPassphrase(null);
      bridgeRef.current.onWorkspaceLocked?.();
      setLockNonce((n) => n + 1);
      if (forceLock || hasAnyLockConfigured) {
        setAppLocked(true);
        pushToast({ title: 'Espace verrouillé', severity: 'info' });
      } else {
        setLockSetupModalOpen(true);
      }
    },
    [hasAnyLockConfigured, pushToast, setAppLocked]
  );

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
        setAppLocked(false);
        return true;
      }
      setLockoutState((prev) => recordFailedAttempt(prev));
      return false;
    },
    [lockoutState, pinHash, setAppLocked]
  );

  const unlockWorkspaceWithPassphrase = useCallback(
    async (passphrase: string) => {
      if (isLockedOut(lockoutState)) return false;
      const verifier = bridgeRef.current.vaultVerifier;
      const ok = await verifyVaultPassphrase(passphrase, verifier);
      if (ok) {
        setVaultSessionPassphrase(passphrase);
        setLockoutState(createInitialLockoutState());
        setAppLocked(false);
        await bridgeRef.current.onPassphraseUnlocked?.(passphrase);
        return true;
      }
      setLockoutState((prev) => recordFailedAttempt(prev));
      return false;
    },
    [lockoutState, setAppLocked]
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
    if (isLockedOut(lockoutState)) {
      return { ok: false, error: 'Temporairement verrouillé suite aux échecs.' };
    }
    const ids = [
      ...hardwareKeys.map((k) => k.credentialIdBase64),
      ...(passkeyCredId ? [passkeyCredId] : []),
    ];
    if (ids.length === 0) {
      return { ok: false, error: 'Aucune clé FIDO2 enregistrée.' };
    }
    const res = await verifyHardwareSecurityKey(ids, 'preferred', {
      allowedKeys: hardwareKeys,
    });
    if (res.verified) {
      setLockoutState(createInitialLockoutState());
      setAppLocked(false);
      return { ok: true };
    }
    return { ok: false, error: res.error || 'Vérification FIDO2 refusée.' };
  }, [hardwareKeys, lockoutState, passkeyCredId, setAppLocked]);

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
        bridgeRef.current.userEmail || 'vigilys-user',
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
      if (bridgeRef.current.isCloudConnected && bridgeRef.current.userId && db) {
        void syncHardwareKeyToCloud(db, bridgeRef.current.userId, record).catch(() => {});
      }
      pushToast({ title: `Clé FIDO2 « ${record.label} » enregistrée`, severity: 'success' });
      return { ok: true, record };
    },
    [hardwareKeys, pushToast]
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
            const updated: HardwareKeyRecord = {
              ...k,
              lastTestedAtIso: result.testedAtIso,
              lastTestVerdict: result.verdict,
              lastSignCount: result.signCount,
            };
            if (bridgeRef.current.isCloudConnected && bridgeRef.current.userId && db) {
              void syncHardwareKeyToCloud(db, bridgeRef.current.userId, updated).catch(() => {});
            }
            return updated;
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
      if (bridgeRef.current.isCloudConnected && bridgeRef.current.userId && db) {
        void deleteHardwareKeyFromCloud(db, bridgeRef.current.userId, keyId).catch(() => {});
      }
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
    const credId = await registerLocalPasskey(bridgeRef.current.userEmail || 'vigilys');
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
  }, [pushToast]);

  const disablePasskeyLock = useCallback(() => {
    setPasskeyCredId('');
    try {
      localStorage.removeItem(PASSKEY_STORAGE_KEY);
    } catch {
      // ignore
    }
    pushToast({ title: 'Passkey retirée', severity: 'info' });
  }, [pushToast]);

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

  const value = useMemo<LockSecurityContextValue>(
    () => ({
      isAppLocked,
      lockNonce,
      lockoutState,
      webAuthnAvailable,
      passkeyRegistered,
      pinEnabled,
      pinLength,
      lockSetupModalOpen,
      hardwareKeys,
      requireHardwareKeyWithPin,
      travelModeEnabled,
      vaultSessionPassphrase,
      setVaultSessionPassphrase,
      openLockSetupModal,
      closeLockSetupModal,
      setupPinLock,
      removePinLock,
      lockWorkspaceNow,
      unlockWorkspaceWithPin,
      unlockWorkspaceWithPassphrase,
      unlockWorkspaceWithPasskey,
      verifyPinFactorOnly,
      unlockWorkspaceWithHardwareKey,
      registerHardwareKey,
      recordHardwareKeyTestResult,
      removeHardwareKey,
      setRequireHardwareKeyWithPin,
      enablePasskeyLock,
      disablePasskeyLock,
      recordVaultLockoutFailure,
      resetVaultLockout,
      toggleTravelMode,
      syncLockAuthBridge,
    }),
    [
      isAppLocked,
      lockNonce,
      lockoutState,
      webAuthnAvailable,
      passkeyRegistered,
      pinEnabled,
      pinLength,
      lockSetupModalOpen,
      hardwareKeys,
      requireHardwareKeyWithPin,
      travelModeEnabled,
      vaultSessionPassphrase,
      openLockSetupModal,
      closeLockSetupModal,
      setupPinLock,
      removePinLock,
      lockWorkspaceNow,
      unlockWorkspaceWithPin,
      unlockWorkspaceWithPassphrase,
      unlockWorkspaceWithPasskey,
      verifyPinFactorOnly,
      unlockWorkspaceWithHardwareKey,
      registerHardwareKey,
      recordHardwareKeyTestResult,
      removeHardwareKey,
      setRequireHardwareKeyWithPin,
      enablePasskeyLock,
      disablePasskeyLock,
      recordVaultLockoutFailure,
      resetVaultLockout,
      toggleTravelMode,
      syncLockAuthBridge,
    ]
  );

  return <LockSecurityContext.Provider value={value}>{children}</LockSecurityContext.Provider>;
}

export function useLockSecurity(): LockSecurityContextValue {
  const ctx = useContext(LockSecurityContext);
  if (!ctx) throw new Error('useLockSecurity doit être utilisé dans LockSecurityProvider');
  return ctx;
}
