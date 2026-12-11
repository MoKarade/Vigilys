import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeftRight,
  CheckCircle2,
  CloudUpload,
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  Lock,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { db } from '../firebase';
import {
  loadSealedTotpAccountsFromCloud,
  syncSealedTotpAccountsToCloud,
} from '../utils/cloudRegistriesSync';
import { bytesToHex } from '../utils/encoding';
import { copySecretWithAutoWipe } from '../utils/hardening';
import {
  buildOtpAuthUri,
  decryptVaultPayload,
  encryptVaultPayload,
  generateBase32Secret,
  generateRecoveryCodes,
  generateTotp,
  verifyTotp,
  type TotpAlgorithm,
  type TotpDigits,
} from '../utils/security';
import {
  COMPATIBLE_AUTHENTICATOR_APPS,
  createTotpAccount,
  encodeGoogleAuthMigrationUri,
  exportBulkOtpUris,
  getAccountOtpUri,
  normalizeBase32Secret,
  parseBulkOtpInput,
  parseOtpAuthInput,
  runRfc6238CompatibilityProof,
  UNIVERSAL_2FA_PRESETS,
  type Market2FACategory,
  type Rfc6238ProofResult,
  type TotpAccount,
  type TotpPeriod,
} from '../utils/universal2fa';
import { LocalQrCode } from './LocalQrCode';
import { VisualRing } from './VisualRing';
import { WebAuthnInteractiveTester } from './WebAuthnInteractiveTester';

const TOTP_ACCOUNTS_KEY = 'vigilys_totp_accounts_v1';
const TOTP_LOCAL_UNLOCK_KEY = 'vigilys_totp_local_key_v1';

interface EncryptedTotpStore {
  version: 1;
  cipher: 'AES-256-GCM';
  iv: string;
  salt: string;
  ciphertext: string;
}

function generateRandomHex256(): string {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function getOrCreateLocalUnlockKey(): string {
  try {
    const existing = localStorage.getItem(TOTP_LOCAL_UNLOCK_KEY);
    if (existing && existing.length >= 32) return existing;
    const created = generateRandomHex256();
    localStorage.setItem(TOTP_LOCAL_UNLOCK_KEY, created);
    return created;
  } catch {
    return generateRandomHex256();
  }
}

function getExistingLocalUnlockKey(): string | null {
  try {
    const existing = localStorage.getItem(TOTP_LOCAL_UNLOCK_KEY);
    return existing && existing.length >= 32 ? existing : null;
  } catch {
    return null;
  }
}

function isEncryptedTotpStore(val: unknown): val is EncryptedTotpStore {
  if (!val || typeof val !== 'object') return false;
  const obj = val as Record<string, unknown>;
  return (
    obj.version === 1 &&
    obj.cipher === 'AES-256-GCM' &&
    typeof obj.iv === 'string' &&
    typeof obj.salt === 'string' &&
    typeof obj.ciphertext === 'string'
  );
}

async function persistEncryptedTotpAccounts(
  accounts: TotpAccount[],
  passphrase: string
): Promise<void> {
  const blob = await encryptVaultPayload(JSON.stringify(accounts.slice(0, 80)), passphrase);
  const store: EncryptedTotpStore = {
    version: 1,
    cipher: 'AES-256-GCM',
    iv: blob.iv,
    salt: blob.salt,
    ciphertext: blob.ciphertext,
  };
  localStorage.setItem(TOTP_ACCOUNTS_KEY, JSON.stringify(store));
}

export function UniversalTwoFactorTool() {
  const {
    user,
    profile,
    unsealedTwoFactorSecret,
    isCloudConnected,
    vaultSessionPassphrase,
    encryptedTotpBundle,
    saveEncryptedTotpBundle,
    saveTwoFactorSetup,
    autoSetup2FA,
    addVaultItem,
    pushToast,
  } = useSecurity();

  const [secret, setSecret] = useState(() => {
    if (unsealedTwoFactorSecret) return unsealedTwoFactorSecret;
    if (profile.twoFactorSecret && !profile.twoFactorSecret.startsWith('enc.')) {
      return profile.twoFactorSecret;
    }
    return generateBase32Secret(20);
  });
  const prevUnsealedRef = useRef(unsealedTwoFactorSecret);

  const [liveCode, setLiveCode] = useState('------');
  const [secondsLeft, setSecondsLeft] = useState(30);
  const [verifyInput, setVerifyInput] = useState('');
  const [verifyError, setVerifyError] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [autoBusy, setAutoBusy] = useState(false);
  const [showMainQr, setShowMainQr] = useState(false);
  const [maskCodes, setMaskCodes] = useState(false);

  // Encrypted local TOTP store state
  const [accounts, setAccounts] = useState<TotpAccount[]>([]);
  const [accountsLoaded, setAccountsLoaded] = useState(false);
  const [storeLocked, setStoreLocked] = useState(false);
  const [manualUnlockPass, setManualUnlockPass] = useState('');
  const [manualUnlockError, setManualUnlockError] = useState('');
  const [customStorePassphrase, setCustomStorePassphrase] = useState<string | null>(null);

  const [accountCodes, setAccountCodes] = useState<Record<string, { code: string; rem: number }>>(
    {}
  );
  const [openQrId, setOpenQrId] = useState<string | null>(null);

  // Market directory filter & custom form
  const [marketSearch, setMarketSearch] = useState('');
  const [marketCategory, setMarketCategory] = useState<'Tous' | Market2FACategory>('Tous');
  const [newIssuer, setNewIssuer] = useState('');
  const [newKeyOrUri, setNewKeyOrUri] = useState('');
  const [newAlgo, setNewAlgo] = useState<TotpAlgorithm>('SHA-1');
  const [newDigits, setNewDigits] = useState<TotpDigits>(6);
  const [newPeriod, setNewPeriod] = useState<TotpPeriod>(30);
  const [selectedPresetHint, setSelectedPresetHint] = useState<{
    issuer: string;
    setupUrl?: string;
  } | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const keyInputRef = useRef<HTMLInputElement | null>(null);

  // Market Sync / Migration drawer
  const [syncPanelOpen, setSyncPanelOpen] = useState(false);
  const [bulkImportText, setBulkImportText] = useState('');
  const [showExportMigrationQr, setShowExportMigrationQr] = useState(false);

  // Encrypted cloud backup
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupOpen, setBackupOpen] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);

  // RFC 6238 Proof
  const [proof, setProof] = useState<Rfc6238ProofResult | null>(null);
  const [proving, setProving] = useState(false);

  const lastSyncedCloudPayloadRef = useRef<string>('');
  const [cloudSyncStatus, setCloudSyncStatus] = useState<'idle' | 'synced' | 'locked' | 'local'>(
    'local'
  );

  const effectiveStoreKey = vaultSessionPassphrase || customStorePassphrase;

  // Load & transparently migrate legacy plaintext vigilys_totp_accounts_v1 -> AES-256-GCM
  useEffect(() => {
    let cancelled = false;
    const loadEncryptedStore = async () => {
      try {
        const raw = localStorage.getItem(TOTP_ACCOUNTS_KEY);
        if (!raw) {
          if (!cancelled) {
            setAccounts([]);
            setStoreLocked(false);
            setAccountsLoaded(true);
          }
          return;
        }
        const parsed = JSON.parse(raw) as unknown;

        // Transparent migration from legacy plaintext array
        if (Array.isArray(parsed)) {
          const migrated = parsed.slice(0, 80) as TotpAccount[];
          const key = effectiveStoreKey || getOrCreateLocalUnlockKey();
          await persistEncryptedTotpAccounts(migrated, key);
          if (!cancelled) {
            setAccounts(migrated);
            setStoreLocked(false);
            setAccountsLoaded(true);
          }
          return;
        }

        if (isEncryptedTotpStore(parsed)) {
          const candidateKeys: string[] = [];
          if (effectiveStoreKey) candidateKeys.push(effectiveStoreKey);
          const localKey = getExistingLocalUnlockKey();
          if (localKey && localKey !== effectiveStoreKey) candidateKeys.push(localKey);

          for (const key of candidateKeys) {
            try {
              const decrypted = await decryptVaultPayload(
                { iv: parsed.iv, salt: parsed.salt, ciphertext: parsed.ciphertext },
                key
              );
              const list = JSON.parse(decrypted);
              if (Array.isArray(list)) {
                const safeList = list.slice(0, 80) as TotpAccount[];
                // If unlocked via localKey while a vault passphrase is now active, upgrade encryption to vault passphrase
                if (effectiveStoreKey && key !== effectiveStoreKey) {
                  await persistEncryptedTotpAccounts(safeList, effectiveStoreKey);
                }
                if (!cancelled) {
                  setAccounts(safeList);
                  setStoreLocked(false);
                  setAccountsLoaded(true);
                }
                return;
              }
            } catch {
              // try next key
            }
          }

          if (!cancelled) {
            setStoreLocked(true);
            setAccountsLoaded(false);
          }
          return;
        }
      } catch {
        // ignore corrupted storage
      }
      if (!cancelled) {
        setAccounts([]);
        setStoreLocked(false);
        setAccountsLoaded(true);
      }
    };

    void loadEncryptedStore();
    return () => {
      cancelled = true;
    };
  }, [effectiveStoreKey]);

  // Persist AES-256-GCM encrypted TOTP accounts locally AND sync encrypted bundle to Firestore
  useEffect(() => {
    if (!accountsLoaded || storeLocked) return;
    const key = effectiveStoreKey || getOrCreateLocalUnlockKey();
    void persistEncryptedTotpAccounts(accounts, key).catch(() => {
      // ignore storage quota errors
    });

    if (!isCloudConnected) {
      setCloudSyncStatus('local');
      return;
    }
    if (!vaultSessionPassphrase) {
      setCloudSyncStatus('locked');
      return;
    }

    const canonical = JSON.stringify(
      accounts.slice(0, 80).map((a) => ({ id: a.id, issuer: a.issuer, secret: a.secret }))
    );
    if (canonical === lastSyncedCloudPayloadRef.current) {
      setCloudSyncStatus('synced');
      return;
    }

    let cancelled = false;
    void (async () => {
      try {
        const blob = await encryptVaultPayload(
          JSON.stringify(accounts.slice(0, 80)),
          vaultSessionPassphrase
        );
        if (cancelled) return;
        lastSyncedCloudPayloadRef.current = canonical;
        await saveEncryptedTotpBundle({
          cipher: 'AES-256-GCM',
          iv: blob.iv,
          salt: blob.salt,
          ciphertext: blob.ciphertext,
          accountCount: Math.min(80, accounts.length),
        });
        if (user && db) {
          await syncSealedTotpAccountsToCloud(db, user.uid, accounts, vaultSessionPassphrase);
        }
        if (!cancelled) setCloudSyncStatus('synced');
      } catch {
        // ignore transient encryption/upload failure
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [
    accounts,
    accountsLoaded,
    storeLocked,
    effectiveStoreKey,
    isCloudConnected,
    vaultSessionPassphrase,
    saveEncryptedTotpBundle,
    user,
  ]);

  // Hydrate & merge cloud encrypted TOTP bundle when unlocked on another device
  useEffect(() => {
    if (!isCloudConnected) {
      setCloudSyncStatus('local');
      return;
    }
    if (!vaultSessionPassphrase) {
      setCloudSyncStatus('locked');
      return;
    }
    if (!encryptedTotpBundle || !accountsLoaded || storeLocked) return;

    let cancelled = false;
    void (async () => {
      try {
        const decrypted = await decryptVaultPayload(
          {
            iv: encryptedTotpBundle.iv,
            salt: encryptedTotpBundle.salt,
            ciphertext: encryptedTotpBundle.ciphertext,
          },
          vaultSessionPassphrase
        );
        const cloudList = JSON.parse(decrypted);
        if (!Array.isArray(cloudList) || cancelled) return;
        const safeCloud = cloudList.slice(0, 80) as TotpAccount[];
        const sealedAccounts =
          user && db
            ? await loadSealedTotpAccountsFromCloud(db, user.uid, vaultSessionPassphrase).catch(() => [])
            : [];

        const mergedById = new Map<string, TotpAccount>();
        for (const acc of accounts) {
          if (acc?.id) mergedById.set(acc.id, acc);
        }
        for (const acc of [...safeCloud, ...sealedAccounts]) {
          if (acc?.id && !mergedById.has(acc.id)) {
            mergedById.set(acc.id, acc);
          }
        }
        const merged = Array.from(mergedById.values()).slice(0, 80);
        const currentCanonical = JSON.stringify(
          accounts.slice(0, 80).map((a) => ({ id: a.id, issuer: a.issuer, secret: a.secret }))
        );
        const mergedCanonical = JSON.stringify(
          merged.map((a) => ({ id: a.id, issuer: a.issuer, secret: a.secret }))
        );

        lastSyncedCloudPayloadRef.current = mergedCanonical;
        setCloudSyncStatus('synced');
        if (!cancelled && mergedCanonical !== currentCanonical) {
          setAccounts(merged);
        }
      } catch {
        if (!cancelled) setCloudSyncStatus('locked');
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [
    accounts,
    accountsLoaded,
    encryptedTotpBundle,
    isCloudConnected,
    storeLocked,
    vaultSessionPassphrase,
  ]);

  // Sync `secret` strictly from unsealed RAM secret (never expose sealed `enc.*` string as TOTP key)
  useEffect(() => {
    if (unsealedTwoFactorSecret && unsealedTwoFactorSecret !== prevUnsealedRef.current) {
      prevUnsealedRef.current = unsealedTwoFactorSecret;
      setSecret(unsealedTwoFactorSecret);
    }
  }, [unsealedTwoFactorSecret]);

  // Multi-algorithm RFC 6238 live tick — pauses when document.hidden === true, refreshes immediately on return
  useEffect(() => {
    let active = true;
    const tick = async () => {
      if (document.hidden) return;
      const now = Date.now();
      const rem30 = 30 - (Math.floor(now / 1000) % 30);
      const [mainCode, ...others] = await Promise.all([
        generateTotp(secret, now, 30, 'SHA-1', 6),
        ...accounts.map(async (acc) => {
          const period = acc.period || 30;
          const rem = period - (Math.floor(now / 1000) % period);
          const code = await generateTotp(
            acc.secret,
            now,
            period,
            acc.algorithm || 'SHA-1',
            acc.digits || 6
          );
          return [acc.id, { code, rem }] as const;
        }),
      ]);
      if (active) {
        setSecondsLeft(rem30);
        setLiveCode(mainCode);
        setAccountCodes(Object.fromEntries(others));
      }
    };

    const onVisibility = () => {
      if (document.hidden) {
        setMaskCodes(true);
      } else {
        void tick();
      }
    };

    document.addEventListener('visibilitychange', onVisibility);
    void tick();
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void tick();
      }
    }, 1000);

    return () => {
      active = false;
      document.removeEventListener('visibilitychange', onVisibility);
      window.clearInterval(timer);
    };
  }, [secret, accounts]);

  const filteredPresets = useMemo(() => {
    const q = marketSearch.trim().toLowerCase();
    return UNIVERSAL_2FA_PRESETS.filter((p) => {
      if (marketCategory !== 'Tous' && p.category !== marketCategory) return false;
      if (q && !p.issuer.toLowerCase().includes(q) && !p.category.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [marketSearch, marketCategory]);

  const migrationExportUri = useMemo(() => {
    if (accounts.length === 0) return '';
    return encodeGoogleAuthMigrationUri(accounts);
  }, [accounts]);

  const handleManualStoreUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualUnlockPass) return;
    setManualUnlockError('');
    try {
      const raw = localStorage.getItem(TOTP_ACCOUNTS_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (isEncryptedTotpStore(parsed)) {
        await decryptVaultPayload(
          { iv: parsed.iv, salt: parsed.salt, ciphertext: parsed.ciphertext },
          manualUnlockPass
        );
        setCustomStorePassphrase(manualUnlockPass);
        setManualUnlockPass('');
      }
    } catch {
      setManualUnlockError('Phrase maîtresse incorrecte.');
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await verifyTotp(secret, verifyInput);
    if (!ok) {
      setVerifyError('Code invalide');
      return;
    }
    setVerifyError('');
    const codes = generateRecoveryCodes(6);
    setRecoveryCodes(codes);
    await saveTwoFactorSetup(true, secret, codes.length);
    setVerifyInput('');
  };

  const handleAutoSetup = async () => {
    setAutoBusy(true);
    try {
      const res = await autoSetup2FA();
      setSecret(res.secret);
      setRecoveryCodes(res.recoveryCodes);
    } finally {
      setAutoBusy(false);
    }
  };

  const handleRunProof = async () => {
    setProving(true);
    try {
      const res = await runRfc6238CompatibilityProof(secret);
      setProof(res);
      pushToast({
        title:
          res.vectorPassed && res.sha256VectorPassed && res.liveRoundTripPassed
            ? 'RFC 6238 SHA-1 & SHA-256 validés'
            : 'Échec vérification TOTP',
        severity: res.vectorPassed ? 'success' : 'critical',
      });
    } finally {
      setProving(false);
    }
  };

  // Presets NEVER invent a fake random secret: pre-fill service name & prompt for the service's REAL secret/QR
  const handleSelectPreset = (issuer: string, setupUrl?: string) => {
    setNewIssuer(issuer);
    setNewKeyOrUri('');
    setFormError(null);
    setSelectedPresetHint({ issuer, setupUrl });
    window.requestAnimationFrame(() => keyInputRef.current?.focus());
  };

  const handleAddCustom = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const trimmed = newKeyOrUri.trim();

    if (trimmed.toLowerCase().startsWith('otpauth-migration://')) {
      const imported = parseBulkOtpInput(trimmed);
      if (imported.length === 0) {
        setFormError('URI de migration Google Authenticator invalide.');
        return;
      }
      const created = imported.map((item) =>
        createTotpAccount(item.issuer, item.accountName, item.secret, {
          algorithm: item.algorithm,
          digits: item.digits,
          period: item.period,
        })
      );
      setAccounts((prev) => [...created, ...prev].slice(0, 80));
      setNewKeyOrUri('');
      setNewIssuer('');
      setSelectedPresetHint(null);
      pushToast({
        title: `${created.length} compte(s) synchronisés depuis Google Authenticator`,
        severity: 'success',
      });
      return;
    }

    if (!trimmed) {
      setFormError(
        `Collez la vraie clé Base32 ou le lien otpauth:// fourni par ${
          newIssuer.trim() || 'le service'
        } (aucun secret factice n’est généré pour un site externe).`
      );
      keyInputRef.current?.focus();
      return;
    }

    const parsed = parseOtpAuthInput(trimmed);
    const normalizedSecret = parsed ? parsed.secret : normalizeBase32Secret(trimmed);
    if (normalizedSecret.length < 10) {
      setFormError(
        'Clé Base32 invalide : fournissez au moins 10 caractères Base32 (A-Z, 2-7) ou un lien otpauth:// valide.'
      );
      return;
    }

    const created = createTotpAccount(
      parsed?.issuer || newIssuer.trim() || 'Service',
      parsed?.accountName || profile.email || 'mon-compte',
      trimmed,
      {
        algorithm: parsed?.algorithm || newAlgo,
        digits: parsed?.digits || newDigits,
        period: parsed?.period || newPeriod,
      }
    );
    setAccounts((prev) => [created, ...prev].slice(0, 80));
    setOpenQrId(created.id);
    setNewIssuer('');
    setNewKeyOrUri('');
    setSelectedPresetHint(null);
    pushToast({ title: `2FA ${created.issuer} ajouté et chiffré`, severity: 'success' });
  };

  const handleBulkImport = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseBulkOtpInput(bulkImportText);
    if (parsed.length === 0) {
      pushToast({
        title: 'Aucun URI otpauth:// ou otpauth-migration:// valide détecté',
        severity: 'warning',
      });
      return;
    }
    const created = parsed.map((item) =>
      createTotpAccount(item.issuer, item.accountName, item.secret, {
        algorithm: item.algorithm,
        digits: item.digits,
        period: item.period,
      })
    );
    setAccounts((prev) => [...created, ...prev].slice(0, 80));
    setBulkImportText('');
    pushToast({
      title: `${created.length} compte(s) 2FA importés`,
      severity: 'success',
    });
  };

  const handleEncryptedVaultBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (accounts.length === 0 || backupPassphrase.length < 10) {
      pushToast({
        title: 'Phrase secrète de 10+ caractères requise',
        severity: 'warning',
      });
      return;
    }
    setBackupBusy(true);
    try {
      const payload = exportBulkOtpUris(accounts);
      const blob = await encryptVaultPayload(payload, backupPassphrase);
      await addVaultItem({
        title: `Sauvegarde 2FA (${accounts.length} comptes)`,
        category: 'recovery',
        fileName: `vigilys-2fa-${new Date().toISOString().slice(0, 10)}.enc`,
        mimeType: 'text/plain',
        sizeBytes: new TextEncoder().encode(payload).length,
        cipher: 'AES-256-GCM',
        iv: blob.iv,
        salt: blob.salt,
        ciphertext: blob.ciphertext,
      });
      setBackupPassphrase('');
      setBackupOpen(false);
    } finally {
      setBackupBusy(false);
    }
  };

  const copySecret = async (val: string, label: string) => {
    const ok = await copySecretWithAutoWipe(val);
    pushToast({
      title: ok ? `${label} copié · effacé dans 30s` : 'Copie bloquée',
      severity: ok ? 'success' : 'warning',
    });
  };

  const otpUri = buildOtpAuthUri(profile.email || 'vigilys', secret, 'Vigilys');

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Primary Vigilys 2FA + Local Scannable QR + RFC 6238 Proof */}
        <section className="lg:col-span-5 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 flex flex-col items-center gap-5 text-center">
          <div className="w-full flex items-center justify-between">
            <span className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
              Vigilys · TOTP
            </span>
            <button
              type="button"
              onClick={() => setMaskCodes((v) => !v)}
              aria-label={maskCodes ? 'Afficher les codes 2FA' : 'Masquer les codes 2FA'}
              className="inline-flex items-center gap-1.5 text-xs text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer"
            >
              {maskCodes ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>{maskCodes ? 'Afficher' : 'Masquer'}</span>
            </button>
          </div>

          <VisualRing
            value={Math.round((secondsLeft / 30) * 100)}
            size={144}
            strokeWidth={7}
            icon={
              <div className="flex flex-col items-center">
                <span className="font-mono text-2xl font-semibold tracking-widest tabular-nums text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {maskCodes ? '••••••' : liveCode}
                </span>
                <span className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] mt-1">
                  {secondsLeft}s
                </span>
              </div>
            }
          />

          <div className="flex flex-wrap items-center justify-center gap-1.5">
            <code className="px-3 py-1.5 rounded-xl text-[11px] font-mono tracking-wider bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] text-[#1F1D1A] dark:text-[#CFC8BC]">
              {maskCodes ? '••••••••••••••••••••' : secret}
            </code>
            <button
              type="button"
              onClick={() => setShowMainQr((v) => !v)}
              aria-label="Afficher le QR Code 2FA"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#FAF8F4] dark:bg-[#1F1D1A] border border-[#E7E1D6] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-white cursor-pointer"
            >
              <QrCode className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void copySecret(otpUri, 'URI 2FA')}
              aria-label="Copier clé TOTP"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#FAF8F4] dark:bg-[#1F1D1A] border border-[#E7E1D6] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-white cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setSecret(generateBase32Secret(20))}
              aria-label="Nouvelle clé"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#FAF8F4] dark:bg-[#1F1D1A] border border-[#E7E1D6] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-white cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {showMainQr && !maskCodes && (
            <LocalQrCode value={otpUri} label="QR Code 2FA Vigilys" />
          )}
          {showMainQr && maskCodes && (
            <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
              QR Code masqué en mode confidentialité.
            </p>
          )}

          {profile.twoFactorEnabled ? (
            <div className="space-y-3 w-full">
              <div className="inline-flex items-center gap-2 text-sm font-medium text-[#1F5E43] dark:text-[#38C693]">
                <ShieldCheck className="w-4 h-4" />
                <span>2FA active · SHA-1 / SHA-256 / SHA-512</span>
              </div>
              {recoveryCodes.length > 0 && (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                    {recoveryCodes.map((c) => (
                      <code
                        key={c}
                        className="py-1.5 rounded-xl text-[11px] font-mono bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] text-[#1F1D1A] dark:text-[#CFC8BC]"
                      >
                        {maskCodes ? '••••-••••' : c}
                      </code>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => void copySecret(recoveryCodes.join('\n'), 'Codes secours')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#1F5E43] dark:text-[#38C693] cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Copier les codes de secours</span>
                  </button>
                </div>
              )}
              <div>
                <button
                  type="button"
                  onClick={() => void saveTwoFactorSetup(false, secret, 0)}
                  className="px-4 py-1.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer"
                >
                  Désactiver
                </button>
              </div>
            </div>
          ) : (
            <div className="w-full max-w-xs space-y-3">
              <button
                type="button"
                onClick={() => void handleAutoSetup()}
                disabled={autoBusy}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-50"
              >
                <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{autoBusy ? 'Activation...' : 'Activer 2FA en 1 clic'}</span>
              </button>

              <form
                onSubmit={(e) => void handleVerify(e)}
                className="flex flex-col gap-2 pt-2 border-t border-[#E7E1D6] dark:border-[#26231F]"
              >
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={verifyInput}
                  onChange={(e) => setVerifyInput(e.target.value)}
                  placeholder="Ou saisir le code à 6 chiffres"
                  aria-label="Code 2FA à 6 chiffres"
                  className="text-center font-mono tracking-widest px-4 py-2 text-xs rounded-full border border-[#DDD6C9] dark:border-[#2E2A25] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9]"
                />
                {verifyError && (
                  <p className="text-xs text-[#B83824] dark:text-[#E57A61]">{verifyError}</p>
                )}
                <button
                  type="submit"
                  className="py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] cursor-pointer"
                >
                  Vérifier le code
                </button>
              </form>
            </div>
          )}

          {/* Cryptographic RFC 6238 Proof */}
          <div className="w-full pt-4 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-2.5">
            <button
              type="button"
              onClick={() => void handleRunProof()}
              disabled={proving}
              className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer"
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              <span>{proving ? 'Vérification...' : 'Prouver standard RFC 6238'}</span>
            </button>

            {proof && (
              <div className="p-3 rounded-2xl bg-[#1F5E43]/10 dark:bg-[#38C693]/10 border border-[#1F5E43]/25 dark:border-[#38C693]/25 text-left space-y-1 text-[11px] font-mono">
                <p className="text-[#1F5E43] dark:text-[#38C693] font-semibold">
                  SHA-1 ({proof.computedCode}) &amp; SHA-256 :{' '}
                  {proof.vectorPassed && proof.sha256VectorPassed ? 'VALIDÉS' : 'ERREUR'}
                </p>
                <p className="text-[#5C554D] dark:text-[#CFC8BC] font-sans">
                  Compatible bit pour bit avec {COMPATIBLE_AUTHENTICATOR_APPS.slice(0, 6).join(', ')}{' '}
                  et toutes les apps TOTP du marché.
                </p>
              </div>
            )}
          </div>
        </section>

        {/* Right: Universal Market 2FA Directory + Encrypted Storage */}
        <section className="lg:col-span-7 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                2FA Universel · Toutes les apps ({accounts.length})
              </h2>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                Stockage local chiffré AES-256-GCM · Compatible Google Authenticator, Aegis, 2FAS, Bitwarden et 1Password.
              </p>
              {isCloudConnected && (
                <p className="text-[11px] font-mono text-[var(--accent)]">
                  {cloudSyncStatus === 'synced'
                    ? 'Sync cloud chiffrée active (multi-appareils)'
                    : 'Déverrouillez le coffre pour la sync cloud multi-appareils'}
                </p>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setSyncPanelOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
                  syncPanelOpen
                    ? 'bg-[#1F5E43]/15 border-[#1F5E43]/40 text-[#1F5E43] dark:bg-[#38C693]/15 dark:border-[#38C693]/40 dark:text-[#38C693]'
                    : 'border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A]'
                }`}
              >
                <ArrowLeftRight className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sync apps 2FA</span>
              </button>

              {accounts.length > 0 && (
                <button
                  type="button"
                  onClick={() => setBackupOpen((v) => !v)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer"
                >
                  <CloudUpload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Coffre cloud</span>
                </button>
              )}
            </div>
          </div>

          {/* Unlock prompt when encrypted TOTP store is locked behind vault passphrase */}
          {storeLocked && (
            <form
              onSubmit={(e) => void handleManualStoreUnlock(e)}
              className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#1F5E43]/35 dark:border-[#38C693]/35 space-y-2.5"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                <Lock className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                <span>Vos comptes 2FA sont chiffrés (AES-256-GCM)</span>
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="password"
                  value={manualUnlockPass}
                  onChange={(e) => setManualUnlockPass(e.target.value)}
                  placeholder="Phrase maîtresse pour déchiffrer vos clés 2FA"
                  aria-label="Phrase maîtresse pour déchiffrer les comptes 2FA"
                  className="flex-1 px-4 py-2 text-xs rounded-full bg-white dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
                />
                <button
                  type="submit"
                  className="px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer"
                >
                  Déchiffrer
                </button>
              </div>
              {manualUnlockError && (
                <p className="text-xs text-[#B83824] dark:text-[#E57A61]">{manualUnlockError}</p>
              )}
            </form>
          )}

          {/* Sync / Migration Panel */}
          {syncPanelOpen && (
            <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#1F5E43]/30 dark:border-[#38C693]/30 space-y-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  Importer ou exporter vers n’importe quelle app du marché
                </p>
                <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                  Collez un lien{' '}
                  <code className="font-mono text-[#1F5E43] dark:text-[#38C693]">
                    otpauth-migration://
                  </code>{' '}
                  (export QR Google Authenticator) ou des lignes{' '}
                  <code className="font-mono text-[#1F5E43] dark:text-[#38C693]">
                    otpauth://totp/
                  </code>
                  .
                </p>
              </div>

              <form onSubmit={handleBulkImport} className="space-y-2">
                <textarea
                  rows={3}
                  value={bulkImportText}
                  onChange={(e) => setBulkImportText(e.target.value)}
                  placeholder="otpauth-migration://offline?data=... ou plusieurs lignes otpauth://totp/..."
                  aria-label="Import groupé d'URI 2FA"
                  className="w-full px-3.5 py-2.5 text-xs font-mono rounded-2xl bg-white dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer"
                  >
                    Importer maintenant
                  </button>
                  {accounts.length > 0 && (
                    <>
                      <button
                        type="button"
                        onClick={() => setShowExportMigrationQr((v) => !v)}
                        className="px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:bg-white dark:hover:bg-[#1F1D1A] cursor-pointer"
                      >
                        {showExportMigrationQr
                          ? 'Masquer QR Google Auth'
                          : 'QR Export Google Auth'}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void copySecret(exportBulkOtpUris(accounts), 'Export URI 2FA')
                        }
                        className="px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-white dark:hover:bg-[#1F1D1A] cursor-pointer"
                      >
                        Copier toutes les URI
                      </button>
                    </>
                  )}
                </div>
              </form>

              {showExportMigrationQr && migrationExportUri && !maskCodes && (
                <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] flex flex-col sm:flex-row items-center gap-4">
                  <LocalQrCode
                    value={migrationExportUri}
                    size={168}
                    label="QR Code migration Google Authenticator"
                  />
                  <div className="text-xs text-[#5C554D] dark:text-[#CFC8BC] space-y-1.5">
                    <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                      Scanner depuis Google Authenticator, Aegis ou 2FAS
                    </p>
                    <p>
                      Ce QR code hors-ligne transfère simultanément vos {accounts.length} comptes 2FA
                      en format Protobuf standard sans passer par aucun serveur.
                    </p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Encrypted Firestore Vault Cloud Backup */}
          {backupOpen && accounts.length > 0 && (
            <form
              onSubmit={(e) => void handleEncryptedVaultBackup(e)}
              className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#DDD6C9] dark:border-[#2E2A25] flex flex-col sm:flex-row gap-2"
            >
              <input
                type="password"
                value={backupPassphrase}
                onChange={(e) => setBackupPassphrase(e.target.value)}
                placeholder="Phrase secrète du Coffre AES-256-GCM (10+ car.)"
                aria-label="Phrase secrète pour chiffrer les clés 2FA"
                className="flex-1 px-4 py-2 text-xs rounded-full bg-white dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              />
              <button
                type="submit"
                disabled={backupBusy}
                className="px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-50"
              >
                {backupBusy ? 'Chiffrement...' : 'Sauvegarder chiffré'}
              </button>
            </form>
          )}

          {/* Searchable 44-App Market Directory */}
          <div className="space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Search
                  className="w-3.5 h-3.5 text-[#5C554D] dark:text-[#A39B8F] absolute left-3.5 top-1/2 -translate-y-1/2"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={marketSearch}
                  onChange={(e) => setMarketSearch(e.target.value)}
                  placeholder="Rechercher parmi 44+ apps (Apple, Stripe, Revolut, Binance, Steam...)"
                  aria-label="Rechercher une application 2FA"
                  className="w-full pl-9 pr-4 py-2 text-xs rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
                />
              </div>

              <select
                value={marketCategory}
                onChange={(e) =>
                  setMarketCategory(e.target.value as 'Tous' | Market2FACategory)
                }
                aria-label="Catégorie d'applications 2FA"
                className="px-3.5 py-2 text-xs rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              >
                <option value="Tous">Toutes catégories</option>
                <option value="Cloud & Tech">Cloud &amp; Tech</option>
                <option value="Finance & Banques">Finance &amp; Banques</option>
                <option value="Crypto">Crypto</option>
                <option value="Réseaux sociaux">Réseaux sociaux</option>
                <option value="Gaming">Gaming</option>
                <option value="Productivité">Productivité</option>
              </select>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 max-h-40 overflow-y-auto pr-1">
              {(marketSearch.trim() || marketCategory !== 'Tous'
                ? filteredPresets
                : filteredPresets.slice(0, 8)
              ).map((p) => (
                <button
                  key={p.issuer}
                  type="button"
                  onClick={() => handleSelectPreset(p.issuer, p.setupUrl)}
                  className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl text-xs font-medium bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#38C693]/60 transition-colors cursor-pointer"
                >
                  <span className="truncate">{p.issuer}</span>
                  <Plus className="w-3 h-3 text-[#1F5E43] dark:text-[#38C693] shrink-0" aria-hidden="true" />
                </button>
              ))}
            </div>
            {!marketSearch.trim() && marketCategory === 'Tous' && filteredPresets.length > 8 && (
              <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                +{filteredPresets.length - 8} autres services disponibles via la recherche ou le filtre catégorie
              </p>
            )}
          </div>

          {/* Preset Prompt Banner when a user selects a service */}
          {selectedPresetHint && (
            <div className="p-3.5 rounded-2xl bg-[#1F5E43]/10 dark:bg-[#38C693]/10 border border-[#1F5E43]/30 dark:border-[#38C693]/30 flex flex-wrap items-center justify-between gap-2 text-xs">
              <p className="text-[#1F1D1A] dark:text-[#F2EFE9]">
                Service sélectionné : <strong>{selectedPresetHint.issuer}</strong>. Collez ci-dessous
                la vraie clé secrète (Base32 ou <code className="font-mono">otpauth://</code>) affichée
                par {selectedPresetHint.issuer}.
              </p>
              {selectedPresetHint.setupUrl && (
                <a
                  href={selectedPresetHint.setupUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold text-[#1F5E43] dark:text-[#38C693] hover:underline shrink-0"
                >
                  <span>Réglages 2FA {selectedPresetHint.issuer}</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>
          )}

          {/* Custom App Form with Algorithm / Digits / Period */}
          <form
            onSubmit={handleAddCustom}
            className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-2.5"
          >
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <input
                type="text"
                value={newIssuer}
                onChange={(e) => setNewIssuer(e.target.value)}
                placeholder="Nom du site / app"
                aria-label="Nom du site ou de l'application"
                className="sm:col-span-4 px-3.5 py-2 text-xs rounded-full border border-[#DDD6C9] dark:border-[#2E2A25] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9]"
              />
              <input
                ref={keyInputRef}
                type="text"
                value={newKeyOrUri}
                onChange={(e) => {
                  setNewKeyOrUri(e.target.value);
                  setFormError(null);
                }}
                placeholder="Clé Base32 réelle, otpauth:// ou otpauth-migration://"
                aria-label="Clé Base32 réelle ou URI otpauth"
                className="sm:col-span-5 px-3.5 py-2 text-xs font-mono rounded-full border border-[#DDD6C9] dark:border-[#2E2A25] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9]"
              />
              <button
                type="submit"
                className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Ajouter</span>
              </button>
            </div>

            {formError && (
              <p className="text-xs text-[#B83824] dark:text-[#E57A61]" role="alert">
                {formError}
              </p>
            )}

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
              <span>Paramètres RFC 6238 :</span>
              <select
                value={newAlgo}
                onChange={(e) => setNewAlgo(e.target.value as TotpAlgorithm)}
                aria-label="Algorithme HMAC"
                className="px-2.5 py-1 rounded-lg bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              >
                <option value="SHA-1">SHA-1</option>
                <option value="SHA-256">SHA-256</option>
                <option value="SHA-512">SHA-512</option>
              </select>
              <select
                value={newDigits}
                onChange={(e) => setNewDigits(Number(e.target.value) as TotpDigits)}
                aria-label="Nombre de chiffres"
                className="px-2.5 py-1 rounded-lg bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              >
                <option value={6}>6 chiffres</option>
                <option value={8}>8 chiffres</option>
              </select>
              <select
                value={newPeriod}
                onChange={(e) => setNewPeriod(Number(e.target.value) as TotpPeriod)}
                aria-label="Période de rotation"
                className="px-2.5 py-1 rounded-lg bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              >
                <option value={30}>30s</option>
                <option value={60}>60s</option>
                <option value={15}>15s</option>
              </select>
            </div>
          </form>

          {/* Live Multi-Account List */}
          {accounts.length === 0 ? (
            <div className="py-8 flex flex-col items-center gap-2 text-center text-[#5C554D] dark:text-[#A39B8F]">
              <QrCode className="w-6 h-6" aria-hidden="true" />
              <span className="text-xs max-w-xs">
                Sélectionnez un service ci-dessus et saisissez sa clé secrète réelle, ou cliquez sur « Sync apps 2FA ».
              </span>
            </div>
          ) : (
            <div className="space-y-3">
              {accounts.map((acc) => {
                const live = accountCodes[acc.id] || {
                  code: acc.digits === 8 ? '--------' : '------',
                  rem: acc.period || 30,
                };
                const accUri = getAccountOtpUri(acc);
                const qrOpen = openQrId === acc.id;
                const preset = UNIVERSAL_2FA_PRESETS.find(
                  (p) => p.issuer.toLowerCase() === acc.issuer.toLowerCase()
                );

                return (
                  <div
                    key={acc.id}
                    className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                          {acc.issuer}
                        </p>
                        <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
                          {acc.accountName} · {acc.algorithm || 'SHA-1'} · {live.rem}s
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xl font-semibold tracking-widest tabular-nums text-[#1F5E43] dark:text-[#38C693]">
                          {maskCodes ? '••••••' : live.code}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copySecret(live.code, `Code ${acc.issuer}`)}
                          aria-label={`Copier code ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setOpenQrId(qrOpen ? null : acc.id)}
                          aria-label={`QR Code ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-white dark:bg-[#1F1D1A] border border-[#DDD6C9] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] cursor-pointer"
                        >
                          <QrCode className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setAccounts((prev) => prev.filter((a) => a.id !== acc.id))}
                          aria-label={`Supprimer ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] dark:text-[#A39B8F] hover:text-[#B83824] dark:hover:text-[#E57A61] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {qrOpen && (
                      <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] flex flex-col sm:flex-row items-center gap-4">
                        {maskCodes ? (
                          <div className="w-full py-4 text-center text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
                            Clé secrète et QR code masqués (mode confidentialité actif — cliquez sur Afficher).
                          </div>
                        ) : (
                          <>
                            <LocalQrCode
                              value={accUri}
                              size={124}
                              label={`QR Code 2FA ${acc.issuer}`}
                            />
                            <div className="space-y-2 text-xs min-w-0 flex-1">
                              <p className="text-[#5C554D] dark:text-[#CFC8BC]">
                                Scannez ce QR code depuis n’importe quelle application 2FA ou collez
                                la clé secrète dans <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">{acc.issuer}</strong> :
                              </p>
                              <code className="block px-3 py-1.5 rounded-xl bg-white dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] text-[11px] font-mono break-all text-[#1F1D1A] dark:text-[#F2EFE9]">
                                {acc.secret}
                              </code>
                              <div className="flex flex-wrap items-center gap-3 pt-1">
                                <button
                                  type="button"
                                  onClick={() => void copySecret(acc.secret, `Clé ${acc.issuer}`)}
                                  className="inline-flex items-center gap-1 font-medium text-[#1F5E43] dark:text-[#38C693] cursor-pointer"
                                >
                                  <Copy className="w-3 h-3" aria-hidden="true" />
                                  <span>Copier clé secrète</span>
                                </button>
                                {preset?.setupUrl && (
                                  <a
                                    href={preset.setupUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1 font-medium text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-[#38C693]"
                                  >
                                    <span>Ouvrir 2FA {acc.issuer}</span>
                                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                                  </a>
                                )}
                              </div>
                            </div>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Interactive WebAuthn / FIDO2 Hardware Key Cryptographic Tester */}
      <WebAuthnInteractiveTester />
    </div>
  );
}
