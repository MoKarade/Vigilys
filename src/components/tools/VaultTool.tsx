import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  CloudUpload,
  Download,
  Eye,
  EyeOff,
  FileLock2,
  Fingerprint,
  HardDrive,
  KeyRound,
  Loader2,
  Lock,
  LockOpen,
  Plane,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
  Usb,
  X,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import {
  buildDriveBackupFileName,
  decryptBackupEnvelope,
  encryptBackupEnvelope,
  getNextDriveBackupLabelFr,
  type DriveBackupFrequency,
  type VigilysEncryptedBackupEnvelope,
} from '../../utils/driveBackup';
import {
  evaluateFido2Redundancy,
  getRoleLabelFr,
} from '../../utils/fido2SyncWizard';
import {
  getLockoutRemainingSeconds,
  isLockedOut,
  MAX_ATTEMPTS_BEFORE_LOCKOUT,
} from '../../utils/hardening';
import {
  createVaultVerifier,
  decryptVaultPayload,
  encryptVaultPayload,
  verifyVaultPassphrase,
} from '../../utils/security';
import { Fido2SyncWizardModal } from '../Fido2SyncWizardModal';
import { ModalDialog } from '../ModalDialog';
import { OfflineResilienceCard } from '../OfflineResilienceCard';
import { UniversalTwoFactorTool } from '../UniversalTwoFactorTool';

type VaultSubTab = 'vault' | 'twofactor' | 'backup';

const VAULT_SUB_TABS: Array<{
  id: VaultSubTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'vault', label: 'Mes notes privées', icon: Lock },
  { id: 'twofactor', label: 'Codes de connexion', icon: Smartphone },
  { id: 'backup', label: 'Sauvegarde de secours', icon: HardDrive },
];

export function VaultTool() {
  const {
    profile,
    services,
    brokers,
    alerts,
    socialAudits,
    vaultItems,
    managedAppAccess,
    managedDevices,
    scoreHistory,
    isCloudConnected,
    googleWorkspaceConnected,
    signInWithGoogle,
    requestGoogleWorkspaceAccess,
    lockNonce,
    lockoutState,
    webAuthnAvailable,
    passkeyRegistered,
    pinEnabled,
    pinLength,
    hardwareKeys,
    requireHardwareKeyWithPin,
    removeHardwareKey,
    setRequireHardwareKeyWithPin,
    driveBackupConfig,
    driveBackups,
    driveBackupBusy,
    updateDriveBackupConfig,
    runEncryptedDriveBackup,
    refreshDriveBackups,
    restoreFromDriveBackup,
    travelModeEnabled,
    toggleTravelMode,
    openLockSetupModal,
    removePinLock,
    saveVaultVerifier,
    addVaultItem,
    addConnectedService,
    addCustomBroker,
    deleteVaultItem,
    enablePasskeyLock,
    disablePasskeyLock,
    recordVaultLockoutFailure,
    resetVaultLockout,
    pushToast,
  } = useSecurity();

  const [subTab, setSubTab] = useState<VaultSubTab>('vault');
  const subTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const localBackupInputRef = useRef<HTMLInputElement | null>(null);

  const [passphrase, setPassphrase] = useState('');
  const [unlockedKey, setUnlockedKey] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [title, setTitle] = useState('');
  const [secretText, setSecretText] = useState('');
  const [decryptedMap, setDecryptedMap] = useState<Record<string, string>>({});

  const [fido2WizardOpen, setFido2WizardOpen] = useState(false);

  // Google Drive Backup + Local Encrypted .vigilys.backup Fallback
  const [backupKey, setBackupKey] = useState('');
  const [confirmDriveModalOpen, setConfirmDriveModalOpen] = useState(false);
  const [restoreTargetId, setRestoreTargetId] = useState<string | null>(null);
  const [restoreKey, setRestoreKey] = useState('');
  const [localImportPassphrase, setLocalImportPassphrase] = useState('');
  const [localImportBusy, setLocalImportBusy] = useState(false);

  const fido2Redundancy = useMemo(() => evaluateFido2Redundancy(hardwareKeys), [hardwareKeys]);
  const hasVerifier = Boolean(profile.vaultVerifier);
  const lockedOut = isLockedOut(lockoutState, nowMs);
  const remainingSec = getLockoutRemainingSeconds(lockoutState, nowMs);

  useEffect(() => {
    if (lockNonce > 0) {
      setUnlockedKey(null);
      setDecryptedMap({});
      setPassphrase('');
    }
  }, [lockNonce]);

  useEffect(() => {
    if (!lockedOut) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [lockedOut]);

  const handleSubTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const nextIdx =
      event.key === 'ArrowRight'
        ? (idx + 1) % VAULT_SUB_TABS.length
        : (idx - 1 + VAULT_SUB_TABS.length) % VAULT_SUB_TABS.length;
    setSubTab(VAULT_SUB_TABS[nextIdx].id);
    subTabRefs.current[nextIdx]?.focus();
  };

  const handleUnlockOrInit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockedOut || busy) return;
    if (passphrase.length < 10) {
      setError('10 caractères minimum requis.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!hasVerifier) {
        const verifier = await createVaultVerifier(passphrase);
        await saveVaultVerifier(verifier);
        resetVaultLockout();
        setUnlockedKey(passphrase);
        setPassphrase('');
        pushToast({ title: 'Coffre AES-256 créé', severity: 'success' });
        return;
      }
      const ok = await verifyVaultPassphrase(passphrase, profile.vaultVerifier);
      if (!ok) {
        const nextLock = recordVaultLockoutFailure();
        setNowMs(Date.now());
        setError(
          `Phrase incorrecte (${Math.min(nextLock.failedAttempts, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
        );
        return;
      }
      resetVaultLockout();
      setUnlockedKey(passphrase);
      setPassphrase('');
    } finally {
      setBusy(false);
    }
  };

  const handleEncrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockedKey || !title.trim() || !secretText.trim()) return;
    const blob = await encryptVaultPayload(secretText, unlockedKey);
    await addVaultItem({
      title: title.trim(),
      category: 'note',
      fileName: `${title.trim().toLowerCase().replace(/\s+/g, '-')}.enc`,
      mimeType: 'text/plain',
      sizeBytes: new TextEncoder().encode(secretText).length,
      cipher: 'AES-256-GCM',
      iv: blob.iv,
      salt: blob.salt,
      ciphertext: blob.ciphertext,
    });
    setTitle('');
    setSecretText('');
  };

  const toggleDecrypt = async (id: string) => {
    if (!unlockedKey) return;
    if (decryptedMap[id]) {
      setDecryptedMap((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    const item = vaultItems.find((i) => i.id === id);
    if (!item) return;
    try {
      const plain = await decryptVaultPayload(
        { iv: item.iv, salt: item.salt, ciphertext: item.ciphertext },
        unlockedKey
      );
      setDecryptedMap((prev) => ({ ...prev, [id]: plain }));
    } catch {
      pushToast({ title: 'Déchiffrement refusé', severity: 'critical' });
    }
  };

  const handleRequestDriveUpload = () => {
    if (backupKey.trim().length < 10) {
      pushToast({
        title: 'Saisissez une clé de chiffrement d’au moins 10 caractères',
        severity: 'warning',
      });
      return;
    }
    setConfirmDriveModalOpen(true);
  };

  const handleConfirmDriveUpload = async () => {
    if (!googleWorkspaceConnected) {
      pushToast({
        title: 'Connectez votre compte Google via le bouton en haut à droite pour envoyer vers Drive.',
        severity: 'info',
      });
      return;
    }
    const res = await runEncryptedDriveBackup(backupKey.trim());
    if (res.ok) {
      setConfirmDriveModalOpen(false);
      setBackupKey('');
    }
  };

  const handleExportLocalBackup = async () => {
    if (backupKey.trim().length < 10) {
      pushToast({
        title: 'Saisissez une clé de chiffrement d’au moins 10 caractères',
        severity: 'warning',
      });
      return;
    }
    try {
      const snapshot = {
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
      const envelope = await encryptBackupEnvelope(snapshot, backupKey.trim());
      const blob = new Blob([JSON.stringify(envelope, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vigilys-sauvegarde-${new Date().toISOString().slice(0, 10)}.vigilys.backup`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({
        title: 'Sauvegarde chiffrée (.vigilys.backup) téléchargée',
        severity: 'success',
      });
    } catch (err) {
      pushToast({
        title: err instanceof Error ? err.message : 'Export local impossible',
        severity: 'warning',
      });
    }
  };

  const handleImportLocalBackup = async (file: File | null | undefined) => {
    if (!file) return;
    if (localImportPassphrase.trim().length < 10) {
      pushToast({
        title: 'Saisissez d’abord la clé de déchiffrement (10+ car.)',
        severity: 'warning',
      });
      if (localBackupInputRef.current) localBackupInputRef.current.value = '';
      return;
    }
    setLocalImportBusy(true);
    try {
      const raw = await file.text();
      const envelope = JSON.parse(raw) as VigilysEncryptedBackupEnvelope;
      const snapshot = await decryptBackupEnvelope(envelope, localImportPassphrase.trim());

      let importedCount = 0;
      if (Array.isArray(snapshot.vaultItems)) {
        for (const item of snapshot.vaultItems as typeof vaultItems) {
          if (item?.title && item?.iv && item?.salt && item?.ciphertext) {
            const exists = vaultItems.some(
              (v) => v.title === item.title && v.ciphertext === item.ciphertext
            );
            if (!exists) {
              await addVaultItem({
                title: item.title,
                category: item.category || 'note',
                fileName: item.fileName || 'secret.enc',
                mimeType: item.mimeType || 'text/plain',
                sizeBytes: item.sizeBytes || 0,
                cipher: 'AES-256-GCM',
                iv: item.iv,
                salt: item.salt,
                ciphertext: item.ciphertext,
              });
              importedCount++;
            }
          }
        }
      }
      if (Array.isArray(snapshot.services)) {
        for (const svc of snapshot.services as typeof services) {
          if (svc?.name && !services.some((s) => s.name === svc.name && s.accountEmail === svc.accountEmail)) {
            await addConnectedService({
              name: svc.name,
              category: svc.category || 'Compte',
              accountEmail: svc.accountEmail || 'Local',
              passwordStrength: svc.passwordStrength || 'fair',
              passwordReused: Boolean(svc.passwordReused),
              twoFactorEnabled: Boolean(svc.twoFactorEnabled),
              privacyScore: svc.privacyScore ?? 55,
              breachCount: svc.breachCount ?? 0,
              trackersBlocked: svc.trackersBlocked ?? 0,
            });
            importedCount++;
          }
        }
      }
      if (Array.isArray(snapshot.brokers)) {
        for (const brk of snapshot.brokers as typeof brokers) {
          if (brk?.name && !brokers.some((b) => b.name.toLowerCase() === brk.name.toLowerCase())) {
            await addCustomBroker(
              brk.name,
              brk.category || 'Courtier',
              brk.region || 'UE',
              Array.isArray(brk.exposedFields) ? brk.exposedFields : ['Email']
            );
            importedCount++;
          }
        }
      }
      setLocalImportPassphrase('');
      pushToast({
        title: `Sauvegarde déchiffrée · ${importedCount} élément${importedCount > 1 ? 's' : ''} restauré${importedCount > 1 ? 's' : ''}`,
        severity: 'success',
      });
    } catch (err) {
      pushToast({
        title: err instanceof Error ? err.message : 'Clé incorrecte ou fichier invalide',
        severity: 'critical',
      });
    } finally {
      setLocalImportBusy(false);
      if (localBackupInputRef.current) localBackupInputRef.current.value = '';
    }
  };

  const handleRestoreBackup = async (fileId: string) => {
    if (restoreKey.trim().length < 10) {
      pushToast({ title: 'Clé de déchiffrement (10+ car.) requise', severity: 'warning' });
      return;
    }
    const res = await restoreFromDriveBackup(fileId, restoreKey.trim());
    if (res.ok) {
      setRestoreTargetId(null);
      setRestoreKey('');
    }
  };

  const pendingBackupFileName = useMemo(() => buildDriveBackupFileName(new Date()), []);

  return (
    <div className="space-y-6">
      {/* Sub-navigation: Coffre AES-256 | 2FA & Clés FIDO2 | Sauvegarde & Secours */}
      <div
        role="tablist"
        aria-label="Sections Coffre et double sécurité"
        className="flex items-center gap-6 border-b border-[var(--border-subtle)] overflow-x-auto px-1"
      >
        {VAULT_SUB_TABS.map((t, idx) => {
          const Icon = t.icon;
          const selected = subTab === t.id;
          return (
            <button
              key={t.id}
              ref={(el) => {
                subTabRefs.current[idx] = el;
              }}
              id={`vault-subtab-${t.id}`}
              type="button"
              role="tab"
              tabIndex={selected ? 0 : -1}
              aria-selected={selected}
              aria-controls={`vault-subpanel-${t.id}`}
              onClick={() => setSubTab(t.id)}
              onKeyDown={(e) => handleSubTabKeyDown(e, idx)}
              className={`relative pb-3 inline-flex items-center gap-2 text-xs sm:text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                selected
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.label}</span>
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

      {/* SUB-TAB 1: COFFRE AES-256 + VERROUILLAGE PIN/FIDO2 */}
      {subTab === 'vault' && (
        <div
          id="vault-subpanel-vault"
          role="tabpanel"
          aria-labelledby="vault-subtab-vault"
          className="space-y-6"
        >
          {/* Lock Controls & Travel Mode */}
          <div className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-mono text-[var(--accent)]">
                {['AES-256-GCM · 600k', 'Chiffrement local', 'Anti-bruteforce', 'Auto-lock 5 min'].map(
                  (item) => (
                    <span key={item} className="inline-flex items-center gap-1.5">
                      <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent)]" aria-hidden="true" />
                      <span>{item}</span>
                    </span>
                  )
                )}
              </div>

              <button
                type="button"
                onClick={toggleTravelMode}
                aria-pressed={travelModeEnabled}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
                  travelModeEnabled
                    ? 'bg-[#8F5A0C]/15 dark:bg-[#E8A849]/15 text-[#8F5A0C] dark:text-[#E8A849] border border-[#8F5A0C]/40 dark:border-[#E8A849]/40'
                    : 'border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                }`}
              >
                <Plane className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{travelModeEnabled ? 'Mode Voyage actif' : 'Mode Voyage'}</span>
              </button>
            </div>

            <div className="pt-3 border-t border-[var(--border-subtle)] flex flex-wrap items-center gap-2.5">
              {pinEnabled ? (
                <div className="inline-flex items-center gap-1 rounded-full bg-[#0F7A57]/12 dark:bg-[#38C693]/15 pl-3.5 pr-1.5 py-1 text-xs font-medium text-[var(--accent)]">
                  <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Code PIN ({pinLength} chiffres)</span>
                  <button
                    type="button"
                    onClick={removePinLock}
                    aria-label="Supprimer le code PIN"
                    className="ml-1 w-5 h-5 rounded-full inline-flex items-center justify-center hover:bg-[#0F7A57]/20 cursor-pointer"
                  >
                    <X className="w-3 h-3" aria-hidden="true" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={openLockSetupModal}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Définir un code PIN</span>
                </button>
              )}

              {webAuthnAvailable && (
                <button
                  type="button"
                  onClick={() => void (passkeyRegistered ? disablePasskeyLock() : enablePasskeyLock())}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
                    passkeyRegistered
                      ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                      : 'border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                  }`}
                >
                  <Fingerprint className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{passkeyRegistered ? 'Passkey active' : 'Activer Passkey'}</span>
                </button>
              )}
            </div>
          </div>

          {/* Physical FIDO2 Key + PIN Dual-Factor */}
          <section
            aria-label="Authentification clé physique WebAuthn FIDO2"
            className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-[var(--accent)]">
                  <Usb className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>WebAuthn / FIDO2 · Anti-Phishing matériel</span>
                </div>
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)] mt-0.5">
                  Clé physique FIDO2 + Code PIN
                </h2>
              </div>
              <span className="text-xs font-mono text-[var(--text-muted)] shrink-0">
                {hardwareKeys.length} clé{hardwareKeys.length > 1 ? 's' : ''}
              </span>
            </div>

            <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-xs font-semibold text-[var(--text-primary)]">
                  Exiger Clé physique FIDO2 + Code PIN
                </p>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {hardwareKeys.length === 0
                    ? 'Enregistrez d’abord une clé matérielle ci-dessous.'
                    : !pinEnabled
                      ? 'Définissez aussi un code PIN ci-dessus pour la double vérification.'
                      : 'Double vérification active (PIN puis touche physique FIDO2).'}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={requireHardwareKeyWithPin}
                aria-label="Exiger Clé physique FIDO2 en plus du code PIN"
                disabled={hardwareKeys.length === 0}
                onClick={() => setRequireHardwareKeyWithPin(!requireHardwareKeyWithPin)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-40 ${
                  requireHardwareKeyWithPin ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-[var(--bg-surface)] transition-transform ${
                    requireHardwareKeyWithPin ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span
                  className={`font-semibold ${
                    fido2Redundancy.level === 'hardened' || fido2Redundancy.level === 'redundant'
                      ? 'text-[var(--accent)]'
                      : fido2Redundancy.level === 'single'
                        ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                        : 'text-[var(--text-secondary)]'
                  }`}
                >
                  {fido2Redundancy.headlineFr}
                </span>
                <span className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
                  {fido2Redundancy.verifiedCount}/{fido2Redundancy.totalKeys} testée
                  {fido2Redundancy.totalKeys > 1 ? 's' : ''}
                </span>
              </div>
              <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
                {fido2Redundancy.guidanceFr}
              </p>
              <button
                type="button"
                disabled={!webAuthnAvailable}
                data-testid="open-fido2-wizard-vault"
                onClick={() => setFido2WizardOpen(true)}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] transition-colors cursor-pointer disabled:opacity-45"
              >
                <Usb className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {!webAuthnAvailable
                    ? 'WebAuthn non disponible sur ce navigateur'
                    : hardwareKeys.length > 0
                      ? 'Enregistrer et tester une autre clé'
                      : 'Assistant : enregistrer une clé FIDO2'}
                </span>
              </button>
            </div>

            {hardwareKeys.length > 0 && (
              <div className="space-y-2 pt-1" data-testid="vault-hardware-keys-list">
                {hardwareKeys.map((k) => {
                  const isVerified =
                    k.lastTestVerdict === 'verified_hardware' ||
                    k.lastTestVerdict === 'verified_presence';
                  return (
                    <div
                      key={k.id}
                      className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-semibold text-[var(--text-primary)] truncate">{k.label}</p>
                        <p className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                          {getRoleLabelFr(k.role)} · {k.transports.join('/').toUpperCase() || 'FIDO2'} ·{' '}
                          <span
                            className={
                              isVerified
                                ? 'text-[var(--accent)]'
                                : 'text-[#8F5A0C] dark:text-[#E8A849]'
                            }
                          >
                            {isVerified
                              ? `Certifiée${typeof k.lastSignCount === 'number' ? ` #${k.lastSignCount}` : ''}`
                              : 'À tester'}
                          </span>
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => removeHardwareKey(k.id)}
                        aria-label={`Supprimer ${k.label}`}
                        className="w-7 h-7 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <Fido2SyncWizardModal
            open={fido2WizardOpen}
            onClose={() => setFido2WizardOpen(false)}
          />

          {/* Encrypted Vault Content */}
          {travelModeEnabled ? (
            <section className="max-w-lg mx-auto bg-[var(--bg-surface)] border border-[#8F5A0C]/40 dark:border-[#E8A849]/40 rounded-3xl p-8 flex flex-col items-center gap-4 text-center">
              <div className="w-14 h-14 rounded-full bg-[#8F5A0C]/15 dark:bg-[#E8A849]/15 text-[#8F5A0C] dark:text-[#E8A849] flex items-center justify-center">
                <Plane className="w-6 h-6" aria-hidden="true" />
              </div>
              <h2 className="font-display text-2xl font-medium text-[var(--text-primary)]">
                Mode Voyage activé
              </h2>
              <p className="text-xs text-[var(--text-secondary)] max-w-sm">
                Vos secrets du coffre chiffré sont masqués sur cet appareil pendant vos déplacements. Désactivez le Mode Voyage ci-dessus pour y accéder de nouveau.
              </p>
            </section>
          ) : !unlockedKey ? (
            <section className="max-w-md mx-auto bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-8 flex flex-col items-center gap-6 text-center">
              <div className="w-16 h-16 rounded-full bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] flex items-center justify-center">
                <Lock className="w-7 h-7" aria-hidden="true" />
              </div>
              <h2 className="font-display text-2xl font-medium text-[var(--text-primary)]">
                {hasVerifier ? 'Déverrouiller le coffre' : 'Créer le coffre chiffré'}
              </h2>
              <form onSubmit={(e) => void handleUnlockOrInit(e)} className="w-full space-y-3">
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  disabled={lockedOut || busy}
                  placeholder="Phrase maîtresse (10+ caractères)"
                  aria-label="Phrase maîtresse"
                  className="w-full px-4 py-3 text-sm rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)] disabled:opacity-50"
                />
                {lockedOut ? (
                  <p className="text-xs font-mono text-[var(--danger)]">
                    Pause anti-bruteforce · {remainingSec}s
                  </p>
                ) : error ? (
                  <p className="text-xs text-[var(--danger)]">{error}</p>
                ) : null}
                <button
                  type="submit"
                  disabled={lockedOut || busy}
                  className="w-full py-3 rounded-full text-sm font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer disabled:opacity-50"
                >
                  {busy ? 'Dérivation PBKDF2…' : hasVerifier ? 'Ouvrir le coffre' : 'Créer le coffre AES-256'}
                </button>
              </form>
            </section>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <form
                onSubmit={(e) => void handleEncrypt(e)}
                className="lg:col-span-5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-4"
              >
                <div className="flex items-center justify-between">
                  <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                    Ajouter un secret
                  </h2>
                  <button
                    type="button"
                    onClick={() => {
                      setUnlockedKey(null);
                      setDecryptedMap({});
                    }}
                    aria-label="Refermer le coffre"
                    className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--bg-elevated)] cursor-pointer"
                  >
                    <LockOpen className="w-4 h-4 text-[var(--accent)]" />
                  </button>
                </div>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Titre"
                  aria-label="Titre du secret"
                  className="w-full px-3.5 py-2.5 text-sm rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)]"
                />
                <textarea
                  rows={4}
                  value={secretText}
                  onChange={(e) => setSecretText(e.target.value)}
                  placeholder="Note ou clé à chiffrer localement"
                  aria-label="Contenu à chiffrer"
                  className="w-full px-3.5 py-2.5 text-sm rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  className="w-full py-2.5 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer"
                >
                  Chiffrer en AES-256
                </button>
              </form>

              <div className="lg:col-span-7 bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-4">
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                  Secrets enregistrés ({vaultItems.length})
                </h2>
                {vaultItems.length === 0 ? (
                  <div className="py-12 flex flex-col items-center gap-2 text-[var(--text-muted)]">
                    <FileLock2 className="w-6 h-6" aria-hidden="true" />
                    <span className="text-xs">Aucun secret enregistré</span>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {vaultItems.map((item) => (
                      <div
                        key={item.id}
                        className="p-4 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2"
                      >
                        <div className="flex items-center justify-between gap-3">
                          <span className="text-sm font-semibold text-[var(--text-primary)] truncate">
                            {item.title}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void toggleDecrypt(item.id)}
                              aria-label={decryptedMap[item.id] ? 'Masquer' : 'Déchiffrer'}
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--bg-surface)] text-[var(--text-secondary)] cursor-pointer"
                            >
                              {decryptedMap[item.id] ? (
                                <EyeOff className="w-3.5 h-3.5" />
                              ) : (
                                <Eye className="w-3.5 h-3.5" />
                              )}
                            </button>
                            <button
                              type="button"
                              onClick={() => void deleteVaultItem(item.id)}
                              aria-label={`Supprimer ${item.title}`}
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                        {decryptedMap[item.id] && (
                          <pre className="text-xs font-mono whitespace-pre-wrap p-3 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
                            {decryptedMap[item.id]}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 2: 2FA & CLES FIDO2 (UniversalTwoFactorTool includes WebAuthnInteractiveTester) */}
      {subTab === 'twofactor' && (
        <div
          id="vault-subpanel-twofactor"
          role="tabpanel"
          aria-labelledby="vault-subtab-twofactor"
        >
          <UniversalTwoFactorTool />
        </div>
      )}

      {/* SUB-TAB 3: SAUVEGARDE CHIFFREE (Google Drive + Local .vigilys.backup + Shamir Kit) */}
      {subTab === 'backup' && (
        <div
          id="vault-subpanel-backup"
          role="tabpanel"
          aria-labelledby="vault-subtab-backup"
          className="space-y-6"
        >
          <section
            aria-label="Sauvegarde chiffrée Google Drive et fichier local"
            className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-5"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-[var(--accent)]">
                  <HardDrive className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>AES-256-GCM · Fichier local &amp; Google Drive</span>
                </div>
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)] mt-0.5">
                  Sauvegarde chiffrée de votre espace
                </h2>
              </div>
              {googleWorkspaceConnected && (
                <button
                  type="button"
                  onClick={() => void refreshDriveBackups()}
                  disabled={driveBackupBusy}
                  aria-label="Actualiser les sauvegardes Drive"
                  className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--accent)] cursor-pointer"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${driveBackupBusy ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                </button>
              )}
            </div>

            <p className="text-xs text-[var(--text-secondary)]">
              Toutes vos données sont chiffrées localement en AES-256-GCM avant export. Vous pouvez télécharger un fichier{' '}
              <code className="font-mono text-[var(--text-primary)]">.vigilys.backup</code> sur votre appareil ou l’envoyer dans votre dossier{' '}
              <code className="font-mono text-[var(--text-primary)]">Vigilys Backups</code> sur Google Drive.
            </p>

            {/* Schedule Controls */}
            <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-[var(--text-primary)]">
                    Rappel de sauvegarde planifiée
                  </p>
                  <p className="text-[11px] font-mono text-[var(--text-muted)]">
                    {getNextDriveBackupLabelFr(driveBackupConfig)}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={driveBackupConfig.enabled}
                  aria-label="Activer le rappel de sauvegarde chiffrée"
                  onClick={() =>
                    updateDriveBackupConfig({ enabled: !driveBackupConfig.enabled })
                  }
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                    driveBackupConfig.enabled ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)]'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full bg-[var(--bg-surface)] transition-transform ${
                      driveBackupConfig.enabled ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              <div className="flex items-center gap-1.5">
                {(
                  [
                    { id: 'manual', label: 'Manuel' },
                    { id: 'daily', label: 'Quotidien' },
                    { id: 'weekly', label: 'Hebdomadaire' },
                  ] as Array<{ id: DriveBackupFrequency; label: string }>
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => updateDriveBackupConfig({ frequency: opt.id })}
                    className={`flex-1 py-1.5 rounded-full text-[11px] font-medium transition-colors cursor-pointer ${
                      driveBackupConfig.frequency === opt.id
                        ? 'bg-[var(--accent)] text-[var(--accent-contrast)] font-semibold'
                        : 'bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Export Form: Local .vigilys.backup + Google Drive */}
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="password"
                value={backupKey}
                onChange={(e) => setBackupKey(e.target.value)}
                placeholder="Clé de chiffrement (10+ car.)"
                aria-label="Clé de chiffrement de la sauvegarde"
                className="flex-1 px-3.5 py-2 text-xs rounded-full bg-[var(--bg-canvas)] border border-[var(--border-strong)] text-[var(--text-primary)]"
              />
              <button
                type="button"
                onClick={() => void handleExportLocalBackup()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer shrink-0"
              >
                <Download className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                <span>Télécharger (.vigilys.backup)</span>
              </button>
              <button
                type="button"
                disabled={driveBackupBusy}
                onClick={handleRequestDriveUpload}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] transition-colors cursor-pointer disabled:opacity-50 shrink-0"
              >
                {driveBackupBusy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <CloudUpload className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>
                  {googleWorkspaceConnected ? 'Exporter sur Drive' : 'Google Drive'}
                </span>
              </button>
            </div>

            {/* Local .vigilys.backup Restore */}
            <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2.5">
              <p className="text-xs font-semibold text-[var(--text-primary)]">
                Restaurer un fichier local (.vigilys.backup)
              </p>
              <input
                ref={localBackupInputRef}
                type="file"
                accept=".backup,.json"
                onChange={(e) => void handleImportLocalBackup(e.target.files?.[0])}
                className="sr-only"
                aria-label="Importer un fichier de sauvegarde Vigilys"
              />
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="password"
                  value={localImportPassphrase}
                  onChange={(e) => setLocalImportPassphrase(e.target.value)}
                  placeholder="Clé de déchiffrement du fichier (10+ car.)"
                  aria-label="Clé de déchiffrement du fichier local"
                  className="flex-1 px-3.5 py-2 text-xs rounded-full bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)]"
                />
                <button
                  type="button"
                  disabled={localImportBusy}
                  onClick={() => localBackupInputRef.current?.click()}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-medium bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 cursor-pointer disabled:opacity-50 shrink-0"
                >
                  {localImportBusy ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>Importer .vigilys.backup</span>
                </button>
              </div>
            </div>

            {driveBackupConfig.lastBackupAtIso && (
              <p className="text-[11px] font-mono text-[var(--text-muted)]">
                Dernier export Drive : {driveBackupConfig.lastBackupFileName || 'archive chiffrée'} ·{' '}
                {new Date(driveBackupConfig.lastBackupAtIso).toLocaleString('fr-FR', {
                  day: '2-digit',
                  month: 'short',
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </p>
            )}

            {/* Listed Encrypted Drive Backups */}
            {driveBackups.length > 0 && (
              <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
                <p className="text-[10px] font-mono uppercase text-[var(--text-muted)]">
                  Archives chiffrées sur Drive ({driveBackups.length})
                </p>
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                  {driveBackups.slice(0, 6).map((b) => (
                    <div
                      key={b.id}
                      className="p-2.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <p className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                            {b.name}
                          </p>
                          <p className="text-[10px] font-mono text-[var(--text-muted)]">
                            {Math.max(1, Math.round(b.sizeBytes / 1024))} Ko ·{' '}
                            {new Date(b.modifiedTime).toLocaleDateString('fr-FR')}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            setRestoreTargetId(restoreTargetId === b.id ? null : b.id)
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--accent)] cursor-pointer shrink-0"
                        >
                          <RotateCcw className="w-3 h-3" aria-hidden="true" />
                          <span>Restaurer</span>
                        </button>
                      </div>

                      {restoreTargetId === b.id && (
                        <div className="flex gap-2">
                          <input
                            type="password"
                            value={restoreKey}
                            onChange={(e) => setRestoreKey(e.target.value)}
                            placeholder="Clé de déchiffrement"
                            aria-label="Clé pour restaurer l'archive Drive"
                            className="flex-1 px-3 py-1.5 text-[11px] rounded-full bg-[var(--bg-canvas)] border border-[var(--border-strong)] text-[var(--text-primary)]"
                          />
                          <button
                            type="button"
                            disabled={driveBackupBusy}
                            onClick={() => void handleRestoreBackup(b.id)}
                            className="px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] cursor-pointer"
                          >
                            Déchiffrer
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* Offline Emergency Paper Kit & Shamir Secret Sharing */}
          <OfflineResilienceCard />
        </div>
      )}

      {/* Accessible Confirmation Modal Before Uploading to Google Drive */}
      <ModalDialog
        open={confirmDriveModalOpen}
        onClose={() => setConfirmDriveModalOpen(false)}
        labelledBy="drive-confirm-modal-title"
        maxWidthClass="max-w-md"
        panelClassName="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-3xl p-6 space-y-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <h3
              id="drive-confirm-modal-title"
              className="font-display text-xl font-medium text-[var(--text-primary)]"
            >
              Confirmer l’export Google Drive
            </h3>
            <p className="text-xs text-[var(--text-secondary)]">
              {googleWorkspaceConnected
                ? 'Vos données sont chiffrées dans votre navigateur avant tout transfert. Google ne pourra jamais en lire le contenu.'
                : 'L’autorisation Google Drive (scope limité aux fichiers créés par Vigilys) sera demandée avant l’envoi.'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setConfirmDriveModalOpen(false)}
            aria-label="Fermer"
            className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <div className="rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] p-4 space-y-2 text-xs font-mono">
          <div className="flex justify-between gap-2">
            <span className="text-[var(--text-muted)]">Dossier Drive</span>
            <span className="text-[var(--text-primary)]">Vigilys Backups</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-[var(--text-muted)]">Fichier</span>
            <span className="text-[var(--accent)] truncate">{pendingBackupFileName}</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-[var(--text-muted)]">Chiffrement</span>
            <span className="text-[var(--text-primary)]">AES-256-GCM · PBKDF2 600k</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-[var(--text-muted)]">Contenu</span>
            <span className="text-[var(--text-primary)]">
              {services.length} comptes · {brokers.length} RGPD · {alerts.length} alertes ·{' '}
              {vaultItems.length} coffre
            </span>
          </div>
        </div>

        {!googleWorkspaceConnected && (
          <p className="text-xs text-[var(--text-muted)]">
            Connectez votre compte Google via le bouton en haut à droite pour envoyer vers Drive (ou utilisez l’export local ci-dessus).
          </p>
        )}

        <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setConfirmDriveModalOpen(false)}
            className="px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            Annuler
          </button>
          <button
            type="button"
            disabled={driveBackupBusy || !googleWorkspaceConnected}
            onClick={() => void handleConfirmDriveUpload()}
            className="inline-flex items-center gap-2 px-5 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer disabled:opacity-50"
          >
            {driveBackupBusy ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>Chiffrer et envoyer sur Drive</span>
          </button>
        </div>
      </ModalDialog>
    </div>
  );
}

export default VaultTool;
