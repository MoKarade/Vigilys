import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Delete,
  Fingerprint,
  KeyRound,
  Lock,
  ShieldCheck,
  Usb,
  X,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  getLockoutRemainingSeconds,
  isLockedOut,
  isValidPinFormat,
  MAX_ATTEMPTS_BEFORE_LOCKOUT,
} from '../utils/hardening';
import { ModalDialog, useFocusTrap } from './ModalDialog';

export function AppLockOverlay() {
  const {
    profile,
    isAppLocked,
    pinEnabled,
    pinLength,
    webAuthnAvailable,
    passkeyRegistered,
    hardwareKeys,
    requireHardwareKeyWithPin,
    lockoutState,
    lockSetupModalOpen,
    closeLockSetupModal,
    setupPinLock,
    enablePasskeyLock,
    lockWorkspaceNow,
    unlockWorkspaceWithPin,
    verifyPinFactorOnly,
    unlockWorkspaceWithHardwareKey,
    unlockWorkspaceWithPassphrase,
    unlockWorkspaceWithPasskey,
  } = useSecurity();

  const hasPassphrase = Boolean(profile.vaultVerifier);
  const hasHardwareKeys = hardwareKeys.length > 0 || passkeyRegistered;
  const dualFactorRequired = Boolean(pinEnabled && hasHardwareKeys && requireHardwareKeyWithPin);

  const [mode, setMode] = useState<'pin' | 'passphrase'>(() => (pinEnabled ? 'pin' : 'passphrase'));
  const [pinDigits, setPinDigits] = useState('');
  const [pinStepVerified, setPinStepVerified] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [bioScanning, setBioScanning] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Quick setup modal state
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [setupError, setSetupError] = useState('');
  const [setupBusy, setSetupBusy] = useState(false);

  const lockPanelRef = useRef<HTMLDivElement | null>(null);
  const setupPinInputRef = useRef<HTMLInputElement | null>(null);

  useFocusTrap({
    active: isAppLocked,
    containerRef: lockPanelRef,
    restoreFocus: true,
    lockScroll: true,
  });

  useEffect(() => {
    if (isAppLocked) {
      setMode(pinEnabled ? 'pin' : 'passphrase');
      setPinDigits('');
      setPinStepVerified(false);
      setPassphrase('');
      setError('');
      setBioScanning(false);
    }
  }, [isAppLocked, pinEnabled]);

  useEffect(() => {
    if (!lockSetupModalOpen) {
      setNewPin('');
      setConfirmPin('');
      setSetupError('');
      setSetupBusy(false);
    }
  }, [lockSetupModalOpen]);

  const lockedOut = isLockedOut(lockoutState, nowMs);
  const remainingSec = getLockoutRemainingSeconds(lockoutState, nowMs);

  useEffect(() => {
    if (!lockedOut) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [lockedOut]);

  const triggerHardwareKeyStep = React.useCallback(async () => {
    if (lockedOut || busy || bioScanning) return;
    setBioScanning(true);
    setError('');
    try {
      const res = await unlockWorkspaceWithHardwareKey();
      if (!res.ok) {
        setError(res.error || 'Clé physique non validée. Touchez votre clé USB/NFC.');
      }
    } finally {
      setBioScanning(false);
    }
  }, [lockedOut, busy, bioScanning, unlockWorkspaceWithHardwareKey]);

  const submitPin = React.useCallback(
    async (candidate: string) => {
      if (!isAppLocked || !pinEnabled || lockedOut || busy) return;
      setBusy(true);
      setError('');
      try {
        if (dualFactorRequired) {
          const ok = await verifyPinFactorOnly(candidate);
          if (!ok) {
            setNowMs(Date.now());
            setPinDigits('');
            setError(
              `PIN incorrect (${Math.min(lockoutState.failedAttempts + 1, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
            );
            return;
          }
          setPinStepVerified(true);
          setPinDigits('');
          void triggerHardwareKeyStep();
          return;
        }

        const ok = await unlockWorkspaceWithPin(candidate);
        if (!ok) {
          setNowMs(Date.now());
          setPinDigits('');
          setError(
            `PIN incorrect (${Math.min(lockoutState.failedAttempts + 1, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
          );
        }
      } finally {
        setBusy(false);
      }
    },
    [
      isAppLocked,
      pinEnabled,
      lockedOut,
      busy,
      dualFactorRequired,
      verifyPinFactorOnly,
      triggerHardwareKeyStep,
      unlockWorkspaceWithPin,
      lockoutState.failedAttempts,
    ]
  );

  const appendPinDigit = React.useCallback(
    (digit: string) => {
      if (lockedOut || busy || pinStepVerified) return;
      setError('');
      setPinDigits((prev) => {
        if (prev.length >= pinLength) return prev;
        const next = prev + digit;
        if (next.length === pinLength) {
          void submitPin(next);
        }
        return next;
      });
    },
    [lockedOut, busy, pinStepVerified, pinLength, submitPin]
  );

  useEffect(() => {
    if (!isAppLocked || mode !== 'pin' || lockedOut || busy || pinStepVerified) return;
    const onKey = (e: KeyboardEvent) => {
      if (/^\d$/.test(e.key)) {
        appendPinDigit(e.key);
      } else if (e.key === 'Backspace') {
        setPinDigits((prev) => prev.slice(0, -1));
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isAppLocked, mode, lockedOut, busy, pinStepVerified, appendPinDigit]);

  const handleBiometricUnlock = async () => {
    if (lockedOut || busy || bioScanning || !hasHardwareKeys) return;
    if (dualFactorRequired && !pinStepVerified) {
      setError('Saisissez d’abord votre code PIN (Facteur 1/2).');
      return;
    }
    setBioScanning(true);
    setError('');
    try {
      const ok = await unlockWorkspaceWithPasskey();
      if (!ok) {
        setError('Vérification WebAuthn / clé de sécurité annulée ou refusée.');
      }
    } finally {
      setBioScanning(false);
    }
  };

  const handlePassphraseSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockedOut || !passphrase || busy || dualFactorRequired) return;
    setBusy(true);
    setError('');
    try {
      const ok = await unlockWorkspaceWithPassphrase(passphrase);
      if (ok) {
        setPassphrase('');
      } else {
        setNowMs(Date.now());
        setError(
          `Phrase maîtresse incorrecte (${Math.min(lockoutState.failedAttempts + 1, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
        );
      }
    } finally {
      setBusy(false);
    }
  };

  if (!isAppLocked && lockSetupModalOpen) {
    return (
      <ModalDialog
        open={lockSetupModalOpen}
        onClose={closeLockSetupModal}
        labelledBy="lock-setup-title"
        maxWidthClass="max-w-sm"
        panelClassName="p-7 space-y-5"
        initialFocusRef={setupPinInputRef}
      >
        <div className="flex items-center justify-between gap-3">
          <h2
            id="lock-setup-title"
            className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]"
          >
            Verrouillage rapide
          </h2>
          <button
            type="button"
            onClick={closeLockSetupModal}
            aria-label="Fermer"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!isValidPinFormat(newPin)) {
              setSetupError('4 à 6 chiffres requis');
              return;
            }
            if (newPin !== confirmPin) {
              setSetupError('Les deux codes PIN ne correspondent pas.');
              return;
            }
            setSetupError('');
            setSetupBusy(true);
            try {
              await setupPinLock(newPin);
              setNewPin('');
              setConfirmPin('');
              closeLockSetupModal();
              lockWorkspaceNow(true);
            } finally {
              setSetupBusy(false);
            }
          }}
          className="space-y-3"
        >
          <div className="space-y-2">
            <label htmlFor="setup-pin-input" className="block text-xs font-medium text-[#5C554D] dark:text-[#A39B8F]">
              Code PIN (4 à 6 chiffres)
            </label>
            <input
              ref={setupPinInputRef}
              id="setup-pin-input"
              type="password"
              inputMode="numeric"
              maxLength={6}
              value={newPin}
              onChange={(e) => {
                setNewPin(e.target.value.replace(/\D/g, ''));
                setSetupError('');
              }}
              placeholder="••••"
              autoComplete="new-password"
              className="w-full text-center font-mono tracking-[0.4em] px-4 py-3 text-base rounded-2xl border border-[#DDD6C9] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
            />
          </div>

          <div className="space-y-2">
            <label htmlFor="setup-pin-confirm" className="block text-xs font-medium text-[#5C554D] dark:text-[#A39B8F]">
              Confirmer le code PIN
            </label>
            <input
              id="setup-pin-confirm"
              type="password"
              inputMode="numeric"
              maxLength={6}
              value={confirmPin}
              onChange={(e) => {
                setConfirmPin(e.target.value.replace(/\D/g, ''));
                setSetupError('');
              }}
              placeholder="••••"
              autoComplete="new-password"
              className="w-full text-center font-mono tracking-[0.4em] px-4 py-3 text-base rounded-2xl border border-[#DDD6C9] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus-visible:border-[#38C693] dark:focus:border-[#38C693]"
            />
          </div>

          {setupError && (
            <p className="text-xs text-center text-[#B83824] dark:text-[#E57A61]" role="alert">
              {setupError}
            </p>
          )}

          <button
            type="submit"
            disabled={setupBusy}
            className="w-full py-3 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#2FB483] transition-colors cursor-pointer disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
          >
            {setupBusy ? 'Enregistrement...' : 'Activer PIN & Verrouiller'}
          </button>
        </form>

        {webAuthnAvailable && (
          <button
            type="button"
            disabled={setupBusy}
            onClick={async () => {
              setSetupBusy(true);
              setSetupError('');
              try {
                const ok = await enablePasskeyLock();
                if (ok) {
                  closeLockSetupModal();
                  lockWorkspaceNow(true);
                } else {
                  setSetupError('Enregistrement WebAuthn / biométrie matérielle annulé.');
                }
              } finally {
                setSetupBusy(false);
              }
            }}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] cursor-pointer disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
          >
            <Fingerprint className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
            <span>Configurer une clé WebAuthn / biométrie réelle</span>
          </button>
        )}

        <p className="text-[11px] text-center text-[#5C554D] dark:text-[#A39B8F]">
          Ajoutez une clé physique FIDO2 (YubiKey / Titan) dans Outils › Coffre-fort.
        </p>
      </ModalDialog>
    );
  }

  if (!isAppLocked) return null;

  const canUseBio = hasHardwareKeys;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-lock-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-[#FBF9F5]/95 dark:bg-[#0E0D0C]/96 backdrop-blur-xl overflow-y-auto"
    >
      <div
        ref={lockPanelRef}
        tabIndex={-1}
        className="w-full max-w-sm bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2E2A25] rounded-3xl p-8 flex flex-col items-center text-center gap-6 shadow-2xl focus:outline-none"
      >
        {/* Dual-Factor Stepper when PIN + Physical FIDO2 Key are BOTH enforced */}
        {dualFactorRequired && (
          <div className="w-full flex items-center justify-center gap-2 text-[11px] font-mono">
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full ${
                pinStepVerified
                  ? 'bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693]'
                  : 'bg-[#FAF8F4] text-[#1F1D1A] border border-[#1F5E43]/50 dark:bg-[#1F1D1A] dark:text-[#F2EFE9] dark:border-[#38C693]/50'
              }`}
            >
              {pinStepVerified && <CheckCircle2 className="w-3 h-3" aria-hidden="true" />}
              <span>1. Code PIN</span>
            </span>
            <span className="text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true">→</span>
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full ${
                pinStepVerified
                  ? 'bg-[#FAF8F4] text-[#1F5E43] border border-[#1F5E43]/60 dark:bg-[#1F1D1A] dark:text-[#38C693] dark:border-[#38C693]/60'
                  : 'bg-[#F3EFE7] text-[#5C554D] dark:bg-[#12110F] dark:text-[#A39B8F]'
              }`}
            >
              <Usb className="w-3 h-3" aria-hidden="true" />
              <span>2. Clé FIDO2</span>
            </span>
          </div>
        )}

        {/* Center Emblem */}
        {pinStepVerified && dualFactorRequired ? (
          <button
            type="button"
            onClick={() => void triggerHardwareKeyStep()}
            disabled={bioScanning || lockedOut}
            aria-label="Valider avec la clé physique de sécurité"
            className="relative w-20 h-20 rounded-full flex items-center justify-center bg-[#1F5E43]/15 text-[#1F5E43] ring-4 ring-[#1F5E43]/20 dark:bg-[#38C693]/18 dark:text-[#38C693] dark:ring-[#38C693]/20 cursor-pointer disabled:opacity-50"
          >
            <Usb className={`w-9 h-9 ${bioScanning ? 'animate-pulse' : ''}`} aria-hidden="true" />
          </button>
        ) : canUseBio && !dualFactorRequired ? (
          <button
            type="button"
            onClick={() => void handleBiometricUnlock()}
            disabled={lockedOut || busy || bioScanning}
            aria-label="Déverrouiller par clé WebAuthn ou biométrie matérielle"
            className={`relative w-20 h-20 rounded-full flex items-center justify-center transition-all cursor-pointer disabled:opacity-50 ${
              bioScanning
                ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] scale-105 ring-8 ring-[#1F5E43]/25 dark:ring-[#38C693]/25'
                : 'bg-[#1F5E43]/15 text-[#1F5E43] hover:bg-[#1F5E43]/25 dark:bg-[#38C693]/15 dark:text-[#38C693] dark:hover:bg-[#38C693]/25'
            }`}
          >
            <Fingerprint className={`w-9 h-9 ${bioScanning ? 'animate-pulse' : ''}`} aria-hidden="true" />
          </button>
        ) : (
          <div className="w-16 h-16 rounded-full bg-[#1F5E43]/15 text-[#1F5E43] dark:bg-[#38C693]/15 dark:text-[#38C693] flex items-center justify-center">
            <Lock className="w-7 h-7" aria-hidden="true" />
          </div>
        )}

        <div>
          <h2
            id="app-lock-title"
            className="font-display text-2xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]"
          >
            {pinStepVerified
              ? 'Touchez votre clé FIDO2'
              : bioScanning
                ? 'Vérification...'
                : 'Espace verrouillé'}
          </h2>
          <p className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F] mt-1">
            {pinStepVerified
              ? 'Facteur 2/2 · WebAuthn USB / NFC'
              : dualFactorRequired
                ? 'Double facteur · PIN + clé physique'
                : mode === 'pin' && pinEnabled
                  ? 'Code PIN · Protection locale'
                  : hasPassphrase
                    ? 'Phrase maîtresse · AES-256-GCM'
                    : 'Clé matérielle WebAuthn'}
          </p>
        </div>

        {/* Step 2 Physical FIDO2 Key Prompt */}
        {pinStepVerified && dualFactorRequired && (
          <div className="w-full space-y-3">
            {error && (
              <p className="text-xs text-[#B83824] dark:text-[#E57A61]" role="alert">
                {error}
              </p>
            )}
            <button
              type="button"
              onClick={() => void triggerHardwareKeyStep()}
              disabled={bioScanning || lockedOut}
              className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              <Usb className="w-4 h-4" aria-hidden="true" />
              <span>{bioScanning ? 'En attente de la clé...' : 'Valider la clé physique FIDO2'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setPinStepVerified(false);
                setError('');
              }}
              className="text-xs text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer"
            >
              Revenir au code PIN
            </button>
          </div>
        )}

        {/* PIN Keypad Mode */}
        {!pinStepVerified && mode === 'pin' && pinEnabled && (
          <div className="w-full space-y-5">
            <div className="flex items-center justify-center gap-3.5" aria-label="Saisie PIN">
              {Array.from({ length: pinLength }).map((_, idx) => (
                <span
                  key={idx}
                  className={`w-3.5 h-3.5 rounded-full transition-all ${
                    idx < pinDigits.length
                      ? 'bg-[#1F5E43] dark:bg-[#38C693] scale-110'
                      : 'border border-[#B7AEA0] dark:border-[#4A443B]'
                  }`}
                />
              ))}
            </div>

            {lockedOut ? (
              <p className="text-xs font-mono text-[#B83824] dark:text-[#E57A61]" role="alert">
                Pause de protection · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#B83824] dark:text-[#E57A61]" role="alert">
                {error}
              </p>
            ) : null}

            <div className="grid grid-cols-3 gap-2.5 max-w-[232px] mx-auto">
              {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((d) => (
                <button
                  key={d}
                  type="button"
                  disabled={lockedOut || busy}
                  onClick={() => appendPinDigit(d)}
                  className="h-14 rounded-2xl bg-[#FAF8F4] hover:bg-[#EFE9DF] dark:bg-[#12110F] dark:hover:bg-[#221F1B] border border-[#DDD6C9] dark:border-[#2A2621] font-mono text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
                >
                  {d}
                </button>
              ))}
              {canUseBio && !dualFactorRequired ? (
                <button
                  type="button"
                  disabled={lockedOut || busy || bioScanning}
                  onClick={() => void handleBiometricUnlock()}
                  aria-label="Déverrouiller avec une clé WebAuthn"
                  className="h-14 rounded-2xl inline-flex items-center justify-center text-[#1F5E43] hover:bg-[#1F5E43]/10 dark:text-[#38C693] dark:hover:bg-[#38C693]/10 transition-colors cursor-pointer disabled:opacity-40"
                >
                  <Fingerprint className="w-5 h-5" aria-hidden="true" />
                </button>
              ) : (
                <span />
              )}
              <button
                type="button"
                disabled={lockedOut || busy}
                onClick={() => appendPinDigit('0')}
                className="h-14 rounded-2xl bg-[#FAF8F4] hover:bg-[#EFE9DF] dark:bg-[#12110F] dark:hover:bg-[#221F1B] border border-[#DDD6C9] dark:border-[#2A2621] font-mono text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
              >
                0
              </button>
              <button
                type="button"
                disabled={busy || pinDigits.length === 0}
                onClick={() => setPinDigits((prev) => prev.slice(0, -1))}
                aria-label="Effacer un chiffre"
                className="h-14 rounded-2xl inline-flex items-center justify-center text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-30"
              >
                <Delete className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* Master Passphrase Mode (blocked when dualFactorRequired is true) */}
        {!pinStepVerified && !dualFactorRequired && (mode === 'passphrase' || !pinEnabled) && hasPassphrase && (
          <form onSubmit={(e) => void handlePassphraseSubmit(e)} className="w-full space-y-3">
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={lockedOut || busy}
              placeholder="Phrase maîtresse"
              aria-label="Phrase maîtresse pour déverrouiller"
              autoComplete="current-password"
              className="w-full px-4 py-3 text-sm rounded-2xl border border-[#DDD6C9] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#0E0D0C] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693] disabled:opacity-50"
            />

            {lockedOut ? (
              <p className="text-xs font-mono text-[#B83824] dark:text-[#E57A61]" role="alert">
                Pause de protection · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#B83824] dark:text-[#E57A61]" role="alert">
                {error}
              </p>
            ) : null}

            <button
              type="submit"
              disabled={lockedOut || !passphrase || busy}
              className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-45"
            >
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>{busy ? 'Vérification...' : 'Déverrouiller'}</span>
            </button>
          </form>
        )}

        {/* Hardware Key / WebAuthn only primary CTA */}
        {!pinStepVerified && !pinEnabled && !hasPassphrase && canUseBio && (
          <div className="w-full space-y-3">
            {lockedOut ? (
              <p className="text-xs font-mono text-[#B83824] dark:text-[#E57A61]" role="alert">
                Pause de protection · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#B83824] dark:text-[#E57A61]" role="alert">
                {error}
              </p>
            ) : null}
            <button
              type="button"
              onClick={() => void handleBiometricUnlock()}
              disabled={lockedOut || bioScanning}
              className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-45"
            >
              <Fingerprint className="w-4 h-4" aria-hidden="true" />
              <span>{bioScanning ? 'Vérification...' : 'Déverrouiller (WebAuthn / FIDO2)'}</span>
            </button>
          </div>
        )}

        {/* Mode switcher — hidden when dual-factor PIN + FIDO2 is enforced */}
        {!pinStepVerified && !dualFactorRequired && pinEnabled && hasPassphrase && (
          <button
            type="button"
            onClick={() => {
              setMode((m) => (m === 'pin' ? 'passphrase' : 'pin'));
              setError('');
            }}
            className="inline-flex items-center gap-1.5 text-xs text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{mode === 'pin' ? 'Utiliser la phrase maîtresse' : 'Utiliser le code PIN'}</span>
          </button>
        )}
      </div>
    </div>
  );
}
