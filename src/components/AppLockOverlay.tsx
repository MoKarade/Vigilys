import React, { useEffect, useState } from 'react';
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

export function AppLockOverlay() {
  const {
    profile,
    isAppLocked,
    pinEnabled,
    pinLength,
    biometricSimEnabled,
    passkeyRegistered,
    hardwareKeys,
    requireHardwareKeyWithPin,
    lockoutState,
    lockSetupModalOpen,
    closeLockSetupModal,
    setupPinLock,
    toggleBiometricSim,
    lockWorkspaceNow,
    unlockWorkspaceWithPin,
    verifyPinFactorOnly,
    unlockWorkspaceWithHardwareKey,
    unlockWorkspaceWithBiometricSim,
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
  const [setupError, setSetupError] = useState('');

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

  const lockedOut = isLockedOut(lockoutState, nowMs);
  const remainingSec = getLockoutRemainingSeconds(lockoutState, nowMs);

  useEffect(() => {
    if (!lockedOut) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [lockedOut]);

  const triggerHardwareKeyStep = React.useCallback(async () => {
    setBioScanning(true);
    setError('');
    try {
      const res = await unlockWorkspaceWithHardwareKey();
      if (!res.ok) {
        setError(res.error || 'Clé physique FIDO2 non validée. Touchez votre clé USB/NFC.');
      }
    } finally {
      setBioScanning(false);
    }
  }, [unlockWorkspaceWithHardwareKey]);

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
          // Automatically prompt physical FIDO2 key as Step 2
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
    if (busy || bioScanning) return;
    if (dualFactorRequired && !pinStepVerified) {
      setError('Saisissez d’abord votre code PIN (Facteur 1/2).');
      return;
    }
    setBioScanning(true);
    setError('');
    try {
      if (hasHardwareKeys) {
        const ok = await unlockWorkspaceWithPasskey();
        if (!ok) setError('Clé physique FIDO2 / biométrie annulée');
      } else {
        await new Promise((r) => setTimeout(r, 850));
        await unlockWorkspaceWithBiometricSim();
      }
    } finally {
      setBioScanning(false);
    }
  };

  const handlePassphraseSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockedOut || !passphrase || busy) return;
    setBusy(true);
    setError('');
    try {
      const ok = await unlockWorkspaceWithPassphrase(passphrase);
      if (ok) {
        setPassphrase('');
      } else {
        setNowMs(Date.now());
        setError(
          `Clé incorrecte (${Math.min(lockoutState.failedAttempts + 1, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
        );
      }
    } finally {
      setBusy(false);
    }
  };

  // Quick-Setup Modal (Obsidian Dark Theme)
  if (!isAppLocked && lockSetupModalOpen) {
    return (
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Configurer le verrouillage"
        className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-black/75 backdrop-blur-md"
      >
        <div className="w-full max-w-sm bg-[#161513] border border-[#2E2A25] rounded-3xl p-7 space-y-6 shadow-2xl">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
              Verrouillage rapide
            </h2>
            <button
              type="button"
              onClick={closeLockSetupModal}
              aria-label="Fermer"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#9B9488] hover:text-white cursor-pointer"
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
              setSetupError('');
              await setupPinLock(newPin);
              setNewPin('');
              closeLockSetupModal();
              lockWorkspaceNow(true);
            }}
            className="space-y-3"
          >
            <input
              type="password"
              inputMode="numeric"
              maxLength={6}
              value={newPin}
              onChange={(e) => setNewPin(e.target.value.replace(/\D/g, ''))}
              placeholder="Code PIN (4 à 6 chiffres)"
              aria-label="Nouveau code PIN"
              className="w-full text-center font-mono tracking-[0.4em] px-4 py-3 text-base rounded-2xl border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
            />
            {setupError && <p className="text-xs text-center text-[#E05A47]">{setupError}</p>}
            <button
              type="submit"
              className="w-full py-3 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
            >
              Activer PIN & Verrouiller
            </button>
          </form>

          <button
            type="button"
            onClick={() => {
              if (!biometricSimEnabled) toggleBiometricSim();
              closeLockSetupModal();
              lockWorkspaceNow(true);
            }}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
          >
            <Fingerprint className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
            <span>Activer Biométrie (FaceID / TouchID)</span>
          </button>

          <p className="text-[11px] text-center text-[#8E877C]">
            Ajoutez une clé physique WebAuthn/FIDO2 (YubiKey / Titan) dans Outils › Coffre.
          </p>
        </div>
      </div>
    );
  }

  if (!isAppLocked) return null;

  const canUseBio = hasHardwareKeys || biometricSimEnabled;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Vigilys verrouillé"
      className="fixed inset-0 z-50 flex items-center justify-center p-6 bg-[#0E0D0C]/96 backdrop-blur-xl"
    >
      <div className="w-full max-w-sm bg-[#161513] border border-[#2E2A25] rounded-3xl p-8 flex flex-col items-center text-center gap-6 shadow-2xl">
        {/* Dual-Factor Stepper when PIN + Physical FIDO2 Key are BOTH enforced */}
        {dualFactorRequired && (
          <div className="w-full flex items-center justify-center gap-2 text-[11px] font-mono">
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full ${
                pinStepVerified
                  ? 'bg-[#38C693]/15 text-[#38C693]'
                  : 'bg-[#1F1D1A] text-[#F2EFE9] border border-[#38C693]/50'
              }`}
            >
              {pinStepVerified && <CheckCircle2 className="w-3 h-3" />}
              <span>1. Code PIN</span>
            </span>
            <span className="text-[#5B554C]">→</span>
            <span
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full ${
                pinStepVerified
                  ? 'bg-[#1F1D1A] text-[#38C693] border border-[#38C693]/60'
                  : 'bg-[#12110F] text-[#756E64]'
              }`}
            >
              <Usb className="w-3 h-3" />
              <span>2. Clé FIDO2</span>
            </span>
          </div>
        )}

        {/* Center Emblem */}
        {pinStepVerified && dualFactorRequired ? (
          <button
            type="button"
            onClick={() => void triggerHardwareKeyStep()}
            disabled={bioScanning}
            aria-label="Valider avec la clé physique FIDO2"
            className="relative w-20 h-20 rounded-full flex items-center justify-center bg-[#38C693]/18 text-[#38C693] ring-4 ring-[#38C693]/20 cursor-pointer"
          >
            <Usb className={`w-9 h-9 ${bioScanning ? 'animate-pulse' : ''}`} aria-hidden="true" />
          </button>
        ) : canUseBio && !dualFactorRequired ? (
          <button
            type="button"
            onClick={() => void handleBiometricUnlock()}
            disabled={busy || bioScanning}
            aria-label="Déverrouiller par clé FIDO2 ou biométrie"
            className={`relative w-20 h-20 rounded-full flex items-center justify-center transition-all cursor-pointer ${
              bioScanning
                ? 'bg-[#38C693] text-[#0E0D0C] scale-105 ring-8 ring-[#38C693]/25'
                : 'bg-[#38C693]/15 text-[#38C693] hover:bg-[#38C693]/25'
            }`}
          >
            <Fingerprint className={`w-9 h-9 ${bioScanning ? 'animate-pulse' : ''}`} aria-hidden="true" />
          </button>
        ) : (
          <div className="w-16 h-16 rounded-full bg-[#38C693]/15 text-[#38C693] flex items-center justify-center">
            <Lock className="w-7 h-7" aria-hidden="true" />
          </div>
        )}

        <div>
          <h2 className="font-display text-2xl font-medium text-[#F2EFE9]">
            {pinStepVerified
              ? 'Touchez votre clé FIDO2'
              : bioScanning
                ? 'Vérification...'
                : 'Espace verrouillé'}
          </h2>
          <p className="text-xs font-mono text-[#9B9488] mt-1">
            {pinStepVerified
              ? 'Facteur 2/2 · WebAuthn USB / NFC'
              : dualFactorRequired
                ? 'Double facteur · PIN PBKDF2 + FIDO2'
                : mode === 'pin' && pinEnabled
                  ? 'Code PIN · PBKDF2 600k'
                  : hasPassphrase
                    ? 'AES-256-GCM · 600k'
                    : 'Clé matérielle ou biométrie'}
          </p>
        </div>

        {/* Step 2 Physical FIDO2 Key Prompt */}
        {pinStepVerified && dualFactorRequired && (
          <div className="w-full space-y-3">
            {error && <p className="text-xs text-[#E05A47]">{error}</p>}
            <button
              type="button"
              onClick={() => void triggerHardwareKeyStep()}
              disabled={bioScanning}
              className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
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
              className="text-xs text-[#8E877C] hover:text-[#F2EFE9] cursor-pointer"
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
                      ? 'bg-[#38C693] scale-110'
                      : 'border border-[#4A443B]'
                  }`}
                />
              ))}
            </div>

            {lockedOut ? (
              <p className="text-xs font-mono text-[#E05A47]">
                Pause anti-bruteforce · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#E05A47]">{error}</p>
            ) : null}

            <div className="grid grid-cols-3 gap-2.5 max-w-[232px] mx-auto">
              {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((d) => (
                <button
                  key={d}
                  type="button"
                  disabled={lockedOut || busy}
                  onClick={() => appendPinDigit(d)}
                  className="h-14 rounded-2xl bg-[#12110F] hover:bg-[#221F1B] border border-[#2A2621] font-mono text-lg font-medium text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40"
                >
                  {d}
                </button>
              ))}
              {canUseBio && !dualFactorRequired ? (
                <button
                  type="button"
                  onClick={() => void handleBiometricUnlock()}
                  aria-label="Scanner clé FIDO2 ou biométrie"
                  className="h-14 rounded-2xl inline-flex items-center justify-center text-[#38C693] hover:bg-[#38C693]/10 transition-colors cursor-pointer"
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
                className="h-14 rounded-2xl bg-[#12110F] hover:bg-[#221F1B] border border-[#2A2621] font-mono text-lg font-medium text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40"
              >
                0
              </button>
              <button
                type="button"
                disabled={busy || pinDigits.length === 0}
                onClick={() => setPinDigits((prev) => prev.slice(0, -1))}
                aria-label="Effacer un chiffre"
                className="h-14 rounded-2xl inline-flex items-center justify-center text-[#8E877C] hover:text-white transition-colors cursor-pointer disabled:opacity-30"
              >
                <Delete className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* Master Passphrase Mode */}
        {!pinStepVerified && (mode === 'passphrase' || !pinEnabled) && hasPassphrase && (
          <form onSubmit={(e) => void handlePassphraseSubmit(e)} className="w-full space-y-3">
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={lockedOut || busy}
              placeholder="Phrase maîtresse"
              aria-label="Phrase maîtresse pour déverrouiller"
              autoComplete="current-password"
              className="w-full px-4 py-3 text-sm rounded-2xl border border-[#3A352E] bg-[#0E0D0C] text-[#F2EFE9] focus:outline-none focus:border-[#38C693] disabled:opacity-50"
            />

            {lockedOut ? (
              <p className="text-xs font-mono text-[#E05A47]">
                Pause anti-bruteforce · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#E05A47]">{error}</p>
            ) : null}

            <button
              type="submit"
              disabled={lockedOut || !passphrase || busy}
              className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#38C693] text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-45"
            >
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>{busy ? 'Vérification...' : 'Déverrouiller'}</span>
            </button>
          </form>
        )}

        {/* Hardware Key / Biometric only primary CTA */}
        {!pinStepVerified && !pinEnabled && !hasPassphrase && canUseBio && (
          <button
            type="button"
            onClick={() => void handleBiometricUnlock()}
            disabled={bioScanning}
            className="w-full inline-flex items-center justify-center gap-2 py-3 rounded-full text-sm font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
          >
            <Fingerprint className="w-4 h-4" aria-hidden="true" />
            <span>{bioScanning ? 'Vérification...' : 'Déverrouiller (FIDO2 / Biométrie)'}</span>
          </button>
        )}

        {/* Mode switcher */}
        {!pinStepVerified && pinEnabled && hasPassphrase && (
          <button
            type="button"
            onClick={() => {
              setMode((m) => (m === 'pin' ? 'passphrase' : 'pin'));
              setError('');
            }}
            className="inline-flex items-center gap-1.5 text-xs text-[#9B9488] hover:text-white cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{mode === 'pin' ? 'Utiliser la phrase maîtresse' : 'Utiliser le code PIN'}</span>
          </button>
        )}
      </div>
    </div>
  );
}
