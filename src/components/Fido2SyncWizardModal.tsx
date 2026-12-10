import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Fingerprint,
  KeyRound,
  Loader2,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Usb,
  X,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  inspectWebAuthnCapabilities,
  type HardwareKeyAttachment,
  type HardwareKeyRecord,
  type WebAuthnCapabilityReport,
} from '../utils/hardening';
import {
  runLiveHardwareKeyChallengeTest,
  type WebAuthnAssertionAudit,
} from '../utils/webauthnTester';
import {
  buildExcludeCredentialIds,
  canAdvanceWizardStep,
  evaluateFido2Redundancy,
  FIDO2_ROLE_PRESETS,
  formatKeyShortFingerprint,
  getRoleLabelFr,
  suggestAdditionalKeyLabel,
  type Fido2WizardStep,
  type HardwareKeyRole,
} from '../utils/fido2SyncWizard';
import { ModalDialog } from './ModalDialog';

interface Fido2SyncWizardModalProps {
  open: boolean;
  onClose: () => void;
}

const STEP_META: Array<{ step: Fido2WizardStep; label: string }> = [
  { step: 1, label: 'Préparer' },
  { step: 2, label: 'Synchroniser' },
  { step: 3, label: 'Tester' },
  { step: 4, label: 'Redondance' },
];

export function Fido2SyncWizardModal({ open, onClose }: Fido2SyncWizardModalProps) {
  const {
    hardwareKeys,
    pinEnabled,
    requireHardwareKeyWithPin,
    registerHardwareKey,
    recordHardwareKeyTestResult,
    setRequireHardwareKeyWithPin,
    pushToast,
  } = useSecurity();

  const initialRole: HardwareKeyRole = hardwareKeys.length > 0 ? 'backup' : 'primary';

  const [step, setStep] = useState<Fido2WizardStep>(1);
  const [capabilities, setCapabilities] = useState<WebAuthnCapabilityReport | null>(null);
  const [role, setRole] = useState<HardwareKeyRole>(initialRole);
  const [attachment, setAttachment] = useState<HardwareKeyAttachment>('cross-platform');
  const [keyLabel, setKeyLabel] = useState<string>(() =>
    suggestAdditionalKeyLabel(hardwareKeys, initialRole)
  );
  const [customLabelTouched, setCustomLabelTouched] = useState(false);

  const [registering, setRegistering] = useState(false);
  const [enrolledKey, setEnrolledKey] = useState<HardwareKeyRecord | null>(null);
  const [enrollError, setEnrollError] = useState<string | null>(null);

  const [testing, setTesting] = useState(false);
  const [testAudit, setTestAudit] = useState<WebAuthnAssertionAudit | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    void inspectWebAuthnCapabilities().then(setCapabilities);
  }, [open]);

  // Reset wizard cleanly every time it opens
  useEffect(() => {
    if (!open) return;
    const defaultRole: HardwareKeyRole = hardwareKeys.length > 0 ? 'backup' : 'primary';
    const preset = FIDO2_ROLE_PRESETS.find((p) => p.id === defaultRole) ?? FIDO2_ROLE_PRESETS[0];
    setStep(1);
    setRole(defaultRole);
    setAttachment(preset.defaultAttachment);
    setKeyLabel(suggestAdditionalKeyLabel(hardwareKeys, defaultRole));
    setCustomLabelTouched(false);
    setEnrolledKey(null);
    setEnrollError(null);
    setTestAudit(null);
    setTestError(null);
    // Intentionally initialize only on open transition
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const redundancy = useMemo(() => evaluateFido2Redundancy(hardwareKeys), [hardwareKeys]);
  const excludeIds = useMemo(() => buildExcludeCredentialIds(hardwareKeys), [hardwareKeys]);
  const activePreset = useMemo(
    () => FIDO2_ROLE_PRESETS.find((p) => p.id === role) ?? FIDO2_ROLE_PRESETS[0],
    [role]
  );

  const testPassed = Boolean(
    testAudit &&
      (testAudit.verdict === 'verified_hardware' || testAudit.verdict === 'verified_presence')
  );

  const canAdvance = canAdvanceWizardStep({
    step,
    keyLabel,
    webAuthnSupported: Boolean(capabilities?.supported),
    enrolledKey,
    testPassed,
  });

  const handleSelectRole = (nextRole: HardwareKeyRole) => {
    const preset = FIDO2_ROLE_PRESETS.find((p) => p.id === nextRole) ?? FIDO2_ROLE_PRESETS[0];
    setRole(nextRole);
    setAttachment(preset.defaultAttachment);
    if (!customLabelTouched) {
      setKeyLabel(suggestAdditionalKeyLabel(hardwareKeys, nextRole));
    }
  };

  const handleEnrollKey = async (overrideAttachment?: HardwareKeyAttachment) => {
    const targetAttachment = overrideAttachment ?? attachment;
    if (overrideAttachment) {
      setAttachment(overrideAttachment);
    }
    setRegistering(true);
    setEnrollError(null);
    try {
      const res = await registerHardwareKey(
        keyLabel.trim() || suggestAdditionalKeyLabel(hardwareKeys, role),
        targetAttachment,
        { excludeExisting: true, role }
      );
      if (!res.ok || !res.record) {
        setEnrollError(
          res.error ||
            'Synchronisation interrompue. Insérez votre clé matérielle FIDO2 et touchez son capteur.'
        );
        return;
      }
      setEnrolledKey(res.record);
      setEnrollError(null);
    } finally {
      setRegistering(false);
    }
  };

  const handleRunLiveKeyTest = async () => {
    if (!enrolledKey) return;
    setTesting(true);
    setTestError(null);
    try {
      const keysForVerification = hardwareKeys.some((k) => k.id === enrolledKey.id)
        ? hardwareKeys
        : [enrolledKey, ...hardwareKeys];
      const res = await runLiveHardwareKeyChallengeTest(
        [enrolledKey.credentialIdBase64],
        keysForVerification
      );
      if (!res.audit) {
        setTestError(res.error || 'Le défi cryptographique a été annulé ou refusé.');
        return;
      }
      setTestAudit(res.audit);
      recordHardwareKeyTestResult(enrolledKey.id, {
        testedAtIso: res.audit.testedAtIso,
        verdict: res.audit.verdict,
        signCount: res.audit.signCount,
      });
      setEnrolledKey((prev) =>
        prev
          ? {
              ...prev,
              lastTestedAtIso: res.audit!.testedAtIso,
              lastTestVerdict: res.audit!.verdict,
              lastSignCount: res.audit!.signCount,
            }
          : prev
      );
      pushToast({
        title:
          res.audit.verdict === 'failed'
            ? 'Échec de validation cryptographique'
            : res.audit.signatureVerified
              ? `Clé « ${enrolledKey.label} » certifiée (ECDSA OK)`
              : `Clé « ${enrolledKey.label} » validée (présence UP)`,
        severity: res.audit.verdict === 'failed' ? 'warning' : 'success',
      });
    } finally {
      setTesting(false);
    }
  };

  const handleSyncAnotherKey = () => {
    const nextRole: HardwareKeyRole = 'backup';
    const preset = FIDO2_ROLE_PRESETS.find((p) => p.id === nextRole) ?? FIDO2_ROLE_PRESETS[0];
    setStep(1);
    setRole(nextRole);
    setAttachment(preset.defaultAttachment);
    setKeyLabel(suggestAdditionalKeyLabel(hardwareKeys, nextRole));
    setCustomLabelTouched(false);
    setEnrolledKey(null);
    setEnrollError(null);
    setTestAudit(null);
    setTestError(null);
  };

  const progressPercent = (step / 4) * 100;
  const busy = registering || testing;

  return (
    <ModalDialog
      open={open}
      onClose={() => {
        if (!busy) onClose();
      }}
      labelledBy="fido2-wizard-title"
      maxWidthClass="max-w-2xl"
      closeOnBackdrop={!busy}
      closeOnEscape={!busy}
      panelClassName="max-h-[90vh] overflow-y-auto p-6 sm:p-8 space-y-6 vigilys-enter-smooth"
    >
      <div data-testid="fido2-sync-wizard-modal" className="space-y-6">
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <p className="text-xs font-mono text-[#1F5E43] dark:text-[#38C693]">
              Assistant WebAuthn / FIDO2 · Étape {step} sur 4
            </p>
            <h2
              id="fido2-wizard-title"
              className="font-display text-xl sm:text-2xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9] tracking-tight"
            >
              {hardwareKeys.length > 0 && step === 1
                ? 'Synchroniser une clé matérielle additionnelle'
                : step === 1
                  ? 'Synchroniser une clé matérielle FIDO2'
                  : step === 2
                    ? 'Enrôlement cryptographique anti-doublon'
                    : step === 3
                      ? 'Test de signature 256 bits en direct'
                      : 'Clé synchronisée et redondance vérifiée'}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            aria-label="Fermer l’assistant FIDO2"
            data-testid="fido2-wizard-close"
            className="w-9 h-9 rounded-full inline-flex items-center justify-center border border-[#DDD6C9] dark:border-[#2E2A25] text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9] transition-colors shrink-0 cursor-pointer disabled:opacity-40"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Clean 4-Step Progress Indicator */}
        <div className="space-y-2.5">
          <div className="grid grid-cols-4 gap-1.5 sm:gap-2">
            {STEP_META.map((item) => {
              const done = step > item.step || (item.step === 4 && step === 4);
              const active = step === item.step;
              return (
                <div
                  key={item.step}
                  className="flex flex-col sm:flex-row items-center gap-1 sm:gap-2 min-w-0 text-center sm:text-left"
                >
                  <span
                    className={`w-6 h-6 rounded-full inline-flex items-center justify-center text-[11px] font-mono font-semibold shrink-0 transition-colors ${
                      done
                        ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C]'
                        : active
                          ? 'bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C]'
                          : 'bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#5C554D] dark:text-[#A39B8F]'
                    }`}
                  >
                    {done && item.step < 4 ? (
                      <Check className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      item.step
                    )}
                  </span>
                  <span
                    className={`text-[11px] sm:text-xs leading-tight max-w-full truncate ${
                      active
                        ? 'text-[#1F1D1A] dark:text-[#F2EFE9] font-medium'
                        : done
                          ? 'text-[#1F5E43] dark:text-[#38C693]'
                          : 'text-[#5C554D] dark:text-[#A39B8F]'
                    }`}
                  >
                    {item.label}
                  </span>
                </div>
              );
            })}
          </div>
          <div className="h-1 w-full rounded-full bg-[#EDE7DC] dark:bg-[#0E0D0C] overflow-hidden">
            <div
              className="h-full bg-[#1F5E43] dark:bg-[#38C693] rounded-full transition-all duration-500 vigilys-ease-out"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>

        {/* STEP 1 */}
        {step === 1 && (
          <div className="space-y-5 vigilys-enter-smooth" data-testid="fido2-step-1">
            <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span
                  className={`font-semibold ${
                    redundancy.level === 'hardened' || redundancy.level === 'redundant'
                      ? 'text-[#1F5E43] dark:text-[#38C693]'
                      : redundancy.level === 'single'
                        ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                        : 'text-[#1F1D1A] dark:text-[#CFC8BC]'
                  }`}
                >
                  {redundancy.headlineFr}
                </span>
                <span className="font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]">
                  {redundancy.totalKeys} enregistrée{redundancy.totalKeys > 1 ? 's' : ''} ·{' '}
                  {redundancy.verifiedCount} testée{redundancy.verifiedCount > 1 ? 's' : ''}
                </span>
              </div>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                {redundancy.guidanceFr}
              </p>
            </div>

            <div className="space-y-2.5">
              <p className="text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]">
                1. Choisissez le rôle de cette clé matérielle
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {FIDO2_ROLE_PRESETS.map((preset) => {
                  const selected = role === preset.id;
                  const Icon =
                    preset.id === 'platform_enclave'
                      ? Fingerprint
                      : preset.id === 'mobile_nfc'
                        ? Smartphone
                        : preset.id === 'backup'
                          ? ShieldCheck
                          : Usb;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={selected}
                      data-testid={`fido2-role-${preset.id}`}
                      onClick={() => handleSelectRole(preset.id)}
                      className={`p-3.5 rounded-2xl text-left transition-colors cursor-pointer flex items-start gap-3 border ${
                        selected
                          ? 'bg-[#EFF9F4] dark:bg-[#1D1B18] border-[#1F5E43] dark:border-[#38C693]'
                          : 'bg-[#FAF8F4] dark:bg-[#12110F] border-[#E7E1D6] dark:border-[#26231F] hover:border-[#C5BDB0] dark:hover:border-[#3A352E]'
                      }`}
                    >
                      <Icon
                        className={`w-4 h-4 shrink-0 mt-0.5 ${
                          selected
                            ? 'text-[#1F5E43] dark:text-[#38C693]'
                            : 'text-[#5C554D] dark:text-[#A39B8F]'
                        }`}
                        aria-hidden="true"
                      />
                      <div className="min-w-0 space-y-0.5">
                        <p className="text-xs font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                          {preset.titleFr}
                        </p>
                        <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F] leading-snug">
                          {preset.subtitleFr}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              <div className="sm:col-span-7 space-y-1.5">
                <label
                  htmlFor="fido2-wizard-label"
                  className="block text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]"
                >
                  Nom d’identification de la clé
                </label>
                <input
                  id="fido2-wizard-label"
                  type="text"
                  value={keyLabel}
                  onChange={(e) => {
                    setKeyLabel(e.target.value);
                    setCustomLabelTouched(true);
                  }}
                  placeholder="Ex : YubiKey 5C Coffre Domicile"
                  className="w-full px-4 py-2.5 text-sm rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
                />
              </div>
              <div className="sm:col-span-5 space-y-1.5">
                <label
                  htmlFor="fido2-wizard-transport"
                  className="block text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]"
                >
                  Interface matérielle
                </label>
                <select
                  id="fido2-wizard-transport"
                  value={attachment}
                  onChange={(e) => setAttachment(e.target.value as HardwareKeyAttachment)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
                >
                  <option value="cross-platform">USB / NFC physique</option>
                  <option value="platform">Enclave appareil</option>
                </select>
              </div>
            </div>

            <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
              <span>
                Origine :{' '}
                <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {capabilities?.rpId ?? '…'}
                </strong>
              </span>
              <div className="flex flex-wrap items-center gap-3">
                <span
                  className={
                    capabilities?.secureContext
                      ? 'text-[#1F5E43] dark:text-[#38C693]'
                      : 'text-[#B83824] dark:text-[#E57A61]'
                  }
                >
                  HTTPS {capabilities?.secureContext ? 'OK' : 'Requis'}
                </span>
                <span aria-hidden="true">·</span>
                <span
                  className={
                    capabilities?.supported
                      ? 'text-[#1F5E43] dark:text-[#38C693]'
                      : 'text-[#B83824] dark:text-[#E57A61]'
                  }
                >
                  WebAuthn {capabilities?.supported ? 'Prêt' : 'Absent'}
                </span>
                {excludeIds.length > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-[#1F5E43] dark:text-[#38C693]">
                      Anti-doublon ({excludeIds.length} exclue{excludeIds.length > 1 ? 's' : ''})
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2.5 rounded-full text-xs font-medium text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] transition-colors cursor-pointer"
              >
                Annuler
              </button>
              <button
                type="button"
                disabled={!canAdvance}
                data-testid="fido2-next-step1"
                onClick={() => setStep(2)}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-45 whitespace-nowrap"
              >
                <span>Continuer vers la synchronisation</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* STEP 2 */}
        {step === 2 && (
          <div className="space-y-5 vigilys-enter-smooth" data-testid="fido2-step-2">
            <div className="p-6 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex flex-col items-center text-center gap-4">
              <div className="relative w-24 h-24 flex items-center justify-center">
                <svg
                  viewBox="0 0 96 96"
                  className="w-24 h-24"
                  role="img"
                  aria-label="Illustration de la clé matérielle FIDO2"
                >
                  <circle
                    cx="48"
                    cy="48"
                    r="44"
                    stroke={enrolledKey || registering ? '#38C693' : '#8E877C'}
                    strokeWidth="1.5"
                    strokeDasharray={registering ? '14 10' : 'none'}
                    className={registering ? 'vigilys-radar-ring fill-white dark:fill-[#161513]' : 'fill-white dark:fill-[#161513]'}
                  />
                  <rect
                    x="36"
                    y="22"
                    width="24"
                    height="12"
                    rx="2"
                    className="fill-[#E7E1D6] dark:fill-[#26231F]"
                    stroke="#6E685F"
                    strokeWidth="1.2"
                  />
                  <rect
                    x="31"
                    y="34"
                    width="34"
                    height="40"
                    rx="7"
                    className="fill-[#FAF8F4] dark:fill-[#0E0D0C]"
                    stroke={enrolledKey ? '#38C693' : '#8E877C'}
                    strokeWidth="1.5"
                  />
                  <circle
                    cx="48"
                    cy="54"
                    r="9"
                    fill={enrolledKey ? '#38C693' : 'none'}
                    fillOpacity={enrolledKey ? 0.2 : 0}
                    stroke={enrolledKey || registering ? '#38C693' : '#6E685F'}
                    strokeWidth="1.5"
                    className={registering ? 'vigilys-live-beacon' : ''}
                  />
                  {enrolledKey ? (
                    <path
                      d="M44 54l3 3 5-6"
                      fill="none"
                      stroke="#38C693"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  ) : (
                    <circle
                      cx="48"
                      cy="54"
                      r="3"
                      fill={registering ? '#38C693' : '#6E685F'}
                    />
                  )}
                </svg>
              </div>

              <div className="space-y-1.5 max-w-md">
                <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {enrolledKey
                    ? `Clé « ${enrolledKey.label} » synchronisée`
                    : registering
                      ? 'En attente de confirmation physique…'
                      : `Prêt à synchroniser « ${keyLabel.trim()} »`}
                </p>
                <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                  {enrolledKey
                    ? `Paire asymétrique ${enrolledKey.algorithm} générée dans la puce sécurisée. Passez à l’étape suivante pour valider sa signature par défi 256 bits.`
                    : attachment === 'cross-platform'
                      ? 'Branchez votre clé additionnelle sur un port USB (ou préparez le capteur NFC), cliquez ci-dessous puis touchez le contact métallique.'
                      : 'Cliquez ci-dessous puis confirmez via Touch ID, Face ID ou Windows Hello pour sceller la clé dans l’enclave de cet appareil.'}
                </p>
              </div>

              {excludeIds.length > 0 && !enrolledKey && (
                <p className="text-[11px] font-mono text-[#1F5E43] dark:text-[#38C693]">
                  Protection anti-doublon active · {excludeIds.length} clé
                  {excludeIds.length > 1 ? 's' : ''} déjà présente{excludeIds.length > 1 ? 's' : ''}{' '}
                  exclue{excludeIds.length > 1 ? 's' : ''} automatiquement
                </p>
              )}

              {!enrolledKey ? (
                <button
                  type="button"
                  disabled={registering || !capabilities?.supported}
                  data-testid="fido2-enroll-btn"
                  onClick={() => void handleEnrollKey()}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  {registering ? (
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Usb className="w-4 h-4" aria-hidden="true" />
                  )}
                  <span>
                    {registering ? 'Touchez votre clé matérielle…' : 'Synchroniser cette clé FIDO2'}
                  </span>
                </button>
              ) : (
                <div className="w-full pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
                  <span className="text-[#1F5E43] dark:text-[#38C693] font-semibold">
                    {enrolledKey.algorithm}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{enrolledKey.transports.join(' / ').toUpperCase() || 'FIDO2'}</span>
                  <span aria-hidden="true">·</span>
                  <span>ID {formatKeyShortFingerprint(enrolledKey.credentialIdBase64)}</span>
                </div>
              )}
            </div>

            {enrollError && (
              <div
                role="alert"
                data-testid="fido2-enroll-error"
                className="p-4 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 space-y-2.5 text-xs text-[#B83824] dark:text-[#E8B4AC]"
              >
                <div className="flex items-start gap-2.5">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span className="leading-relaxed">{enrollError}</span>
                </div>
                {attachment === 'cross-platform' && capabilities?.platformAuthenticatorAvailable && (
                  <button
                    type="button"
                    onClick={() => void handleEnrollKey('platform')}
                    className="text-[#1F5E43] dark:text-[#38C693] font-medium hover:underline cursor-pointer"
                  >
                    Essayer plutôt avec l’enclave biométrique de cet appareil →
                  </button>
                )}
              </div>
            )}

            <div className="flex items-center justify-between gap-3 pt-2">
              <button
                type="button"
                disabled={registering}
                onClick={() => setStep(1)}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-medium text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40"
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Retour</span>
              </button>
              <button
                type="button"
                disabled={!canAdvance}
                data-testid="fido2-next-step2"
                onClick={() => setStep(3)}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-35 whitespace-nowrap"
              >
                <span>Passer au test cryptographique</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* STEP 3 */}
        {step === 3 && enrolledKey && (
          <div className="space-y-5 vigilys-enter-smooth" data-testid="fido2-step-3">
            <div className="p-5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <span className="w-10 h-10 rounded-2xl bg-[#1F5E43]/12 text-[#1F5E43] dark:bg-[#38C693]/12 dark:text-[#38C693] flex items-center justify-center shrink-0">
                    <KeyRound className="w-5 h-5" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                      {enrolledKey.label}
                    </p>
                    <p className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
                      {getRoleLabelFr(enrolledKey.role)} · {enrolledKey.algorithm} ·{' '}
                      {formatKeyShortFingerprint(enrolledKey.credentialIdBase64)}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={testing}
                  data-testid="fido2-test-btn"
                  onClick={() => void handleRunLiveKeyTest()}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {testing ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {testing
                      ? 'Touchez la clé…'
                      : testAudit
                        ? 'Relancer le défi 256 bits'
                        : 'Lancer le défi 256 bits'}
                  </span>
                </button>
              </div>

              {!testAudit && (
                <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                  Vigilys va envoyer un défi aléatoire unique (32 octets CSPRNG) ciblant{' '}
                  <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">
                    uniquement cette nouvelle clé
                  </strong>{' '}
                  pour vérifier cryptographiquement sa signature ECDSA.
                </p>
              )}

              {testAudit && (
                <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-3.5">
                  <div className="flex items-start gap-2.5">
                    {testPassed ? (
                      <CheckCircle2
                        className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldAlert
                        className="w-4 h-4 text-[#B83824] dark:text-[#E57A61] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                    )}
                    <div className="space-y-0.5 min-w-0">
                      <p className="text-xs font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                        {testAudit.verdict === 'failed'
                          ? 'Échec de validation cryptographique'
                          : testAudit.signatureVerified
                            ? testAudit.verdict === 'verified_hardware'
                              ? 'Signature ECDSA P-256 + Vérification utilisateur (UV) certifiées'
                              : 'Signature ECDSA P-256 + Présence physique (UP) certifiées'
                            : 'Présence physique (UP) validée (clé publique SPKI absente — signature non vérifiée)'}
                      </p>
                      <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                        {testAudit.summaryFr}
                      </p>
                    </div>
                  </div>

                  <div
                    data-testid="fido2-proof-grid"
                    className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs font-mono tabular-nums"
                  >
                    {[
                      {
                        label: 'Défi 256 bits',
                        ok: testAudit.challengeMatched,
                        val: testAudit.challengeMatched ? 'Concordant' : 'Échec',
                      },
                      {
                        label: 'Origine TLS',
                        ok: testAudit.originMatched,
                        val: testAudit.originMatched ? 'Verrouillée' : 'Phishing !',
                      },
                      {
                        label: 'SHA-256 RP ID',
                        ok: testAudit.rpIdHashMatched,
                        val: testAudit.rpIdHashMatched ? 'Vérifié' : 'Mismatch',
                      },
                      {
                        label: 'Présence (UP)',
                        ok: testAudit.userPresent,
                        val: testAudit.userPresent ? 'Touche OK' : 'Absente',
                      },
                      {
                        label: 'Biométrie (UV)',
                        ok: testAudit.userVerified,
                        val: testAudit.userVerified ? 'Vérifiée' : 'Optionnelle',
                      },
                      {
                        label: 'Signature ECDSA',
                        ok: testAudit.signatureVerified,
                        val: `${testAudit.signatureVerified ? 'Vérifiée' : 'Présence seule'} · #${testAudit.signCount}`,
                      },
                    ].map((cell) => (
                      <div
                        key={cell.label}
                        className="p-2.5 rounded-xl bg-white dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] space-y-0.5"
                      >
                        <p className="text-[10px] text-[#5C554D] dark:text-[#A39B8F]">
                          {cell.label}
                        </p>
                        <p
                          className={
                            cell.ok
                              ? 'text-[#1F5E43] dark:text-[#38C693] font-semibold'
                              : 'text-[#8F5A0C] dark:text-[#E8A849]'
                          }
                        >
                          {cell.val}
                        </p>
                      </div>
                    ))}
                  </div>

                  <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] break-all">
                    RP ID Hash (SHA-256) : {testAudit.authenticatorData.rpIdHashHex}
                  </p>
                </div>
              )}
            </div>

            {testError && (
              <div
                role="alert"
                className="p-3.5 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 flex items-start gap-2.5 text-xs text-[#B83824] dark:text-[#E8B4AC]"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{testError}</span>
              </div>
            )}

            <div className="flex items-center justify-between gap-3 pt-2">
              <button
                type="button"
                disabled={testing}
                onClick={() => setStep(2)}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-medium text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] transition-colors cursor-pointer disabled:opacity-40"
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Retour</span>
              </button>
              <button
                type="button"
                disabled={!canAdvance}
                data-testid="fido2-next-step3"
                onClick={() => setStep(4)}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-35 whitespace-nowrap"
              >
                <span>Voir le bilan de redondance</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* STEP 4 */}
        {step === 4 && (
          <div className="space-y-5 vigilys-enter-smooth" data-testid="fido2-step-4">
            <div className="p-5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#1F5E43]/35 dark:border-[#38C693]/35 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <ShieldCheck
                    className="w-5 h-5 text-[#1F5E43] dark:text-[#38C693] shrink-0"
                    aria-hidden="true"
                  />
                  <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                    {redundancy.headlineFr}
                  </p>
                </div>
                <span className="text-sm font-mono tabular-nums font-semibold text-[#1F5E43] dark:text-[#38C693]">
                  {redundancy.scorePercent}%
                </span>
              </div>

              <div className="h-2 w-full rounded-full bg-[#EDE7DC] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#26231F] overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-700 vigilys-ease-out ${
                    redundancy.scorePercent >= 80
                      ? 'bg-[#1F5E43] dark:bg-[#38C693]'
                      : 'bg-[#8F5A0C] dark:bg-[#E8A849]'
                  }`}
                  style={{ width: `${Math.max(8, redundancy.scorePercent)}%` }}
                />
              </div>

              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                {activePreset.storageTipFr}
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs text-[#5C554D] dark:text-[#A39B8F]">
                <span>Trousseau FIDO2 synchronisé</span>
                <span className="font-mono tabular-nums">
                  {hardwareKeys.length} clé{hardwareKeys.length > 1 ? 's' : ''}
                </span>
              </div>
              <div className="divide-y divide-[#E7E1D6] dark:divide-[#26231F] rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] overflow-hidden">
                {hardwareKeys.map((k) => {
                  const isVerified =
                    k.lastTestVerdict === 'verified_hardware' ||
                    k.lastTestVerdict === 'verified_presence';
                  return (
                    <div
                      key={k.id}
                      className="px-4 py-3 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-medium text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                          {k.label}
                        </p>
                        <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
                          {getRoleLabelFr(k.role)} · {k.algorithm} ·{' '}
                          {k.transports.join('/').toUpperCase() || 'FIDO2'}
                        </p>
                      </div>
                      <span
                        className={`text-[11px] font-mono shrink-0 ${
                          isVerified
                            ? 'text-[#1F5E43] dark:text-[#38C693]'
                            : 'text-[#8F5A0C] dark:text-[#E8A849]'
                        }`}
                      >
                        {isVerified
                          ? `Certifiée${typeof k.lastSignCount === 'number' ? ` · #${k.lastSignCount}` : ''}`
                          : 'À tester'}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-center justify-between gap-3">
              <div className="min-w-0 space-y-0.5">
                <p className="text-xs font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  Exiger Clé physique FIDO2 + Code PIN au déverrouillage
                </p>
                <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                  {!pinEnabled
                    ? 'Activez aussi un code PIN dans le Coffre pour le double facteur complet.'
                    : requireHardwareKeyWithPin
                      ? 'Double verrouillage actif sur toutes vos clés synchronisées.'
                      : 'Protège Vigilys contre tout vol de code PIN seul.'}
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
                  requireHardwareKeyWithPin
                    ? 'bg-[#1F5E43] dark:bg-[#38C693]'
                    : 'bg-[#D5CEC2] dark:bg-[#2E2A25]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white dark:bg-[#0E0D0C] transition-transform ${
                    requireHardwareKeyWithPin ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <button
                type="button"
                data-testid="fido2-sync-another-btn"
                onClick={handleSyncAnotherKey}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Synchroniser une autre clé</span>
              </button>

              <button
                type="button"
                data-testid="fido2-finish-btn"
                onClick={onClose}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer whitespace-nowrap"
              >
                <Check className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Terminer</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
