import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Fingerprint,
  KeyRound,
  Loader2,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Usb,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  inspectWebAuthnCapabilities,
  type WebAuthnCapabilityReport,
} from '../utils/hardening';
import {
  evaluateFido2Redundancy,
  getRoleLabelFr,
} from '../utils/fido2SyncWizard';
import {
  runLiveHardwareKeyChallengeTest,
  type WebAuthnAssertionAudit,
} from '../utils/webauthnTester';
import { Fido2SyncWizardModal } from './Fido2SyncWizardModal';

export function WebAuthnInteractiveTester() {
  const { hardwareKeys, recordHardwareKeyTestResult, pushToast } = useSecurity();

  const [capabilities, setCapabilities] = useState<WebAuthnCapabilityReport | null>(null);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [testing, setTesting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [latestAudit, setLatestAudit] = useState<WebAuthnAssertionAudit | null>(null);
  const [history, setHistory] = useState<WebAuthnAssertionAudit[]>([]);

  useEffect(() => {
    void inspectWebAuthnCapabilities().then(setCapabilities);
  }, []);

  const redundancy = useMemo(() => evaluateFido2Redundancy(hardwareKeys), [hardwareKeys]);

  const handleRunChallengeTest = async (specificCredentialId?: string, keyId?: string) => {
    setTesting(true);
    setErrorMsg(null);
    try {
      const allowIds = specificCredentialId
        ? [specificCredentialId]
        : hardwareKeys.map((k) => k.credentialIdBase64);
      const res = await runLiveHardwareKeyChallengeTest(allowIds);
      if (!res.audit) {
        setErrorMsg(res.error || 'Échec du test cryptographique de la clé.');
        return;
      }
      setLatestAudit(res.audit);
      setHistory((prev) => [res.audit!, ...prev].slice(0, 6));
      if (keyId || specificCredentialId) {
        recordHardwareKeyTestResult(keyId || specificCredentialId || '', {
          testedAtIso: res.audit.testedAtIso,
          verdict: res.audit.verdict,
          signCount: res.audit.signCount,
        });
      }
      pushToast({
        title:
          res.audit.verdict === 'failed'
            ? 'Échec validation cryptographique FIDO2'
            : 'Chiffrement matériel FIDO2 vérifié en direct',
        severity: res.audit.verdict === 'failed' ? 'warning' : 'success',
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <section
      aria-label="Testeur interactif de clé de sécurité WebAuthn FIDO2"
      data-testid="webauthn-interactive-tester"
      className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5"
    >
      {/* Header & Single Non-Duplicate Action Pair */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <span className="w-11 h-11 rounded-2xl bg-[#38C693]/12 text-[#38C693] flex items-center justify-center shrink-0">
            <Usb className="w-5 h-5" aria-hidden="true" />
          </span>
          <div className="space-y-1 min-w-0">
            <p className="text-xs font-mono text-[#38C693]">
              WebAuthn / FIDO2 · Validation cryptographique en direct
            </p>
            <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
              Testeur et synchronisation de clés matérielles
            </h3>
            <p className="text-xs text-[#9B9488] max-w-xl">
              Envoie un défi aléatoire 256 bits à votre clé physique (YubiKey, Google Titan, Touch
              ID), inspecte en direct la signature, les drapeaux matériels (UP/UV), le compteur
              anti-clonage et synchronise vos clés additionnelles de secours.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={!capabilities?.supported}
            data-testid="open-fido2-wizard-2fa"
            onClick={() => setWizardOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#F2EFE9] hover:bg-[#1F1D1A] transition-colors cursor-pointer disabled:opacity-45 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
            <span>
              {hardwareKeys.length > 0 ? 'Clé FIDO2 additionnelle' : 'Synchroniser une clé'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void handleRunChallengeTest()}
            disabled={testing || !capabilities?.supported}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            {testing ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Zap className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{testing ? 'Touchez votre clé…' : 'Tester une connexion FIDO2'}</span>
          </button>
        </div>
      </div>

      {/* Live Capabilities & Redundancy Bar */}
      {capabilities && (
        <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono min-w-0">
          <span className="text-[#9B9488] break-words min-w-0">
            RP ID : <strong className="text-[#F2EFE9]">{capabilities.rpId}</strong> ·{' '}
            <span
              className={
                redundancy.level === 'hardened' || redundancy.level === 'redundant'
                  ? 'text-[#38C693]'
                  : redundancy.level === 'single'
                    ? 'text-[#E8A849]'
                    : 'text-[#8E877C]'
              }
            >
              {redundancy.headlineFr}
            </span>
          </span>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className={capabilities.secureContext ? 'text-[#38C693]' : 'text-[#E05A47]'}>
              HTTPS {capabilities.secureContext ? 'OK' : 'Requis'}
            </span>
            <span className={capabilities.supported ? 'text-[#38C693]' : 'text-[#E05A47]'}>
              FIDO2 USB/NFC {capabilities.supported ? 'Prêt' : 'Absent'}
            </span>
            <span
              className={
                capabilities.platformAuthenticatorAvailable ? 'text-[#38C693]' : 'text-[#9B9488]'
              }
            >
              Biométrie {capabilities.platformAuthenticatorAvailable ? 'Disponible' : 'Standard'}
            </span>
          </div>
        </div>
      )}

      {/* Registered Keys Ready to Test */}
      {hardwareKeys.length > 0 && (
        <div className="space-y-2" data-testid="tester-hardware-keys-list">
          <p className="text-xs font-mono text-[#8E877C]">
            Clés matérielles synchronisées ({hardwareKeys.length})
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {hardwareKeys.map((key) => {
              const isVerified =
                key.lastTestVerdict === 'verified_hardware' ||
                key.lastTestVerdict === 'verified_presence';
              return (
                <div
                  key={key.id}
                  className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {key.attachment === 'platform' ? (
                      <Fingerprint className="w-4 h-4 text-[#38C693] shrink-0" aria-hidden="true" />
                    ) : (
                      <KeyRound className="w-4 h-4 text-[#38C693] shrink-0" aria-hidden="true" />
                    )}
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-[#F2EFE9] truncate">{key.label}</p>
                      <p className="text-[11px] font-mono text-[#8E877C] truncate">
                        {getRoleLabelFr(key.role)} · {key.algorithm} ·{' '}
                        <span className={isVerified ? 'text-[#38C693]' : 'text-[#E8A849]'}>
                          {isVerified
                            ? `Certifiée${typeof key.lastSignCount === 'number' ? ` #${key.lastSignCount}` : ''}`
                            : 'À tester'}
                        </span>
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={testing}
                    onClick={() => void handleRunChallengeTest(key.credentialIdBase64, key.id)}
                    className="px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#1F1D1A] border border-[#3A352E] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer shrink-0"
                  >
                    Tester
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="p-3.5 rounded-2xl bg-[#221614] border border-[#E05A47]/40 flex items-start gap-2.5 text-xs text-[#E8B4AC]"
        >
          <ShieldAlert className="w-4 h-4 text-[#E05A47] shrink-0 mt-0.5" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Live Cryptographic Proof Telemetry Result */}
      {latestAudit && (
        <div className="p-5 rounded-2xl bg-[#12110F] border border-[#38C693]/35 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {latestAudit.verdict === 'failed' ? (
                <ShieldAlert className="w-5 h-5 text-[#E05A47]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-5 h-5 text-[#38C693]" aria-hidden="true" />
              )}
              <div>
                <p className="text-sm font-semibold text-[#F2EFE9]">
                  {latestAudit.verdict === 'verified_hardware'
                    ? 'Preuve matérielle FIDO2 + UV validée'
                    : latestAudit.verdict === 'verified_presence'
                      ? 'Signature matérielle FIDO2 validée (UP)'
                      : 'Validation cryptographique refusée'}
                </p>
                <p className="text-xs text-[#9B9488]">{latestAudit.summaryFr}</p>
              </div>
            </div>
            <span className="text-[11px] font-mono text-[#38C693]">
              ID : {latestAudit.credentialIdShort}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs font-mono tabular-nums">
            {[
              {
                label: 'Défi 256 bits',
                ok: latestAudit.challengeMatched,
                val: latestAudit.challengeMatched ? 'Concordant' : 'Échec',
              },
              {
                label: 'Origine TLS',
                ok: latestAudit.originMatched,
                val: latestAudit.originMatched ? 'Verrouillée' : 'Phishing !',
              },
              {
                label: 'SHA-256 RP ID',
                ok: latestAudit.rpIdHashMatched,
                val: latestAudit.rpIdHashMatched ? 'Vérifié' : 'Mismatch',
              },
              {
                label: 'Présence (UP)',
                ok: latestAudit.userPresent,
                val: latestAudit.userPresent ? 'Touche OK' : 'Non',
              },
              {
                label: 'Biométrie (UV)',
                ok: latestAudit.userVerified,
                val: latestAudit.userVerified ? 'Vérifié' : 'Optionnel',
              },
              {
                label: 'Signature',
                ok: latestAudit.signatureByteLength >= 32,
                val: `${latestAudit.signatureByteLength} oct · #${latestAudit.signCount}`,
              },
            ].map((cell) => (
              <div
                key={cell.label}
                className="p-2.5 rounded-xl bg-[#0E0D0C] border border-[#26231F] space-y-0.5"
              >
                <p className="text-[10px] text-[#8E877C]">{cell.label}</p>
                <p className={cell.ok ? 'text-[#38C693] font-semibold' : 'text-[#E8A849]'}>
                  {cell.val}
                </p>
              </div>
            ))}
          </div>

          <p className="text-[11px] font-mono text-[#8E877C] break-all">
            RP ID Hash (SHA-256) : {latestAudit.authenticatorData.rpIdHashHex}
          </p>
        </div>
      )}

      {/* Compact Recent Test History */}
      {history.length > 1 && (
        <div className="pt-2 border-t border-[#26231F] space-y-1.5">
          <p className="text-xs font-mono text-[#8E877C]">
            Historique des connexions validées ({history.length})
          </p>
          {history.slice(1).map((item) => (
            <div
              key={item.testedAtIso}
              className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[#9B9488]"
            >
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="w-3 h-3 text-[#38C693]" aria-hidden="true" />
                <span>{item.credentialIdShort}</span>
              </span>
              <span>
                Compteur #{item.signCount} · {item.signatureByteLength} oct ·{' '}
                {new Date(item.testedAtIso).toLocaleTimeString('fr-FR')}
              </span>
            </div>
          ))}
        </div>
      )}

      <Fido2SyncWizardModal open={wizardOpen} onClose={() => setWizardOpen(false)} />
    </section>
  );
}
