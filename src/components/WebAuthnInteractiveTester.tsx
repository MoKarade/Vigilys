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
  type HardwareKeyRecord,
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

function normalizeToBase64Url(input: string): string {
  return input.trim().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeCredentialShortId(b64u: string): string {
  return b64u.length > 16 ? `${b64u.slice(0, 8)}…${b64u.slice(-6)}` : b64u;
}

function findMatchedHardwareKey(
  hardwareKeys: HardwareKeyRecord[],
  audit: WebAuthnAssertionAudit,
  specificCredentialId?: string,
  keyId?: string
): HardwareKeyRecord | undefined {
  if (keyId) {
    const byId = hardwareKeys.find((k) => k.id === keyId);
    if (byId) return byId;
  }
  if (specificCredentialId) {
    const normTarget = normalizeToBase64Url(specificCredentialId);
    const byCred = hardwareKeys.find(
      (k) => normalizeToBase64Url(k.credentialIdBase64) === normTarget
    );
    if (byCred) return byCred;
  }
  const byShort = hardwareKeys.find(
    (k) => makeCredentialShortId(normalizeToBase64Url(k.credentialIdBase64)) === audit.credentialIdShort
  );
  if (byShort) return byShort;
  return hardwareKeys.length === 1 ? hardwareKeys[0] : undefined;
}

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
      const res = await runLiveHardwareKeyChallengeTest(allowIds, hardwareKeys);
      if (!res.audit) {
        setErrorMsg(res.error || 'Échec du test cryptographique de la clé.');
        return;
      }
      setLatestAudit(res.audit);
      setHistory((prev) => [res.audit!, ...prev].slice(0, 6));

      const matched = findMatchedHardwareKey(
        hardwareKeys,
        res.audit,
        specificCredentialId,
        keyId
      );
      if (matched || keyId || specificCredentialId) {
        recordHardwareKeyTestResult(
          matched?.id || keyId || specificCredentialId || '',
          {
            testedAtIso: res.audit.testedAtIso,
            verdict: res.audit.verdict,
            signCount: res.audit.signCount,
          }
        );
      }

      pushToast({
        title:
          res.audit.verdict === 'failed'
            ? 'Échec validation cryptographique FIDO2'
            : res.audit.signatureVerified
              ? 'Signature ECDSA FIDO2 vérifiée en direct'
              : 'Présence matérielle FIDO2 validée (UP uniquement)',
        severity:
          res.audit.verdict === 'failed'
            ? 'warning'
            : res.audit.signatureVerified
              ? 'success'
              : 'info',
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <section
      aria-label="Testeur interactif de clé de sécurité WebAuthn FIDO2"
      data-testid="webauthn-interactive-tester"
      className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5"
    >
      {/* Header & Single Non-Duplicate Action Pair */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <span className="w-11 h-11 rounded-2xl bg-[#1F5E43]/12 text-[#1F5E43] dark:bg-[#38C693]/12 dark:text-[#38C693] flex items-center justify-center shrink-0">
            <Usb className="w-5 h-5" aria-hidden="true" />
          </span>
          <div className="space-y-1 min-w-0">
            <p className="text-xs font-mono text-[#1F5E43] dark:text-[#38C693]">
              WebAuthn / FIDO2 · Validation cryptographique en direct
            </p>
            <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Testeur et synchronisation de clés matérielles
            </h3>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] max-w-xl">
              Envoie un défi aléatoire 256 bits à votre clé physique (YubiKey, Google Titan, Touch
              ID), vérifie la signature ECDSA P-256 lorsque la clé publique est enregistrée, et
              contrôle les drapeaux UP/UV et le compteur anti-clonage.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={!capabilities?.supported}
            data-testid="open-fido2-wizard-2fa"
            onClick={() => setWizardOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer disabled:opacity-45 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
            <span>
              {hardwareKeys.length > 0 ? 'Clé FIDO2 additionnelle' : 'Synchroniser une clé'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void handleRunChallengeTest()}
            disabled={testing || !capabilities?.supported}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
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
        <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono min-w-0">
          <span className="text-[#5C554D] dark:text-[#A39B8F] break-words min-w-0">
            RP ID : <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">{capabilities.rpId}</strong> ·{' '}
            <span
              className={
                redundancy.level === 'hardened' || redundancy.level === 'redundant'
                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                  : redundancy.level === 'single'
                    ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                    : 'text-[#5C554D] dark:text-[#A39B8F]'
              }
            >
              {redundancy.headlineFr}
            </span>
          </span>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span
              className={
                capabilities.secureContext
                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                  : 'text-[#B83824] dark:text-[#E57A61]'
              }
            >
              HTTPS {capabilities.secureContext ? 'OK' : 'Requis'}
            </span>
            <span
              className={
                capabilities.supported
                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                  : 'text-[#B83824] dark:text-[#E57A61]'
              }
            >
              FIDO2 USB/NFC {capabilities.supported ? 'Prêt' : 'Absent'}
            </span>
            <span
              className={
                capabilities.platformAuthenticatorAvailable
                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                  : 'text-[#5C554D] dark:text-[#A39B8F]'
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
          <p className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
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
                  className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {key.attachment === 'platform' ? (
                      <Fingerprint
                        className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0"
                        aria-hidden="true"
                      />
                    ) : (
                      <KeyRound
                        className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0"
                        aria-hidden="true"
                      />
                    )}
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                        {key.label}
                      </p>
                      <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
                        {getRoleLabelFr(key.role)} · {key.algorithm} ·{' '}
                        <span
                          className={
                            isVerified
                              ? 'text-[#1F5E43] dark:text-[#38C693]'
                              : 'text-[#8F5A0C] dark:text-[#E8A849]'
                          }
                        >
                          {key.lastTestVerdict === 'verified_hardware'
                            ? `Certifiée UV${typeof key.lastSignCount === 'number' ? ` #${key.lastSignCount}` : ''}`
                            : key.lastTestVerdict === 'verified_presence'
                              ? `Présence UP${typeof key.lastSignCount === 'number' ? ` #${key.lastSignCount}` : ''}`
                              : 'À tester'}
                        </span>
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={testing}
                    onClick={() => void handleRunChallengeTest(key.credentialIdBase64, key.id)}
                    className="px-3 py-1.5 rounded-full text-[11px] font-semibold bg-white dark:bg-[#1F1D1A] border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#38C693] cursor-pointer shrink-0"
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
          className="p-3.5 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 flex items-start gap-2.5 text-xs text-[#B83824] dark:text-[#E8B4AC]"
        >
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Live Cryptographic Proof Telemetry Result */}
      {latestAudit && (
        <div className="p-5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#1F5E43]/35 dark:border-[#38C693]/35 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {latestAudit.verdict === 'failed' ? (
                <ShieldAlert className="w-5 h-5 text-[#B83824] dark:text-[#E57A61]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-5 h-5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              )}
              <div>
                <p className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                  {latestAudit.verdict === 'failed'
                    ? 'Validation cryptographique refusée'
                    : latestAudit.signatureVerified
                      ? latestAudit.verdict === 'verified_hardware'
                        ? 'Signature ECDSA P-256 + Vérification utilisateur (UV) certifiées'
                        : 'Signature ECDSA P-256 + Présence physique (UP) certifiées'
                      : 'Présence physique (UP) uniquement · Signature ECDSA non vérifiée (SPKI absente)'}
                </p>
                <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">{latestAudit.summaryFr}</p>
              </div>
            </div>
            <span className="text-[11px] font-mono text-[#1F5E43] dark:text-[#38C693]">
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
                label: 'Signature ECDSA',
                ok: latestAudit.signatureVerified,
                val: `${latestAudit.signatureVerified ? 'Vérifiée' : 'Présence seule'} · #${latestAudit.signCount}`,
              },
            ].map((cell) => (
              <div
                key={cell.label}
                className="p-2.5 rounded-xl bg-white dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F] space-y-0.5"
              >
                <p className="text-[10px] text-[#5C554D] dark:text-[#A39B8F]">{cell.label}</p>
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
            RP ID Hash (SHA-256) : {latestAudit.authenticatorData.rpIdHashHex}
          </p>
        </div>
      )}

      {/* Compact Recent Test History */}
      {history.length > 1 && (
        <div className="pt-2 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-1.5">
          <p className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
            Historique des connexions validées ({history.length})
          </p>
          {history.slice(1).map((item) => (
            <div
              key={item.testedAtIso}
              className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]"
            >
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2
                  className="w-3 h-3 text-[#1F5E43] dark:text-[#38C693]"
                  aria-hidden="true"
                />
                <span>{item.credentialIdShort}</span>
              </span>
              <span>
                {item.signatureVerified ? 'ECDSA OK' : 'UP seule'} · #{item.signCount} ·{' '}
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
