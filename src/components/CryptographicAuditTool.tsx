import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Download,
  FileCheck2,
  FileJson,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { db } from '../firebase';
import {
  loadLatestCryptoAuditFromCloud,
  syncCryptoAuditToCloud,
} from '../utils/cloudRegistriesSync';
import type { ToolTab } from '../types/security';
import {
  buildCryptographicAuditReportText,
  runFullCryptographicAudit,
  verifyAuditCertificate,
  type AuditedCryptoFlow,
  type CertificateVerificationResult,
  type CryptoFlowCategory,
  type CryptoFlowStatus,
  type CryptographicAuditCertificate,
} from '../utils/cryptoAudit';
import {
  appendAuditHistoryPoint,
  type AuditIntegrityHistoryPoint,
} from '../utils/hardwareTelemetry';
import { HardwareStatusIndicator } from './HardwareStatusIndicator';
import { VisualRing } from './VisualRing';

interface CryptographicAuditToolProps {
  onSelectTool?: (tool: ToolTab) => void;
}

const AUDIT_STORAGE_KEY = 'vigilys_last_crypto_audit_v1';
const AUDIT_HISTORY_STORAGE_KEY = 'vigilys_crypto_audit_history_v1';

const CATEGORY_LABELS: Record<CryptoFlowCategory, string> = {
  storage: 'Stockage',
  transport: 'Transport',
  identity: 'Identité',
  recovery: 'Récupération',
};

function loadSavedCertificate(): CryptographicAuditCertificate | null {
  try {
    const raw = localStorage.getItem(AUDIT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as CryptographicAuditCertificate;
    if (parsed && parsed.app === 'Vigilys' && Array.isArray(parsed.flows) && parsed.signature) {
      return parsed;
    }
  } catch {
    // ignore
  }
  return null;
}

function loadSavedHistory(
  fallbackCert: CryptographicAuditCertificate | null
): AuditIntegrityHistoryPoint[] {
  try {
    const raw = localStorage.getItem(AUDIT_HISTORY_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed.slice(-12) as AuditIntegrityHistoryPoint[];
      }
    }
  } catch {
    // ignore
  }
  return fallbackCert ? appendAuditHistoryPoint([], fallbackCert) : [];
}

function getRemediationToolTarget(flowId: string): { tool: ToolTab; label: string } | null {
  switch (flowId) {
    case 'vault-aes256gcm':
    case 'drive-e2e-backup':
    case 'auth-fido2-pin':
    case 'shamir-gf256':
      return { tool: 'vault', label: 'Ouvrir le Coffre' };
    case 'totp-rfc6238-sealed':
      return { tool: 'vault', label: 'Configurer 2FA' };
    case 'vpn-wireguard-x25519':
    case 'transport-hmac-tls':
      return { tool: 'network', label: 'Outils Réseau' };
    default:
      return null;
  }
}

export function CryptographicAuditTool({ onSelectTool }: CryptographicAuditToolProps) {
  const {
    user,
    profile,
    vaultItems,
    pinEnabled,
    passkeyRegistered,
    hardwareKeys,
    requireHardwareKeyWithPin,
    driveBackupConfig,
    googleWorkspaceConnected,
    radioSilence,
    isCloudConnected,
    summary,
    pushToast,
  } = useSecurity();

  const [certificate, setCertificate] = useState<CryptographicAuditCertificate | null>(() =>
    loadSavedCertificate()
  );
  const [, setAuditHistory] = useState<AuditIntegrityHistoryPoint[]>(() =>
    loadSavedHistory(certificate)
  );
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number; label: string }>({
    done: 0,
    total: 8,
    label: '',
  });
  const [statusFilter, setStatusFilter] = useState<'all' | CryptoFlowStatus>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | CryptoFlowCategory>('all');
  const [expandedFlowId, setExpandedFlowId] = useState<string | null>(null);
  const [verificationResult, setVerificationResult] = useState<{
    mode: 'live' | 'tamper_demo' | 'imported';
    fileName?: string;
    result: CertificateVerificationResult;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [copiedKey, setCopiedKey] = useState<'merkle' | 'sig' | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const cryptoCloudHydratedRef = useRef<string | null>(null);

  useEffect(() => {
    if (!isCloudConnected || !user || !db) {
      cryptoCloudHydratedRef.current = null;
      return;
    }
    if (cryptoCloudHydratedRef.current === user.uid) return;
    const uid = user.uid;
    const firestore = db;
    cryptoCloudHydratedRef.current = uid;
    void loadLatestCryptoAuditFromCloud(firestore, uid)
      .then((cloudCert) => {
        if (cloudCert) {
          setCertificate((prev) => {
            if (!prev || cloudCert.auditedAtIso > prev.auditedAtIso) {
              try {
                localStorage.setItem(AUDIT_STORAGE_KEY, JSON.stringify(cloudCert));
              } catch {
                // ignore
              }
              return cloudCert;
            }
            return prev;
          });
        } else if (certificate) {
          void syncCryptoAuditToCloud(firestore, uid, certificate).catch(() => {});
        }
      })
      .catch(() => {});
  }, [certificate, isCloudConnected, user]);

  const handleRunAudit = async () => {
    if (running) return;
    setRunning(true);
    setVerificationResult(null);
    setProgress({ done: 0, total: 8, label: 'Initialisation du moteur Web Crypto…' });
    try {
      const cert = await runFullCryptographicAudit({
        profile,
        vaultItems,
        pinEnabled,
        passkeyRegistered,
        hardwareKeys,
        requireHardwareKeyWithPin,
        driveBackupConfig,
        googleWorkspaceConnected,
        radioSilenceActive: radioSilence.active,
        isCloudConnected,
        servicesTotal: summary.totalServices,
        servicesWith2FA: summary.servicesWith2FA,
        onProgress: (done, total, label) => {
          setProgress({ done, total, label });
        },
      });
      setCertificate(cert);
      setExpandedFlowId(cert.flows[0]?.id ?? null);
      setAuditHistory((prev) => {
        const nextHistory = appendAuditHistoryPoint(prev, cert);
        try {
          localStorage.setItem(AUDIT_HISTORY_STORAGE_KEY, JSON.stringify(nextHistory));
        } catch {
          // ignore
        }
        return nextHistory;
      });
      try {
        localStorage.setItem(AUDIT_STORAGE_KEY, JSON.stringify(cert));
      } catch {
        // ignore quota limits
      }
      if (isCloudConnected && user && db) {
        void syncCryptoAuditToCloud(db, user.uid, cert).catch(() => {});
      }
      pushToast({
        title: `Audit E2E signé · ${cert.summary.certifiedCount}/${cert.summary.totalFlows} flux certifiés`,
        severity: cert.summary.failedCount > 0 ? 'critical' : 'success',
      });
    } catch (err) {
      pushToast({
        title: err instanceof Error ? err.message : 'Erreur lors de l’audit cryptographique',
        severity: 'critical',
      });
    } finally {
      setRunning(false);
    }
  };

  const handleVerifyLiveCertificate = async () => {
    if (!certificate) return;
    setVerifying(true);
    try {
      const res = await verifyAuditCertificate(certificate);
      setVerificationResult({ mode: 'live', result: res });
      pushToast({
        title: res.valid ? 'Signature ECDSA P-256 vérifiée' : 'Altération détectée',
        severity: res.valid ? 'success' : 'critical',
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleSimulateTamperCheck = async () => {
    if (!certificate || certificate.flows.length === 0) return;
    setVerifying(true);
    try {
      const tampered: CryptographicAuditCertificate = JSON.parse(JSON.stringify(certificate));
      tampered.flows[0].summary = `${tampered.flows[0].summary} [MODIFIÉ]`;
      const res = await verifyAuditCertificate(tampered);
      setVerificationResult({ mode: 'tamper_demo', result: res });
    } finally {
      setVerifying(false);
    }
  };

  const handleImportCertificateFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setVerifying(true);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as CryptographicAuditCertificate;
      const res = await verifyAuditCertificate(parsed);
      setVerificationResult({
        mode: 'imported',
        fileName: file.name,
        result: res,
      });
      pushToast({
        title: res.valid
          ? `Certificat ${file.name} authentique`
          : `Certificat ${file.name} invalide ou altéré`,
        severity: res.valid ? 'success' : 'critical',
      });
    } catch {
      setVerificationResult({
        mode: 'imported',
        fileName: file.name,
        result: {
          valid: false,
          merkleRootValid: false,
          flowDigestsValid: false,
          signatureValid: false,
          thumbprintValid: false,
          tamperedFlows: [],
          reasonFr: 'Le fichier importé n’est pas un certificat JSON Vigilys valide.',
        },
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleExportJson = () => {
    if (!certificate) return;
    const blob = new Blob([JSON.stringify(certificate, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = `vigilys-certificat-e2e-${certificate.certificateId.toLowerCase()}.json`;
      a.click();
    } finally {
      URL.revokeObjectURL(url);
    }
    pushToast({ title: 'Certificat JSON signé exporté', severity: 'success' });
  };

  const handleExportTextReport = () => {
    if (!certificate) return;
    const ownerLabel = [profile.displayName, profile.email].filter(Boolean).join(' · ');
    const reportText = buildCryptographicAuditReportText(certificate, ownerLabel);
    const blob = new Blob([reportText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = `vigilys-rapport-audit-e2e-${certificate.certificateId.toLowerCase()}.txt`;
      a.click();
    } finally {
      URL.revokeObjectURL(url);
    }
    pushToast({ title: 'Rapport d’audit complet (.txt) téléchargé', severity: 'success' });
  };

  const copyDigest = async (kind: 'merkle' | 'sig', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(kind);
      pushToast({
        title: kind === 'merkle' ? 'Racine SHA-256 copiée' : 'Signature ECDSA copiée',
        severity: 'info',
      });
      window.setTimeout(() => setCopiedKey((c) => (c === kind ? null : c)), 1800);
    } catch {
      // ignore
    }
  };

  const visibleFlows = useMemo<AuditedCryptoFlow[]>(() => {
    if (!certificate) return [];
    return certificate.flows.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      return true;
    });
  }, [certificate, statusFilter, categoryFilter]);

  const progressPct =
    progress.total > 0 ? Math.min(100, Math.round((progress.done / progress.total) * 100)) : 0;

  return (
    <div className="space-y-8" data-testid="crypto-audit-tool">
      {/* Executive Certification Hero */}
      <section
        aria-label="Certification cryptographique de bout en bout"
        className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 sm:p-8 space-y-6"
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex flex-col sm:flex-row items-start sm:items-center gap-6">
            <VisualRing
              value={certificate ? certificate.summary.integrityPercent : null}
              size={132}
              strokeWidth={8}
              sublabel={
                certificate
                  ? `${certificate.summary.certifiedCount}/${certificate.summary.totalFlows} flux`
                  : '8 flux E2E'
              }
            />

            <div className="space-y-2 max-w-xl">
              <p className="text-xs font-mono text-[#1F5E43] dark:text-[#38C693]">
                Web Crypto · ECDSA P-256 · Racine Merkle SHA-256
              </p>
              <h1 className="font-display text-2xl sm:text-3xl font-medium tracking-tight text-[#1F1D1A] dark:text-[#F2EFE9] text-balance">
                Rapport d’audit cryptographique E2E
              </h1>
              <p className="text-sm text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                Exécute des preuves cryptographiques réelles sur les 8 flux chiffrés de Vigilys
                (rejet d’altération AES-256-GCM, vecteur RFC 7748 WireGuard, TOTP RFC 6238,
                Shamir GF(256), entropie CSPRNG et scan anti-fuite), puis signe un certificat
                vérifiable hors-ligne.
              </p>
              {certificate && (
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F] pt-1">
                  <span className="text-[#1F1D1A] dark:text-[#F2EFE9]">
                    {certificate.certificateId}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {new Date(certificate.auditedAtIso).toLocaleString('fr-FR', {
                      day: '2-digit',
                      month: 'short',
                      year: 'numeric',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{certificate.summary.totalDurationMs} ms</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-col sm:flex-row lg:flex-col items-stretch sm:items-center lg:items-end gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => void handleRunAudit()}
              disabled={running}
              data-testid="run-crypto-audit-btn"
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-55"
            >
              {running ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : certificate ? (
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {running
                  ? 'Exécution des preuves…'
                  : certificate
                    ? 'Relancer l’audit complet'
                    : 'Lancer l’audit complet'}
              </span>
            </button>

            {certificate && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportJson}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <FileJson className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                  <span>Certificat (.json)</span>
                </button>
                <button
                  type="button"
                  onClick={handleExportTextReport}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Rapport (.txt)</span>
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Live Cryptographic Execution Progress */}
        {running && (
          <div
            aria-live="polite"
            className="pt-5 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-2.5"
          >
            <div className="flex items-center justify-between gap-3 text-xs">
              <span className="text-[#1F1D1A] dark:text-[#F2EFE9] font-medium truncate">
                {progress.label || 'Vérification des primitives cryptographiques…'}
              </span>
              <span className="font-mono tabular-nums text-[#1F5E43] dark:text-[#38C693] shrink-0">
                {progress.done}/{progress.total} · {progressPct}%
              </span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-[#EDE7DC] dark:bg-[#26231F] overflow-hidden">
              <div
                className="h-full bg-[#1F5E43] dark:bg-[#38C693] transition-all duration-200"
                style={{ width: `${Math.max(6, progressPct)}%` }}
              />
            </div>
          </div>
        )}

        {/* Environment Strip */}
        {certificate && !running && (
          <div className="pt-5 border-t border-[#E7E1D6] dark:border-[#26231F] grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
            <div className="space-y-0.5">
              <p className="text-[#5C554D] dark:text-[#A39B8F]">Flux certifiés E2E</p>
              <p className="font-mono tabular-nums text-sm font-semibold text-[#1F5E43] dark:text-[#38C693]">
                {certificate.summary.certifiedCount} / {certificate.summary.totalFlows}
              </p>
            </div>
            <div className="space-y-0.5">
              <p className="text-[#5C554D] dark:text-[#A39B8F]">Primitives cryptographiques</p>
              <p
                className={`font-mono text-sm font-semibold ${
                  certificate.summary.allPrimitivesVerified
                    ? 'text-[#1F1D1A] dark:text-[#F2EFE9]'
                    : 'text-[#B83824] dark:text-[#E57A61]'
                }`}
              >
                {certificate.summary.allPrimitivesVerified ? 'Toutes intègres' : 'Anomalie détectée'}
              </p>
            </div>
            <div className="space-y-0.5">
              <p className="text-[#5C554D] dark:text-[#A39B8F]">Contexte &amp; Politique CSP</p>
              <p className="font-mono text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                {certificate.environment.secureContext ? 'Sécurisé' : 'Standard'} ·{' '}
                {certificate.environment.cspEnforced ? 'CSP active' : 'CSP absente'}
              </p>
            </div>
            <div className="space-y-0.5">
              <p className="text-[#5C554D] dark:text-[#A39B8F]">Signature du rapport</p>
              <p className="font-mono text-sm font-semibold text-[#1F5E43] dark:text-[#38C693]">
                ECDSA P-256
              </p>
            </div>
          </div>
        )}
      </section>

      {/* REAL-TIME HARDWARE SECURITY STATUS INDICATOR */}
      <HardwareStatusIndicator onSelectTool={onSelectTool} probingExternal={running} />

      {/* EMPTY STATE BEFORE FIRST RUN */}
      {!certificate && !running && (
        <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-8 text-center space-y-4">
          <div className="w-12 h-12 rounded-2xl bg-[#1F5E43]/12 text-[#1F5E43] dark:bg-[#38C693]/12 dark:text-[#38C693] flex items-center justify-center mx-auto">
            <FileCheck2 className="w-5 h-5" aria-hidden="true" />
          </div>
          <div className="space-y-1 max-w-md mx-auto">
            <h2 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Aucun certificat généré pour cette session
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
              Lancez l’audit complet ci-dessus pour éprouver en direct le chiffrement du Coffre,
              des sauvegardes Drive, du 2FA TOTP, du VPN WireGuard, du partage de Shamir et du
              stockage local, et obtenir votre certificat signé ECDSA P-256.
            </p>
          </div>
          <div className="pt-2 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Vérifier un certificat existant (.json)</span>
            </button>
          </div>
        </section>
      )}

      {/* AUDITED ENCRYPTED FLOWS MATRIX */}
      {certificate && (
        <section
          aria-label="Flux de données chiffrés de bout en bout"
          className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl overflow-hidden"
        >
          <div className="px-6 py-5 border-b border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-0.5">
              <h2 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Inventaire des flux chiffrés de bout en bout
              </h2>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                Cliquez sur un flux pour inspecter les preuves mathématiques exécutées et son
                empreinte SHA-256.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                role="group"
                aria-label="Filtrer par catégorie"
                className="inline-flex items-center p-1 rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F]"
              >
                {(
                  [
                    { id: 'all', label: 'Toutes' },
                    { id: 'storage', label: 'Stockage' },
                    { id: 'transport', label: 'Transport' },
                    { id: 'identity', label: 'Identité' },
                    { id: 'recovery', label: 'Récupération' },
                  ] as const
                ).map((cat) => (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => setCategoryFilter(cat.id)}
                    className={`px-2.5 py-1 rounded-full text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      categoryFilter === cat.id
                        ? 'bg-[#1F1D1A] text-white dark:bg-[#26231F] dark:text-[#F2EFE9]'
                        : 'text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#CFC8BC]'
                    }`}
                  >
                    {cat.label}
                  </button>
                ))}
              </div>

              <div
                role="group"
                aria-label="Filtrer les flux par statut"
                className="inline-flex items-center p-1 rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F]"
              >
                {(
                  [
                    { id: 'all', label: `Tous (${certificate.flows.length})` },
                    { id: 'certified', label: `Certifiés (${certificate.summary.certifiedCount})` },
                    { id: 'attention', label: `À renforcer (${certificate.summary.attentionCount})` },
                    ...(certificate.summary.failedCount > 0
                      ? [
                          {
                            id: 'failed' as const,
                            label: `Échecs (${certificate.summary.failedCount})`,
                          },
                        ]
                      : []),
                  ] as Array<{ id: 'all' | CryptoFlowStatus; label: string }>
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setStatusFilter(opt.id)}
                    className={`px-3 py-1 rounded-full text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      statusFilter === opt.id
                        ? 'bg-[#1F1D1A] text-white dark:bg-[#26231F] dark:text-[#F2EFE9]'
                        : 'text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#CFC8BC]'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="divide-y divide-[#E7E1D6] dark:divide-[#26231F]" data-testid="crypto-audit-flows-list">
            {visibleFlows.length === 0 ? (
              <div className="px-6 py-10 text-center text-xs text-[#5C554D] dark:text-[#A39B8F]">
                Aucun flux dans cette catégorie.
              </div>
            ) : (
              visibleFlows.map((flow, idx) => {
                const isExpanded = expandedFlowId === flow.id;
                const target = getRemediationToolTarget(flow.id);
                return (
                  <div
                    key={flow.id}
                    data-testid={`audit-flow-${flow.id}`}
                    className="vigilys-enter-smooth"
                    style={{ animationDelay: `${idx * 35}ms` }}
                  >
                    <button
                      type="button"
                      aria-expanded={isExpanded}
                      onClick={() => setExpandedFlowId(isExpanded ? null : flow.id)}
                      className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-[#FAF8F4] dark:hover:bg-[#1B1917] transition-colors duration-200 cursor-pointer"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-x-2.5 gap-y-0.5">
                          <span className="text-sm font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                            {flow.title}
                          </span>
                          <span
                            className="hidden sm:inline text-xs text-[#5C554D] dark:text-[#A39B8F]"
                            aria-hidden="true"
                          >
                            ·
                          </span>
                          <span className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                            {CATEGORY_LABELS[flow.category]}
                          </span>
                        </div>
                        <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-x-2 gap-y-0.5 text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
                          <span>{flow.primitive}</span>
                          <span className="hidden sm:inline" aria-hidden="true">
                            ·
                          </span>
                          <span className="truncate">{flow.direction}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-4 shrink-0">
                        <span className="hidden sm:inline text-xs font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]">
                          {flow.durationMs} ms
                        </span>
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${
                            flow.status === 'certified'
                              ? 'text-[#1F5E43] dark:text-[#38C693]'
                              : flow.status === 'attention'
                                ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                                : 'text-[#B83824] dark:text-[#E57A61]'
                          }`}
                        >
                          {flow.status === 'certified' ? (
                            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                          ) : flow.status === 'attention' ? (
                            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                          ) : (
                            <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                          )}
                          <span>
                            {flow.status === 'certified'
                              ? 'Certifié E2E'
                              : flow.status === 'attention'
                                ? 'À renforcer'
                                : 'Échec'}
                          </span>
                        </span>
                        <ChevronDown
                          className={`w-4 h-4 text-[#5C554D] dark:text-[#A39B8F] transition-transform duration-300 vigilys-ease-out ${
                            isExpanded ? 'rotate-180 text-[#1F5E43] dark:text-[#38C693]' : ''
                          }`}
                          aria-hidden="true"
                        />
                      </div>
                    </button>

                    <div
                      aria-hidden={!isExpanded}
                      className={`grid transition-[grid-template-rows,opacity] duration-300 vigilys-ease-out ${
                        isExpanded ? 'grid-rows-[1fr] opacity-100' : 'grid-rows-[0fr] opacity-0'
                      }`}
                    >
                      <div className="overflow-hidden">
                        <div className="px-6 pb-5 pt-2 bg-[#FAF8F4] dark:bg-[#12110F] space-y-4">
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#1F1D1A] dark:text-[#CFC8BC]">
                            <span>{flow.summary}</span>
                            <span className="font-mono text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                              {flow.keyDerivation}
                            </span>
                          </div>

                          <ul className="space-y-2">
                            {flow.checks.map((chk) => (
                              <li
                                key={chk.id}
                                className="flex items-start gap-2.5 text-xs leading-relaxed"
                              >
                                {chk.passed ? (
                                  <CheckCircle2
                                    className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <AlertTriangle
                                    className="w-3.5 h-3.5 text-[#8F5A0C] dark:text-[#E8A849] shrink-0 mt-0.5"
                                    aria-hidden="true"
                                  />
                                )}
                                <div className="min-w-0">
                                  <span className="font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                                    {chk.label}
                                  </span>
                                  <span className="text-[#5C554D] dark:text-[#A39B8F]">
                                    {' '}
                                    — {chk.detail}
                                  </span>
                                </div>
                              </li>
                            ))}
                          </ul>

                          <div className="pt-3 border-t border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-between gap-3">
                            <div className="min-w-0">
                              <span className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                                Empreinte SHA-256 :{' '}
                              </span>
                              <code className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] break-all">
                                {flow.flowDigestSha256}
                              </code>
                            </div>

                            {flow.recommendation && target && onSelectTool && (
                              <button
                                type="button"
                                tabIndex={isExpanded ? 0 : -1}
                                onClick={() => onSelectTool(target.tool)}
                                className="inline-flex items-center gap-1 text-xs font-medium text-[#1F5E43] dark:text-[#38C693] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                <span>{target.label}</span>
                                <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>
      )}

      {/* CRYPTOGRAPHIC SEAL & INDEPENDENT OFFLINE VERIFIER */}
      {certificate && (
        <section
          aria-label="Sceau cryptographique et vérificateur d'intégrité"
          data-testid="crypto-audit-seal"
          className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs font-mono text-[#1F5E43] dark:text-[#38C693]">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>Sceau cryptographique · {certificate.signature.algorithm}</span>
              </div>
              <h2 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Preuve d’intégrité et vérification indépendante
              </h2>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] max-w-2xl">
                Chaque flux est condensé en SHA-256, agrégé en racine de Merkle puis signé avec une
                paire de clés ECDSA P-256. La moindre modification d’un caractère invalide
                immédiatement le certificat.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={verifying}
                onClick={() => void handleVerifyLiveCertificate()}
                data-testid="verify-signature-btn"
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              >
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Vérifier la signature</span>
              </button>

              <button
                type="button"
                disabled={verifying}
                onClick={() => void handleSimulateTamperCheck()}
                data-testid="simulate-tamper-btn"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              >
                <ShieldAlert className="w-3.5 h-3.5 text-[#8F5A0C] dark:text-[#E8A849]" aria-hidden="true" />
                <span>Tester anti-altération</span>
              </button>

              <button
                type="button"
                disabled={verifying}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              >
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Vérifier un fichier (.json)</span>
              </button>
            </div>
          </div>

          <div className="rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] divide-y divide-[#E7E1D6] dark:divide-[#26231F] text-xs font-mono">
            <div className="p-3.5 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                  Racine de Merkle SHA-256
                </p>
                <code className="text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                  {certificate.signature.merkleRootSha256}
                </code>
              </div>
              <button
                type="button"
                onClick={() => void copyDigest('merkle', certificate.signature.merkleRootSha256)}
                aria-label="Copier la racine de Merkle SHA-256"
                className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-white dark:bg-[#1F1D1A] border border-[#DDD6C9] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-[#38C693] shrink-0 cursor-pointer"
              >
                {copiedKey === 'merkle' ? (
                  <Check className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            </div>

            <div className="p-3.5 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                  Signature ECDSA P-256 (Base64URL) · Clé publique{' '}
                  {certificate.signature.publicKeyThumbprintSha256.slice(0, 16)}…
                </p>
                <code className="text-[#1F5E43] dark:text-[#38C693] break-all">
                  {certificate.signature.signatureBase64Url}
                </code>
              </div>
              <button
                type="button"
                onClick={() => void copyDigest('sig', certificate.signature.signatureBase64Url)}
                aria-label="Copier la signature ECDSA P-256"
                className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-white dark:bg-[#1F1D1A] border border-[#DDD6C9] dark:border-transparent text-[#1F1D1A] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-[#38C693] shrink-0 cursor-pointer"
              >
                {copiedKey === 'sig' ? (
                  <Check className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {verificationResult && (
            <div
              role="status"
              data-testid="verification-result-banner"
              className={`rounded-2xl p-4 border flex items-start gap-3 text-xs ${
                verificationResult.result.valid
                  ? 'bg-[#EFF9F4] dark:bg-[#121D18] border-[#1F5E43]/40 dark:border-[#38C693]/40 text-[#1F1D1A] dark:text-[#E5F7F0]'
                  : 'bg-[#FFF3F1] dark:bg-[#221614] border-[#B83824]/40 dark:border-[#E05A47]/45 text-[#1F1D1A] dark:text-[#F6DCD8]'
              }`}
            >
              {verificationResult.result.valid ? (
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
              <div className="space-y-1 min-w-0">
                <p className="font-semibold">
                  {verificationResult.mode === 'tamper_demo'
                    ? !verificationResult.result.valid
                      ? 'Test anti-altération réussi : falsification bloquée'
                      : 'Anomalie : la modification n’a pas été rejetée'
                    : verificationResult.mode === 'imported'
                      ? `Vérification du fichier ${verificationResult.fileName} : ${
                          verificationResult.result.valid ? 'Authentique' : 'Invalide / Altéré'
                        }`
                      : verificationResult.result.valid
                        ? 'Certificat authentique et intact'
                        : 'Certificat invalide ou altéré'}
                </p>
                <p className="text-[#5C554D] dark:text-[#CFC8BC]">
                  {verificationResult.result.reasonFr}
                </p>
                <p className="font-mono text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                  Empreintes flux : {verificationResult.result.flowDigestsValid ? 'OK' : 'ÉCHEC'} ·
                  Racine Merkle : {verificationResult.result.merkleRootValid ? 'OK' : 'ÉCHEC'} ·
                  Signature ECDSA : {verificationResult.result.signatureValid ? 'OK' : 'ÉCHEC'}
                </p>
              </div>
            </div>
          )}
        </section>
      )}

      <input
        ref={fileInputRef}
        type="file"
        accept="application/json,.json"
        onChange={(e) => void handleImportCertificateFile(e)}
        aria-label="Importer un certificat d'audit cryptographique JSON"
        className="hidden"
      />
    </div>
  );
}
