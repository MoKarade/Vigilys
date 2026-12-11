import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Globe,
  Loader2,
  Mail,
  RefreshCw,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import type { NavSection, ToolTab } from '../../types/security';
import {
  evaluateNetworkAnonymity,
  runClientDohProbe,
  runWebRtcLeakProbe,
  type NetworkAnonymityReport,
  type ServerAnonymityProbe,
} from '../../utils/networkLeak';
import { explainAlertInPlainFrench } from '../../utils/plainFrench';
import { safeApiFetchJson } from '../../utils/safeApi';
import { DEFAULT_HUBPERSO_DOMAINS } from '../../utils/sentinelEngine';
import { GoogleSignInButton } from '../GoogleSignInButton';
import { SentinelDomainsPanel, type SentinelSummary } from '../SentinelDomainsPanel';

interface DashboardViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

export function DashboardView({ onNavigate }: DashboardViewProps) {
  const {
    alerts,
    services,
    googleServices,
    isCloudConnected,
    syncingCloud,
    auditingGoogleServices,
    isScanning,
    scanProgress,
    lastFullScanAt,
    signInWithGoogle,
    runRealVerificationScan,
  } = useSecurity();

  const [sentinelSummary, setSentinelSummary] = useState<SentinelSummary>({
    total: DEFAULT_HUBPERSO_DOMAINS.length,
    okCount: 0,
    issuesCount: 0,
    loading: false,
  });
  const [sentinelRefreshNonce, setSentinelRefreshNonce] = useState(0);
  const [networkReport, setNetworkReport] = useState<NetworkAnonymityReport | null>(null);
  const [networkChecking, setNetworkChecking] = useState(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const runLiveNetworkCheck = useCallback(async () => {
    setNetworkChecking(true);
    try {
      const [serverRes, webrtc, clientDoh] = await Promise.all([
        safeApiFetchJson<ServerAnonymityProbe>('/api/network/anonymity-check', {
          method: 'GET',
          requireSession: false,
        }),
        runWebRtcLeakProbe(),
        runClientDohProbe(),
      ]);
      if (!mountedRef.current || !serverRes.ok || !serverRes.data) return;
      setNetworkReport(evaluateNetworkAnonymity(serverRes.data, webrtc, clientDoh));
    } catch {
      // ignore transient offline errors
    } finally {
      if (mountedRef.current) setNetworkChecking(false);
    }
  }, []);

  useEffect(() => {
    void runLiveNetworkCheck();
  }, [runLiveNetworkCheck]);

  const handleFullReanalyze = async () => {
    setSentinelRefreshNonce((n) => n + 1);
    await Promise.all([runRealVerificationScan(), runLiveNetworkCheck()]);
    setSentinelRefreshNonce((n) => n + 1);
  };

  const activeAlerts = useMemo(
    () => alerts.filter((a) => a.status !== 'resolved'),
    [alerts]
  );

  const driveItem = googleServices.find((g) => g.id === 'drive');
  const driveSharedCount = driveItem?.status === 'connected' ? driveItem.exposedCount : 0;

  const networkIssue =
    networkReport &&
    (networkReport.webrtcStatus === 'IP publique exposée' ||
      networkReport.dnsLeakStatus === 'Fuite / Non vérifié');

  const totalIssues =
    activeAlerts.length + sentinelSummary.issuesCount + (networkIssue ? 1 : 0);

  const networkSummaryText = networkChecking
    ? 'Vérification en cours…'
    : !networkReport
      ? 'Analyse prête'
      : networkIssue
        ? 'Attention recommandée'
        : 'Connexion protégée';

  const networkDetailText = networkIssue
    ? 'Votre navigateur laisse passer des informations réseau visibles sur les sites visités.'
    : 'Votre connexion actuelle est chiffrée et ne montre aucune fuite évidente.';

  const statusTone =
    totalIssues > 0
      ? 'text-[#B93822] dark:text-[#E57A61]'
      : 'text-[#0F7A57] dark:text-[#38C693]';

  return (
    <div className="space-y-7" data-testid="full-auto-radar-dashboard">
      {/* 1. Hero / Automatic Radar Verdict */}
      <section className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 sm:p-8 space-y-5">
        {!isCloudConnected ? (
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
            <div className="space-y-2 max-w-xl">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]">
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>100 % automatique · Rien à saisir</span>
              </span>
              <h1 className="font-display text-2xl sm:text-3xl font-medium text-[var(--text-primary)]">
                Votre radar de sécurité automatique
              </h1>
              <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
                Connectez votre compte Google une seule fois : Vigilys analyse tout seul vos sites web, vos courriels, les fuites connues, Google Drive et votre connexion Internet — tous les jours sans aucune action manuelle.
              </p>
            </div>
            <div className="shrink-0">
              <GoogleSignInButton
                onClick={() => void signInWithGoogle()}
                disabled={syncingCloud || auditingGoogleServices}
                label="Connecter Google pour lancer l’analyse"
              />
            </div>
          </div>
        ) : (
          <div className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold ${
                      totalIssues > 0
                        ? 'bg-[#B93822]/12 dark:bg-[#E05A47]/15 text-[#B93822] dark:text-[#E57A61]'
                        : 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[#0F7A57] dark:text-[#38C693]'
                    }`}
                  >
                    {totalIssues > 0 ? (
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>
                      {totalIssues > 0
                        ? `${totalIssues} point${totalIssues > 1 ? 's' : ''} à surveiller`
                        : 'Surveillance 24/7 active'}
                    </span>
                  </span>
                </div>

                <h1 className={`font-display text-2xl sm:text-3xl font-medium ${statusTone}`}>
                  {totalIssues > 0
                    ? `${totalIssues} point${totalIssues > 1 ? 's' : ''} à surveiller`
                    : 'Tout va bien'}
                </h1>

                <p className="text-sm text-[var(--text-secondary)]">
                  {totalIssues > 0
                    ? 'Vigilys a repéré des éléments ci-dessous et vous explique simplement quoi faire.'
                    : 'Aucun problème détecté sur vos sites, vos courriels, Google Drive et votre connexion.'}
                </p>

                <p className="text-xs text-[var(--text-muted)]">
                  {lastFullScanAt
                    ? `Dernière analyse : ${lastFullScanAt}`
                    : 'Analyse automatique en cours…'}
                  {' · '}
                  Surveillance automatique tous les matins à 7 h
                </p>
              </div>

              <button
                type="button"
                disabled={isScanning || networkChecking}
                onClick={() => void handleFullReanalyze()}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-sm font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer disabled:opacity-60 shrink-0"
              >
                {isScanning || networkChecking ? (
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                ) : (
                  <RefreshCw className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{isScanning ? 'Analyse en cours…' : 'Tout réanalyser'}</span>
              </button>
            </div>

            {scanProgress.active && (
              <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]" aria-live="polite">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-[var(--text-primary)]">
                    {scanProgress.stageLabel || 'Analyse en cours…'}
                  </span>
                  <span className="font-mono text-[var(--accent)]">{scanProgress.percent}%</span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-[var(--bg-elevated)] overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent)] transition-all duration-300"
                    style={{ width: `${Math.min(100, Math.max(8, scanProgress.percent))}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* 2. 4 Read-Only Automatic Analysis Cards */}
      <section aria-label="Résultat des analyses automatiques" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="w-8 h-8 rounded-full bg-[var(--bg-elevated)] text-[var(--accent)] flex items-center justify-center">
              <Globe className="w-4 h-4" aria-hidden="true" />
            </span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                sentinelSummary.issuesCount > 0
                  ? 'bg-[#B93822]/10 text-[var(--danger)]'
                  : 'bg-[#0F7A57]/10 text-[var(--accent)]'
              }`}
            >
              {sentinelSummary.loading
                ? 'Vérification…'
                : sentinelSummary.okCount > 0
                  ? `${sentinelSummary.okCount} sur ${sentinelSummary.total} en ligne`
                  : `${sentinelSummary.total} sites suivis`}
            </span>
          </div>
          <p className="text-sm font-semibold text-[var(--text-primary)]">Vos sites web</p>
          <p className="text-xs text-[var(--text-muted)] leading-snug">
            Vérifiés automatiquement chaque matin et en direct.
          </p>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('journal')}
          className="text-left rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--accent)] p-4 space-y-2 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="w-8 h-8 rounded-full bg-[var(--bg-elevated)] text-[var(--accent)] flex items-center justify-center">
              <Mail className="w-4 h-4" aria-hidden="true" />
            </span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                activeAlerts.length > 0
                  ? 'bg-[#B93822]/10 text-[var(--danger)]'
                  : 'bg-[#0F7A57]/10 text-[var(--accent)]'
              }`}
            >
              {activeAlerts.length > 0
                ? `${activeAlerts.length} alerte${activeAlerts.length > 1 ? 's' : ''}`
                : 'Aucune fuite'}
            </span>
          </div>
          <p className="text-sm font-semibold text-[var(--text-primary)]">Courriels &amp; fuites</p>
          <p className="text-xs text-[var(--text-muted)] leading-snug">
            Surveille automatiquement les fuites publiques et alertes Gmail.
          </p>
        </button>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="w-8 h-8 rounded-full bg-[var(--bg-elevated)] text-[var(--accent)] flex items-center justify-center">
              <Cloud className="w-4 h-4" aria-hidden="true" />
            </span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                driveSharedCount > 10
                  ? 'bg-[#8F5A0C]/10 text-[#8F5A0C] dark:text-[#E8A849]'
                  : 'bg-[#0F7A57]/10 text-[var(--accent)]'
              }`}
            >
              {!isCloudConnected
                ? 'En attente'
                : driveSharedCount > 0
                  ? `${driveSharedCount} partagé${driveSharedCount > 1 ? 's' : ''}`
                  : 'Drive vérifié'}
            </span>
          </div>
          <p className="text-sm font-semibold text-[var(--text-primary)]">Google Drive &amp; comptes</p>
          <p className="text-xs text-[var(--text-muted)] leading-snug">
            {isCloudConnected
              ? `${services.length} compte${services.length > 1 ? 's' : ''} repéré${services.length > 1 ? 's' : ''} automatiquement depuis vos courriels.`
              : 'Détecte automatiquement vos comptes et fichiers partagés.'}
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="w-8 h-8 rounded-full bg-[var(--bg-elevated)] text-[var(--accent)] flex items-center justify-center">
              <Wifi className="w-4 h-4" aria-hidden="true" />
            </span>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                networkIssue
                  ? 'bg-[#8F5A0C]/10 text-[#8F5A0C] dark:text-[#E8A849]'
                  : 'bg-[#0F7A57]/10 text-[var(--accent)]'
              }`}
            >
              {networkSummaryText}
            </span>
          </div>
          <p className="text-sm font-semibold text-[var(--text-primary)]">Connexion Internet</p>
          <p className="text-xs text-[var(--text-muted)] leading-snug">{networkDetailText}</p>
        </div>
      </section>

      {/* 3. Active Plain-French Alerts Preview (only shown when something needs attention) */}
      {activeAlerts.length > 0 && (
        <section className="rounded-3xl border border-[#B93822]/30 bg-[var(--bg-surface)] p-5 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              À vérifier maintenant ({activeAlerts.length})
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('journal')}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--accent)] hover:underline cursor-pointer"
            >
              <span>Voir toutes les alertes</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="space-y-3">
            {activeAlerts.slice(0, 3).map((alert) => {
              const plain = explainAlertInPlainFrench(alert);
              return (
                <div
                  key={alert.id}
                  className="p-4 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-semibold text-sm text-[var(--text-primary)]">
                      {plain.headlineFr}
                    </p>
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-[#B93822]/12 text-[var(--danger)]">
                      {plain.urgencyFr}
                    </span>
                  </div>
                  <p className="text-[var(--text-secondary)]">
                    <strong className="text-[var(--text-primary)]">Ce qui s’est passé : </strong>
                    {plain.whatHappenedFr}
                  </p>
                  <p className="text-[var(--danger)]">
                    <strong>Ce que vous risquez : </strong>
                    {plain.realLifeImpactFr}
                  </p>
                  <p className="text-[var(--accent)]">
                    <strong>Quoi faire : </strong>
                    {plain.whatToDoFr}
                  </p>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* 4. Full Automatic 17-Sites Sentinel Panel */}
      <SentinelDomainsPanel
        hideManualForm
        refreshNonce={sentinelRefreshNonce}
        onSummaryChange={setSentinelSummary}
      />
    </div>
  );
}

export default DashboardView;
