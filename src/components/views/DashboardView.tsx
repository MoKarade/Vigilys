import React, { Suspense, lazy, useCallback, useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Bell,
  BookOpen,
  HardDrive,
  KeyRound,
  Loader2,
  Lock,
  Shield,
  Terminal,
  Wifi,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import { HUMAN_SHIELD_IMAGE } from '../../data/seedData';
import type { NavSection, ToolTab } from '../../types/security';
import { computeNextPriorityAction } from '../../utils/crisisPlaybooks';
import { formatRelativeNextScanFr } from '../../utils/monitoring';
import { filterRealScoreHistory } from '../../utils/security';
import { CrisisResponseModal } from '../CrisisResponseModal';
import { GoogleSignInButton } from '../GoogleSignInButton';
import { ProactiveIpDnsWidget } from '../ProactiveIpDnsWidget';
import { getScoreTextClass, VisualRing } from '../VisualRing';

const ScoreHistoryChart = lazy(() =>
  import('../ScoreHistoryChart').then((m) => ({ default: m.ScoreHistoryChart }))
);

interface DashboardViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
  onOpenTutorial?: () => void;
}

type PillarStatus = 'good' | 'watch' | 'alert' | 'ready';

function pillarBadgeStyle(status: PillarStatus): string {
  if (status === 'alert') {
    return 'text-[var(--danger)] bg-[#B93822]/10 dark:bg-[#E05A47]/15';
  }
  if (status === 'watch') {
    return 'text-[#8F5A0C] dark:text-[#E8A849] bg-[#8F5A0C]/10 dark:bg-[#E8A849]/15';
  }
  if (status === 'good') {
    return 'text-[var(--accent)] bg-[#0F7A57]/10 dark:bg-[#38C693]/15';
  }
  return 'text-[var(--text-muted)] bg-[var(--bg-elevated)]';
}

export function DashboardView({ onNavigate, onOpenTutorial }: DashboardViewProps) {
  const {
    summary,
    scoreHistory,
    services,
    vaultItems,
    auditingGoogleServices,
    isScanning,
    scanProgress,
    driveBackupDue,
    driveBackupConfig,
    hardwareKeys,
    managedDevices,
    pinEnabled,
    radioSilence,
    signInWithGoogle,
    runRealVerificationScan,
    monitoringSettings,
  } = useSecurity();

  const [chartRange, setChartRange] = useState<7 | 14 | 30>(30);
  const [imgFailed, setImgFailed] = useState(false);
  const [crisisOpen, setCrisisOpen] = useState(false);
  const [ipDnsState, setIpDnsState] = useState<{
    risk: 'safe' | 'watch' | 'alert' | null;
    checked: boolean;
  }>({ risk: null, checked: false });

  const handleIpDnsSync = useCallback(
    (risk: 'safe' | 'watch' | 'alert' | null, checked: boolean) => {
      setIpDnsState((prev) =>
        prev.risk === risk && prev.checked === checked ? prev : { risk, checked }
      );
    },
    []
  );

  const visibleHistory = useMemo(
    () => filterRealScoreHistory(scoreHistory, chartRange),
    [scoreHistory, chartRange]
  );

  const nextPriority = useMemo(
    () =>
      computeNextPriorityAction({
        summary,
        radioSilenceActive: radioSilence.active,
        hardwareKeysCount: hardwareKeys.length,
        driveBackupEnabled: driveBackupConfig.enabled,
        driveBackupDue,
        pinEnabled,
      }),
    [
      summary,
      radioSilence.active,
      hardwareKeys.length,
      driveBackupConfig.enabled,
      driveBackupDue,
      pinEnabled,
    ]
  );

  const hasRealData = summary.connectedSourcesCount > 0;

  const moodLabel =
    summary.globalScore === null
      ? 'En attente de données'
      : summary.globalScore >= 80
        ? 'Posture solide'
        : summary.globalScore >= 55
          ? 'Points à vérifier'
          : 'Action requise';

  const pillars = useMemo(() => {
    const accountsStatus: PillarStatus = radioSilence.active
      ? 'alert'
      : summary.weakOrReusedPasswords > 0
        ? 'alert'
        : services.length > 0 || summary.googleConnectedCount > 0
          ? 'good'
          : 'ready';
    const accountsMetric = radioSilence.active
      ? 'Silence Radio'
      : summary.weakOrReusedPasswords > 0
        ? `${summary.weakOrReusedPasswords} à renforcer`
        : services.length > 0
          ? `${services.length} compte${services.length > 1 ? 's' : ''}`
          : summary.googleConnectedCount > 0
            ? `Google (${summary.googleConnectedCount}/5)`
            : 'À relier';

    const vaultProtected = hardwareKeys.length > 0 || pinEnabled || vaultItems.length > 0;
    const vaultStatus: PillarStatus =
      hardwareKeys.length > 0 && pinEnabled
        ? 'good'
        : vaultProtected
          ? 'watch'
          : 'ready';
    const vaultMetric =
      hardwareKeys.length > 0
        ? `${hardwareKeys.length} clé${hardwareKeys.length > 1 ? 's' : ''} FIDO2`
        : vaultItems.length > 0
          ? `${vaultItems.length} secret${vaultItems.length > 1 ? 's' : ''}`
          : pinEnabled
            ? 'PIN actif'
            : 'À configurer';

    const alertsStatus: PillarStatus =
      summary.criticalAlerts > 0
        ? 'alert'
        : summary.activeAlerts > 0
          ? 'watch'
          : hasRealData
            ? 'good'
            : 'ready';
    const alertsMetric =
      summary.activeAlerts > 0
        ? `${summary.activeAlerts} alerte${summary.activeAlerts > 1 ? 's' : ''}`
        : hasRealData
          ? 'Aucune fuite'
          : 'Veille prête';

    const activeDevices = managedDevices.filter((d) => d.status !== 'revoked').length;
    const networkStatus: PillarStatus = radioSilence.active
      ? 'alert'
      : ipDnsState.risk === 'alert'
        ? 'alert'
        : ipDnsState.risk === 'watch'
          ? 'watch'
          : ipDnsState.checked
            ? 'good'
            : 'ready';
    const networkMetric = radioSilence.active
      ? 'Flux coupés'
      : ipDnsState.risk === 'alert'
        ? 'Fuite détectée'
        : ipDnsState.risk === 'watch'
          ? 'IP modifiée'
          : ipDnsState.checked
            ? `DNS vérifié · ${activeDevices} app.`
            : `${activeDevices} appareil${activeDevices > 1 ? 's' : ''}`;

    return [
      {
        id: 'accounts',
        title: 'Comptes & mots de passe',
        metric: accountsMetric,
        detail: 'Comptes suivis, CSV local et hygiène 2FA',
        status: accountsStatus,
        icon: KeyRound,
        targetSection: 'connect' as NavSection,
      },
      {
        id: 'vault',
        title: 'Coffre & 2FA',
        metric: vaultMetric,
        detail: 'Coffre AES-256, TOTP et clés FIDO2',
        status: vaultStatus,
        icon: Lock,
        targetSection: 'tools' as NavSection,
        targetTool: 'vault' as ToolTab,
      },
      {
        id: 'alerts',
        title: 'Fuites & alertes',
        metric: alertsMetric,
        detail: 'Surveillance Dark Web et alertes actives',
        status: alertsStatus,
        icon: Bell,
        targetSection: 'journal' as NavSection,
      },
      {
        id: 'network',
        title: 'Réseau & appareils',
        metric: networkMetric,
        detail: 'IP, DNS chiffré, Wi-Fi et sessions',
        status: networkStatus,
        icon: Wifi,
        targetSection: 'tools' as NavSection,
        targetTool: 'network' as ToolTab,
      },
    ];
  }, [
    hardwareKeys.length,
    hasRealData,
    ipDnsState.checked,
    ipDnsState.risk,
    managedDevices,
    pinEnabled,
    radioSilence.active,
    services.length,
    summary.activeAlerts,
    summary.criticalAlerts,
    summary.googleConnectedCount,
    summary.weakOrReusedPasswords,
    vaultItems.length,
  ]);

  return (
    <div className="divide-y divide-[var(--border-subtle)]">
      {/* 1. Primary Hero: Score Ring + Real Status + Single Primary CTA + Priority Card */}
      {!hasRealData ? (
        <section
          aria-label="Accueil"
          className="pb-8 lg:pb-10 grid grid-cols-1 lg:grid-cols-12 items-center gap-6 lg:gap-10"
        >
          <div className="lg:col-span-5 flex items-center justify-center">
            {!imgFailed ? (
              <img
                src={HUMAN_SHIELD_IMAGE}
                alt="Emblème protecteur Vigilys"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="w-60 sm:w-72 h-auto object-contain select-none"
              />
            ) : (
              <div className="w-40 h-40 rounded-full bg-[var(--bg-elevated)] flex items-center justify-center">
                <Shield className="w-16 h-16 text-[var(--accent)]" aria-hidden="true" />
              </div>
            )}
          </div>

          <div className="lg:col-span-7 py-2 sm:py-4 flex flex-col items-center lg:items-start text-center lg:text-left gap-5">
            <div className="flex flex-col sm:flex-row items-center gap-5 sm:gap-6">
              <VisualRing value={null} size={112} strokeWidth={6.5} sublabel="Prêt" />
              <div className="space-y-2">
                <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-tight text-[var(--text-primary)] text-balance max-w-md">
                  Protégez vos comptes
                </h1>
                <p className="text-sm text-[var(--text-secondary)] max-w-md">
                  Vigilys mesure uniquement vos données réelles : comptes ajoutés, exports CSV locaux et vérifications réseau.
                </p>
                <div className="flex flex-wrap items-center justify-center sm:justify-start gap-x-3 gap-y-1 text-xs text-[var(--text-muted)]">
                  <button
                    type="button"
                    onClick={() => onNavigate('connect')}
                    className="hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                  >
                    Ajouter sans Google
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => setCrisisOpen(true)}
                    className="text-[var(--danger)] hover:underline transition-colors cursor-pointer"
                  >
                    Aide d’urgence
                  </button>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-center lg:justify-start gap-3">
              <button
                type="button"
                onClick={() => void runRealVerificationScan()}
                disabled={isScanning}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-sm font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer disabled:opacity-60"
              >
                {isScanning ? (
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Shield className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{isScanning ? 'Vérification…' : 'Lancer une vérification'}</span>
              </button>

              <GoogleSignInButton
                onClick={() => void signInWithGoogle()}
                disabled={auditingGoogleServices}
                label={auditingGoogleServices ? 'Connexion…' : 'Connecter Google'}
              />

              {onOpenTutorial && (
                <button
                  type="button"
                  data-testid="home-open-tutorial-btn"
                  onClick={onOpenTutorial}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full text-sm font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors whitespace-nowrap cursor-pointer"
                >
                  <BookOpen className="w-4 h-4 text-[var(--accent)]" aria-hidden="true" />
                  <span>Guide</span>
                </button>
              )}
            </div>
          </div>
        </section>
      ) : (
        <section aria-label="Posture de sécurité" className="pb-8 space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-5 flex flex-col items-center lg:items-start text-center lg:text-left gap-3">
              <div className="flex flex-col sm:flex-row items-center gap-5">
                <VisualRing
                  value={summary.globalScore}
                  size={144}
                  strokeWidth={8}
                  sublabel={`${summary.connectedSourcesCount} source${summary.connectedSourcesCount > 1 ? 's' : ''}`}
                />
                <div className="space-y-1.5">
                  <h1
                    className={`font-display text-2xl sm:text-3xl font-medium ${getScoreTextClass(summary.globalScore)}`}
                  >
                    {moodLabel}
                  </h1>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Score calculé sur vos comptes, alertes et protections actives.
                  </p>
                  <div className="flex flex-wrap items-center justify-center sm:justify-start gap-x-3 gap-y-1 text-xs text-[var(--text-muted)]">
                    <button
                      type="button"
                      onClick={() => setCrisisOpen(true)}
                      className="text-[var(--danger)] hover:underline transition-colors cursor-pointer"
                    >
                      Aide d’urgence
                    </button>
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={() => onNavigate('control')}
                      className="hover:text-[var(--accent)] transition-colors cursor-pointer font-mono"
                    >
                      {monitoringSettings.autoScanEnabled
                        ? `Prochain scan ${formatRelativeNextScanFr(monitoringSettings.nextAutoScanAtMs)}`
                        : 'Vérification manuelle'}
                    </button>
                  </div>
                </div>
              </div>

              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => void runRealVerificationScan()}
                  disabled={isScanning}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer disabled:opacity-60"
                >
                  {isScanning ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{isScanning ? 'Vérification en cours…' : 'Lancer une vérification'}</span>
                </button>
              </div>
            </div>

            {/* Single Next-Priority Card */}
            <div className="lg:col-span-7">
              <div
                aria-label="Priorité du moment"
                data-testid="next-priority-card"
                className={`rounded-3xl border p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                  nextPriority.urgency === 'critical'
                    ? 'bg-[#B93822]/[0.06] dark:bg-[#E05A47]/[0.08] border-[#B93822]/30 dark:border-[#E05A47]/35'
                    : 'bg-[var(--bg-surface)] border-[var(--border-subtle)]'
                }`}
              >
                <div className="space-y-1 min-w-0">
                  <p
                    className={`text-xs font-mono font-medium ${
                      nextPriority.urgency === 'critical'
                        ? 'text-[var(--danger)]'
                        : 'text-[var(--accent)]'
                    }`}
                  >
                    {nextPriority.kicker}
                  </p>
                  <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                    {nextPriority.title}
                  </h2>
                  <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                    {nextPriority.detail}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => {
                    if (nextPriority.openCrisisModal) {
                      setCrisisOpen(true);
                    } else {
                      onNavigate(nextPriority.targetSection, nextPriority.targetTool);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 transition-opacity whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>{nextPriority.ctaLabel}</span>
                  <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Live Scan Progress Ribbon */}
      {(scanProgress.active || (scanProgress.logs.length > 0 && isScanning)) && (
        <section
          aria-live="polite"
          aria-label="Progression de la vérification"
          className="py-5 space-y-3"
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-sm font-medium text-[var(--text-primary)]">
              <Loader2 className="w-4 h-4 text-[var(--accent)] animate-spin shrink-0" aria-hidden="true" />
              <span>{scanProgress.stageLabel || 'Vérification en cours…'}</span>
            </div>
            <span className="text-xs font-mono tabular-nums text-[var(--accent)]">
              {scanProgress.percent}%
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-[var(--bg-elevated)] overflow-hidden">
            <div
              className="h-full bg-[var(--accent)] transition-all duration-300"
              style={{ width: `${Math.min(100, Math.max(4, scanProgress.percent))}%` }}
            />
          </div>
          {scanProgress.logs.length > 0 && (
            <div className="pt-1 space-y-1 max-h-28 overflow-y-auto font-mono text-[11px] text-[var(--text-muted)]">
              <div className="flex items-center gap-1.5">
                <Terminal className="w-3 h-3 text-[var(--accent)]" aria-hidden="true" />
                <span>Journal en direct</span>
              </div>
              {scanProgress.logs.slice(-5).map((line, i) => (
                <p key={i} className="leading-snug break-words">
                  {line}
                </p>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Scheduled Encrypted Google Drive Backup Ribbon */}
      {driveBackupDue && (
        <button
          type="button"
          onClick={() => onNavigate('tools', 'vault')}
          className="w-full py-4 px-2 -mx-2 hover:bg-[var(--bg-elevated)]/60 rounded-2xl flex items-center justify-between gap-4 text-left transition-colors cursor-pointer group"
        >
          <div className="flex items-center gap-3.5 min-w-0">
            <HardDrive className="w-4 h-4 text-[var(--accent)] shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-sm font-medium text-[var(--text-primary)]">
                Sauvegarde chiffrée Google Drive prête
              </p>
              <p className="text-xs text-[var(--text-muted)] truncate">
                Export AES-256-GCM vers Vigilys Backups
              </p>
            </div>
          </div>
          <ArrowUpRight
            className="w-4 h-4 text-[var(--accent)] shrink-0 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
            aria-hidden="true"
          />
        </button>
      )}

      {/* 2. Four Clickable Pillar Cards */}
      <section aria-label="Piliers de sécurité" className="py-7 space-y-4">
        <div className="flex items-baseline justify-between gap-3">
          <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
            Vos 4 piliers
          </h2>
          <span className="text-xs text-[var(--text-muted)]">
            Accès direct aux outils réels
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {pillars.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <button
                key={pillar.id}
                type="button"
                onClick={() => onNavigate(pillar.targetSection, pillar.targetTool)}
                className="group text-left rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--accent)] p-4 space-y-3 transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="w-8 h-8 rounded-full bg-[var(--bg-elevated)] text-[var(--accent)] flex items-center justify-center shrink-0">
                    <Icon className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono font-medium ${pillarBadgeStyle(pillar.status)}`}
                  >
                    {pillar.metric}
                  </span>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-sm font-semibold text-[var(--text-primary)] group-hover:text-[var(--accent)] transition-colors">
                      {pillar.title}
                    </p>
                    <ArrowUpRight
                      className="w-3.5 h-3.5 text-[var(--text-muted)] group-hover:text-[var(--accent)] shrink-0"
                      aria-hidden="true"
                    />
                  </div>
                  <p className="text-xs text-[var(--text-muted)] leading-snug">
                    {pillar.detail}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* 3. Compact IP / WebRTC / DoH Surveillance Widget */}
      <ProactiveIpDnsWidget
        onOpenNetwork={() => onNavigate('tools', 'network')}
        onStatusSync={handleIpDnsSync}
      />

      {/* 4. Lazy-Loaded Score History Chart (loads Recharts only when history exists) */}
      {visibleHistory.length > 0 && (
        <Suspense
          fallback={
            <div className="pt-7 flex items-center gap-2 text-xs font-mono text-[var(--text-muted)]">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent)]" aria-hidden="true" />
              <span>Chargement du graphique…</span>
            </div>
          }
        >
          <ScoreHistoryChart
            data={visibleHistory}
            range={chartRange}
            onRangeChange={setChartRange}
          />
        </Suspense>
      )}

      <CrisisResponseModal
        open={crisisOpen}
        onClose={() => setCrisisOpen(false)}
        onNavigate={onNavigate}
      />
    </div>
  );
}

export default DashboardView;
