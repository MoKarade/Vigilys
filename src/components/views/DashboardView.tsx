import React, { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ArrowUpRight,
  BookOpen,
  Check,
  HardDrive,
  Loader2,
  Shield,
  Terminal,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import { HUMAN_SHIELD_IMAGE } from '../../data/seedData';
import type { NavSection, ToolTab } from '../../types/security';
import { computeNextPriorityAction } from '../../utils/crisisPlaybooks';
import { formatRelativeNextScanFr } from '../../utils/monitoring';
import { filterRealScoreHistory } from '../../utils/security';
import { ConnectedSecurityMap } from '../ConnectedSecurityMap';
import { CrisisResponseModal } from '../CrisisResponseModal';
import { GoogleSignInButton } from '../GoogleSignInButton';
import { ProactiveIpDnsWidget } from '../ProactiveIpDnsWidget';
import { SecurityConstellation } from '../SecurityConstellation';
import { getScoreTextClass, VisualRing } from '../VisualRing';

interface DashboardViewProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
  onOpenTutorial?: () => void;
}

export function DashboardView({ onNavigate, onOpenTutorial }: DashboardViewProps) {
  const {
    summary,
    scoreHistory,
    auditingGoogleServices,
    isScanning,
    scanProgress,
    driveBackupDue,
    driveBackupConfig,
    hardwareKeys,
    pinEnabled,
    radioSilence,
    autopilotRunning,
    autopilotSteps,
    signInWithGoogle,
    runFullAutopilot,
    monitoringSettings,
  } = useSecurity();

  const [chartRange, setChartRange] = useState<7 | 14 | 30>(30);
  const [imgFailed, setImgFailed] = useState(false);
  const [crisisOpen, setCrisisOpen] = useState(false);
  const [ipDnsState, setIpDnsState] = useState<{
    risk: 'safe' | 'watch' | 'alert' | null;
    checked: boolean;
  }>({ risk: null, checked: false });

  const handleIpDnsSync = React.useCallback(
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
      ? 'En attente'
      : summary.globalScore >= 80
        ? 'Serein'
        : summary.globalScore >= 55
          ? 'Vigilant'
          : 'Exposé';

  return (
    <div className="divide-y divide-[#221F1B]">
      {/* FOCAL ANCHOR: Continuous Borderless Sanctuary vs Living Visual Shield */}
      {!hasRealData ? (
        <section
          aria-label="Accueil"
          className="pb-8 lg:pb-10 grid grid-cols-1 lg:grid-cols-12 items-center gap-6 lg:gap-10"
        >
          <div className="lg:col-span-5 relative min-h-[210px] lg:min-h-[300px] overflow-hidden">
            {!imgFailed ? (
              <>
                <img
                  src={HUMAN_SHIELD_IMAGE}
                  alt="Galet protecteur en céramique sombre"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-full object-cover brightness-[0.68] contrast-[1.08] saturate-[0.86]"
                />
                {/* Soft 4-edge feathering so the visual dissolves directly into the obsidian canvas */}
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_36%,#0E0D0C_86%)]"
                />
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 bg-gradient-to-b from-[#0E0D0C]/45 via-transparent to-[#0E0D0C]"
                />
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#0E0D0C]/40 via-transparent to-[#0E0D0C]"
                />
              </>
            ) : (
              <div className="w-full h-full flex items-center justify-center">
                <Shield className="w-16 h-16 text-[#38C693]/40" />
              </div>
            )}
          </div>

          <div className="lg:col-span-7 py-2 sm:py-4 flex flex-col items-center lg:items-start text-center lg:text-left gap-5">
            <div className="flex flex-col sm:flex-row items-center gap-5 sm:gap-6">
              <VisualRing value={null} size={112} strokeWidth={6.5} sublabel="Prêt" />
              <div className="space-y-2">
                <h1 className="font-display text-3xl sm:text-4xl font-medium tracking-tight text-[#F2EFE9] text-balance max-w-md">
                  Protégez vos comptes
                </h1>
                <div className="flex flex-wrap items-center justify-center sm:justify-start gap-x-3 gap-y-1 text-xs text-[#8E877C]">
                  <button
                    type="button"
                    onClick={() => onNavigate('connect')}
                    className="hover:text-[#F2EFE9] transition-colors cursor-pointer"
                  >
                    Sans Google
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => setCrisisOpen(true)}
                    className="text-[#E8B4AC] hover:text-[#E05A47] transition-colors cursor-pointer"
                  >
                    Urgence
                  </button>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-center lg:justify-start gap-3">
              <GoogleSignInButton
                onClick={() => void signInWithGoogle()}
                disabled={auditingGoogleServices}
                label={auditingGoogleServices ? 'Connexion...' : 'Connecter Google'}
              />
              {onOpenTutorial && (
                <button
                  type="button"
                  data-testid="home-open-tutorial-btn"
                  onClick={onOpenTutorial}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-sm font-medium border border-[#2F2B25] text-[#F2EFE9] hover:border-[#38C693]/50 hover:bg-[#151412] transition-colors whitespace-nowrap cursor-pointer"
                >
                  <BookOpen className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
                  <span>Guide visuel</span>
                </button>
              )}
            </div>
          </div>
        </section>
      ) : (
        <section aria-label="Indice réel" className="pb-8 space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            {/* Dominant Living Aura Score + Single Calm Primary Action */}
            <div className="lg:col-span-4 flex flex-col items-center text-center gap-3">
              <VisualRing
                value={summary.globalScore}
                size={162}
                strokeWidth={8.5}
                sublabel={`${summary.connectedSourcesCount} compte${summary.connectedSourcesCount > 1 ? 's' : ''}`}
              />
              <h1
                className={`font-display text-2xl font-medium ${getScoreTextClass(summary.globalScore)}`}
              >
                {moodLabel}
              </h1>
              <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => void runFullAutopilot()}
                  disabled={autopilotRunning || isScanning}
                  aria-label="Tout protéger en un clic"
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors cursor-pointer disabled:opacity-60"
                >
                  {autopilotRunning || isScanning ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{autopilotRunning ? 'Protection en cours...' : 'Tout protéger en 1 clic'}</span>
                </button>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1 text-[11px] text-[#9B9488]">
                <button
                  type="button"
                  onClick={() => setCrisisOpen(true)}
                  className="text-[#E8B4AC] hover:text-[#E05A47] transition-colors cursor-pointer"
                >
                  Aide d’urgence
                </button>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={() => onNavigate('control')}
                  className="hover:text-[#38C693] transition-colors cursor-pointer font-mono"
                >
                  {monitoringSettings.autoScanEnabled
                    ? `Prochain scan ${formatRelativeNextScanFr(monitoringSettings.nextAutoScanAtMs)}`
                    : 'Scan manuel'}
                </button>
              </div>
            </div>

            {/* Live Visual Security Radar + Clickable Meter Bars */}
            <div className="lg:col-span-8 lg:border-l lg:border-[#221F1B] lg:pl-8">
              <SecurityConstellation summary={summary} onNavigate={onNavigate} />
            </div>
          </div>

          {/* Live 5-Step Autopilot Progress Rail (seamless hairline divided) */}
          {autopilotSteps.length > 0 && (
            <div
              aria-label="Progression Autopilote"
              className="pt-5 border-t border-[#221F1B] grid grid-cols-2 sm:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x divide-[#221F1B]"
            >
              {autopilotSteps.map((step) => (
                <div
                  key={step.id}
                  className="px-3 py-2 flex items-center gap-2.5 first:pl-0 last:pr-0"
                >
                  <span
                    className={`w-5 h-5 rounded-full flex items-center justify-center shrink-0 ${
                      step.status === 'done'
                        ? 'bg-[#38C693] text-[#0E0D0C]'
                        : step.status === 'running'
                          ? 'bg-[#38C693]/20 text-[#38C693]'
                          : 'bg-[#1D1B18] text-[#8E877C]'
                    }`}
                  >
                    {step.status === 'running' ? (
                      <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                    ) : step.status === 'done' ? (
                      <Check className="w-3 h-3" aria-hidden="true" />
                    ) : (
                      <span className="w-1.5 h-1.5 rounded-full bg-current" />
                    )}
                  </span>
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-[#F2EFE9] truncate">{step.label}</p>
                    <p className="text-[10px] font-mono text-[#8E877C] truncate">
                      {step.metric || (step.status === 'running' ? 'En cours' : 'En attente')}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Live Deep Multi-Phase Scan Progress Ribbon */}
      {(scanProgress.active || (scanProgress.logs.length > 0 && isScanning)) && (
        <section
          aria-live="polite"
          aria-label="Progression du scan complet"
          className="py-5 space-y-3"
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-sm font-medium text-[#F2EFE9]">
              <Loader2 className="w-4 h-4 text-[#38C693] animate-spin shrink-0" aria-hidden="true" />
              <span>{scanProgress.stageLabel || 'Scan approfondi en cours...'}</span>
            </div>
            <span className="text-xs font-mono tabular-nums text-[#38C693]">
              {scanProgress.percent}%
            </span>
          </div>
          <div className="h-1 w-full bg-[#221F1B] overflow-hidden">
            <div
              className="h-full bg-[#38C693] transition-all duration-300"
              style={{ width: `${Math.min(100, Math.max(4, scanProgress.percent))}%` }}
            />
          </div>
          {scanProgress.logs.length > 0 && (
            <div className="pt-1 space-y-1 max-h-28 overflow-y-auto font-mono text-[11px] text-[#9B9488]">
              <div className="flex items-center gap-1.5 text-[#7B756B]">
                <Terminal className="w-3 h-3 text-[#38C693]" aria-hidden="true" />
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

      {/* Subtle Scheduled Encrypted Google Drive Backup Ribbon */}
      {driveBackupDue && (
        <button
          type="button"
          onClick={() => onNavigate('tools', 'vault')}
          className="w-full py-4 px-2 -mx-2 hover:bg-[#141311] flex items-center justify-between gap-4 text-left transition-colors cursor-pointer group"
        >
          <div className="flex items-center gap-3.5 min-w-0">
            <HardDrive className="w-4 h-4 text-[#38C693] shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-sm font-medium text-[#F2EFE9]">
                Sauvegarde chiffrée Google Drive prête
              </p>
              <p className="text-xs text-[#8E877C] truncate">
                Export AES-256-GCM vers Vigilys Backups
              </p>
            </div>
          </div>
          <ArrowUpRight className="w-4 h-4 text-[#38C693] shrink-0 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" aria-hidden="true" />
        </button>
      )}

      {/* Single Calm Next-Priority Ribbon */}
      {(hasRealData || radioSilence.active || summary.criticalAlerts > 0) && (
        <section
          aria-label="Priorité du moment"
          data-testid="next-priority-card"
          className={`py-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
            nextPriority.urgency === 'critical'
              ? 'bg-gradient-to-r from-[#E05A47]/[0.07] via-transparent to-transparent'
              : ''
          }`}
        >
          <div className="space-y-0.5 min-w-0">
            <p
              className={`text-xs font-medium ${
                nextPriority.urgency === 'critical' ? 'text-[#E05A47]' : 'text-[#38C693]'
              }`}
            >
              {nextPriority.kicker}
            </p>
            <p className="font-display text-base font-medium text-[#F2EFE9]">
              {nextPriority.title}
            </p>
            <p className="text-xs text-[#8E877C]">{nextPriority.detail}</p>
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
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span>{nextPriority.ctaLabel}</span>
            <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </section>
      )}

      {/* Interactive Living Protection Circuit linking Comptes, Clés & Coffre, Tunnel & IP, and Fuites */}
      <ConnectedSecurityMap
        onNavigate={onNavigate}
        ipDnsRisk={ipDnsState.risk}
        ipDnsChecked={ipDnsState.checked}
      />

      {/* Seamless Inline Live IP Drift & DNS Gateway Surveillance Flow */}
      <ProactiveIpDnsWidget
        onOpenNetwork={() => onNavigate('tools', 'network')}
        onStatusSync={handleIpDnsSync}
      />

      {/* Real Score Evolution Chart — seamlessly integrated below hairline */}
      {visibleHistory.length > 0 && (
        <section aria-label="Évolution réelle du score" className="pt-7 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-baseline gap-3">
              <h2 className="font-display text-lg font-medium text-[#F2EFE9]">Évolution</h2>
              <span className="text-xs font-mono tabular-nums text-[#8E877C]">
                {visibleHistory.length} mesure{visibleHistory.length > 1 ? 's' : ''}
              </span>
            </div>

            <div className="flex items-center gap-1 shrink-0">
              {([7, 14, 30] as const).map((days) => (
                <button
                  key={days}
                  type="button"
                  onClick={() => setChartRange(days)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-full transition-colors font-mono tabular-nums cursor-pointer ${
                    chartRange === days
                      ? 'bg-[#1D1B18] text-[#F2EFE9]'
                      : 'text-[#8E877C] hover:text-[#CFC8BC]'
                  }`}
                >
                  {days}j
                </button>
              ))}
            </div>
          </div>

          <div className="h-52 w-full" data-testid="thirty-day-score-chart">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={visibleHistory}
                margin={{ top: 10, right: 12, left: -20, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="humanSageFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38C693" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#38C693" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis
                  dataKey="dateLabel"
                  tick={{ fontSize: 11, fill: '#9B9488' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  ticks={[0, 50, 100]}
                  tick={{ fontSize: 11, fill: '#9B9488' }}
                  axisLine={false}
                  tickLine={false}
                />
                <ReferenceLine y={80} stroke="#38C693" strokeDasharray="4 4" strokeOpacity={0.4} />
                <Tooltip
                  content={({ active, payload }) => {
                    if (!active || !payload || payload.length === 0) return null;
                    const pt = payload[0].payload as { fullDate: string; score: number };
                    return (
                      <div className="rounded-xl border border-[#3A352E] bg-[#161513] px-3 py-2 text-xs">
                        <p className="text-[#9B9488]">{pt.fullDate}</p>
                        <p className="font-display text-base font-medium text-[#F2EFE9] tabular-nums">
                          {pt.score}/100
                        </p>
                      </div>
                    );
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  stroke="#38C693"
                  strokeWidth={2.5}
                  fill="url(#humanSageFill)"
                  dot={{ r: 4, fill: '#38C693', strokeWidth: 0 }}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <CrisisResponseModal
        open={crisisOpen}
        onClose={() => setCrisisOpen(false)}
        onNavigate={onNavigate}
      />
    </div>
  );
}
