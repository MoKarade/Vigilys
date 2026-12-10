import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Bell,
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Loader2,
  Radar,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import type { NavSection, ToolTab } from '../../types/security';
import type { DecisionTriageVerdict } from '../../utils/darkwebParser';
import { buildAlertForensics } from '../../utils/forensics';
import { formatIncidentReportText } from '../../utils/monitoring';
import { safeApiFetchJson } from '../../utils/safeApi';
import { generateWeeklyReportMarkdown } from '../../utils/security';
import { DarkWebTimelineModule } from '../DarkWebTimelineModule';

type JournalTab = 'darkweb' | 'alerts';

interface JournalViewProps {
  onNavigate?: (section: NavSection, tool?: ToolTab) => void;
}

export function JournalView({ onNavigate }: JournalViewProps) {
  const {
    profile,
    alerts,
    summary,
    monitoringSettings,
    pushPermission,
    focusedAlertId,
    clearFocusedAlertId,
    updateMonitoringSettings,
    requestPushPermission,
    updateAlertStatus,
    pushToast,
  } = useSecurity();

  const [tab, setTab] = useState<JournalTab>('darkweb');
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const [alertVerdicts, setAlertVerdicts] = useState<Record<string, DecisionTriageVerdict>>({});
  const [triagingAlertId, setTriagingAlertId] = useState<string | null>(null);

  useEffect(() => {
    if (!focusedAlertId) return;
    setTab('alerts');
    setExpandedAlertId(focusedAlertId);
    clearFocusedAlertId();
  }, [focusedAlertId, clearFocusedAlertId]);

  const activeAlerts = useMemo(() => alerts.filter((a) => a.status !== 'resolved'), [alerts]);
  const resolvedAlerts = useMemo(() => alerts.filter((a) => a.status === 'resolved'), [alerts]);
  const visibleAlerts = showResolved ? alerts : activeAlerts;

  const handleExport = () => {
    const md = generateWeeklyReportMarkdown(
      {
        weekId: new Date().toISOString().slice(0, 10),
        label: 'Journal',
        dateRange: new Date().toLocaleDateString('fr-FR'),
        score: summary.globalScore ?? 0,
        brokersRemoved: summary.removedBrokers,
        trackersBlocked: summary.totalTrackersBlocked,
        breachesResolved: resolvedAlerts.length,
        passwordsHardened: summary.totalServices - summary.weakOrReusedPasswords,
      },
      summary,
      profile,
      activeAlerts
    );
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vigilys-${new Date().toISOString().slice(0, 10)}.md`;
    link.click();
    URL.revokeObjectURL(url);
    pushToast({ title: 'Rapport exporté', severity: 'success' });
  };

  const handleCopyIncidentReport = async (alertId: string) => {
    const alert = alerts.find((a) => a.id === alertId);
    if (!alert) return;
    const report = formatIncidentReportText(alert, buildAlertForensics(alert));
    try {
      await navigator.clipboard.writeText(report);
      pushToast({ title: 'Rapport d’incident copié', severity: 'success' });
    } catch {
      pushToast({ title: 'Copie bloquée', severity: 'warning' });
    }
  };

  const handleTogglePush = async () => {
    if (monitoringSettings.pushEnabled) {
      updateMonitoringSettings({ pushEnabled: false });
      pushToast({ title: 'Notifications Push désactivées', severity: 'info' });
      return;
    }
    if (pushPermission === 'granted') {
      updateMonitoringSettings({ pushEnabled: true });
      pushToast({ title: 'Notifications Push activées', severity: 'success' });
      return;
    }
    await requestPushPermission();
  };

  const handleTriageAlert = async (alertId: string) => {
    const alert = alerts.find((a) => a.id === alertId);
    if (!alert) return;
    setTriagingAlertId(alertId);
    try {
      const result = await safeApiFetchJson<{ verdicts?: DecisionTriageVerdict[] }>(
        '/api/security/triage',
        {
          method: 'POST',
          requireSession: true,
          body: {
            items: [
              {
                id: alert.id,
                title: alert.title,
                source: alert.source,
                identifier: alert.identifier,
                detail: alert.remediation,
                exposedData: alert.exposedData,
              },
            ],
          },
        }
      );
      if (!result.ok) {
        pushToast({
          title: result.error || `Erreur triage (${result.status})`,
          severity: 'warning',
        });
        return;
      }
      const verdict = Array.isArray(result.data?.verdicts)
        ? (result.data.verdicts[0] as DecisionTriageVerdict | undefined)
        : undefined;
      if (verdict) {
        setAlertVerdicts((prev) => ({ ...prev, [alertId]: verdict }));
      }
    } finally {
      setTriagingAlertId(null);
    }
  };

  return (
    <div className="space-y-7">
      {/* Header + Minimal Controls (no duplicate auto-sync/auto-scan buttons) */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="font-display text-2xl sm:text-3xl font-medium text-[#F2EFE9]">
          Dark Web & Alertes
        </h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleTogglePush()}
            aria-pressed={monitoringSettings.pushEnabled}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium transition-colors cursor-pointer ${
              monitoringSettings.pushEnabled
                ? 'bg-[#38C693]/15 text-[#38C693] border border-[#38C693]/35'
                : 'bg-[#161513] border border-[#2E2A25] text-[#CFC8BC] hover:bg-[#1F1D1A]'
            }`}
          >
            {monitoringSettings.pushEnabled ? (
              <BellRing className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Bell className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{monitoringSettings.pushEnabled ? 'Push actif' : 'Notifs Push'}</span>
          </button>

          <button
            type="button"
            onClick={handleExport}
            aria-label="Exporter le rapport"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full text-xs font-medium bg-[#161513] border border-[#2E2A25] text-[#F2EFE9] hover:bg-[#1F1D1A] transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Exporter</span>
          </button>
        </div>
      </div>

      {/* Clean 2-Tab Underline Navigation (Zero duplicate Courtiers / Historique tabs) */}
      <div
        role="tablist"
        aria-label="Sections Dark Web et Alertes"
        className="flex items-center gap-6 border-b border-[#26231F]"
      >
        <button
          role="tab"
          type="button"
          aria-selected={tab === 'darkweb'}
          onClick={() => setTab('darkweb')}
          className={`inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            tab === 'darkweb'
              ? 'border-[#38C693] text-[#F2EFE9]'
              : 'border-transparent text-[#8E877C] hover:text-[#CFC8BC]'
          }`}
        >
          <Radar className="w-4 h-4" aria-hidden="true" />
          <span>Dark Web & Chronologie</span>
        </button>

        <button
          role="tab"
          type="button"
          aria-selected={tab === 'alerts'}
          onClick={() => setTab('alerts')}
          className={`inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            tab === 'alerts'
              ? 'border-[#38C693] text-[#F2EFE9]'
              : 'border-transparent text-[#8E877C] hover:text-[#CFC8BC]'
          }`}
        >
          <ShieldAlert className="w-4 h-4" aria-hidden="true" />
          <span>Alertes</span>
          {activeAlerts.length > 0 && (
            <span className="text-xs font-mono tabular-nums text-[#E05A47]">
              {activeAlerts.length}
            </span>
          )}
        </button>
      </div>

      {/* TAB 1: DEEP DARK WEB TIMELINE */}
      {tab === 'darkweb' && <DarkWebTimelineModule />}

      {/* TAB 2: ACTIVE & RESOLVED ALERTS WITH DEEP FORENSICS & CALIBRATED TRIAGE */}
      {tab === 'alerts' && (
        <section className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
              Alertes actives ({activeAlerts.length})
            </h2>
            {resolvedAlerts.length > 0 && (
              <button
                type="button"
                onClick={() => setShowResolved((v) => !v)}
                className="text-xs font-medium text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer"
              >
                {showResolved ? 'Masquer résolues' : `Voir résolues (${resolvedAlerts.length})`}
              </button>
            )}
          </div>

          {visibleAlerts.length === 0 ? (
            <div className="py-12 flex flex-col items-center justify-center gap-3 text-center">
              <div className="w-12 h-12 rounded-full bg-[#38C693]/15 text-[#38C693] flex items-center justify-center">
                <CheckCircle2 className="w-6 h-6" aria-hidden="true" />
              </div>
              <span className="text-xs text-[#9B9488]">Aucune alerte active</span>
            </div>
          ) : (
            <div className="space-y-3">
              {visibleAlerts.map((alert) => {
                const isExpanded = expandedAlertId === alert.id;
                const dossier = buildAlertForensics(alert);
                const resolved = alert.status === 'resolved';
                const verdict = alertVerdicts[alert.id];

                return (
                  <div
                    key={alert.id}
                    className={`rounded-2xl border transition-colors ${
                      resolved
                        ? 'bg-[#12110F]/60 border-[#26231F] opacity-70'
                        : 'bg-[#12110F] border-[#26231F]'
                    }`}
                  >
                    <div className="p-4 flex items-center justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => setExpandedAlertId(isExpanded ? null : alert.id)}
                        aria-expanded={isExpanded}
                        className="flex items-center gap-3 min-w-0 flex-1 text-left cursor-pointer"
                      >
                        <span
                          className={`w-9 h-9 rounded-full flex items-center justify-center shrink-0 ${
                            resolved
                              ? 'bg-[#38C693]/15 text-[#38C693]'
                              : alert.severity === 'critical'
                                ? 'bg-[#E05A47]/15 text-[#E05A47]'
                                : 'bg-[#E8A849]/15 text-[#E8A849]'
                          }`}
                        >
                          {resolved ? (
                            <Check className="w-4 h-4" aria-hidden="true" />
                          ) : (
                            <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                          )}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-semibold text-[#F2EFE9] truncate">
                            {alert.title}
                          </p>
                          <p className="text-[11px] font-mono text-[#9B9488] truncate">
                            {dossier.who} · {dossier.when} · Gravité {dossier.severityScore}/100
                          </p>
                        </div>
                        <span className="text-[#8E877C] shrink-0">
                          {isExpanded ? (
                            <ChevronUp className="w-4 h-4" aria-hidden="true" />
                          ) : (
                            <ChevronDown className="w-4 h-4" aria-hidden="true" />
                          )}
                        </span>
                      </button>

                      {!resolved && (
                        <button
                          type="button"
                          onClick={() => void updateAlertStatus(alert.id, 'resolved')}
                          aria-label={`Résoudre ${alert.title}`}
                          className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[#161513] border border-[#3A352E] text-[#38C693] hover:bg-[#38C693] hover:text-[#0E0D0C] transition-colors shrink-0 cursor-pointer"
                        >
                          <Check className="w-4 h-4" aria-hidden="true" />
                        </button>
                      )}
                    </div>

                    {isExpanded && (
                      <div className="px-4 pb-5 pt-3 border-t border-[#26231F] space-y-5">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <span className="text-xs font-mono text-[#9B9488]">
                            {dossier.technicalClass}
                          </span>
                          <div className="flex items-center gap-2.5">
                            <span
                              className={`text-xs font-mono font-semibold ${
                                dossier.impact === 'Critique'
                                  ? 'text-[#E05A47]'
                                  : dossier.impact === 'Élevé'
                                    ? 'text-[#E8A849]'
                                    : 'text-[#38C693]'
                              }`}
                            >
                              {dossier.impact} · {dossier.severityScore}/100
                            </span>
                            <div className="w-20 h-1.5 rounded-full bg-[#26231F] overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  dossier.impact === 'Critique'
                                    ? 'bg-[#E05A47]'
                                    : dossier.impact === 'Élevé'
                                      ? 'bg-[#E8A849]'
                                      : 'bg-[#38C693]'
                                }`}
                                style={{ width: `${dossier.severityScore}%` }}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                          <div className="p-3 rounded-xl bg-[#161513] border border-[#26231F]">
                            <p className="text-[10px] font-mono uppercase text-[#8E877C]">Qui</p>
                            <p className="text-xs font-semibold text-[#F2EFE9] mt-0.5 leading-snug">
                              {dossier.who}
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-[#161513] border border-[#26231F]">
                            <p className="text-[10px] font-mono uppercase text-[#8E877C]">Quand</p>
                            <p className="text-xs font-semibold text-[#F2EFE9] mt-0.5 leading-snug">
                              {dossier.when}
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-[#161513] border border-[#26231F]">
                            <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                              Périmètre
                            </p>
                            <p className="text-xs font-semibold text-[#F2EFE9] mt-0.5 leading-snug break-all">
                              {dossier.affectedScope}
                            </p>
                          </div>
                          <div className="p-3 rounded-xl bg-[#161513] border border-[#26231F]">
                            <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                              Vecteur
                            </p>
                            <p className="text-xs font-semibold text-[#F2EFE9] mt-0.5 leading-snug">
                              {dossier.vector}
                            </p>
                          </div>
                        </div>

                        <div className="space-y-1">
                          <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                            Pourquoi · Cause racine
                          </p>
                          <p className="text-xs leading-relaxed text-[#CFC8BC]">{dossier.why}</p>
                        </div>

                        <div className="space-y-1">
                          <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                            Données exposées
                          </p>
                          <p className="text-xs font-mono text-[#E8A849]">
                            {dossier.exposedFieldsDetailed.map((i) => i.field).join(' · ')}
                          </p>
                        </div>

                        {verdict && (
                          <div className="p-3 rounded-xl bg-[#1A1815] border border-[#38C693]/35 text-xs space-y-0.5">
                            <p className="font-semibold text-[#F2EFE9]">
                              Triage calibré : {verdict.threatCategoryLabel} ·{' '}
                              <span
                                className={
                                  verdict.requiresImmediateAction
                                    ? 'text-[#E05A47]'
                                    : 'text-[#38C693]'
                                }
                              >
                                {verdict.severityLabel}
                              </span>
                            </p>
                            <p className="text-[11px] font-mono text-[#9B9488]">
                              Score {verdict.severityNormalized}/100 · Action immédiate{' '}
                              {Math.round(verdict.immediateActionProb * 100)}% · Confiance{' '}
                              {Math.round(verdict.severityConfidence * 100)}%
                            </p>
                          </div>
                        )}

                        <div className="pt-2 flex flex-wrap items-center gap-2">
                          {dossier.quickAction && onNavigate && !resolved && (
                            <button
                              type="button"
                              onClick={() =>
                                onNavigate(dossier.quickAction!.section, dossier.quickAction!.tool)
                              }
                              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                            >
                              <span>{dossier.quickAction.label}</span>
                              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleTriageAlert(alert.id)}
                            disabled={triagingAlertId === alert.id}
                            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:border-[#38C693] cursor-pointer disabled:opacity-50"
                          >
                            {triagingAlertId === alert.id ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                            ) : (
                              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                            )}
                            <span>Triage IA</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleCopyIncidentReport(alert.id)}
                            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
                          >
                            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Copier rapport</span>
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
