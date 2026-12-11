import React, { useEffect, useMemo, useRef, useState } from 'react';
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
import { explainAlertInPlainFrench } from '../../utils/plainFrench';
import { safeApiFetchJson } from '../../utils/safeApi';
import { generateWeeklyReportMarkdown } from '../../utils/security';
import { DarkWebTimelineModule } from '../DarkWebTimelineModule';
import { PlainExplanationCard } from '../PlainExplanationCard';

type JournalTab = 'darkweb' | 'alerts';

interface JournalViewProps {
  onNavigate?: (section: NavSection, tool?: ToolTab) => void;
}

const JOURNAL_TABS: Array<{
  id: JournalTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'alerts', label: 'Alertes', icon: ShieldAlert },
  { id: 'darkweb', label: 'Recherche de fuites', icon: Radar },
];

export function JournalView({ onNavigate }: JournalViewProps) {
  const {
    profile,
    alerts,
    summary,
    isCloudConnected,
    serverCapabilities,
    monitoringSettings,
    pushPermission,
    focusedAlertId,
    clearFocusedAlertId,
    updateMonitoringSettings,
    requestPushPermission,
    updateAlertStatus,
    pushToast,
  } = useSecurity();

  const [tab, setTab] = useState<JournalTab>('alerts');
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const [alertVerdicts, setAlertVerdicts] = useState<Record<string, DecisionTriageVerdict>>({});
  const [triagingAlertId, setTriagingAlertId] = useState<string | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    if (!focusedAlertId) return;
    setTab('alerts');
    setExpandedAlertId(focusedAlertId);
    clearFocusedAlertId();
  }, [focusedAlertId, clearFocusedAlertId]);

  const activeAlerts = useMemo(() => alerts.filter((a) => a.status !== 'resolved'), [alerts]);
  const resolvedAlerts = useMemo(() => alerts.filter((a) => a.status === 'resolved'), [alerts]);
  const visibleAlerts = showResolved ? alerts : activeAlerts;

  const forensicsByAlertId = useMemo(
    () => new Map(alerts.map((alert) => [alert.id, buildAlertForensics(alert)])),
    [alerts]
  );

  const canUseAiTriage = Boolean(
    isCloudConnected &&
      serverCapabilities?.geminiConfigured &&
      serverCapabilities?.aiAccessGranted !== false
  );
  const aiRestrictedToOwner = Boolean(
    isCloudConnected &&
      serverCapabilities?.geminiConfigured &&
      serverCapabilities?.aiOwnerRestricted &&
      serverCapabilities?.aiAccessGranted === false
  );

  const handleTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const nextIdx =
      event.key === 'ArrowRight'
        ? (idx + 1) % JOURNAL_TABS.length
        : (idx - 1 + JOURNAL_TABS.length) % JOURNAL_TABS.length;
    setTab(JOURNAL_TABS[nextIdx].id);
    tabRefs.current[nextIdx]?.focus();
  };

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
    const forensics = forensicsByAlertId.get(alertId) ?? buildAlertForensics(alert);
    const report = formatIncidentReportText(alert, forensics);
    try {
      await navigator.clipboard.writeText(report);
      pushToast({ title: 'Rapport d’incident copié', severity: 'success' });
    } catch {
      pushToast({ title: 'Copie bloquée par le navigateur', severity: 'warning' });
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
    if (!canUseAiTriage) {
      pushToast({
        title: !isCloudConnected
          ? 'Connectez votre compte Google pour utiliser le triage IA'
          : 'Clé Gemini non configurée sur le serveur',
        severity: 'info',
      });
      return;
    }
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
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="font-display text-2xl sm:text-3xl font-medium text-[var(--text-primary)]">
          Vos alertes
        </h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleTogglePush()}
            aria-pressed={monitoringSettings.pushEnabled}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium transition-colors cursor-pointer ${
              monitoringSettings.pushEnabled
                ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] border border-[var(--accent)]/40'
                : 'bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
            }`}
          >
            {monitoringSettings.pushEnabled ? (
              <BellRing className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Bell className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{monitoringSettings.pushEnabled ? 'Notifications actives' : 'Notifications'}</span>
          </button>

          <button
            type="button"
            onClick={handleExport}
            aria-label="Exporter le rapport"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full text-xs font-medium bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Exporter</span>
          </button>
        </div>
      </div>

      <PlainExplanationCard
        title="Vos alertes expliquées simplement"
        purpose="Chaque alerte indique en mots simples ce qui s’est passé, le risque réel et ce qu’il faut faire."
        impact="Vous savez tout de suite s’il y a un danger pour vos comptes ou vos sites."
      />

      {/* 2-Tab Underline Navigation with Keyboard Support */}
      <div
        role="tablist"
        aria-label="Sections Alertes et Recherche"
        className="flex items-center gap-6 border-b border-[var(--border-subtle)]"
      >
        {JOURNAL_TABS.map((t, idx) => {
          const Icon = t.icon;
          const selected = tab === t.id;
          return (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              id={`journal-tab-${t.id}`}
              role="tab"
              type="button"
              tabIndex={selected ? 0 : -1}
              aria-selected={selected}
              aria-controls={`journal-panel-${t.id}`}
              onClick={() => setTab(t.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className={`inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 -mb-px transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded-t ${
                selected
                  ? 'border-[var(--accent)] text-[var(--text-primary)]'
                  : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-secondary)]'
              }`}
            >
              <Icon className="w-4 h-4" aria-hidden="true" />
              <span>{t.label}</span>
              {t.id === 'alerts' && activeAlerts.length > 0 && (
                <span className="text-xs font-mono tabular-nums text-[var(--danger)] font-semibold">
                  {activeAlerts.length}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: DARK WEB TIMELINE */}
      {tab === 'darkweb' && (
        <div id="journal-panel-darkweb" role="tabpanel" aria-labelledby="journal-tab-darkweb">
          <DarkWebTimelineModule />
        </div>
      )}

      {/* TAB 2: ACTIVE & RESOLVED ALERTS */}
      {tab === 'alerts' && (
        <section
          id="journal-panel-alerts"
          role="tabpanel"
          aria-labelledby="journal-tab-alerts"
          className="space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Alertes actives ({activeAlerts.length})
            </h2>
            {resolvedAlerts.length > 0 && (
              <button
                type="button"
                onClick={() => setShowResolved((v) => !v)}
                className="text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showResolved ? 'Masquer résolues' : `Voir résolues (${resolvedAlerts.length})`}
              </button>
            )}
          </div>

          {!canUseAiTriage && visibleAlerts.length > 0 && (
            <p className="text-xs text-[var(--text-muted)] rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5">
              {!isCloudConnected
                ? 'Connectez votre compte Google pour activer l’aide automatique sur chaque alerte.'
                : 'Les vérifications locales restent actives à 100 % sur votre appareil.'}
            </p>
          )}

          {visibleAlerts.length === 0 ? (
            <div className="py-12 flex flex-col items-center justify-center gap-3 text-center">
              <div className="w-12 h-12 rounded-full bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] flex items-center justify-center">
                <CheckCircle2 className="w-6 h-6" aria-hidden="true" />
              </div>
              <span className="text-xs text-[var(--text-muted)]">Aucune alerte active</span>
            </div>
          ) : (
            <div className="space-y-3">
              {visibleAlerts.map((alert) => {
                const isExpanded = expandedAlertId === alert.id;
                const dossier = forensicsByAlertId.get(alert.id) ?? buildAlertForensics(alert);
                const plain = explainAlertInPlainFrench(alert);
                const resolved = alert.status === 'resolved';
                const verdict = alertVerdicts[alert.id];

                return (
                  <div
                    key={alert.id}
                    className={`rounded-2xl border transition-colors bg-[var(--bg-surface)] border-[var(--border-subtle)] ${
                      resolved ? 'opacity-70' : ''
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
                              ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                              : plain.urgencyFr === 'Urgent'
                                ? 'bg-[#B93822]/12 dark:bg-[#E05A47]/15 text-[var(--danger)]'
                                : 'bg-[#8F5A0C]/12 dark:bg-[#E8A849]/15 text-[#8F5A0C] dark:text-[#E8A849]'
                          }`}
                        >
                          {resolved ? (
                            <Check className="w-4 h-4" aria-hidden="true" />
                          ) : (
                            <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                          )}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-semibold text-[var(--text-primary)] truncate">
                            {plain.headlineFr}
                          </p>
                          <p className="text-xs text-[var(--text-muted)] truncate">
                            {plain.urgencyFr} · {alert.identifier || dossier.who} · {dossier.when}
                          </p>
                        </div>
                        <span className="text-[var(--text-muted)] shrink-0">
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
                          aria-label={`Marquer comme réglée : ${plain.headlineFr}`}
                          title="Marquer comme réglée"
                          className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[var(--accent)] hover:bg-[var(--accent)] hover:text-[var(--accent-contrast)] transition-colors shrink-0 cursor-pointer"
                        >
                          <Check className="w-4 h-4" aria-hidden="true" />
                        </button>
                      )}
                    </div>

                    {isExpanded && (
                      <div className="px-4 pb-5 pt-3 border-t border-[var(--border-subtle)] space-y-4">
                        {/* Plain everyday explanation: What happened / Impact / Action */}
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                          <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-1">
                            <p className="text-[11px] font-semibold text-[var(--text-primary)]">
                              Ce qui s’est passé
                            </p>
                            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                              {plain.whatHappenedFr}
                            </p>
                          </div>
                          <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-1">
                            <p className="text-[11px] font-semibold text-[var(--danger)]">
                              Ce que vous risquez
                            </p>
                            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                              {plain.realLifeImpactFr}
                            </p>
                          </div>
                          <div className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-1">
                            <p className="text-[11px] font-semibold text-[var(--accent)]">
                              Quoi faire
                            </p>
                            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                              {plain.whatToDoFr}
                            </p>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {dossier.quickAction && onNavigate && !resolved && (
                            <button
                              type="button"
                              onClick={() =>
                                onNavigate(dossier.quickAction!.section, dossier.quickAction!.tool)
                              }
                              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] cursor-pointer"
                            >
                              <span>{dossier.quickAction.label}</span>
                              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                          )}
                          {!resolved && (
                            <button
                              type="button"
                              onClick={() => void updateAlertStatus(alert.id, 'resolved')}
                              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                            >
                              <Check className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                              <span>C’est réglé</span>
                            </button>
                          )}
                        </div>

                        <details className="rounded-xl border border-[var(--border-subtle)] px-3.5 py-2.5 text-xs">
                          <summary className="cursor-pointer font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                            Afficher les détails techniques
                          </summary>
                          <div className="mt-3 space-y-3">
                            <p className="text-[11px] font-mono text-[var(--text-muted)]">
                              {dossier.technicalClass} · {dossier.impact} ({dossier.severityScore}/100) ·{' '}
                              {dossier.vector}
                            </p>
                            <p className="text-xs text-[var(--text-secondary)]">{dossier.why}</p>
                            <p className="text-xs font-mono text-[#8F5A0C] dark:text-[#E8A849]">
                              Données concernées : {dossier.exposedFieldsDetailed.map((i) => i.field).join(' · ')}
                            </p>

                            {verdict && (
                              <div className="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--accent)]/40 text-xs space-y-0.5">
                                <p className="font-semibold text-[var(--text-primary)]">
                                  Analyse IA : {verdict.threatCategoryLabel} · {verdict.severityLabel}
                                </p>
                                <p className="text-[11px] font-mono text-[var(--text-muted)]">
                                  Score {verdict.severityNormalized}/100 · Confiance{' '}
                                  {Math.round(verdict.severityConfidence * 100)}%
                                </p>
                              </div>
                            )}

                            <div className="flex flex-wrap items-center gap-2 pt-1">
                              <button
                                type="button"
                                onClick={() => void handleTriageAlert(alert.id)}
                                disabled={triagingAlertId === alert.id || !canUseAiTriage}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:border-[var(--accent)] cursor-pointer disabled:opacity-50"
                              >
                                {triagingAlertId === alert.id ? (
                                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                                ) : (
                                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                                )}
                                <span>Analyser plus en détail</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleCopyIncidentReport(alert.id)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                              >
                                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Copier le rapport</span>
                              </button>
                            </div>
                          </div>
                        </details>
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

export default JournalView;
