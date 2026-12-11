import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Bell,
  BellOff,
  CheckCircle2,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  subscribeWebPush,
  unsubscribeWebPush,
  getExistingWebPushSubscription,
  isWebPushSupported,
} from '../utils/pwaPush';
import { safeApiFetchJson } from '../utils/safeApi';
import { explainDomainCheckInPlainFrench } from '../utils/plainFrench';
import {
  DEFAULT_HUBPERSO_DOMAINS,
  normalizeSentinelDomain,
  type SentinelConfig,
  type SentinelDomainCheckResult,
  type SentinelSnapshot,
} from '../utils/sentinelEngine';

export interface SentinelSummary {
  total: number;
  okCount: number;
  issuesCount: number;
  loading: boolean;
}

interface SentinelDomainsPanelProps {
  compact?: boolean;
  hideManualForm?: boolean;
  refreshNonce?: number;
  onSummaryChange?: (summary: SentinelSummary) => void;
  onOpenFull?: () => void;
}

interface SentinelStatusPayload {
  config: SentinelConfig;
  latest: SentinelSnapshot | null;
  pushSubscribed: boolean;
}

interface SentinelRunPayload {
  latest: SentinelSnapshot;
  diffsCount: number;
  newAlertsCount: number;
}

const GRADE_RANK: Record<SentinelDomainCheckResult['grade'], number> = {
  'A+': 6,
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
};

function gradeBadgeClass(grade: SentinelDomainCheckResult['grade'], httpsOk: boolean): string {
  if (!httpsOk || grade === 'D' || grade === 'F') {
    return 'bg-[#B93822]/12 text-[#B93822] dark:bg-[#E05A47]/15 dark:text-[#E57A61]';
  }
  if (grade === 'C' || grade === 'B') {
    return 'bg-[#B45309]/12 text-[#8F5A0C] dark:bg-[#E8A849]/15 dark:text-[#E8A849]';
  }
  return 'bg-[#0F7A57]/12 text-[#0F7A57] dark:bg-[#38C693]/15 dark:text-[#38C693]';
}

export function SentinelDomainsPanel({
  compact = false,
  hideManualForm = false,
  refreshNonce = 0,
  onSummaryChange,
  onOpenFull,
}: SentinelDomainsPanelProps) {
  const { isCloudConnected, serverCapabilities, pushToast } = useSecurity();

  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [pushBusy, setPushBusy] = useState(false);
  const [pushSupported, setPushSupported] = useState(false);
  const [pushActive, setPushActive] = useState(false);
  const [config, setConfig] = useState<SentinelConfig | null>(null);
  const [latest, setLatest] = useState<SentinelSnapshot | null>(null);
  const [newDomainInput, setNewDomainInput] = useState('');
  const [savingDomains, setSavingDomains] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [expandedAll, setExpandedAll] = useState(false);

  const canAccessSentinel = Boolean(isCloudConnected && serverCapabilities.aiAccessGranted);

  const loadStatus = useCallback(async () => {
    if (!canAccessSentinel) return;
    setLoading(true);
    try {
      const res = await safeApiFetchJson<SentinelStatusPayload>('/api/sentinel/status', {
        method: 'GET',
        requireSession: true,
      });
      if (res.ok && res.data) {
        setConfig(res.data.config);
        setLatest(res.data.latest);
        if (res.data.pushSubscribed) {
          setPushActive(true);
        }
      }
    } finally {
      setLoading(false);
    }
  }, [canAccessSentinel]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus, refreshNonce]);

  useEffect(() => {
    if (!onSummaryChange) return;
    const list = latest?.domains || [];
    const okCountNow = list.filter((d) => explainDomainCheckInPlainFrench(d).tone === 'good').length;
    onSummaryChange({
      total: list.length || config?.monitoredDomains.length || DEFAULT_HUBPERSO_DOMAINS.length,
      okCount: okCountNow,
      issuesCount: Math.max(0, list.length - okCountNow),
      loading,
    });
  }, [config?.monitoredDomains.length, latest, loading, onSummaryChange]);

  useEffect(() => {
    let mounted = true;
    void (async () => {
      const supported = await isWebPushSupported();
      const sub = supported ? await getExistingWebPushSubscription() : null;
      if (mounted) {
        setPushSupported(supported);
        if (sub) setPushActive(true);
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  const handleRunSentinelNow = async () => {
    if (!canAccessSentinel || running) return;
    setRunning(true);
    try {
      const res = await safeApiFetchJson<SentinelRunPayload>('/api/sentinel/run-now', {
        method: 'POST',
        requireSession: true,
      });
      if (!res.ok || !res.data) {
        pushToast({
          title: res.error || 'Impossible de lancer la sentinelle.',
          severity: 'warning',
        });
        return;
      }
      setLatest(res.data.latest);
      pushToast({
        title: res.data.latest.summaryFr || 'Sentinelle terminée',
        severity: res.data.newAlertsCount > 0 ? 'warning' : 'success',
      });
    } finally {
      setRunning(false);
    }
  };

  const handleToggleWebPush = async () => {
    if (pushBusy) return;
    setPushBusy(true);
    try {
      if (pushActive) {
        await unsubscribeWebPush();
        setPushActive(false);
        pushToast({ title: 'Alertes push 24/7 désactivées sur cet appareil', severity: 'info' });
      } else {
        const res = await subscribeWebPush();
        if (!res.ok) {
          pushToast({
            title: res.error || 'Activation des alertes push impossible.',
            severity: 'warning',
          });
          return;
        }
        setPushActive(true);
        pushToast({
          title: 'Alertes push 24/7 activées sur cet appareil',
          severity: 'success',
        });
      }
    } finally {
      setPushBusy(false);
    }
  };

  const handleUpdateDomains = async (nextDomains: string[]) => {
    if (!config || savingDomains) return;
    setSavingDomains(true);
    try {
      const res = await safeApiFetchJson<{ config: SentinelConfig }>('/api/sentinel/config', {
        method: 'POST',
        requireSession: true,
        body: {
          monitoredDomains: nextDomains,
          monitoredEmails: config.monitoredEmails,
          autoTriageEnabled: config.autoTriageEnabled,
          pushEnabled: config.pushEnabled,
        },
      });
      if (res.ok && res.data) {
        setConfig(res.data.config);
        pushToast({ title: 'Liste des domaines surveillés mise à jour', severity: 'success' });
      } else {
        pushToast({ title: res.error || 'Échec de mise à jour des domaines.', severity: 'warning' });
      }
    } finally {
      setSavingDomains(false);
    }
  };

  const handleAddDomain = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = normalizeSentinelDomain(newDomainInput);
    if (!clean) {
      pushToast({ title: 'Nom de domaine invalide.', severity: 'warning' });
      return;
    }
    const base = config?.monitoredDomains || [...DEFAULT_HUBPERSO_DOMAINS];
    if (base.includes(clean)) {
      setNewDomainInput('');
      return;
    }
    setNewDomainInput('');
    void handleUpdateDomains([...base, clean].slice(0, 30));
  };

  if (!isCloudConnected || !serverCapabilities.aiAccessGranted) {
    return (
      <section className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-2">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" aria-hidden="true" />
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Vos {DEFAULT_HUBPERSO_DOMAINS.length} sites web surveillés
            </h2>
          </div>
          <span className="px-2.5 py-0.5 rounded-full text-[11px] bg-[var(--bg-elevated)] text-[var(--text-muted)]">
            Automatique tous les jours
          </span>
        </div>
        <p className="text-xs text-[var(--text-secondary)]">
          Vigilys vérifie chaque matin si vos sites restent en ligne et sans avertissement pour vos visiteurs. Connectez votre compte Google en haut à droite pour voir le détail en direct.
        </p>
      </section>
    );
  }

  const domainsList = latest?.domains || [];
  const monitoredCount = config?.monitoredDomains.length ?? DEFAULT_HUBPERSO_DOMAINS.length;
  const okCount = domainsList.filter((d) => d.httpsOk).length;
  const minTlsDays = domainsList.reduce<number | null>((min, d) => {
    if (d.tlsDaysRemaining === null) return min;
    return min === null ? d.tlsDaysRemaining : Math.min(min, d.tlsDaysRemaining);
  }, null);
  const lowestGrade = domainsList.reduce<SentinelDomainCheckResult['grade'] | null>(
    (lowest, d) => {
      if (!lowest) return d.grade;
      return GRADE_RANK[d.grade] < GRADE_RANK[lowest] ? d.grade : lowest;
    },
    null
  );

  const sortedDomains = [...domainsList].sort(
    (a, b) => Number(a.httpsOk) - Number(b.httpsOk) || GRADE_RANK[a.grade] - GRADE_RANK[b.grade]
  );
  const visibleDomains = compact || (hideManualForm && !expandedAll)
    ? sortedDomains.slice(0, 5)
    : sortedDomains;

  const formattedLastRun = latest?.runAtIso
    ? new Date(latest.runAtIso).toLocaleString('fr-FR', {
        day: '2-digit',
        month: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
      })
    : null;

  return (
    <section
      data-testid="sentinel-domains-panel"
      className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 sm:p-6 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" aria-hidden="true" />
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Vos {domainsList.length || monitoredCount} sites web
            </h2>
            {serverCapabilities.sentinelConfigured && (
              <span className="px-2 py-0.5 rounded-full text-[10px] bg-[#0F7A57]/12 text-[#0F7A57] dark:bg-[#38C693]/15 dark:text-[#38C693]">
                Surveillance auto 24/7
              </span>
            )}
          </div>
          <p className="text-xs text-[var(--text-muted)]">
            {formattedLastRun
              ? `Dernière vérification (${latest?.trigger === 'cron' ? 'automatique' : 'manuelle'}) : ${formattedLastRun}`
              : 'Vérifie chaque jour que vos sites s’ouvrent sans erreur ni message d’alerte.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {pushSupported && serverCapabilities.webPushConfigured && (
            <button
              type="button"
              disabled={pushBusy}
              onClick={() => void handleToggleWebPush()}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border transition-colors cursor-pointer disabled:opacity-50 ${
                pushActive
                  ? 'border-[var(--accent)] bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                  : 'border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
              }`}
            >
              {pushBusy ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : pushActive ? (
                <Bell className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <BellOff className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {pushActive ? 'Alertes actives sur cet appareil' : 'Activer les alertes sur cet appareil'}
              </span>
            </button>
          )}

          <button
            type="button"
            disabled={running}
            onClick={() => void handleRunSentinelNow()}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] transition-colors cursor-pointer disabled:opacity-50"
          >
            {running ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{running ? 'Vérification…' : 'Vérifier mes sites'}</span>
          </button>

          {compact && onOpenFull && (
            <button
              type="button"
              onClick={onOpenFull}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <span>Voir les {domainsList.length || monitoredCount} sites</span>
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {loading && !latest ? (
        <div className="py-6 flex items-center gap-2 text-xs text-[var(--text-muted)]">
          <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" aria-hidden="true" />
          <span>Chargement de l’état de vos sites…</span>
        </div>
      ) : latest ? (
        <div className="space-y-4">
          {/* Metrics summary strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
            <div className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <p className="text-[11px] text-[var(--text-muted)]">Sites accessibles</p>
              <p className="text-sm font-semibold text-[var(--text-primary)] mt-0.5">
                {okCount} sur {domainsList.length}
              </p>
            </div>
            <div className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <p className="text-[11px] text-[var(--text-muted)]">Cadenas de sécurité</p>
              <p
                className={`text-sm font-semibold mt-0.5 ${
                  minTlsDays !== null && minTlsDays < 14
                    ? 'text-[var(--danger)]'
                    : 'text-[var(--text-primary)]'
                }`}
              >
                {minTlsDays !== null ? `Valide ${minTlsDays} jours` : '—'}
              </p>
            </div>
            <div className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <p className="text-[11px] text-[var(--text-muted)]">État général</p>
              <p className="text-sm font-semibold text-[var(--text-primary)] mt-0.5">
                {lowestGrade && (lowestGrade === 'D' || lowestGrade === 'F')
                  ? 'À renforcer'
                  : okCount === domainsList.length
                    ? 'Bon'
                    : 'À vérifier'}
              </p>
            </div>
            <div className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <p className="text-[11px] text-[var(--text-muted)]">Problèmes trouvés</p>
              <p
                className={`text-sm font-semibold mt-0.5 ${
                  latest.newAlertsCount > 0 ? 'text-[var(--danger)]' : 'text-[var(--accent)]'
                }`}
              >
                {latest.newAlertsCount === 0 ? 'Aucun' : latest.newAlertsCount}
              </p>
            </div>
          </div>

          {!compact && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              {hideManualForm && domainsList.length > 5 ? (
                <button
                  type="button"
                  onClick={() => setExpandedAll((v) => !v)}
                  className="text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
                >
                  {expandedAll
                    ? 'Réduire la liste'
                    : `Voir tous les ${domainsList.length} sites`}
                </button>
              ) : (
                <span />
              )}
              <button
                type="button"
                onClick={() => setShowTechDetails((v) => !v)}
                className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] underline cursor-pointer"
              >
                {showTechDetails ? 'Masquer les détails techniques' : 'Afficher les détails techniques'}
              </button>
            </div>
          )}

          {/* Domain rows */}
          <div
            className={
              compact
                ? 'divide-y divide-[var(--border-subtle)]'
                : 'max-h-[420px] overflow-y-auto divide-y divide-[var(--border-subtle)] pr-1'
            }
          >
            {visibleDomains.map((d) => {
              const plain = explainDomainCheckInPlainFrench(d);
              return (
                <div
                  key={d.hostname}
                  className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs"
                >
                  <div className="flex items-start gap-2.5 min-w-0 flex-1">
                    {plain.tone === 'good' ? (
                      <CheckCircle2 className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="w-4 h-4 text-[var(--danger)] shrink-0 mt-0.5" aria-hidden="true" />
                    )}
                    <div className="min-w-0">
                      <p className="font-mono font-medium text-[var(--text-primary)] truncate">
                        {d.hostname}
                      </p>
                      <p className="text-[11px] text-[var(--text-muted)]">
                        {plain.summaryFr}
                      </p>
                      {plain.tone !== 'good' && (
                        <p className="text-[11px] text-[var(--danger)] mt-0.5">
                          Impact : {plain.impactFr}
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span
                      className={`px-2.5 py-0.5 rounded-full font-medium ${gradeBadgeClass(
                        d.grade,
                        d.httpsOk
                      )}`}
                    >
                      {plain.statusLabelFr}
                    </span>
                    {!compact && showTechDetails && (
                      <>
                        <span className="px-2 py-0.5 rounded-full font-mono text-[10px] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
                          Note {d.grade} · HTTP {d.httpStatus || '—'}
                        </span>
                        {d.dnssecValid && (
                          <span className="px-2 py-0.5 rounded-full font-mono text-[10px] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
                            DNSSEC
                          </span>
                        )}
                        {d.hasCaa && (
                          <span className="px-2 py-0.5 rounded-full font-mono text-[10px] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
                            CAA
                          </span>
                        )}
                        {d.hasDmarc && (
                          <span className="px-2 py-0.5 rounded-full font-mono text-[10px] bg-[var(--bg-elevated)] text-[var(--text-secondary)]">
                            DMARC
                          </span>
                        )}
                      </>
                    )}
                    {!compact && !hideManualForm && config && config.monitoredDomains.length > 1 && (
                      <button
                        type="button"
                        onClick={() =>
                          void handleUpdateDomains(
                            config.monitoredDomains.filter((item) => item !== d.hostname)
                          )
                        }
                        aria-label={`Retirer ${d.hostname}`}
                        className="p-1 text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="py-4 flex items-center gap-2 text-xs text-[var(--text-secondary)]">
          <AlertTriangle className="w-4 h-4 text-[var(--accent)] shrink-0" aria-hidden="true" />
          <span>
            Aucun contrôle encore enregistré. Cliquez sur « Lancer la sentinelle » pour auditer vos {monitoredCount} sites.
          </span>
        </div>
      )}

      {/* Custom domain add form when manual editing is enabled */}
      {!compact && !hideManualForm && config && (
        <form onSubmit={handleAddDomain} className="pt-3 border-t border-[var(--border-subtle)] flex gap-2">
          <div className="relative flex-1">
            <Globe
              className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              type="text"
              value={newDomainInput}
              onChange={(e) => setNewDomainInput(e.target.value)}
              placeholder="Ajouter un site (ex: app.hubperso.com)"
              aria-label="Ajouter un domaine à la sentinelle"
              className="w-full pl-9 pr-4 py-2 text-xs font-mono rounded-full border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
          </div>
          <button
            type="submit"
            disabled={savingDomains || !newDomainInput.trim()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] cursor-pointer disabled:opacity-50"
          >
            {savingDomains ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>Ajouter</span>
          </button>
        </form>
      )}
    </section>
  );
}
