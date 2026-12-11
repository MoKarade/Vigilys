import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Globe,
  Info,
  Loader2,
  Plus,
  Radar,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { db } from '../firebase';
import {
  loadLatestDarkwebReportFromCloud,
  syncDarkwebReportToCloud,
} from '../utils/cloudRegistriesSync';
import type {
  DarkWebResearchReport,
  DarkWebResearchStep,
  DarkWebTimelineMention,
  DecisionTriageVerdict,
} from '../utils/darkwebParser';
import {
  CHANNEL_LABELS_FR,
  sanitizeCitationUrl,
} from '../utils/darkwebParser';
import { triageAlertsViaAiProxy } from '../utils/aiProxyClient';
import { safeApiFetchJson } from '../utils/safeApi';
import { VisualRing } from './VisualRing';

const DARKWEB_REPORT_STORAGE_KEY = 'vigilys_darkweb_deep_report_v1';
const TRIAGE_CACHE_KEY = 'vigilys_triage_verdicts_v1';

interface StoredDarkWebState {
  report: DarkWebResearchReport | null;
  updatedAtIso: string;
}

function loadStoredDarkWeb(): StoredDarkWebState | null {
  try {
    const raw = localStorage.getItem(DARKWEB_REPORT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredDarkWebState;
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function loadTriageCache(): Record<string, DecisionTriageVerdict> {
  try {
    const raw = localStorage.getItem(TRIAGE_CACHE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, DecisionTriageVerdict>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function severityAccent(sev: DarkWebTimelineMention['severity']): {
  dot: string;
  text: string;
  label: string;
} {
  if (sev === 'critical') {
    return {
      dot: 'bg-[#B83824] dark:bg-[#E05A47]',
      text: 'text-[#B83824] dark:text-[#E57A61]',
      label: 'Critique',
    };
  }
  if (sev === 'high') {
    return {
      dot: 'bg-[#8F5A0C] dark:bg-[#E8A849]',
      text: 'text-[#8F5A0C] dark:text-[#E8A849]',
      label: 'Élevé',
    };
  }
  if (sev === 'medium') {
    return {
      dot: 'bg-[#7A5E1B] dark:bg-[#C9A65B]',
      text: 'text-[#7A5E1B] dark:text-[#C9A65B]',
      label: 'Modéré',
    };
  }
  return {
    dot: 'bg-[#1F5E43] dark:bg-[#38C693]',
    text: 'text-[#1F5E43] dark:text-[#38C693]',
    label: 'Faible',
  };
}

export function DarkWebTimelineModule() {
  const {
    user,
    profile,
    services,
    isCloudConnected,
    serverCapabilities,
    darkWebResults,
    darkWebScanning,
    addMonitoredIdentifier,
    removeMonitoredIdentifier,
    runDarkWebAudit,
    pushToast,
  } = useSecurity();

  const canUseGeminiAi = Boolean(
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

  const [newEmail, setNewEmail] = useState('');
  const [selectedEmail, setSelectedEmail] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | DarkWebTimelineMention['severity']>(
    'all'
  );

  // OSINT & XposedOrNot public breach state
  const [stored, setStored] = useState<StoredDarkWebState | null>(() => loadStoredDarkWeb());
  const [liveBreachMentions, setLiveBreachMentions] = useState<DarkWebTimelineMention[]>([]);
  const [xposedChecking, setXposedChecking] = useState(false);
  const [xposedSummary, setXposedSummary] = useState<string | null>(null);
  const [elapsedSec, setElapsedSec] = useState<number>(0);
  const [interactionId, setInteractionId] = useState<string | null>(null);
  const [researchStatus, setResearchStatus] = useState<string>('idle');
  const [steps, setSteps] = useState<DarkWebResearchStep[]>([]);
  const [researchError, setResearchError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const pollTimerRef = useRef<number | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const runSeqRef = useRef(0);
  const darkwebCloudHydratedRef = useRef<string | null>(null);

  useEffect(() => {
    if (!isCloudConnected || !user || !db) {
      darkwebCloudHydratedRef.current = null;
      return;
    }
    if (darkwebCloudHydratedRef.current === user.uid) return;
    const uid = user.uid;
    const firestore = db;
    darkwebCloudHydratedRef.current = uid;
    void loadLatestDarkwebReportFromCloud(firestore, uid)
      .then((cloudReport) => {
        if (cloudReport) {
          setStored((prev) => {
            const cloudTime = cloudReport.completedAtIso || cloudReport.startedAtIso || '';
            if (!prev?.report || cloudTime > (prev.updatedAtIso || '')) {
              return { report: cloudReport, updatedAtIso: cloudTime || new Date().toISOString() };
            }
            return prev;
          });
        } else if (stored?.report) {
          void syncDarkwebReportToCloud(firestore, uid, stored.report, 'completed').catch(() => {});
        }
      })
      .catch(() => {});
  }, [isCloudConnected, stored, user]);

  // Calibrated risk triage per mention (when Gemini AI is available)
  const [triageMap, setTriageMap] = useState<Record<string, DecisionTriageVerdict>>(() =>
    loadTriageCache()
  );
  const [triagingId, setTriagingId] = useState<string | null>(null);
  const [triageError, setTriageError] = useState<string | null>(null);

  const monitoredEmails = useMemo(() => {
    const unique = new Map<string, string>();
    for (const id of profile.monitoredIdentifiers) {
      const clean = id.trim().toLowerCase();
      if (clean && !unique.has(clean)) unique.set(clean, clean);
    }
    if (profile.email) {
      const clean = profile.email.trim().toLowerCase();
      if (clean && !unique.has(clean)) unique.set(clean, clean);
    }
    return Array.from(unique.values());
  }, [profile.monitoredIdentifiers, profile.email]);

  const monitoredDomains = useMemo(() => {
    const doms = new Set<string>();
    for (const email of monitoredEmails) {
      const parts = email.split('@');
      if (parts[1]) doms.add(parts[1]);
    }
    return Array.from(doms);
  }, [monitoredEmails]);

  useEffect(() => {
    if (!stored) return;
    try {
      localStorage.setItem(DARKWEB_REPORT_STORAGE_KEY, JSON.stringify(stored));
    } catch {
      // ignore storage quota
    }
  }, [stored]);

  useEffect(() => {
    try {
      localStorage.setItem(TRIAGE_CACHE_KEY, JSON.stringify(triageMap));
    } catch {
      // ignore
    }
  }, [triageMap]);

  // Cleanup polling & abort in-flight operations on unmount
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      runSeqRef.current += 1;
      abortControllerRef.current?.abort();
      if (pollTimerRef.current) {
        window.clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };
  }, []);

  const isRunningNow =
    researchStatus === 'starting' ||
    researchStatus === 'in_progress' ||
    Boolean(interactionId) ||
    xposedChecking;

  useEffect(() => {
    if (!isRunningNow) return;
    const id = window.setInterval(() => {
      setElapsedSec((prev) => prev + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [isRunningNow]);

  const stopPolling = () => {
    runSeqRef.current += 1;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    if (pollTimerRef.current) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (mountedRef.current) {
      setInteractionId(null);
      setResearchStatus('idle');
      setXposedChecking(false);
    }
  };

  const pollInteraction = async (id: string, seq: number, signal: AbortSignal) => {
    if (!mountedRef.current || signal.aborted || seq !== runSeqRef.current) return;

    const result = await safeApiFetchJson<
      DarkWebResearchReport & {
        status?: string;
        steps?: DarkWebResearchStep[];
        error?: string;
      }
    >(`/api/darkweb/deep-research/${encodeURIComponent(id)}`, {
      method: 'GET',
      requireSession: true,
    });

    if (!mountedRef.current || signal.aborted || seq !== runSeqRef.current) return;

    if (!result.ok || !result.data) {
      setResearchError(result.error || `Erreur serveur (${result.status})`);
      setResearchStatus('failed');
      setInteractionId(null);
      return;
    }

    const data = result.data;
    if (Array.isArray(data.steps)) {
      setSteps(data.steps);
    }

    const status = String(data.status || 'in_progress');
    setResearchStatus(status);

    if (status === 'completed') {
      const completedReport = data as DarkWebResearchReport;
      const nextStored: StoredDarkWebState = {
        report: completedReport,
        updatedAtIso: completedReport.completedAtIso || new Date().toISOString(),
      };
      setStored(nextStored);
      setInteractionId(null);
      if (isCloudConnected && user && db) {
        void syncDarkwebReportToCloud(db, user.uid, completedReport, 'completed').catch(() => {});
      }
      pushToast({
        title: `Veille OSINT terminée · ${completedReport.mentions.length} mention(s)`,
        severity: completedReport.mentions.length > 0 ? 'warning' : 'success',
      });
      return;
    }

    if (status === 'failed' || status === 'cancelled') {
      setResearchError(data.error || 'L’enquête approfondie a été interrompue.');
      setInteractionId(null);
      return;
    }

    pollTimerRef.current = window.setTimeout(() => {
      void pollInteraction(id, seq, signal);
    }, 4500);
  };

  const handleLaunchDeepResearch = async () => {
    if (monitoredEmails.length === 0) {
      pushToast({
        title: 'Ajoutez au moins une adresse email à analyser',
        severity: 'warning',
      });
      return;
    }

    abortControllerRef.current?.abort();
    if (pollTimerRef.current) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const seq = ++runSeqRef.current;

    setResearchError(null);
    setSteps([]);
    setElapsedSec(0);
    setResearchStatus('starting');
    setXposedChecking(true);
    setXposedSummary(null);

    // Stage 1A: Live DNS SPF/DMARC audit
    void runDarkWebAudit();

    // Stage 1B: Instant live XposedOrNot public breach database lookup
    const discoveredLive: DarkWebTimelineMention[] = [];
    let totalBreaches = 0;
    try {
      const res = await safeApiFetchJson<{
        results?: Array<{
          email: string;
          breached: boolean;
          breachCount: number;
          breaches: Array<{
            name: string;
            domain?: string;
            date?: string;
            industry?: string;
            exposedData?: string[];
            details?: string;
          }>;
        }>;
      }>('/api/osint/breach-check', {
        method: 'POST',
        requireSession: true,
        body: { emails: monitoredEmails.slice(0, 5) },
      });

      if (!mountedRef.current || controller.signal.aborted || seq !== runSeqRef.current) {
        return;
      }

      if (res.ok && Array.isArray(res.data?.results)) {
        for (const item of res.data.results) {
          if (item.breached && Array.isArray(item.breaches)) {
            totalBreaches += item.breaches.length;
            for (const b of item.breaches.slice(0, 12)) {
              const sev: DarkWebTimelineMention['severity'] =
                b.exposedData?.some((d) => /pass|mot de passe|hash|card|banc/i.test(d))
                  ? 'critical'
                  : b.exposedData && b.exposedData.length >= 3
                    ? 'high'
                    : 'medium';
              const breachDate = b.date || new Date().toISOString().slice(0, 10);
              const parsedSortKey = Date.parse(breachDate);
              discoveredLive.push({
                id: `xon-${item.email}-${b.name}`.toLowerCase().replace(/[^a-z0-9-]/g, '-'),
                email: item.email,
                date: breachDate,
                sortKey: Number.isFinite(parsedSortKey) ? parsedSortKey : Date.now(),
                title: `Fuite confirmée : ${b.name}`,
                sourceName: 'XposedOrNot (Base publique en direct)',
                domain: b.domain || item.email.split('@')[1] || 'xposedornot.com',
                channel: 'data_breach',
                severity: sev,
                summary:
                  b.details ||
                  `Exposition publique confirmée dans la base XposedOrNot${b.industry ? ` (secteur ${b.industry})` : ''}.`,
                exposedData:
                  Array.isArray(b.exposedData) && b.exposedData.length > 0
                    ? b.exposedData
                    : ['Adresse email'],
                citationTitle: 'XposedOrNot Breach Registry',
                citationUrl: 'https://xposedornot.com/',
                verifiedPublic: true,
              });
            }
          }
        }
      }
      setLiveBreachMentions(discoveredLive);
      setXposedSummary(
        totalBreaches > 0
          ? `${totalBreaches} fuite(s) publique(s) détectée(s) en direct via XposedOrNot.`
          : `0 fuite répertoriée sur XposedOrNot pour ${monitoredEmails.length} adresse(s).`
      );
    } finally {
      if (mountedRef.current && seq === runSeqRef.current) {
        setXposedChecking(false);
      }
    }

    if (!mountedRef.current || controller.signal.aborted || seq !== runSeqRef.current) {
      return;
    }

    // Stage 2: Gemini Deep Research OSINT (gated behind verified Google auth + configured server Gemini key)
    if (!canUseGeminiAi) {
      setResearchStatus('idle');
      return;
    }

    const result = await safeApiFetchJson<{
      interactionId?: string;
      status?: string;
    }>('/api/darkweb/deep-research', {
      method: 'POST',
      requireSession: true,
      body: {
        emails: monitoredEmails.slice(0, 8),
        domains: monitoredDomains.slice(0, 8),
        services: services.map((s) => s.name).slice(0, 12),
      },
    });

    if (!mountedRef.current || controller.signal.aborted || seq !== runSeqRef.current) {
      return;
    }

    if (!result.ok || !result.data) {
      setResearchError(result.error || `Erreur serveur (${result.status})`);
      setResearchStatus('failed');
      return;
    }

    if (!result.data.interactionId) {
      setResearchError('Réponse inattendue du moteur Deep Research.');
      setResearchStatus('failed');
      return;
    }

    setInteractionId(result.data.interactionId);
    setResearchStatus(result.data.status || 'in_progress');
    const nextId = result.data.interactionId;
    pollTimerRef.current = window.setTimeout(() => {
      void pollInteraction(nextId, seq, controller.signal);
    }, 3500);
  };

  const handleAddEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newEmail.trim().toLowerCase();
    if (!clean || !clean.includes('@')) {
      pushToast({ title: 'Saisissez une adresse email valide', severity: 'warning' });
      return;
    }
    await addMonitoredIdentifier(clean);
    setNewEmail('');
  };

  const handleRemoveEmail = async (email: string) => {
    if (selectedEmail === email) {
      setSelectedEmail('all');
    }
    await removeMonitoredIdentifier(email);
  };

  const handleTriageMention = async (mention: DarkWebTimelineMention) => {
    if (!canUseGeminiAi) {
      setTriageError(
        'Le triage IA requiert une session Google vérifiée et une clé GEMINI_API_KEY active sur le serveur.'
      );
      return;
    }
    setTriagingId(mention.id);
    setTriageError(null);
    try {
      const result = await triageAlertsViaAiProxy([
        {
          id: mention.id,
          title: mention.title,
          source: mention.sourceName,
          identifier: mention.email,
          detail: mention.summary,
          exposedData: mention.exposedData,
        },
      ]);
      if (!mountedRef.current) return;
      if (!result.ok) {
        setTriageError(result.error || `Erreur triage (${result.status})`);
        return;
      }
      const verdict = Array.isArray(result.verdicts)
        ? (result.verdicts[0] as DecisionTriageVerdict | undefined)
        : undefined;
      if (verdict) {
        setTriageMap((prev) => ({ ...prev, [mention.id]: verdict }));
      }
    } finally {
      if (mountedRef.current) {
        setTriagingId(null);
      }
    }
  };

  const mentions = useMemo(() => {
    const map = new Map<string, DarkWebTimelineMention>();
    for (const m of liveBreachMentions) {
      map.set(m.id, m);
    }
    for (const m of stored?.report?.mentions ?? []) {
      map.set(m.id, m);
    }
    return Array.from(map.values()).sort((a, b) => (b.sortKey || 0) - (a.sortKey || 0));
  }, [liveBreachMentions, stored]);

  const filteredMentions = useMemo(() => {
    return mentions.filter((m) => {
      if (selectedEmail !== 'all' && m.email.toLowerCase() !== selectedEmail) return false;
      if (severityFilter !== 'all' && m.severity !== severityFilter) return false;
      return true;
    });
  }, [mentions, selectedEmail, severityFilter]);

  const mentionCountByEmail = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const m of mentions) {
      const key = m.email.toLowerCase();
      counts[key] = (counts[key] || 0) + 1;
    }
    return counts;
  }, [mentions]);

  const isRunning = isRunningNow;

  return (
    <div className="space-y-6">
      {/* Top Action Bar & Monitored Emails Matrix */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Veille fuites publiques &amp; OSINT
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Vérification des bases de fuites publiques (XposedOrNot), posture SPF/DMARC des
              domaines{canUseGeminiAi ? ' et recherche OSINT approfondie' : ''}.
            </p>
          </div>

          <div className="flex items-center gap-2">
            {isRunning && (
              <button
                type="button"
                onClick={stopPolling}
                className="px-3.5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer"
              >
                Arrêter
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleLaunchDeepResearch()}
              disabled={isRunning || darkWebScanning}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
            >
              {isRunning || darkWebScanning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Radar className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {isRunning
                  ? 'Analyse en cours...'
                  : canUseGeminiAi
                    ? 'Lancer veille OSINT & IA'
                    : 'Vérifier les fuites publiques'}
              </span>
            </button>
          </div>
        </div>

        {/* Honest explanation when Gemini Deep Research is gated */}
        {!canUseGeminiAi && (
          <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-start gap-2.5 text-xs text-[#5C554D] dark:text-[#A39B8F]">
            <Info className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              {!isCloudConnected
                ? 'La recherche OSINT approfondie par IA (Gemini Deep Research) et le triage IA nécessitent une connexion Google vérifiée. La vérification directe des fuites publiques (XposedOrNot) et l’audit DNS restent disponibles.'
                : aiRestrictedToOwner
                  ? 'Les analyses IA avancées (Gemini Deep Research et triage IA) sont réservées au propriétaire de cette instance. La vérification directe XposedOrNot et l’audit DNS restent disponibles pour tous.'
                  : 'Le serveur n’a pas de clé GEMINI_API_KEY configurée : la recherche OSINT approfondie par IA est désactivée. La vérification directe XposedOrNot et l’audit DNS fonctionnent normalement.'}
            </span>
          </div>
        )}

        {/* Add Email Form */}
        <form onSubmit={(e) => void handleAddEmail(e)} className="flex flex-col sm:flex-row gap-2">
          <input
            type="email"
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            placeholder="Ajouter une adresse email à surveiller (ex: prenom@domaine.fr)"
            aria-label="Adresse email à surveiller"
            className="flex-1 px-4 py-2.5 text-xs rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white dark:bg-[#F2EFE9] dark:text-[#0E0D0C] transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Surveiller</span>
          </button>
        </form>

        {/* Monitored Emails Matrix */}
        {monitoredEmails.length === 0 ? (
          <div className="py-6 text-center text-xs text-[#5C554D] dark:text-[#A39B8F]">
            Aucune adresse surveillée · ajoutez votre email ou connectez Google pour démarrer.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {monitoredEmails.map((email) => {
              const dns = darkWebResults.find(
                (r) => r.identifier.toLowerCase() === email.toLowerCase()
              );
              const mentionCount = mentionCountByEmail[email] || 0;
              const isSelected = selectedEmail === email;
              const safetyScore = dns
                ? Math.max(0, 100 - dns.riskScore - mentionCount * 15)
                : Math.max(0, 100 - mentionCount * 20);

              return (
                <div
                  key={email}
                  className={`p-4 rounded-2xl border transition-colors flex items-center justify-between gap-3 ${
                    isSelected
                      ? 'bg-[#EFF9F4] dark:bg-[#1F1D1A] border-[#1F5E43] dark:border-[#38C693]'
                      : 'bg-[#FAF8F4] dark:bg-[#12110F] border-[#E7E1D6] dark:border-[#26231F] hover:border-[#C5BDB0] dark:hover:border-[#3A352E]'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedEmail(isSelected ? 'all' : email)}
                    className="flex items-center gap-3 min-w-0 flex-1 text-left cursor-pointer"
                  >
                    <VisualRing value={safetyScore} size={48} strokeWidth={4} />
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                        {email}
                      </p>
                      <div className="flex flex-wrap items-center gap-3 mt-0.5 text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                        <span
                          className={
                            mentionCount > 0
                              ? 'text-[#B83824] dark:text-[#E57A61] font-semibold'
                              : 'text-[#1F5E43] dark:text-[#38C693]'
                          }
                        >
                          {mentionCount > 0
                            ? `${mentionCount} mention${mentionCount > 1 ? 's' : ''}`
                            : '0 mention'}
                        </span>
                        {dns && (
                          <>
                            <span
                              className={
                                dns.hasSpf
                                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                                  : 'text-[#B83824] dark:text-[#E57A61]'
                              }
                            >
                              SPF {dns.hasSpf ? 'OK' : 'Absent'}
                            </span>
                            <span
                              className={
                                dns.dmarcPolicy === 'reject' || dns.dmarcPolicy === 'quarantine'
                                  ? 'text-[#1F5E43] dark:text-[#38C693]'
                                  : 'text-[#8F5A0C] dark:text-[#E8A849]'
                              }
                            >
                              DMARC {dns.hasDmarc ? dns.dmarcPolicy : 'Absent'}
                            </span>
                          </>
                        )}
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleRemoveEmail(email)}
                    aria-label={`Supprimer ${email}`}
                    title="Supprimer cette adresse"
                    className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] dark:text-[#A39B8F] hover:text-[#B83824] dark:hover:text-[#E57A61] transition-colors shrink-0 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Live Progress / Error Banner */}
      {(isRunning || researchError || xposedSummary) && (
        <section
          aria-live="polite"
          className={`rounded-3xl p-5 border space-y-3 ${
            researchError
              ? 'bg-[#FFF3F1] dark:bg-[#221614] border-[#B83824]/35 dark:border-[#E05A47]/40'
              : 'bg-white dark:bg-[#161513] border-[#1F5E43]/35 dark:border-[#38C693]/35'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-sm font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              {researchError ? (
                <AlertTriangle className="w-4 h-4 text-[#B83824] dark:text-[#E57A61]" aria-hidden="true" />
              ) : isRunning ? (
                <Loader2 className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] animate-spin" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              )}
              <span>
                {researchError
                  ? 'Échec de l’enquête approfondie'
                  : xposedChecking
                    ? 'Phase 1 · Interrogation directe XposedOrNot & DNS SPF/DMARC...'
                    : isRunning
                      ? 'Phase 2 · Agent OSINT Deep Research actif'
                      : 'Vérification des fuites publiques & DNS terminée'}
              </span>
            </div>
            <div className="flex items-center gap-3">
              {(isRunning || elapsedSec > 0) && (
                <span className="text-[11px] font-mono tabular-nums text-[#1F5E43] dark:text-[#38C693]">
                  {elapsedSec}s écoulées
                </span>
              )}
              {researchError && (
                <button
                  type="button"
                  onClick={() => setResearchError(null)}
                  aria-label="Fermer l'erreur"
                  className="text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>

          {xposedSummary && (
            <p className="text-xs font-mono text-[#1F1D1A] dark:text-[#CFC8BC] bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] rounded-xl px-3.5 py-2">
              {xposedSummary}
            </p>
          )}

          {researchError ? (
            <p className="text-xs text-[#B83824] dark:text-[#E8B4AC] leading-relaxed">
              {researchError}
            </p>
          ) : isRunning ? (
            <div className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
              {steps.length === 0 ? (
                <p className="text-xs font-mono text-[#5C554D] dark:text-[#A39B8F]">
                  Collecte des bases de fuites publiques et vérification SPF/DMARC/DNSSEC...
                </p>
              ) : (
                steps.slice(-8).map((s) => (
                  <div
                    key={`${s.type}-${s.index}`}
                    className="flex items-start gap-2 text-xs text-[#5C554D] dark:text-[#CFC8BC]"
                  >
                    {s.type === 'search' ? (
                      <Search className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5" />
                    ) : s.type === 'url' ? (
                      <Globe className="w-3.5 h-3.5 text-[#8F5A0C] dark:text-[#E8A849] shrink-0 mt-0.5" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5 text-[#5C554D] dark:text-[#A39B8F] shrink-0 mt-0.5" />
                    )}
                    <span className="leading-snug break-words">
                      <span className="text-[#1F1D1A] dark:text-[#F2EFE9] font-medium">
                        {s.label}
                      </span>
                      {s.detail ? ` — ${s.detail}` : ''}
                    </span>
                  </div>
                ))
              )}
            </div>
          ) : null}
        </section>
      )}

      {/* Detailed Chronological Mentions Timeline */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Chronologie des mentions &amp; incidents ({filteredMentions.length})
            </h3>
            {stored?.updatedAtIso && (
              <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] mt-0.5">
                Dernière veille :{' '}
                {new Date(stored.updatedAtIso).toLocaleString('fr-FR', {
                  day: '2-digit',
                  month: 'short',
                  hour: '2-digit',
                  minute: '2-digit',
                })}
                {selectedEmail !== 'all' ? ` · Filtre : ${selectedEmail}` : ''}
              </p>
            )}
          </div>

          {/* Underline severity filter including 'low' */}
          <div className="flex items-center gap-4 border-b border-[#E7E1D6] dark:border-[#26231F] pb-1 overflow-x-auto">
            {(
              [
                { id: 'all', label: 'Toutes' },
                { id: 'critical', label: 'Critiques' },
                { id: 'high', label: 'Élevées' },
                { id: 'medium', label: 'Modérées' },
                { id: 'low', label: 'Faibles' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSeverityFilter(f.id)}
                className={`text-xs font-medium pb-1 border-b-2 -mb-[5px] whitespace-nowrap transition-colors cursor-pointer ${
                  severityFilter === f.id
                    ? 'border-[#1F5E43] text-[#1F1D1A] dark:border-[#38C693] dark:text-[#F2EFE9]'
                    : 'border-transparent text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#CFC8BC]'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {/* Executive Overview from Deep Research */}
        {stored?.report?.executiveSummary && (
          <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F]">
            <p className="text-xs leading-relaxed text-[#1F1D1A] dark:text-[#DDD6C9]">
              {stored.report.executiveSummary}
            </p>
          </div>
        )}

        {triageError && (
          <p
            role="alert"
            className="text-xs text-[#B83824] dark:text-[#E57A61] bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/30 dark:border-[#E05A47]/30 rounded-xl px-3.5 py-2"
          >
            {triageError}
          </p>
        )}

        {/* Timeline Nodes */}
        {filteredMentions.length === 0 ? (
          <div className="py-12 flex flex-col items-center justify-center gap-3 text-center">
            <div className="w-12 h-12 rounded-full bg-[#FAF8F4] dark:bg-[#1F1D1A] text-[#1F5E43] dark:text-[#38C693] flex items-center justify-center">
              {stored ? (
                <CheckCircle2 className="w-6 h-6" aria-hidden="true" />
              ) : (
                <ShieldAlert className="w-6 h-6 text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true" />
              )}
            </div>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] max-w-sm">
              {stored || xposedSummary
                ? 'Aucune mention compromise correspondant à ce filtre.'
                : 'Lancez une vérification pour analyser les fuites publiques et expositions OSINT liées à vos adresses.'}
            </p>
          </div>
        ) : (
          <ol className="relative border-l border-[#DDD6C9] dark:border-[#2E2A25] ml-3 space-y-6 pl-6">
            {filteredMentions.map((m) => {
              const sev = severityAccent(m.severity);
              const safeUrl = sanitizeCitationUrl(m.citationUrl);
              const verdict = triageMap[m.id];

              return (
                <li key={m.id} className="relative">
                  <span
                    aria-hidden="true"
                    className={`absolute -left-[30px] top-1.5 w-3 h-3 rounded-full ring-4 ring-white dark:ring-[#161513] ${sev.dot}`}
                  />
                  <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-0.5 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                          <span className="text-[#1F1D1A] dark:text-[#F2EFE9] font-semibold">
                            {m.date}
                          </span>
                          <span className="text-[#5C554D] dark:text-[#A39B8F]">·</span>
                          <span className={sev.text}>{sev.label}</span>
                          <span className="text-[#5C554D] dark:text-[#A39B8F]">·</span>
                          <span className="text-[#5C554D] dark:text-[#A39B8F]">
                            {CHANNEL_LABELS_FR[m.channel] || m.channel}
                          </span>
                        </div>
                        <h4 className="text-sm font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                          {m.title}
                        </h4>
                        <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] break-all">
                          {m.sourceName} · {m.email}
                        </p>
                      </div>

                      {canUseGeminiAi && (
                        <button
                          type="button"
                          onClick={() => void handleTriageMention(m)}
                          disabled={triagingId === m.id}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11px] font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:border-[#1F5E43] dark:hover:border-[#38C693] hover:text-[#1F5E43] dark:hover:text-[#38C693] transition-colors cursor-pointer disabled:opacity-50"
                        >
                          {triagingId === m.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                          ) : (
                            <Sparkles className="w-3 h-3" aria-hidden="true" />
                          )}
                          <span>{verdict ? 'Recalculer score' : 'Triage IA calibré'}</span>
                        </button>
                      )}
                    </div>

                    <p className="text-xs leading-relaxed text-[#5C554D] dark:text-[#CFC8BC]">
                      {m.summary}
                    </p>

                    {m.exposedData.length > 0 && (
                      <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                        Données concernées :{' '}
                        <span className="text-[#8F5A0C] dark:text-[#E8A849]">
                          {m.exposedData.join(' · ')}
                        </span>
                      </p>
                    )}

                    {verdict && (
                      <div className="p-3 rounded-xl bg-white dark:bg-[#1A1815] border border-[#1F5E43]/30 dark:border-[#38C693]/30 flex flex-wrap items-center justify-between gap-3 text-xs">
                        <div className="space-y-0.5">
                          <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                            {verdict.threatCategoryLabel} ·{' '}
                            <span
                              className={
                                verdict.requiresImmediateAction
                                  ? 'text-[#B83824] dark:text-[#E57A61]'
                                  : verdict.severityNormalized >= 50
                                    ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                                    : 'text-[#1F5E43] dark:text-[#38C693]'
                              }
                            >
                              {verdict.severityLabel}
                            </span>
                          </p>
                          <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                            Score risque {verdict.severityNormalized}/100 · Probabilité action
                            immédiate {Math.round(verdict.immediateActionProb * 100)}% · Confiance{' '}
                            {Math.round(verdict.severityConfidence * 100)}%
                          </p>
                        </div>
                      </div>
                    )}

                    {safeUrl && (
                      <a
                        href={safeUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 text-[11px] font-mono text-[#1F5E43] dark:text-[#38C693] hover:underline"
                      >
                        <span>{m.citationTitle || 'Source vérifiée'}</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    )}
                  </div>
                </li>
              );
            })}
          </ol>
        )}

        {/* Verified Citations Footer (all URLs sanitized) */}
        {stored?.report && stored.report.citations.length > 0 && (
          <div className="pt-4 border-t border-[#E7E1D6] dark:border-[#26231F] space-y-2">
            <p className="text-[11px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
              Sources vérifiées consultées ({stored.report.citations.length})
            </p>
            <div className="flex flex-wrap gap-x-4 gap-y-1.5">
              {stored.report.citations.slice(0, 10).map((src) => {
                const safeSrcUrl = sanitizeCitationUrl(src.url);
                if (!safeSrcUrl) return null;
                return (
                  <a
                    key={safeSrcUrl}
                    href={safeSrcUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs text-[#5C554D] dark:text-[#CFC8BC] hover:text-[#1F5E43] dark:hover:text-[#38C693] transition-colors"
                  >
                    <span className="truncate max-w-[240px]">{src.title}</span>
                    <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                  </a>
                );
              })}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
