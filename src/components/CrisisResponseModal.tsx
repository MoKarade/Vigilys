import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Clock,
  Download,
  FileCheck2,
  KeyRound,
  LifeBuoy,
  Plane,
  Radio,
  ShieldAlert,
  Smartphone,
  X,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { NavSection, ToolTab } from '../types/security';
import {
  buildSignedIncidentReport,
  CRISIS_PLAYBOOKS,
  type CrisisPlaybookStep,
  type CrisisScenarioId,
  type IncidentLogEntry,
} from '../utils/crisisPlaybooks';

interface CrisisResponseModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

const SCENARIO_ICON: Record<CrisisScenarioId, React.ComponentType<{ className?: string }>> = {
  stolen_device: Smartphone,
  phishing_clicked: AlertTriangle,
  account_takeover: ShieldAlert,
  untrusted_travel: Plane,
  lockout_recovery: KeyRound,
};

export function CrisisResponseModal({ open, onClose, onNavigate }: CrisisResponseModalProps) {
  const { profile, radioSilence, activateRadioSilence, pushToast } = useSecurity();

  const [scenarioId, setScenarioId] = useState<CrisisScenarioId>('stolen_device');
  const [completedIds, setCompletedIds] = useState<string[]>([]);
  const [userNotes, setUserNotes] = useState('');
  const [actionLog, setActionLog] = useState<IncidentLogEntry[]>([]);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [lastSealHex, setLastSealHex] = useState<string | null>(null);

  const playbook = useMemo(
    () => CRISIS_PLAYBOOKS.find((p) => p.id === scenarioId) ?? CRISIS_PLAYBOOKS[0],
    [scenarioId]
  );

  useEffect(() => {
    if (!open) return;
    setElapsedSec(0);
    const timer = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [open, scenarioId]);

  if (!open) return null;

  const formattedTimer = `${String(Math.floor(elapsedSec / 60)).padStart(2, '0')}:${String(
    elapsedSec % 60
  ).padStart(2, '0')}`;

  const logAction = (action: string) => {
    setActionLog((prev) => [{ timestampIso: new Date().toISOString(), action }, ...prev].slice(0, 30));
  };

  const toggleStepDone = (step: CrisisPlaybookStep) => {
    setCompletedIds((prev) => {
      const exists = prev.includes(step.id);
      if (exists) return prev.filter((id) => id !== step.id);
      logAction(`Étape validée : ${step.title}`);
      return [...prev, step.id];
    });
  };

  const runStepAction = async (step: CrisisPlaybookStep) => {
    if (!completedIds.includes(step.id)) {
      setCompletedIds((prev) => [...prev, step.id]);
    }
    logAction(`Action déclenchée : ${step.actionLabel}`);

    switch (step.actionKind) {
      case 'radio_silence':
        if (!radioSilence.active) {
          await activateRadioSilence();
        } else {
          pushToast({ title: 'Mode Silence Radio déjà actif', severity: 'info' });
        }
        return;
      case 'open_control':
        onClose();
        onNavigate('control');
        return;
      case 'open_phishing':
        onClose();
        onNavigate('tools', 'phishing');
        return;
      case 'open_keys':
        onClose();
        onNavigate('tools', 'passwords');
        return;
      case 'open_vault':
        onClose();
        onNavigate('tools', 'vault');
        return;
      case 'open_vpn':
        onClose();
        onNavigate('tools', 'network');
        return;
      case 'open_darkweb':
        onClose();
        onNavigate('journal');
        return;
      case 'enable_travel_mode':
        onClose();
        onNavigate('tools', 'vault');
        return;
      default:
        return;
    }
  };

  const handleExportSignedReport = async () => {
    setExporting(true);
    try {
      const { reportText, sha256Hex } = await buildSignedIncidentReport({
        playbook,
        userEmail: profile.email,
        displayName: profile.displayName,
        userNotes,
        completedStepIds: completedIds,
        actionLog: [...actionLog].reverse(),
      });
      setLastSealHex(sha256Hex);
      const blob = new Blob([reportText], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vigilys-rapport-incident-${playbook.id}-${new Date().toISOString().slice(0, 10)}.txt`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({
        title: 'Rapport d’incident horodaté et scellé SHA-256 téléchargé',
        severity: 'success',
      });
    } finally {
      setExporting(false);
    }
  };

  const doneCount = playbook.steps.filter((s) => completedIds.includes(s.id)).length;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Plan d'urgence et réponse incident en direct"
      data-testid="crisis-response-modal"
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto"
    >
      <div className="w-full max-w-3xl bg-[#161513] border border-[#2E2A25] rounded-3xl p-6 sm:p-7 space-y-5 shadow-2xl my-auto max-h-[92vh] overflow-y-auto">
        {/* Header */}
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <span className="w-11 h-11 rounded-2xl bg-[#E05A47]/15 text-[#E05A47] flex items-center justify-center shrink-0">
              <LifeBuoy className="w-5 h-5" aria-hidden="true" />
            </span>
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono uppercase">
                <span className="text-[#E05A47]">Copilote d’urgence réelle</span>
                <span className="text-[#8E877C]">·</span>
                <span className="inline-flex items-center gap-1 text-[#CFC8BC]">
                  <Clock className="w-3 h-3 text-[#38C693]" aria-hidden="true" />
                  <span>{formattedTimer}</span>
                </span>
              </div>
              <h2 className="font-display text-xl sm:text-2xl font-medium text-[#F2EFE9]">
                Que se passe-t-il en ce moment ?
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer le plan d'urgence"
            className="w-9 h-9 rounded-full inline-flex items-center justify-center border border-[#2E2A25] text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Scenario Selector */}
        <div className="flex flex-wrap gap-1.5">
          {CRISIS_PLAYBOOKS.map((p) => {
            const Icon = SCENARIO_ICON[p.id];
            const active = p.id === scenarioId;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => setScenarioId(p.id)}
                aria-pressed={active}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium cursor-pointer transition-colors ${
                  active
                    ? 'bg-[#F2EFE9] text-[#0E0D0C]'
                    : 'bg-[#12110F] border border-[#26231F] text-[#9B9488] hover:text-[#F2EFE9]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{p.shortTitle}</span>
              </button>
            );
          })}
        </div>

        {/* Calm Reassurance Brief */}
        <div className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-mono text-[#E8A849]">{playbook.urgencyLabel}</p>
            <span className="text-xs font-mono text-[#38C693]">
              {doneCount}/{playbook.steps.length} étapes effectuées
            </span>
          </div>
          <p className="text-sm font-medium text-[#F2EFE9]">{playbook.title}</p>
          <p className="text-xs text-[#9B9488] leading-relaxed">{playbook.reassurance}</p>
        </div>

        {/* Ordered Timed Steps with 1-Click Direct Execution */}
        <div className="space-y-2.5">
          {playbook.steps.map((step, idx) => {
            const done = completedIds.includes(step.id);
            return (
              <div
                key={step.id}
                className={`p-4 rounded-2xl border transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                  done
                    ? 'bg-[#121D18] border-[#38C693]/35'
                    : 'bg-[#12110F] border-[#26231F]'
                }`}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <button
                    type="button"
                    onClick={() => toggleStepDone(step)}
                    aria-label={`Marquer l'étape ${idx + 1} comme faite`}
                    aria-pressed={done}
                    className={`w-6 h-6 rounded-full inline-flex items-center justify-center shrink-0 mt-0.5 cursor-pointer transition-colors ${
                      done
                        ? 'bg-[#38C693] text-[#0E0D0C]'
                        : 'border border-[#3A352E] text-[#8E877C] hover:border-[#38C693]'
                    }`}
                  >
                    {done ? (
                      <Check className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <span className="text-[11px] font-mono">{idx + 1}</span>
                    )}
                  </button>
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[10px] font-mono uppercase text-[#38C693]">
                        {step.windowLabel}
                      </span>
                      <p className="text-sm font-medium text-[#F2EFE9]">{step.title}</p>
                    </div>
                    <p className="text-xs text-[#9B9488]">{step.guidance}</p>
                  </div>
                </div>

                {step.actionKind === 'external_link' && step.externalUrl ? (
                  <a
                    href={step.externalUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={() => {
                      if (!completedIds.includes(step.id)) {
                        setCompletedIds((prev) => [...prev, step.id]);
                      }
                      logAction(`Portail officiel ouvert : ${step.actionLabel}`);
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white whitespace-nowrap shrink-0"
                  >
                    <span>{step.actionLabel}</span>
                    <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </a>
                ) : (
                  <button
                    type="button"
                    onClick={() => void runStepAction(step)}
                    className={`inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                      step.actionKind === 'radio_silence'
                        ? 'bg-[#E05A47] hover:bg-[#EA6B59] text-white'
                        : 'bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C]'
                    }`}
                  >
                    {step.actionKind === 'radio_silence' && (
                      <Radio className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{step.actionLabel}</span>
                  </button>
                )}
              </div>
            );
          })}
        </div>

        {/* Notes + Legal / Banking SHA-256 Sealed Incident Report */}
        <div className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileCheck2 className="w-4 h-4 text-[#38C693]" aria-hidden="true" />
              <p className="text-xs font-semibold text-[#F2EFE9]">
                Dossier horodaté &amp; scellé SHA-256 (Banque / Assurance / Plainte)
              </p>
            </div>
            <button
              type="button"
              disabled={exporting}
              onClick={() => void handleExportSignedReport()}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Exporter la preuve (.txt)</span>
            </button>
          </div>

          <textarea
            rows={2}
            value={userNotes}
            onChange={(e) => setUserNotes(e.target.value)}
            placeholder="Notez les faits à chaud (heure, lieu, numéro de série / IMEI, compte visé, montant suspect)..."
            aria-label="Notes d'incident horodatées"
            className="w-full px-3.5 py-2.5 text-xs rounded-2xl bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] resize-none"
          />

          {lastSealHex && (
            <p className="text-[10px] font-mono text-[#38C693] break-all">
              Empreinte d’intégrité SHA-256 : {lastSealHex}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
