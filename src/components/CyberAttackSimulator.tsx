import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Cloud,
  Database,
  EyeOff,
  KeyRound,
  Loader2,
  MailWarning,
  Minus,
  Play,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Usb,
  Wrench,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { NavSection, ToolTab } from '../types/security';
import {
  ATTACK_SCENARIOS,
  evaluateAttackScenario,
  type AttackScenarioId,
  type DefenseVerdict,
  type RemediationActionId,
} from '../utils/cyberSimulation';
import { VisualRing } from './VisualRing';

interface CyberAttackSimulatorProps {
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

const SCENARIO_ICONS: Record<AttackScenarioId, React.ComponentType<{ className?: string }>> = {
  credential_stuffing: KeyRound,
  spear_phishing: MailWarning,
  aitm_session_hijack: Usb,
  tracker_profiling: EyeOff,
  osint_data_harvest: Database,
  cloud_exfiltration: Cloud,
};

export function CyberAttackSimulator({ onNavigate }: CyberAttackSimulatorProps) {
  const {
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    googleServices,
    googleWorkspaceConnected,
    hardwareKeys,
    requireHardwareKeyWithPin,
    driveBackupConfig,
    hardenAllWeakPasswords,
    enableAllServices2FA,
    resolveAllActiveAlerts,
    enableAllExtensionRules,
    removeAllExposedBrokers,
    hardenAllSocialChecks,
    signInWithGoogle,
  } = useSecurity();

  const [selectedId, setSelectedId] = useState<AttackScenarioId>('credential_stuffing');
  const [isRunning, setIsRunning] = useState(false);
  const [revealed, setRevealed] = useState<number>(0);
  const [activeProbeIndex, setActiveProbeIndex] = useState<number>(-1);
  const [forensicLog, setForensicLog] = useState<string[]>([]);
  const [busyAction, setBusyAction] = useState<RemediationActionId | null>(null);
  const timersRef = useRef<number[]>([]);

  const snapshot = useMemo(
    () => ({
      profile,
      brokers,
      services,
      alerts,
      socialAudits,
      vaultItems,
      googleServices,
      googleWorkspaceConnected,
      hardwareKeysCount: hardwareKeys.length,
      requireHardwareKeyWithPin,
      driveBackupEnabled: driveBackupConfig.enabled,
    }),
    [
      profile,
      brokers,
      services,
      alerts,
      socialAudits,
      vaultItems,
      googleServices,
      googleWorkspaceConnected,
      hardwareKeys.length,
      requireHardwareKeyWithPin,
      driveBackupConfig.enabled,
    ]
  );

  const result = useMemo(
    () => evaluateAttackScenario(selectedId, snapshot),
    [selectedId, snapshot]
  );

  const clearTimers = () => {
    for (const t of timersRef.current) window.clearTimeout(t);
    timersRef.current = [];
  };

  useEffect(() => () => clearTimers(), []);

  const formatTime = () =>
    new Date().toLocaleTimeString('fr-FR', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const launch = (id: AttackScenarioId = selectedId) => {
    clearTimers();
    setSelectedId(id);
    const evalNow = evaluateAttackScenario(id, snapshot);
    setIsRunning(true);
    setRevealed(0);
    setActiveProbeIndex(0);
    setForensicLog([
      `[${formatTime()}] Initialisation Red Team · ${evalNow.scenario.mitreTactic}`,
      `[${formatTime()}] Cible : ${evalNow.scenario.title}`,
    ]);

    evalNow.phases.forEach((phase, idx) => {
      const startMs = idx * 680 + 260;
      const doneMs = (idx + 1) * 680;

      const tStart = window.setTimeout(() => {
        setActiveProbeIndex(idx);
        setForensicLog((prev) => [
          ...prev,
          `[${formatTime()}] [${phase.mitreId || 'TEST'}] Sonde ${phase.phaseLabel} — ${phase.attackerVector || phase.defenseLayer}`,
        ]);
      }, startMs);

      const tDone = window.setTimeout(() => {
        setRevealed(idx + 1);
        const verdictTag =
          phase.verdict === 'blocked'
            ? 'BLOQUÉ'
            : phase.verdict === 'partial'
              ? 'PARTIEL'
              : phase.verdict === 'breached'
                ? 'FAILLE'
                : 'NON CONNECTÉ';
        setForensicLog((prev) => [
          ...prev,
          `[${formatTime()}] → ${verdictTag} (${phase.metric}) · ${phase.defenseEvidence || phase.defenseLayer}`,
        ]);

        if (idx === evalNow.phases.length - 1) {
          setActiveProbeIndex(-1);
          setIsRunning(false);
          setForensicLog((prev) => [
            ...prev,
            `[${formatTime()}] Audit terminé · Résistance ${evalNow.resilienceScore ?? '—'}/100 · Temps estimé avant compromission : ${evalNow.estimatedTimeToCompromiseFr}`,
          ]);
        }
      }, doneMs);

      timersRef.current.push(tStart, tDone);
    });
  };

  const handleFix = async (action: RemediationActionId) => {
    setBusyAction(action);
    try {
      switch (action) {
        case 'harden_passwords':
          await hardenAllWeakPasswords();
          break;
        case 'enable_services_2fa':
          await enableAllServices2FA();
          break;
        case 'enable_extension_all':
          await enableAllExtensionRules();
          break;
        case 'remove_exposed_brokers':
          await removeAllExposedBrokers();
          break;
        case 'harden_social_all':
          await hardenAllSocialChecks();
          break;
        case 'resolve_active_alerts':
          await resolveAllActiveAlerts();
          break;
        case 'connect_google':
          await signInWithGoogle();
          break;
        case 'open_connect':
          onNavigate('connect');
          return;
        case 'open_vault':
          onNavigate('tools', 'vault');
          return;
        case 'open_twofactor':
        case 'enable_account_2fa':
          onNavigate('tools', 'twofactor');
          return;
      }
      setRevealed(result.phases.length);
      setForensicLog((prev) => [
        ...prev,
        `[${formatTime()}] Remédiation appliquée · réévaluation immédiate des couches de défense.`,
      ]);
    } finally {
      setBusyAction(null);
    }
  };

  const verdictAccent = (v: DefenseVerdict) => {
    if (v === 'blocked') return 'text-[#38C693]';
    if (v === 'partial') return 'text-[#E8A849]';
    if (v === 'breached') return 'text-[#E05A47]';
    return 'text-[#8E877C]';
  };

  return (
    <section
      aria-label="Test de résistance Red Team"
      data-testid="cyber-attack-simulator"
      className="space-y-6"
    >
      {/* Top Row: Clean Scenario Tabs + Play Button */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[#221F1B]">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          {ATTACK_SCENARIOS.map((sc) => {
            const Icon = SCENARIO_ICONS[sc.id];
            const active = sc.id === selectedId;
            return (
              <button
                key={sc.id}
                type="button"
                onClick={() => {
                  clearTimers();
                  setIsRunning(false);
                  setActiveProbeIndex(-1);
                  setSelectedId(sc.id);
                  setRevealed(0);
                  setForensicLog([]);
                }}
                aria-pressed={active}
                className={`inline-flex items-center gap-1.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                  active
                    ? 'border-[#38C693] text-[#F2EFE9]'
                    : 'border-transparent text-[#8E877C] hover:text-[#F2EFE9]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{sc.shortLabel}</span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {revealed > 0 && !isRunning && (
            <button
              type="button"
              onClick={() => {
                clearTimers();
                setIsRunning(false);
                setActiveProbeIndex(-1);
                setRevealed(0);
                setForensicLog([]);
              }}
              aria-label="Réinitialiser"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center border border-[#2E2A25] text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={() => launch(selectedId)}
            disabled={isRunning}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            {isRunning ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{isRunning ? 'Simulation Red Team...' : 'Lancer la simulation'}</span>
          </button>
        </div>
      </div>

      {/* Scenario Brief + MITRE ATT&CK Metadata */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5 min-w-0">
          <p className="text-[11px] font-mono text-[#38C693]">{result.scenario.mitreTactic}</p>
          <p className="text-sm font-medium text-[#F2EFE9]">{result.scenario.title}</p>
          <p className="text-xs text-[#8E877C]">{result.scenario.summary}</p>
        </div>
        {revealed === result.phases.length && (
          <div className="inline-flex items-center gap-2 text-xs font-mono text-[#CFC8BC] shrink-0">
            <Clock className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
            <span>Résistance : {result.estimatedTimeToCompromiseFr}</span>
          </div>
        )}
      </div>

      {/* Visual Shield Result Stage */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start pt-2">
        <div className="lg:col-span-3 flex flex-col items-center justify-center gap-2 py-2">
          <VisualRing
            value={revealed > 0 ? result.resilienceScore : null}
            size={116}
            strokeWidth={7}
            sublabel={
              revealed > 0
                ? result.resilienceScore === null
                  ? 'Non connecté'
                  : 'Résistance'
                : result.scenario.shortLabel
            }
          />
          {revealed > 0 && (
            <p className="text-[11px] font-mono text-[#9B9488] text-center">
              {result.blockedCount} bloqué{result.blockedCount > 1 ? 's' : ''} ·{' '}
              {result.breachedCount + result.partialCount} point
              {result.breachedCount + result.partialCount > 1 ? 's' : ''} à renforcer
            </p>
          )}
        </div>

        <div
          className="lg:col-span-9 grid grid-cols-1 sm:grid-cols-2 border-y border-[#221F1B] divide-y sm:divide-y-0 divide-[#221F1B]"
          data-testid="simulation-phases-list"
        >
          {result.phases.map((phase, idx) => {
            const isRevealed = idx < revealed;
            const isProbing = isRunning && activeProbeIndex === idx;
            const isRightCol = idx % 2 === 1;
            const isSecondRow = idx >= 2;

            return (
              <div
                key={phase.id}
                className={`p-4 flex flex-col justify-between gap-2.5 transition-colors ${
                  isRightCol ? 'sm:border-l sm:border-[#221F1B]' : ''
                } ${isSecondRow ? 'sm:border-t sm:border-[#221F1B]' : ''} ${
                  isProbing ? 'bg-[#151412]' : ''
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-2 text-[10px] font-mono text-[#7B756B]">
                      <span>{phase.mitreId || `ÉTAPE ${idx + 1}`}</span>
                      <span>·</span>
                      <span className="truncate">{phase.defenseLayer}</span>
                    </div>
                    <p className="text-xs font-semibold text-[#F2EFE9]">{phase.phaseLabel}</p>
                  </div>

                  <div
                    className={`w-6 h-6 flex items-center justify-center shrink-0 ${
                      isRevealed ? verdictAccent(phase.verdict) : 'text-[#7B756B]'
                    }`}
                  >
                    {isProbing ? (
                      <Loader2 className="w-3.5 h-3.5 text-[#38C693] animate-spin" aria-hidden="true" />
                    ) : !isRevealed ? (
                      <Minus className="w-3.5 h-3.5 opacity-50" aria-hidden="true" />
                    ) : phase.verdict === 'blocked' ? (
                      <Check className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : phase.verdict === 'partial' ? (
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : phase.verdict === 'breached' ? (
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    ) : (
                      <Minus className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                  </div>
                </div>

                <div className="space-y-1 text-[11px]">
                  <p
                    className={`font-mono tabular-nums ${
                      isRevealed ? verdictAccent(phase.verdict) : 'text-[#8E877C]'
                    }`}
                  >
                    {isRevealed ? phase.metric : isProbing ? 'Analyse des défenses...' : 'En attente'}
                  </p>
                  {isRevealed && phase.defenseEvidence && (
                    <p className="text-[#9B9488] leading-snug">{phase.defenseEvidence}</p>
                  )}
                </div>

                {isRevealed && phase.remediationAction && phase.verdict !== 'blocked' && (
                  <div className="pt-1">
                    <button
                      type="button"
                      disabled={busyAction === phase.remediationAction}
                      onClick={() => void handleFix(phase.remediationAction!)}
                      className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-[#38C693] hover:text-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <Wrench className="w-3 h-3" aria-hidden="true" />
                      <span>{phase.remediationLabel}</span>
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Live Forensic Red-Team Terminal Log */}
      {forensicLog.length > 0 && (
        <div className="pt-4 border-t border-[#221F1B] space-y-2">
          <div className="flex items-center gap-2 text-[11px] font-mono text-[#9B9488]">
            <Terminal className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
            <span>Journal forensique en direct</span>
          </div>
          <div className="space-y-1 max-h-40 overflow-y-auto font-mono text-[11px] text-[#CFC8BC]">
            {forensicLog.map((line, i) => (
              <p key={i} className="leading-relaxed break-words">
                {line}
              </p>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
