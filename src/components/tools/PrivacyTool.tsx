import React, { Suspense, lazy, useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Database,
  Download,
  ExternalLink,
  EyeOff,
  FileText,
  Loader2,
  Mail,
  Plus,
  Send,
  Shield,
  ShieldCheck,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import {
  BROKER_DIRECTORY_SUGGESTIONS,
  SOCIAL_PLATFORM_TEMPLATES,
} from '../../data/seedData';
import type { ExtensionRules, ToolTab } from '../../types/security';
import { buildChromeAdblockExtensionBundle } from '../../utils/chromeExtensionBuilder';
import {
  resolveBrokerDpoContact,
  type GdprEmailStage,
} from '../../utils/gdprAutomation';
import { generateGdprErasureLetter } from '../../utils/security';
import { ModalDialog } from '../ModalDialog';
import { VisualRing } from '../VisualRing';

const CryptographicAuditTool = lazy(() =>
  import('../CryptographicAuditTool').then((m) => ({ default: m.CryptographicAuditTool }))
);

interface PrivacyToolProps {
  onSelectTool?: (tool: ToolTab) => void;
}

type PrivacySubTab = 'protection' | 'audit';

const PRIVACY_SUB_TABS: Array<{
  id: PrivacySubTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'protection', label: 'Bouclier, RGPD & Social', icon: EyeOff },
  { id: 'audit', label: 'Audit cryptographique E2E', icon: ShieldCheck },
];

export function PrivacyTool({ onSelectTool }: PrivacyToolProps) {
  const {
    profile,
    brokers,
    alerts,
    socialAudits,
    overdueGdprCount,
    isCloudConnected,
    googleWorkspaceConnected,
    signInWithGoogle,
    requestGoogleWorkspaceAccess,
    updateExtensionConfig,
    enableAllExtensionRules,
    addCustomBroker,
    updateBrokerStatus,
    removeBroker,
    gdprDispatches,
    gdprSending,
    gdprSyncingReplies,
    sendGdprAutoBatch,
    syncGdprGmailReplies,
    addSocialPlatformAudit,
    hardenSocialCheck,
    hardenAllSocialChecks,
    pushToast,
  } = useSecurity();

  const [subTab, setSubTab] = useState<PrivacySubTab>('protection');
  const subTabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const [customBroker, setCustomBroker] = useState('');
  const [customDpoMap, setCustomDpoMap] = useState<Record<string, string>>({});
  const [addingCommonBrokers, setAddingCommonBrokers] = useState(false);
  const [pendingGdprConfirm, setPendingGdprConfirm] = useState<
    Array<{ brokerId: string; brokerName: string; dpoEmail: string; stage: GdprEmailStage }>
  >([]);

  const rulesMeta: Array<{ key: keyof ExtensionRules; label: string }> = [
    { key: 'ads', label: 'Publicités' },
    { key: 'fingerprinting', label: 'Empreinte' },
    { key: 'analytics', label: 'Analytique' },
    { key: 'cookies', label: 'Cookies tiers' },
    { key: 'cryptominers', label: 'Mineurs' },
    { key: 'social', label: 'Pixels sociaux' },
  ];

  const activeCount = Object.values(profile.extensionRules).filter(Boolean).length;
  const removedBrokerCount = brokers.filter((b) => b.status === 'removed').length;
  const erasurePct =
    brokers.length > 0 ? Math.round((removedBrokerCount / brokers.length) * 100) : 0;

  useEffect(() => {
    const hasPending = brokers.some((b) => b.status !== 'removed' && gdprDispatches[b.id]);
    if (googleWorkspaceConnected && hasPending && !gdprSyncingReplies) {
      void syncGdprGmailReplies();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [googleWorkspaceConnected]);

  const [customBlockDomain, setCustomBlockDomain] = useState('');
  const [customAllowDomain, setCustomAllowDomain] = useState('');
  const [showChromeSteps, setShowChromeSteps] = useState(false);
  const [lastBuiltRulesCount, setLastBuiltRulesCount] = useState<number | null>(null);

  const handleSubTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    idx: number
  ) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const nextIdx =
      event.key === 'ArrowRight'
        ? (idx + 1) % PRIVACY_SUB_TABS.length
        : (idx - 1 + PRIVACY_SUB_TABS.length) % PRIVACY_SUB_TABS.length;
    setSubTab(PRIVACY_SUB_TABS[nextIdx].id);
    subTabRefs.current[nextIdx]?.focus();
  };

  const toggleRule = (key: keyof ExtensionRules) => {
    const nextRules = { ...profile.extensionRules, [key]: !profile.extensionRules[key] };
    const anyOn = Object.values(nextRules).some(Boolean);
    void updateExtensionConfig({ extensionEnabled: anyOn, extensionRules: nextRules });
  };

  const handleAddBlockDomain = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = customBlockDomain
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .split('/')[0];
    if (!clean || profile.extensionBlocklist.includes(clean)) return;
    void updateExtensionConfig({
      extensionBlocklist: [...profile.extensionBlocklist, clean].slice(0, 40),
    });
    setCustomBlockDomain('');
  };

  const handleAddAllowDomain = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = customAllowDomain
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .split('/')[0];
    if (!clean || profile.extensionAllowlist.includes(clean)) return;
    void updateExtensionConfig({
      extensionAllowlist: [...profile.extensionAllowlist, clean].slice(0, 40),
    });
    setCustomAllowDomain('');
  };

  // Build ZIP strictly on click (never inside render/useMemo)
  const downloadChromeExtensionZip = () => {
    const effectiveRules: ExtensionRules =
      activeCount > 0
        ? profile.extensionRules
        : {
            ads: true,
            fingerprinting: true,
            analytics: true,
            cookies: true,
            cryptominers: true,
            social: true,
          };
    if (activeCount === 0) {
      void enableAllExtensionRules();
    }
    const breachedDomains = Array.from(
      new Set(
        alerts
          .filter((a) => a.category === 'breach' && a.status === 'active')
          .map((a) => {
            const id = a.identifier.trim().toLowerCase();
            return id.includes('@') ? id.split('@').pop() || '' : id;
          })
          .filter((d) => d.includes('.'))
      )
    ).slice(0, 30);
    const bundle = buildChromeAdblockExtensionBundle(
      effectiveRules,
      profile.extensionBlocklist,
      profile.extensionAllowlist,
      {
        breachedDomains,
        appUrl: window.location.origin,
      }
    );
    setLastBuiltRulesCount(bundle.totalRulesCount);
    const blob = new Blob([new Uint8Array(bundle.zipBytes)], { type: 'application/zip' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = bundle.fileName;
    a.click();
    URL.revokeObjectURL(url);
    setShowChromeSteps(true);
    pushToast({
      title: `Extension Chrome MV3 générée (${bundle.totalRulesCount} règles) · Chargez dans chrome://extensions`,
      severity: 'success',
    });
  };

  const handleCopyRgpd = async (brokerId: string) => {
    const broker = brokers.find((b) => b.id === brokerId);
    if (!broker) return;
    const text = generateGdprErasureLetter(broker, profile.displayName, profile.email);
    try {
      await navigator.clipboard.writeText(text);
      pushToast({ title: 'Lettre RGPD copiée', severity: 'success' });
    } catch {
      pushToast({ title: 'Copie bloquée par le navigateur', severity: 'warning' });
    }
  };

  const handleDownloadRgpdTxt = (brokerId: string) => {
    const broker = brokers.find((b) => b.id === brokerId);
    if (!broker) return;
    const text = generateGdprErasureLetter(broker, profile.displayName, profile.email);
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `demande-rgpd-${broker.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast({ title: 'Courrier RGPD (.txt) téléchargé', severity: 'success' });
  };

  const buildMailtoHref = (brokerId: string, dpoEmail: string): string => {
    const broker = brokers.find((b) => b.id === brokerId);
    if (!broker) return `mailto:${encodeURIComponent(dpoEmail)}`;
    const subject = `Demande d'effacement de données personnelles (RGPD Art. 17) — ${broker.name}`;
    const body = generateGdprErasureLetter(broker, profile.displayName, profile.email);
    return `mailto:${encodeURIComponent(dpoEmail)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body.slice(0, 1500))}`;
  };

  const prepareGdprTargets = (onlyBrokerId?: string) => {
    const candidates = onlyBrokerId
      ? brokers.filter((b) => b.id === onlyBrokerId && b.status !== 'removed')
      : brokers.filter((b) => b.status !== 'removed');

    const targets: Array<{
      brokerId: string;
      brokerName: string;
      dpoEmail: string;
      stage: GdprEmailStage;
    }> = [];

    for (const b of candidates) {
      const contact = resolveBrokerDpoContact(b.name, customDpoMap[b.id]);
      if (!contact) continue;
      const existing = gdprDispatches[b.id];
      const stage: GdprEmailStage = !existing
        ? 'initial'
        : existing.followUpCount >= 1
          ? 'cnil_notice'
          : 'followup';
      targets.push({
        brokerId: b.id,
        brokerName: b.name,
        dpoEmail: contact.dpoEmail,
        stage,
      });
    }
    return targets;
  };

  const handleAddCommonBrokers = async () => {
    setAddingCommonBrokers(true);
    try {
      let added = 0;
      for (const s of BROKER_DIRECTORY_SUGGESTIONS) {
        const exists = brokers.some((b) => b.name.toLowerCase() === s.name.toLowerCase());
        if (!exists) {
          await addCustomBroker(s.name, s.category, s.region, s.exposedFields);
          added++;
        }
      }
      pushToast({
        title:
          added > 0
            ? `${added} courtier${added > 1 ? 's' : ''} courant${added > 1 ? 's' : ''} ajouté${added > 1 ? 's' : ''}`
            : 'Tous les courtiers courants sont déjà suivis',
        severity: 'info',
      });
    } finally {
      setAddingCommonBrokers(false);
    }
  };

  const handlePrepareBatchGdpr = async () => {
    if (brokers.length === 0) {
      await handleAddCommonBrokers();
      return;
    }

    const targets = prepareGdprTargets();
    if (targets.length === 0) {
      pushToast({
        title:
          removedBrokerCount === brokers.length
            ? 'Tous les courtiers suivis sont déjà marqués effacés'
            : 'Renseignez une adresse email DPO sur les courtiers personnalisés',
        severity: 'info',
      });
      return;
    }
    setPendingGdprConfirm(targets);
  };

  const handlePrepareSingleBrokerSend = (brokerId: string) => {
    const targets = prepareGdprTargets(brokerId);
    if (targets.length === 0) {
      pushToast({
        title: 'Renseignez l’adresse email DPO de ce courtier pour l’envoi',
        severity: 'warning',
      });
      return;
    }
    setPendingGdprConfirm(targets);
  };

  const handleConfirmSendGdpr = async () => {
    if (pendingGdprConfirm.length === 0) return;
    if (!googleWorkspaceConnected) {
      pushToast({
        title: 'Connectez votre compte Google via le bouton en haut à droite pour envoyer via Gmail.',
        severity: 'info',
      });
      return;
    }
    const batch = pendingGdprConfirm.map(({ brokerId, dpoEmail, stage }) => ({
      brokerId,
      dpoEmail,
      stage,
    }));
    const res = await sendGdprAutoBatch(batch);
    if (res.needsReauth) {
      await requestGoogleWorkspaceAccess();
      return;
    }
    setPendingGdprConfirm([]);
  };

  const stageLabelFr = (stage: GdprEmailStage): string => {
    if (stage === 'initial') return 'Demande effacement Art. 17';
    if (stage === 'followup') return 'Relance formelle RGPD';
    return 'Mise en demeure CNIL (Art. 77)';
  };

  const unhardenedSocialCount = socialAudits.filter((c) => !c.hardened).length;

  return (
    <div className="space-y-6">
      {/* Sub-tabs: Bouclier, RGPD & Social | Audit cryptographique E2E */}
      <div
        role="tablist"
        aria-label="Sections vie privée et audit"
        className="flex items-center gap-6 border-b border-[var(--border-subtle)] overflow-x-auto px-1"
      >
        {PRIVACY_SUB_TABS.map((t, idx) => {
          const Icon = t.icon;
          const selected = subTab === t.id;
          return (
            <button
              key={t.id}
              ref={(el) => {
                subTabRefs.current[idx] = el;
              }}
              id={`privacy-subtab-${t.id}`}
              type="button"
              role="tab"
              tabIndex={selected ? 0 : -1}
              aria-selected={selected}
              aria-controls={`privacy-subpanel-${t.id}`}
              onClick={() => setSubTab(t.id)}
              onKeyDown={(e) => handleSubTabKeyDown(e, idx)}
              className={`relative pb-3 inline-flex items-center gap-2 text-xs sm:text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded ${
                selected
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.label}</span>
              {selected && (
                <span
                  aria-hidden="true"
                  className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[var(--accent)]"
                />
              )}
            </button>
          );
        })}
      </div>

      {subTab === 'protection' && (
        <div
          id="privacy-subpanel-protection"
          role="tabpanel"
          aria-labelledby="privacy-subtab-protection"
          className="space-y-6"
        >
          {/* Chrome / Brave / Edge Manifest V3 Ad-Blocker & Anti-Tracker Extension Builder */}
          <section
            data-testid="chrome-adblock-builder"
            className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-5"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-center gap-4">
                <VisualRing
                  value={profile.extensionEnabled ? Math.round((activeCount / 6) * 100) : 0}
                  size={64}
                  strokeWidth={5}
                  sublabel={`${activeCount}/6`}
                />
                <div>
                  <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                    Extension Chrome Anti-Pub &amp; Anti-Traqueurs (MV3)
                  </h2>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Archive prête pour Chrome / Brave / Edge :{' '}
                    <strong className="font-mono text-[var(--accent)]">
                      {lastBuiltRulesCount !== null
                        ? `${lastBuiltRulesCount} règles générées`
                        : `${activeCount}/6 catégories actives`}
                    </strong>{' '}
                    · {profile.extensionBlocklist.length} blocage
                    {profile.extensionBlocklist.length > 1 ? 's' : ''} personnalisé
                    {profile.extensionBlocklist.length > 1 ? 's' : ''}.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeCount < 6 && (
                  <button
                    type="button"
                    onClick={() => void enableAllExtensionRules()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer whitespace-nowrap"
                  >
                    <Zap className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                    <span>Tout activer</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={downloadChromeExtensionZip}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] hover:bg-[var(--accent-hover)] text-[var(--accent-contrast)] cursor-pointer whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Télécharger l’extension (.zip)</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
              {rulesMeta.map((rule) => {
                const on = profile.extensionEnabled && profile.extensionRules[rule.key];
                return (
                  <button
                    key={rule.key}
                    type="button"
                    onClick={() => toggleRule(rule.key)}
                    aria-pressed={on}
                    className={`p-4 rounded-2xl border flex flex-col items-center gap-2 transition-all cursor-pointer ${
                      on
                        ? 'bg-[#0F7A57]/10 dark:bg-[#38C693]/12 border-[var(--accent)]/40 text-[var(--accent)]'
                        : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)] text-[var(--text-muted)]'
                    }`}
                  >
                    <Shield className="w-5 h-5" aria-hidden="true" />
                    <span className="text-xs font-medium text-[var(--text-primary)]">
                      {rule.label}
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Custom Blocklist / Allowlist Quick Controls */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[var(--border-subtle)]">
              <form onSubmit={handleAddBlockDomain} className="flex gap-2">
                <input
                  type="text"
                  value={customBlockDomain}
                  onChange={(e) => setCustomBlockDomain(e.target.value)}
                  placeholder="Bloquer un domaine (ex: regie-pub.fr)"
                  aria-label="Domaine supplémentaire à bloquer"
                  className="flex-1 px-3.5 py-2 text-xs font-mono rounded-full bg-[var(--bg-canvas)] border border-[var(--border-strong)] text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  className="px-3.5 py-2 rounded-full text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:border-[var(--accent)] cursor-pointer shrink-0"
                >
                  + Bloquer
                </button>
              </form>

              <form onSubmit={handleAddAllowDomain} className="flex gap-2">
                <input
                  type="text"
                  value={customAllowDomain}
                  onChange={(e) => setCustomAllowDomain(e.target.value)}
                  placeholder="Autoriser un site (ex: mabanque.fr)"
                  aria-label="Domaine de confiance à autoriser"
                  className="flex-1 px-3.5 py-2 text-xs font-mono rounded-full bg-[var(--bg-canvas)] border border-[var(--border-strong)] text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  className="px-3.5 py-2 rounded-full text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:border-[var(--accent)] cursor-pointer shrink-0"
                >
                  + Autoriser
                </button>
              </form>
            </div>

            {/* Direct 3-Step Chrome Installation Guide */}
            <div className="p-4 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10px] font-mono uppercase text-[var(--accent)]">
                  Installation dans Chrome / Brave / Edge ({showChromeSteps ? 'Archive téléchargée' : '30 secondes'})
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText('chrome://extensions');
                      pushToast({
                        title: 'chrome://extensions copié · collez dans la barre d’adresse',
                        severity: 'info',
                      });
                    } catch {
                      // ignore
                    }
                  }}
                  className="text-[11px] font-mono text-[var(--text-secondary)] hover:text-[var(--accent)] cursor-pointer"
                >
                  Copier chrome://extensions
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs text-[var(--text-secondary)]">
                <p>
                  <strong className="text-[var(--text-primary)] font-mono">1.</strong> Cliquez sur{' '}
                  <strong className="text-[var(--text-primary)]">Télécharger l’extension (.zip)</strong>{' '}
                  puis décompressez le dossier.
                </p>
                <p>
                  <strong className="text-[var(--text-primary)] font-mono">2.</strong> Ouvrez{' '}
                  <code className="text-[var(--accent)]">chrome://extensions</code> et activez{' '}
                  <strong className="text-[var(--text-primary)]">Mode développeur</strong>.
                </p>
                <p>
                  <strong className="text-[var(--text-primary)] font-mono">3.</strong> Cliquez sur{' '}
                  <strong className="text-[var(--text-primary)]">Charger l’extension non empaquetée</strong>{' '}
                  et choisissez le dossier.
                </p>
              </div>
            </div>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Data Brokers RGPD Erasure Pipeline */}
            <section className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                    Courtiers RGPD ({removedBrokerCount}/{brokers.length}{' '}
                    {removedBrokerCount > 1 ? 'effacés' : 'effacé'})
                  </h2>
                  {overdueGdprCount > 0 && (
                    <span className="inline-flex items-center gap-1 mt-1 px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-[#B45309]/12 text-[#8F5A0C] dark:bg-[#E8A849]/15 dark:text-[#E8A849]">
                      {overdueGdprCount} relance{overdueGdprCount > 1 ? 's' : ''} J+30 due
                      {overdueGdprCount > 1 ? 's' : ''}
                    </span>
                  )}
                  <p className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5">
                    Demandes d’effacement Art. 17 via Gmail (optionnel), mailto: ou lettre .txt.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {brokers.length > 0 && googleWorkspaceConnected && (
                    <button
                      type="button"
                      onClick={() => void syncGdprGmailReplies()}
                      disabled={gdprSyncingReplies}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer disabled:opacity-50"
                    >
                      {gdprSyncingReplies ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <Mail className="w-3.5 h-3.5 text-[var(--accent)]" aria-hidden="true" />
                      )}
                      <span>Vérifier réponses</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handlePrepareBatchGdpr()}
                    disabled={addingCommonBrokers || gdprSending}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer disabled:opacity-50"
                  >
                    {addingCommonBrokers || gdprSending ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Send className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>
                      {addingCommonBrokers
                        ? 'Ajout…'
                        : brokers.length === 0
                          ? 'Ajouter courtiers courants'
                          : 'Préparer envoi RGPD'}
                    </span>
                  </button>
                </div>
              </div>

              {brokers.length > 0 && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-[var(--text-muted)]">Progression des effacements</span>
                    <span
                      className={
                        erasurePct === 100
                          ? 'text-[var(--accent)] font-semibold'
                          : 'text-[var(--text-primary)]'
                      }
                    >
                      {erasurePct}% ({removedBrokerCount}/{brokers.length})
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-[var(--bg-elevated)] border border-[var(--border-subtle)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--accent)] transition-all duration-300"
                      style={{ width: `${erasurePct}%` }}
                    />
                  </div>
                </div>
              )}

              <div className="flex flex-wrap gap-1.5">
                {BROKER_DIRECTORY_SUGGESTIONS.map((s) => {
                  const added = brokers.some((b) => b.name.toLowerCase() === s.name.toLowerCase());
                  return (
                    <button
                      key={s.name}
                      type="button"
                      disabled={added}
                      onClick={() =>
                        void addCustomBroker(s.name, s.category, s.region, s.exposedFields)
                      }
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-medium cursor-pointer ${
                        added
                          ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] cursor-default'
                          : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {added ? <Check className="w-3 h-3" /> : <Plus className="w-3 h-3" />}
                      <span>{s.name}</span>
                    </button>
                  );
                })}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!customBroker.trim()) return;
                  void addCustomBroker(customBroker.trim(), 'Courtier', 'UE / US', ['Email', 'Profil']);
                  setCustomBroker('');
                }}
                className="flex gap-2"
              >
                <input
                  type="text"
                  value={customBroker}
                  onChange={(e) => setCustomBroker(e.target.value)}
                  placeholder="Ajouter un autre courtier ou site"
                  aria-label="Nom du courtier"
                  className="flex-1 px-3.5 py-2 text-xs rounded-full border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  aria-label="Ajouter courtier"
                  className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--text-primary)] text-[var(--bg-canvas)] cursor-pointer shrink-0"
                >
                  <Plus className="w-4 h-4" />
                </button>
              </form>

              {brokers.length === 0 ? (
                <div className="py-6 flex flex-col items-center gap-2 text-[var(--text-muted)] text-center">
                  <Database className="w-5 h-5" aria-hidden="true" />
                  <span className="text-xs">
                    Aucun courtier suivi · cliquez sur « Ajouter courtiers courants » ou sélectionnez-en un ci-dessus.
                  </span>
                </div>
              ) : (
                <div className="space-y-2.5">
                  {brokers.map((b) => {
                    const contact = resolveBrokerDpoContact(b.name, customDpoMap[b.id]);
                    const dispatch = gdprDispatches[b.id];
                    const nextActionLabel = !dispatch
                      ? 'Envoyer'
                      : dispatch.followUpCount >= 1
                        ? 'CNIL'
                        : 'Relancer';

                    return (
                      <div
                        key={b.id}
                        className="p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                              {b.name}
                            </p>
                            <p className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                              {b.status === 'removed' ? (
                                <span className="text-[var(--accent)]">Effacé</span>
                              ) : b.status === 'verifying' ? (
                                <span className="text-[#8F5A0C] dark:text-[#E8A849]">
                                  Réponse DPO en cours
                                </span>
                              ) : dispatch ? (
                                <span className="text-[var(--accent)]">
                                  Envoyé Gmail ({stageLabelFr(dispatch.stage)})
                                </span>
                              ) : b.status === 'requested' ? (
                                'Demande Art. 17 en cours'
                              ) : (
                                'À traiter'
                              )}
                              {contact ? ` · ${contact.dpoEmail}` : ''}
                            </p>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                            {b.status !== 'removed' && (
                              <button
                                type="button"
                                onClick={() => handlePrepareSingleBrokerSend(b.id)}
                                disabled={gdprSending}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] hover:bg-[var(--accent)] hover:text-[var(--accent-contrast)] transition-colors cursor-pointer"
                              >
                                <Send className="w-3 h-3" aria-hidden="true" />
                                <span>{nextActionLabel}</span>
                              </button>
                            )}
                            {contact && b.status !== 'removed' && (
                              <a
                                href={buildMailtoHref(b.id, contact.dpoEmail)}
                                aria-label={`Ouvrir dans votre messagerie (${b.name})`}
                                title="Ouvrir dans votre client mail (mailto:)"
                                className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--accent)]"
                              >
                                <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                              </a>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleCopyRgpd(b.id)}
                              aria-label={`Copier lettre RGPD ${b.name}`}
                              title="Copier la lettre RGPD"
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--bg-surface)] text-[var(--text-secondary)] cursor-pointer"
                            >
                              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDownloadRgpdTxt(b.id)}
                              aria-label={`Télécharger lettre RGPD ${b.name} (.txt)`}
                              title="Télécharger la lettre (.txt)"
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--bg-surface)] text-[var(--text-secondary)] cursor-pointer"
                            >
                              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void updateBrokerStatus(
                                  b.id,
                                  b.status === 'exposed' ? 'requested' : 'removed'
                                )
                              }
                              aria-label={`Marquer avancement ${b.name}`}
                              title={
                                b.status === 'exposed'
                                  ? 'Marquer comme demandé'
                                  : 'Marquer comme effacé'
                              }
                              className={`w-8 h-8 rounded-full inline-flex items-center justify-center cursor-pointer ${
                                b.status === 'removed'
                                  ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)]'
                                  : 'bg-[var(--accent)] text-[var(--accent-contrast)]'
                              }`}
                            >
                              <Check className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                            <button
                              type="button"
                              onClick={() => void removeBroker(b.id)}
                              aria-label={`Supprimer ${b.name}`}
                              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--danger)] cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                          </div>
                        </div>

                        {!contact && b.status !== 'removed' && (
                          <input
                            type="email"
                            value={customDpoMap[b.id] || ''}
                            onChange={(e) =>
                              setCustomDpoMap((prev) => ({ ...prev, [b.id]: e.target.value }))
                            }
                            placeholder="Email DPO (ex: dpo@entreprise.com)"
                            aria-label={`Email DPO pour ${b.name}`}
                            className="w-full px-3 py-1.5 text-[11px] font-mono rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)]"
                          />
                        )}

                        {dispatch?.replySnippet && (
                          <p className="text-[11px] text-[var(--text-secondary)] bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-xl px-3 py-2 leading-snug">
                            <span className="font-mono text-[var(--accent)]">Réponse Gmail : </span>
                            {dispatch.replySnippet}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Social Privacy Checklist */}
            <section className="bg-[var(--bg-surface)] border border-[var(--border-subtle)] rounded-3xl p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
                  Confidentialité Réseaux ({socialAudits.length})
                </h2>
                {unhardenedSocialCount > 0 && (
                  <button
                    type="button"
                    onClick={() => void hardenAllSocialChecks()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] cursor-pointer"
                  >
                    <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Tout marquer vérifié ({unhardenedSocialCount})</span>
                  </button>
                )}
              </div>

              <div className="flex flex-wrap gap-1.5">
                {SOCIAL_PLATFORM_TEMPLATES.map((tpl) => {
                  const platform = tpl.platform;
                  const active = socialAudits.some((s) => s.platform === platform);
                  return (
                    <button
                      key={platform}
                      type="button"
                      disabled={active}
                      onClick={() => void addSocialPlatformAudit(platform)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-medium cursor-pointer ${
                        active
                          ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] cursor-default'
                          : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {active ? <Check className="w-3 h-3" /> : <Plus className="w-3 h-3" />}
                      <span>{platform}</span>
                    </button>
                  );
                })}
              </div>

              {socialAudits.length === 0 ? (
                <div className="py-6 flex flex-col items-center gap-2 text-[var(--text-muted)]">
                  <EyeOff className="w-5 h-5" aria-hidden="true" />
                  <span className="text-xs">Sélectionnez un réseau social à vérifier</span>
                </div>
              ) : (
                <div className="space-y-2.5">
                  {socialAudits.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => void hardenSocialCheck(c.id)}
                      className="w-full p-3.5 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-between gap-3 text-left cursor-pointer hover:border-[var(--border-strong)]"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-mono text-[var(--text-muted)]">{c.platform}</p>
                        <p className="text-sm font-medium text-[var(--text-primary)] truncate">
                          {c.settingName}
                        </p>
                        <p className="text-[11px] text-[var(--text-muted)] truncate">
                          Recommandé : {c.recommendedState}
                        </p>
                      </div>
                      <span
                        className={`w-7 h-7 rounded-full inline-flex items-center justify-center shrink-0 ${
                          c.hardened
                            ? 'bg-[var(--accent)] text-[var(--accent-contrast)]'
                            : 'border border-[var(--border-strong)] text-transparent'
                        }`}
                      >
                        <Check className="w-3.5 h-3.5" aria-hidden="true" />
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>
        </div>
      )}

      {subTab === 'audit' && (
        <div
          id="privacy-subpanel-audit"
          role="tabpanel"
          aria-labelledby="privacy-subtab-audit"
        >
          <Suspense
            fallback={
              <div className="py-12 flex items-center justify-center gap-2 text-xs font-mono text-[var(--text-muted)]">
                <Loader2 className="w-4 h-4 animate-spin text-[var(--accent)]" aria-hidden="true" />
                <span>Chargement de l’audit cryptographique…</span>
              </div>
            }
          >
            <CryptographicAuditTool onSelectTool={onSelectTool} />
          </Suspense>
        </div>
      )}

      {/* Accessible Confirmation Modal for GDPR Dispatch */}
      <ModalDialog
        open={pendingGdprConfirm.length > 0}
        onClose={() => setPendingGdprConfirm([])}
        labelledBy="gdpr-confirm-modal-title"
        maxWidthClass="max-w-lg"
        panelClassName="bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-3xl p-6 space-y-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <h3
              id="gdpr-confirm-modal-title"
              className="font-display text-xl font-medium text-[var(--text-primary)]"
            >
              Confirmer l’envoi RGPD ({pendingGdprConfirm.length})
            </h3>
            <p className="text-xs text-[var(--text-secondary)]">
              {googleWorkspaceConnected
                ? 'Vérifiez les destinataires DPO ci-dessous avant l’envoi depuis votre compte Gmail, ou utilisez votre messagerie locale (mailto).'
                : 'Autorisez Gmail Workspace pour l’envoi groupé, ou ouvrez chaque demande dans votre messagerie locale (mailto:).'}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setPendingGdprConfirm([])}
            aria-label="Fermer la confirmation"
            className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <div className="max-h-60 overflow-y-auto space-y-2 pr-1">
          {pendingGdprConfirm.map((item) => (
            <div
              key={item.brokerId}
              className="p-3 rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-between gap-3 text-xs"
            >
              <div className="min-w-0">
                <p className="font-semibold text-[var(--text-primary)] truncate">
                  {item.brokerName}
                </p>
                <p className="font-mono text-[11px] text-[var(--accent)] truncate">
                  {item.dpoEmail}
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <span className="text-[11px] font-mono text-[var(--text-secondary)]">
                  {stageLabelFr(item.stage)}
                </span>
                <a
                  href={buildMailtoHref(item.brokerId, item.dpoEmail)}
                  aria-label={`Ouvrir mailto pour ${item.brokerName}`}
                  title="Ouvrir dans votre messagerie"
                  className="w-7 h-7 rounded-full inline-flex items-center justify-center border border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--accent)]"
                >
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </div>
          ))}
        </div>

        {!googleWorkspaceConnected && (
          <p className="text-xs text-[var(--text-muted)]">
            Connectez votre compte Google via le bouton en haut à droite pour envoyer via Gmail (ou utilisez Copier / Ouvrir mail).
          </p>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setPendingGdprConfirm([])}
            className="px-4 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            Annuler
          </button>
          <button
            type="button"
            disabled={gdprSending || !googleWorkspaceConnected}
            onClick={() => void handleConfirmSendGdpr()}
            className="inline-flex items-center gap-2 px-5 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer disabled:opacity-50"
          >
            {gdprSending ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Send className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{`Envoyer via Gmail (${pendingGdprConfirm.length})`}</span>
          </button>
        </div>
      </ModalDialog>
    </div>
  );
}

export default PrivacyTool;
