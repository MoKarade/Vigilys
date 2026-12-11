import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Info,
  Link2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { PhishingDecisionVerdict } from '../utils/darkwebParser';
import type { SiteSecurityAuditReport } from '../utils/marketSecurityTools';
import { safeApiFetchJson } from '../utils/safeApi';
import {
  inspectUrlAndMessageLocal,
  type LocalPhishingReport,
} from '../utils/securityTools';
import { VisualRing } from './VisualRing';

type InspectorMode = 'phishing' | 'site-audit';

export function PhishingInspectorTool() {
  const { isCloudConnected, serverCapabilities } = useSecurity();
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

  const [mode, setMode] = useState<InspectorMode>('phishing');

  const mountedRef = useRef(true);
  const aiSeqRef = useRef(0);
  const aiAbortRef = useRef<AbortController | null>(null);
  const siteSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      aiAbortRef.current?.abort();
    };
  }, []);

  // Mode 1: Anti-Phishing & SMS Inspector
  const [urlInput, setUrlInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [localResult, setLocalResult] = useState<LocalPhishingReport | null>(null);
  const [aiVerdict, setAiVerdict] = useState<PhishingDecisionVerdict | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  // Mode 2: Live Website Security Headers & TLS Grade Auditor (A+ to F)
  const [siteUrlInput, setSiteUrlInput] = useState('');
  const [siteAuditing, setSiteAuditing] = useState(false);
  const [siteError, setSiteError] = useState<string | null>(null);
  const [siteAudit, setSiteAudit] = useState<SiteSecurityAuditReport | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() && !messageInput.trim()) return;

    const local = inspectUrlAndMessageLocal(urlInput, messageInput);
    setLocalResult(local);
    setAiError(null);
    setAiVerdict(null);

    aiAbortRef.current?.abort();
    const seq = ++aiSeqRef.current;

    if (!canUseGeminiAi) {
      setAiLoading(false);
      return;
    }

    const controller = new AbortController();
    aiAbortRef.current = controller;
    setAiLoading(true);

    try {
      const result = await safeApiFetchJson<{ verdict?: PhishingDecisionVerdict }>(
        '/api/security/phishing-check',
        {
          method: 'POST',
          requireSession: true,
          body: {
            url: urlInput.trim(),
            messageText: messageInput.trim(),
          },
        }
      );

      if (!mountedRef.current || controller.signal.aborted || seq !== aiSeqRef.current) {
        return;
      }

      if (!result.ok) {
        setAiError(result.error || `Erreur serveur (${result.status})`);
        return;
      }
      if (result.data?.verdict) {
        setAiVerdict(result.data.verdict);
      }
    } finally {
      if (mountedRef.current && seq === aiSeqRef.current) {
        setAiLoading(false);
      }
    }
  };

  const handleSiteAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = siteUrlInput.trim();
    if (!raw) return;

    const seq = ++siteSeqRef.current;
    setSiteAuditing(true);
    setSiteError(null);
    setSiteAudit(null);
    try {
      const res = await safeApiFetchJson<{ report?: SiteSecurityAuditReport }>(
        '/api/security/site-audit',
        {
          method: 'POST',
          requireSession: true,
          body: { url: raw },
        }
      );
      if (!mountedRef.current || seq !== siteSeqRef.current) return;
      if (!res.ok || !res.data?.report) {
        setSiteError(res.error || `Audit refusé (${res.status})`);
        return;
      }
      setSiteAudit(res.data.report);
    } finally {
      if (mountedRef.current && seq === siteSeqRef.current) {
        setSiteAuditing(false);
      }
    }
  };

  const combinedSafety = aiVerdict
    ? Math.max(0, 100 - aiVerdict.dangerNormalized)
    : localResult
      ? Math.max(0, 100 - localResult.riskScore)
      : null;

  const gradeTone = (g: string) => {
    if (g === 'A+' || g === 'A') {
      return 'text-[#1F5E43] border-[#1F5E43]/40 bg-[#EFF9F4] dark:text-[#38C693] dark:border-[#38C693]/40 dark:bg-[#121D18]';
    }
    if (g === 'B' || g === 'C') {
      return 'text-[#8F5A0C] border-[#8F5A0C]/40 bg-[#FFF8EB] dark:text-[#E8A849] dark:border-[#E8A849]/40 dark:bg-[#211B11]';
    }
    return 'text-[#B83824] border-[#B83824]/40 bg-[#FFF3F1] dark:text-[#E57A61] dark:border-[#E05A47]/40 dark:bg-[#221412]';
  };

  return (
    <div className="space-y-6">
      {/* Clean Minimal Underline Sub-Tabs */}
      <div
        role="tablist"
        aria-label="Vérifier un lien ou un site"
        className="flex items-center gap-6 border-b border-[#E7E1D6] dark:border-[#26231F] px-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'phishing'}
          onClick={() => setMode('phishing')}
          className={`inline-flex items-center gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'phishing'
              ? 'border-[#1F5E43] text-[#1F1D1A] dark:border-[#38C693] dark:text-[#F2EFE9]'
              : 'border-transparent text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#CFC8BC]'
          }`}
        >
          <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Vérifier un lien ou message</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={mode === 'site-audit'}
          onClick={() => setMode('site-audit')}
          className={`inline-flex items-center gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'site-audit'
              ? 'border-[#1F5E43] text-[#1F1D1A] dark:border-[#38C693] dark:text-[#F2EFE9]'
              : 'border-transparent text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#CFC8BC]'
          }`}
        >
          <Globe className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Vérifier un site web</span>
        </button>
      </div>

      {mode === 'phishing' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left: Input Form */}
          <section className="lg:col-span-7 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
            <div className="space-y-1">
              <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Vérifier un lien ou un message douteux
              </h2>
              <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                Vigilys repère les faux sites, fausses adresses et messages urgents sans jamais ouvrir le lien.
              </p>
            </div>

            {!canUseGeminiAi && (
              <div className="p-3 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-start gap-2 text-xs text-[#5C554D] dark:text-[#A39B8F]">
                <Info className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5" aria-hidden="true" />
                <span>
                  {!isCloudConnected
                    ? 'Connectez votre compte Google en haut à droite pour ajouter l’avis intelligent en plus de la vérification sur votre appareil.'
                    : aiRestrictedToOwner
                      ? 'La vérification locale sur votre appareil reste active à 100 %.'
                      : 'La vérification locale sur votre appareil fonctionne à 100 %.'}
                </span>
              </div>
            )}

            <form onSubmit={(e) => void handleAnalyze(e)} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="phishing-url"
                  className="text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]"
                >
                  Adresse du lien reçu (facultatif)
                </label>
                <div className="relative">
                  <Link2
                    className="w-4 h-4 text-[#5C554D] dark:text-[#A39B8F] absolute left-3.5 top-1/2 -translate-y-1/2"
                    aria-hidden="true"
                  />
                  <input
                    id="phishing-url"
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://exemple-verification-compte.xyz/login"
                    className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="phishing-msg"
                  className="text-xs font-medium text-[#1F1D1A] dark:text-[#CFC8BC]"
                >
                  Texte du SMS ou du courriel reçu
                </label>
                <textarea
                  id="phishing-msg"
                  rows={4}
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder="Collez ici le message suspect (ex. colis bloqué, compte suspendu sous 24 h, paiement demandé...)"
                  className="w-full px-4 py-3 text-xs rounded-2xl bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
                />
              </div>

              <button
                type="submit"
                disabled={!urlInput.trim() && !messageInput.trim()}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
              >
                {aiLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{aiLoading ? 'Vérification en cours…' : 'Vérifier maintenant'}</span>
              </button>
            </form>
          </section>

          {/* Right: Plain Verdict + Risk + Action */}
          <section className="lg:col-span-5 bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
            {!localResult ? (
              <div className="h-full min-h-[240px] flex flex-col items-center justify-center gap-3 text-center text-[#5C554D] dark:text-[#A39B8F]">
                <ShieldCheck
                  className="w-8 h-8 text-[#1F5E43]/70 dark:text-[#38C693]/60"
                  aria-hidden="true"
                />
                <p className="text-xs max-w-xs">
                  Collez un lien ou un message pour savoir s’il est dangereux, sans jamais ouvrir le site.
                </p>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex items-center gap-4">
                  <VisualRing value={combinedSafety ?? 50} size={88} strokeWidth={6} />
                  <div className="space-y-1 min-w-0">
                    <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                      Verdict simple
                    </p>
                    <p className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                      {aiVerdict
                        ? aiVerdict.isPhishing
                          ? 'Piège très probable — ne cliquez pas'
                          : 'Aucun piège évident détecté'
                        : localResult.riskScore >= 50
                          ? 'Message suspect — soyez prudent'
                          : 'Semble normal'}
                    </p>
                    {localResult.hostname && (
                      <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
                        Site visé : {localResult.hostname}
                      </p>
                    )}
                  </div>
                </div>

                {/* Concrete Risk & Advice in Everyday French */}
                <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-1.5 text-xs">
                  <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                    {(aiVerdict?.isPhishing || localResult.riskScore >= 50)
                      ? 'Ce que vous risquez'
                      : 'Conseil simple'}
                  </p>
                  <p className="text-[#5C554D] dark:text-[#CFC8BC] leading-relaxed">
                    {(aiVerdict?.isPhishing || localResult.riskScore >= 50)
                      ? 'Ce message peut vous amener sur un faux site pour voler votre mot de passe, vos codes ou votre carte bancaire. Ne cliquez pas et supprimez le message.'
                      : 'Aucun signal d’arnaque repéré ici. Vérifiez tout de même l’expéditeur si le message vous demande de l’argent ou un code.'}
                  </p>
                </div>

                {aiLoading && (
                  <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-center gap-2 text-xs text-[#5C554D] dark:text-[#A39B8F]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[#1F5E43] dark:text-[#38C693]" />
                    <span>Vérification approfondie en cours…</span>
                  </div>
                )}

                {aiError && (
                  <div
                    role="alert"
                    className="p-3.5 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/35 text-xs text-[#B83824] dark:text-[#E8B4AC]"
                  >
                    {aiError}
                  </div>
                )}

                {aiVerdict && (
                  <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#1F5E43]/35 dark:border-[#38C693]/35 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                        {aiVerdict.attackVectorLabel}
                      </span>
                      <span
                        className={`font-semibold ${
                          aiVerdict.phishingProb >= 0.6
                            ? 'text-[#B83824] dark:text-[#E57A61]'
                            : aiVerdict.phishingProb >= 0.3
                              ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                              : 'text-[#1F5E43] dark:text-[#38C693]'
                        }`}
                      >
                        Risque estimé : {Math.round(aiVerdict.phishingProb * 100)} %
                      </span>
                    </div>
                  </div>
                )}

                <div className="space-y-2">
                  <p className="text-[11px] font-medium text-[#5C554D] dark:text-[#A39B8F]">
                    Indices relevés ({localResult.signals.length})
                  </p>
                  {localResult.signals.length === 0 ? (
                    <div className="flex items-center gap-2 text-xs text-[#1F5E43] dark:text-[#38C693]">
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>Aucun indice suspect repéré dans le texte ou l’adresse.</span>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {localResult.signals.map((sig) => (
                        <li
                          key={sig.code}
                          className="p-3 rounded-xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-start gap-2.5 text-xs"
                        >
                          {sig.severity === 'critical' || sig.severity === 'high' ? (
                            <ShieldAlert className="w-4 h-4 text-[#B83824] dark:text-[#E57A61] shrink-0 mt-0.5" />
                          ) : (
                            <AlertTriangle className="w-4 h-4 text-[#8F5A0C] dark:text-[#E8A849] shrink-0 mt-0.5" />
                          )}
                          <div>
                            <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                              {sig.label}
                            </p>
                            <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F] mt-0.5">
                              {sig.detail}
                            </p>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </section>
        </div>
      ) : (
        /* Mode 2: Plain-French Website Checker */
        <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-6">
          <div className="space-y-1">
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Vérifier si un site web est fiable
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Contrôle en direct les protections d’un site avant d’y créer un compte ou d’y saisir un mot de passe.
            </p>
          </div>

          <form onSubmit={(e) => void handleSiteAudit(e)} className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Globe
                className="w-4 h-4 text-[#5C554D] dark:text-[#A39B8F] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={siteUrlInput}
                onChange={(e) => setSiteUrlInput(e.target.value)}
                placeholder="ex: hubperso.com ou https://github.com"
                aria-label="Site web à vérifier"
                className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
              />
            </div>
            <button
              type="submit"
              disabled={siteAuditing || !siteUrlInput.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
            >
              {siteAuditing ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{siteAuditing ? 'Vérification…' : 'Vérifier ce site'}</span>
            </button>
          </form>

          {siteError && (
            <div
              role="alert"
              className="p-4 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 text-xs text-[#B83824] dark:text-[#E8B4AC]"
            >
              {siteError}
            </div>
          )}

          {siteAudit && (
            <div className="space-y-5">
              <div className="p-5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  <div
                    className={`w-16 h-16 rounded-2xl border flex items-center justify-center font-display text-3xl font-semibold ${gradeTone(
                      siteAudit.grade
                    )}`}
                  >
                    {siteAudit.grade}
                  </div>
                  <div className="space-y-1">
                    <p className="text-base font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                      {siteAudit.hostname || siteUrlInput}
                    </p>
                    <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                      {siteAudit.httpsEnforced
                        ? 'Connexion protégée par cadenas · Note globale '
                        : 'Attention : connexion non protégée · Note globale '}
                      {siteAudit.grade}
                    </p>
                  </div>
                </div>
              </div>

              <details className="rounded-2xl border border-[#E7E1D6] dark:border-[#26231F] p-4 text-xs">
                <summary className="cursor-pointer font-medium text-[#5C554D] dark:text-[#A39B8F] hover:text-[#1F1D1A] dark:hover:text-[#F2EFE9]">
                  Afficher les détails techniques ({siteAudit.checks.length} vérifications)
                </summary>
                <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-3">
                  {siteAudit.checks.map((chk) => (
                    <div
                      key={chk.header}
                      className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-1.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                          {chk.label}
                        </span>
                        <span
                          className={`font-mono text-[11px] font-semibold ${
                            chk.strong
                              ? 'text-[#1F5E43] dark:text-[#38C693]'
                              : chk.present
                                ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                                : 'text-[#B83824] dark:text-[#E57A61]'
                          }`}
                        >
                          {chk.strong ? 'Optimal' : chk.present ? 'Partiel' : 'Absent'}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#5C554D] dark:text-[#CFC8BC]/90 leading-snug">
                        {chk.advice}
                      </p>
                    </div>
                  ))}
                </div>
              </details>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
