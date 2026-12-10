import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Link2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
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
  const [mode, setMode] = useState<InspectorMode>('phishing');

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
      if (!result.ok) {
        setAiError(result.error || `Erreur serveur (${result.status})`);
        return;
      }
      if (result.data?.verdict) {
        setAiVerdict(result.data.verdict);
      }
    } finally {
      setAiLoading(false);
    }
  };

  const handleSiteAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = siteUrlInput.trim();
    if (!raw) return;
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
      if (!res.ok || !res.data?.report) {
        setSiteError(res.error || `Audit refusé (${res.status})`);
        return;
      }
      setSiteAudit(res.data.report);
    } finally {
      setSiteAuditing(false);
    }
  };

  const combinedSafety = aiVerdict
    ? Math.max(0, 100 - aiVerdict.dangerNormalized)
    : localResult
      ? Math.max(0, 100 - localResult.riskScore)
      : null;

  const gradeTone = (g: string) => {
    if (g === 'A+' || g === 'A') return 'text-[#38C693] border-[#38C693]/40 bg-[#121D18]';
    if (g === 'B' || g === 'C') return 'text-[#E8A849] border-[#E8A849]/40 bg-[#211B11]';
    return 'text-[#E05A47] border-[#E05A47]/40 bg-[#221412]';
  };

  return (
    <div className="space-y-6">
      {/* Clean Minimal Underline Sub-Tabs */}
      <div className="flex items-center gap-6 border-b border-[#26231F] px-1">
        <button
          type="button"
          onClick={() => setMode('phishing')}
          className={`inline-flex items-center gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'phishing'
              ? 'border-[#38C693] text-[#F2EFE9]'
              : 'border-transparent text-[#8E877C] hover:text-[#CFC8BC]'
          }`}
        >
          <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Anti-Phishing &amp; SMS</span>
        </button>

        <button
          type="button"
          onClick={() => setMode('site-audit')}
          className={`inline-flex items-center gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'site-audit'
              ? 'border-[#38C693] text-[#F2EFE9]'
              : 'border-transparent text-[#8E877C] hover:text-[#CFC8BC]'
          }`}
        >
          <Globe className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Audit En-têtes &amp; TLS (A+ à F)</span>
        </button>
      </div>

      {mode === 'phishing' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left: Input Form */}
          <section className="lg:col-span-7 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
            <div className="space-y-1">
              <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
                Inspecteur Anti-Phishing &amp; Liens suspects
              </h2>
              <p className="text-xs text-[#9B9488]">
                Analyse locale instantanée (homoglyphes IDN, IP brute, usurpation de marque, urgence) +
                scoring probabiliste calibré côté serveur.
              </p>
            </div>

            <form onSubmit={(e) => void handleAnalyze(e)} className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor="phishing-url" className="text-xs font-medium text-[#CFC8BC]">
                  URL ou lien reçu (optionnel)
                </label>
                <div className="relative">
                  <Link2
                    className="w-4 h-4 text-[#8E877C] absolute left-3.5 top-1/2 -translate-y-1/2"
                    aria-hidden="true"
                  />
                  <input
                    id="phishing-url"
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://exemple-verification-compte.xyz/login"
                    className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-2xl bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="phishing-msg" className="text-xs font-medium text-[#CFC8BC]">
                  Texte du SMS, email ou message reçu
                </label>
                <textarea
                  id="phishing-msg"
                  rows={4}
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder="Collez ici le texte suspect (ex: Colis bloqué, compte suspendu sous 24h, code OTP demandé...)"
                  className="w-full px-4 py-3 text-xs rounded-2xl bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
                />
              </div>

              <button
                type="submit"
                disabled={aiLoading || (!urlInput.trim() && !messageInput.trim())}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
              >
                {aiLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{aiLoading ? 'Analyse en cours...' : 'Analyser le risque'}</span>
              </button>
            </form>
          </section>

          {/* Right: Visual Verdict + Local Structural Signals */}
          <section className="lg:col-span-5 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
            {!localResult ? (
              <div className="h-full min-h-[240px] flex flex-col items-center justify-center gap-3 text-center text-[#8E877C]">
                <ShieldCheck className="w-8 h-8 text-[#38C693]/60" aria-hidden="true" />
                <p className="text-xs max-w-xs">
                  Collez un lien ou un message reçu pour inspecter sa structure sans jamais ouvrir le
                  site.
                </p>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex items-center gap-4">
                  <VisualRing value={combinedSafety ?? 50} size={88} strokeWidth={6} />
                  <div className="space-y-1 min-w-0">
                    <p className="text-xs font-mono uppercase text-[#8E877C]">Indice de sûreté</p>
                    <p className="font-display text-lg font-medium text-[#F2EFE9]">
                      {aiVerdict
                        ? aiVerdict.isPhishing
                          ? 'Phishing probable'
                          : 'Aucun piège majeur'
                        : localResult.riskScore >= 50
                          ? 'Signaux suspects détectés'
                          : 'Structure plutôt saine'}
                    </p>
                    {localResult.hostname && (
                      <p className="text-[11px] font-mono text-[#9B9488] truncate">
                        Hôte : {localResult.hostname}
                      </p>
                    )}
                  </div>
                </div>

                {aiLoading && (
                  <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center gap-2 text-xs text-[#9B9488]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[#38C693]" />
                    <span>Calcul de probabilité calibrée en cours...</span>
                  </div>
                )}

                {aiError && (
                  <div className="p-3.5 rounded-2xl bg-[#221614] border border-[#E05A47]/35 text-xs text-[#E8B4AC]">
                    {aiError}
                  </div>
                )}

                {aiVerdict && (
                  <div className="p-4 rounded-2xl bg-[#12110F] border border-[#38C693]/35 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#F2EFE9]">
                        {aiVerdict.attackVectorLabel} · {aiVerdict.dangerLabel}
                      </span>
                      <span
                        className={`font-mono font-semibold ${
                          aiVerdict.phishingProb >= 0.6
                            ? 'text-[#E05A47]'
                            : aiVerdict.phishingProb >= 0.3
                              ? 'text-[#E8A849]'
                              : 'text-[#38C693]'
                        }`}
                      >
                        P(phishing) {Math.round(aiVerdict.phishingProb * 100)}%
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-[#9B9488]">
                      Score danger {aiVerdict.dangerNormalized}/100 · Confiance{' '}
                      {Math.round(aiVerdict.phishingConfidence * 100)}%
                    </p>
                  </div>
                )}

                <div className="space-y-2">
                  <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                    Vérifications structurelles locales ({localResult.signals.length})
                  </p>
                  {localResult.signals.length === 0 ? (
                    <div className="flex items-center gap-2 text-xs text-[#38C693]">
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>Aucune anomalie syntaxique (HTTP, IP, IDN ou urgence) détectée.</span>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {localResult.signals.map((sig) => (
                        <li
                          key={sig.code}
                          className="p-3 rounded-xl bg-[#12110F] border border-[#26231F] flex items-start gap-2.5 text-xs"
                        >
                          {sig.severity === 'critical' || sig.severity === 'high' ? (
                            <ShieldAlert className="w-4 h-4 text-[#E05A47] shrink-0 mt-0.5" />
                          ) : (
                            <AlertTriangle className="w-4 h-4 text-[#E8A849] shrink-0 mt-0.5" />
                          )}
                          <div>
                            <p className="font-semibold text-[#F2EFE9]">{sig.label}</p>
                            <p className="text-[11px] text-[#9B9488] mt-0.5">{sig.detail}</p>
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
        /* Mode 2: Real Website Security Headers & TLS Auditor (SecurityHeaders / SSL Labs style) */
        <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-6">
          <div className="space-y-1">
            <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
              Auditeur d’En-têtes HTTP, HTTPS &amp; DNSSEC (Note A+ à F)
            </h2>
            <p className="text-xs text-[#9B9488]">
              Inspecte en direct HSTS, Content-Security-Policy, X-Frame-Options, COOP, DNSSEC et CAA
              de n’importe quel site public avant d’y saisir un mot de passe.
            </p>
          </div>

          <form onSubmit={(e) => void handleSiteAudit(e)} className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Globe
                className="w-4 h-4 text-[#8E877C] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={siteUrlInput}
                onChange={(e) => setSiteUrlInput(e.target.value)}
                placeholder="ex: cloudflare.com ou https://github.com"
                aria-label="Site web à auditer"
                className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] placeholder:text-[#756E64] focus:outline-none focus:border-[#38C693]"
              />
            </div>
            <button
              type="submit"
              disabled={siteAuditing || !siteUrlInput.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
            >
              {siteAuditing ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{siteAuditing ? 'Inspection TLS...' : 'Auditer le site'}</span>
            </button>
          </form>

          {siteError && (
            <div className="p-4 rounded-2xl bg-[#221614] border border-[#E05A47]/40 text-xs text-[#E8B4AC]">
              {siteError}
            </div>
          )}

          {siteAudit && (
            <div className="space-y-5">
              <div className="p-5 rounded-2xl bg-[#12110F] border border-[#26231F] flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                  <div
                    className={`w-16 h-16 rounded-2xl border flex items-center justify-center font-display text-3xl font-semibold ${gradeTone(
                      siteAudit.grade
                    )}`}
                  >
                    {siteAudit.grade}
                  </div>
                  <div className="space-y-1">
                    <p className="text-base font-semibold text-[#F2EFE9]">
                      {siteAudit.hostname || siteUrlInput}
                    </p>
                    <p className="text-xs font-mono text-[#9B9488]">
                      Score {siteAudit.score}/100 · HTTP {siteAudit.httpStatus || '—'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
                  <span className={siteAudit.httpsEnforced ? 'text-[#38C693]' : 'text-[#E05A47]'}>
                    HTTPS {siteAudit.httpsEnforced ? 'Actif' : 'Absent'}
                  </span>
                  <span className={siteAudit.dnssecValid ? 'text-[#38C693]' : 'text-[#E8A849]'}>
                    DNSSEC {siteAudit.dnssecValid ? 'Signé' : 'Non signé'}
                  </span>
                  <span className={siteAudit.hasCaa ? 'text-[#38C693]' : 'text-[#9B9488]'}>
                    CAA {siteAudit.hasCaa ? 'Actif' : 'Absent'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {siteAudit.checks.map((chk) => (
                  <div
                    key={chk.header}
                    className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-1.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#F2EFE9]">{chk.label}</span>
                      <span
                        className={`font-mono text-[11px] font-semibold ${
                          chk.strong
                            ? 'text-[#38C693]'
                            : chk.present
                              ? 'text-[#E8A849]'
                              : 'text-[#E05A47]'
                        }`}
                      >
                        {chk.strong ? 'Optimal' : chk.present ? 'Partiel' : 'Absent'}
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-[#9B9488] truncate">
                      {chk.header}: {chk.valuePreview}
                    </p>
                    <p className="text-[11px] text-[#CFC8BC]/85 leading-snug">{chk.advice}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
