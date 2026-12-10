import React, { useMemo, useState } from 'react';
import {
  AtSign,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  X,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../../context/SecurityContext';
import {
  copySecretWithAutoWipe,
} from '../../utils/hardening';
import {
  estimateCrackTimeFr,
  generateLocalSecretKey,
  generateScopedEmailAlias,
} from '../../utils/marketSecurityTools';
import {
  buildGooglePasswordsCsv,
  getServiceUrls,
  saveToBrowserPasswordManager,
  verifyRegeneratedPasswordProof,
  type PasswordProofReport,
} from '../../utils/passwordHandoff';
import {
  analyzePassword,
  checkPasswordPwned,
  generatePassphrase,
  generateSecurePassword,
  type PwnedCheckResult,
} from '../../utils/security';
import { VisualRing } from '../VisualRing';

export function PasswordTool() {
  const {
    profile,
    services,
    rotatedPasswords,
    clearRotatedPasswords,
    autoRegenerateWeakPasswords,
    pushToast,
    logPasswordBreachAlert,
  } = useSecurity();

  const [input, setInput] = useState('');
  const [visible, setVisible] = useState(false);
  const [pwned, setPwned] = useState<PwnedCheckResult | null>(null);
  const [checkingPwned, setCheckingPwned] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [proofReport, setProofReport] = useState<PasswordProofReport | null>(null);
  const [provingGen, setProvingGen] = useState(false);

  const [genMode, setGenMode] = useState<'random' | 'phrase'>('random');
  const [length, setLength] = useState(20);
  const [secretKey128, setSecretKey128] = useState(() => generateLocalSecretKey());
  const [aliasService, setAliasService] = useState('Instagram');
  const [aliasBaseEmail, setAliasBaseEmail] = useState(
    () => profile.email || profile.monitoredIdentifiers[0] || ''
  );
  const [generatedAlias, setGeneratedAlias] = useState<string>('');
  const [generated, setGenerated] = useState(() =>
    generateSecurePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    })
  );

  const analysis = useMemo(() => analyzePassword(input), [input]);
  const weakCount = useMemo(
    () => services.filter((s) => s.passwordStrength !== 'strong' || s.passwordReused).length,
    [services]
  );

  const regenerateAndProve = (nextMode = genMode, nextLen = length) => {
    setProvingGen(true);
    const val =
      nextMode === 'random'
        ? generateSecurePassword({
            length: nextLen,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            excludeAmbiguous: true,
          })
        : generatePassphrase(Math.max(4, Math.min(7, Math.round(nextLen / 3))), '-', true);
    setGenerated(val);
    void verifyRegeneratedPasswordProof(val)
      .then((res) => {
        setProofReport(res);
        pushToast({
          title: res.verifiedSafe
            ? `Clé générée · ${res.entropyBits} bits · 0 fuite`
            : 'Vérification terminée',
          severity: res.verifiedSafe ? 'success' : 'warning',
        });
      })
      .finally(() => setProvingGen(false));
  };

  const handleCheckHibp = async () => {
    if (!input) return;
    setCheckingPwned(true);
    try {
      const res = await checkPasswordPwned(input);
      setPwned(res);
      if (res.breached) {
        await logPasswordBreachAlert(`Hash ${res.hashPrefix}…`, res.count);
      }
    } finally {
      setCheckingPwned(false);
    }
  };

  const handleAutoRotate = async () => {
    setRotating(true);
    try {
      await autoRegenerateWeakPasswords();
    } finally {
      setRotating(false);
    }
  };

  const copyValue = async (val: string) => {
    const ok = await copySecretWithAutoWipe(val);
    pushToast({
      title: ok ? 'Copié · effacé du presse-papiers dans 30s' : 'Copie bloquée par le navigateur',
      severity: ok ? 'success' : 'warning',
    });
  };

  return (
    <div className="divide-y divide-[var(--border-subtle)]">
      <div className="pb-8 grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--border-subtle)]">
        {/* Analyzer */}
        <section className="pb-8 lg:pb-0 lg:pr-8 flex flex-col items-center gap-5">
          <VisualRing
            value={input.length > 0 ? analysis.score : null}
            size={124}
            strokeWidth={7.5}
            sublabel={input.length > 0 ? `${Math.round(analysis.entropyBits)} bits` : 'Tester'}
          />

          <div className="w-full relative">
            <input
              type={visible ? 'text' : 'password'}
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                setPwned(null);
              }}
              placeholder="Tester la robustesse d’un mot de passe"
              aria-label="Tester un mot de passe"
              className="w-full pl-4 pr-12 py-3 text-sm font-mono rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
            <button
              type="button"
              onClick={() => setVisible((v) => !v)}
              aria-label={visible ? 'Masquer' : 'Afficher'}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 text-[var(--text-muted)] cursor-pointer"
            >
              {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-5">
            {[
              { ok: analysis.checks.length, label: '12+ car.' },
              { ok: analysis.checks.uppercase, label: 'Majuscules' },
              { ok: analysis.checks.digits, label: 'Chiffres' },
              { ok: analysis.checks.symbols, label: 'Symboles' },
            ].map((c) => (
              <span
                key={c.label}
                className={`inline-flex items-center gap-1.5 text-xs font-mono transition-colors ${
                  c.ok ? 'text-[var(--accent)] font-medium' : 'text-[var(--text-muted)]'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    c.ok ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)]'
                  }`}
                  aria-hidden="true"
                />
                <span>{c.label}</span>
              </span>
            ))}
          </div>

          {input.length > 0 && (
            <p className="text-[11px] font-mono text-[var(--text-muted)] text-center">
              Attaque rapide :{' '}
              <span className="text-[var(--text-primary)] font-semibold">
                {estimateCrackTimeFr(analysis.entropyBits).offlineFastHash}
              </span>
              {' · PBKDF2 : '}
              <span className="text-[var(--accent)] font-semibold">
                {estimateCrackTimeFr(analysis.entropyBits).offlinePbkdf2}
              </span>
            </p>
          )}

          <div className="flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => void handleCheckHibp()}
              disabled={!input || checkingPwned}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] disabled:opacity-45 cursor-pointer transition-colors"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{checkingPwned ? 'Vérification…' : 'Vérifier les fuites (HIBP)'}</span>
            </button>

            {pwned && (
              <span
                className={`text-xs font-mono font-semibold ${
                  pwned.breached ? 'text-[var(--danger)]' : 'text-[var(--accent)]'
                }`}
              >
                {pwned.breached
                  ? `Exposé (${pwned.count.toLocaleString('fr-FR')} fois)`
                  : 'Aucune fuite connue'}
              </span>
            )}
          </div>
        </section>

        {/* Generator */}
        <section className="pt-8 lg:pt-0 lg:pl-8 flex flex-col justify-between gap-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Générateur local sécurisé
            </h2>
            <div className="flex items-center gap-1">
              {(['random', 'phrase'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => {
                    setGenMode(m);
                    regenerateAndProve(m, length);
                  }}
                  className={`px-3 py-1 rounded-full text-xs font-medium cursor-pointer transition-colors ${
                    genMode === m
                      ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] font-semibold'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {m === 'random' ? 'Aléatoire' : 'Mots'}
                </button>
              ))}
            </div>
          </div>

          <div className="py-4 px-4 border-y border-[var(--border-subtle)] bg-[var(--bg-surface)] rounded-xl flex items-center justify-between gap-3">
            <code className="text-sm sm:text-base font-mono break-all text-[var(--text-primary)]">
              {generated}
            </code>
            <button
              type="button"
              onClick={() => void copyValue(generated)}
              aria-label="Copier le mot de passe"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[var(--accent)] text-[var(--accent-contrast)] shrink-0 cursor-pointer"
            >
              <Copy className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <div className="space-y-3">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs font-mono text-[var(--text-muted)]">
                <span>Longueur</span>
                <span>{length} caractères</span>
              </div>
              <input
                type="range"
                min={12}
                max={32}
                value={length}
                aria-label="Longueur du mot de passe"
                onChange={(e) => {
                  const n = Number(e.target.value);
                  setLength(n);
                  setProofReport(null);
                  const val =
                    genMode === 'random'
                      ? generateSecurePassword({
                          length: n,
                          uppercase: true,
                          lowercase: true,
                          digits: true,
                          symbols: true,
                          excludeAmbiguous: true,
                        })
                      : generatePassphrase(Math.max(4, Math.min(7, Math.round(n / 3))), '-', true);
                  setGenerated(val);
                }}
                className="w-full accent-[var(--accent)]"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={provingGen}
                onClick={() => regenerateAndProve(genMode, length)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] cursor-pointer disabled:opacity-50"
              >
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{provingGen ? 'Vérification…' : 'Générer et vérifier (HIBP)'}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  void saveToBrowserPasswordManager(
                    profile.email || profile.monitoredIdentifiers[0] || 'compte',
                    generated,
                    'Vigilys'
                  ).then(({ supported, saved }) => {
                    pushToast({
                      title: saved
                        ? 'Envoyé au gestionnaire du navigateur'
                        : supported
                          ? 'Confirmation navigateur annulée'
                          : 'Utilisez Export CSV Google ci-dessous',
                      severity: saved ? 'success' : 'info',
                    });
                  });
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Enregistrer dans le navigateur</span>
              </button>
            </div>

            {proofReport && (
              <div className="pt-2.5 border-t border-[var(--accent)]/30 text-[11px] font-mono space-y-0.5">
                <p className="text-[var(--accent)] font-semibold">
                  Vérifié · {proofReport.verifiedAt}
                </p>
                <p className="text-[var(--text-secondary)]">
                  {proofReport.passwordLength} car. · {proofReport.entropyBits} bits · Score{' '}
                  {proofReport.score}/100 · {proofReport.hibpBreachCount} fuite
                  {proofReport.hibpBreachCount > 1 ? 's' : ''} HIBP
                </p>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Weak Password Rotation Helper + Google Passwords CSV Export */}
      {(services.length > 0 || rotatedPasswords.length > 0) && (
        <section className="py-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Zap className="w-4 h-4 text-[var(--accent)] shrink-0" aria-hidden="true" />
              <div>
                <h2 className="font-display text-base font-medium text-[var(--text-primary)]">
                  Renouvellement de mots de passe &amp; Export CSV
                </h2>
                <p className="text-xs text-[var(--text-muted)]">
                  {weakCount > 0
                    ? `${weakCount} compte${weakCount > 1 ? 's' : ''} à renouveler — préparez vos nouveaux mots de passe puis appliquez-les sur chaque site.`
                    : 'Tous vos comptes suivis ont un mot de passe fort.'}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {rotatedPasswords.length > 0 && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      const csv = buildGooglePasswordsCsv(rotatedPasswords);
                      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = 'vigilys-google-passwords.csv';
                      a.click();
                      URL.revokeObjectURL(url);
                      pushToast({ title: 'CSV Google Passwords exporté', severity: 'success' });
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium bg-[var(--text-primary)] text-[var(--bg-canvas)] cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Exporter CSV Google</span>
                  </button>
                  <button
                    type="button"
                    onClick={clearRotatedPasswords}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-full text-xs font-medium border border-[var(--border-strong)] text-[var(--text-muted)] cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Effacer de la mémoire</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => void handleAutoRotate()}
                disabled={weakCount === 0 || rotating}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[var(--accent)] text-[var(--accent-contrast)] disabled:opacity-45 cursor-pointer"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${rotating ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Préparer ({weakCount})</span>
              </button>
            </div>
          </div>

          {rotatedPasswords.length > 0 && (
            <>
              <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
                {rotatedPasswords.map((entry) => {
                  const urls = getServiceUrls(entry.serviceName);
                  return (
                    <div
                      key={entry.serviceId}
                      className="py-3 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-[var(--text-primary)] truncate">
                          {entry.serviceName}{' '}
                          <span className="font-mono font-normal text-[var(--text-muted)]">
                            · {entry.entropyBits} bits
                          </span>
                        </p>
                        <code className="text-xs font-mono text-[var(--accent)] break-all">
                          {entry.newPassword}
                        </code>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <a
                          href={urls.changeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          aria-label={`Ouvrir ${entry.serviceName}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                        >
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        </a>
                        <button
                          type="button"
                          onClick={() => void copyValue(entry.newPassword)}
                          aria-label={`Copier mot de passe ${entry.serviceName}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--accent)] text-[var(--accent-contrast)] cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-subtle)] text-[11px] text-[var(--text-muted)]">
                <span>Importez le CSV dans votre gestionnaire de mots de passe après mise à jour.</span>
                <a
                  href="https://passwords.google.com/options"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-[var(--accent)] hover:underline shrink-0"
                >
                  <span>Ouvrir Google Passwords</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </>
          )}
        </section>
      )}

      {/* Secret Key 128-bit & Scoped Email Alias */}
      <div className="pt-7 grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[var(--border-subtle)]">
        <section className="pb-7 lg:pb-0 lg:pr-8 space-y-3.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono text-[var(--accent)]">Clé aléatoire · 128 bits</p>
              <h3 className="font-display text-lg font-medium text-[var(--text-primary)]">
                Clé secrète locale
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setSecretKey128(generateLocalSecretKey())}
              aria-label="Régénérer la clé secrète 128 bits"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="py-3 px-3.5 border border-[var(--border-subtle)] rounded-xl bg-[var(--bg-surface)] flex items-center justify-between gap-3">
            <code className="text-xs font-mono text-[var(--accent)] break-all">{secretKey128}</code>
            <button
              type="button"
              onClick={() => void copyValue(secretKey128)}
              aria-label="Copier la clé secrète 128 bits"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--accent)] text-[var(--accent-contrast)] shrink-0 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </section>

        <section className="pt-7 lg:pt-0 lg:pl-8 space-y-3.5">
          <div>
            <p className="text-[11px] font-mono text-[var(--accent)]">Anti-pistage par service</p>
            <h3 className="font-display text-lg font-medium text-[var(--text-primary)]">
              Alias email unique
            </h3>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
            <input
              type="email"
              value={aliasBaseEmail}
              onChange={(e) => setAliasBaseEmail(e.target.value)}
              placeholder="Votre email"
              aria-label="Email de base pour l'alias"
              className="sm:col-span-5 px-3.5 py-2 text-xs rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
            />
            <input
              type="text"
              value={aliasService}
              onChange={(e) => setAliasService(e.target.value)}
              placeholder="Service"
              aria-label="Service cible de l'alias"
              className="sm:col-span-4 px-3.5 py-2 text-xs rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
            />
            <button
              type="button"
              onClick={() => {
                const res = generateScopedEmailAlias(
                  aliasBaseEmail || profile.email || 'utilisateur@gmail.com',
                  aliasService || 'service'
                );
                if (res?.alias) setGeneratedAlias(res.alias);
              }}
              className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold bg-[var(--text-primary)] text-[var(--bg-canvas)] hover:opacity-90 cursor-pointer"
            >
              <AtSign className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Créer</span>
            </button>
          </div>
          {generatedAlias && (
            <div className="py-2.5 px-3.5 border border-[var(--accent)]/40 rounded-xl bg-[var(--bg-surface)] flex items-center justify-between gap-2">
              <code className="text-xs font-mono text-[var(--text-primary)] break-all">
                {generatedAlias}
              </code>
              <button
                type="button"
                onClick={() => void copyValue(generatedAlias)}
                aria-label="Copier l'alias email"
                className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[var(--accent)] text-[var(--accent-contrast)] shrink-0 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

export default PasswordTool;
