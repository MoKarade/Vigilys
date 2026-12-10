import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileText,
  KeyRound,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { copySecretWithAutoWipe } from '../utils/hardening';
import { generateLocalSecretKey } from '../utils/marketSecurityTools';
import {
  buildOfflineEmergencyKitText,
  reconstructSecretShamir,
  splitSecretShamir,
  type ShamirShare,
} from '../utils/shamirSecret';

export function OfflineResilienceCard() {
  const { profile, hardwareKeys, driveBackupConfig, isAppLocked, pushToast } = useSecurity();

  const [mode, setMode] = useState<'split' | 'reconstruct'>('split');
  const [secretInput, setSecretInput] = useState('');
  const [scheme, setScheme] = useState<'2of3' | '3of5'>('2of3');
  const [shares, setShares] = useState<ShamirShare[]>([]);
  const [splitError, setSplitError] = useState<string | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const [shareInputs, setShareInputs] = useState<string[]>(['', '', '']);
  const [reconstructedSecret, setReconstructedSecret] = useState<string | null>(null);
  const [reconstructError, setReconstructError] = useState<string | null>(null);

  // Clear reconstructed secret & sensitive inputs on lock or unmount
  useEffect(() => {
    if (isAppLocked) {
      setReconstructedSecret(null);
      setSecretInput('');
      setShares([]);
      setShareInputs(['', '', '']);
    }
  }, [isAppLocked]);

  useEffect(() => {
    return () => {
      setReconstructedSecret(null);
      setSecretInput('');
      setShares([]);
    };
  }, []);

  const handleDownloadEmergencyKit = () => {
    const localSecretKey = generateLocalSecretKey();
    const content = buildOfflineEmergencyKitText({
      displayName: profile.displayName,
      email: profile.email,
      localSecretKey,
      driveFolderName: 'Vigilys Backups',
      lastBackupFileName: driveBackupConfig.lastBackupFileName,
      hardwareKeyLabels: hardwareKeys.map((k) => k.label),
    });

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = `vigilys-fiche-secours-hors-ligne-${new Date().toISOString().slice(0, 10)}.txt`;
      a.click();
      pushToast({
        title: 'Fiche de secours papier téléchargée (à imprimer puis supprimer du dossier Téléchargements)',
        severity: 'success',
      });
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  const handleSplit = (e: React.FormEvent) => {
    e.preventDefault();
    setSplitError(null);
    try {
      const [k, n] = scheme === '3of5' ? [3, 5] : [2, 3];
      const generated = splitSecretShamir(secretInput, n, k);
      setShares(generated);
      pushToast({
        title: `Secret fractionné en ${n} parts Shamir (${k} requises pour reconstituer)`,
        severity: 'success',
      });
    } catch (err) {
      setShares([]);
      setSplitError(err instanceof Error ? err.message : 'Erreur lors du fractionnement.');
    }
  };

  const handleReconstruct = (e: React.FormEvent) => {
    e.preventDefault();
    setReconstructError(null);
    setReconstructedSecret(null);
    try {
      const recovered = reconstructSecretShamir(shareInputs);
      setReconstructedSecret(recovered);
      pushToast({ title: 'Secret reconstitué hors-ligne avec succès', severity: 'success' });
    } catch (err) {
      setReconstructError(
        err instanceof Error ? err.message : 'Impossible de reconstituer le secret.'
      );
    }
  };

  const copyShare = async (idx: number, code: string) => {
    const ok = await copySecretWithAutoWipe(code);
    if (ok) {
      setCopiedIdx(idx);
      pushToast({ title: `Part Shamir #${idx} copiée · effacée dans 30s`, severity: 'info' });
      window.setTimeout(() => setCopiedIdx((c) => (c === idx ? null : c)), 1800);
    } else {
      pushToast({ title: 'Copie bloquée', severity: 'warning' });
    }
  };

  const copyRecoveredSecret = async () => {
    if (!reconstructedSecret) return;
    const ok = await copySecretWithAutoWipe(reconstructedSecret);
    pushToast({
      title: ok ? 'Secret reconstitué copié · effacé dans 30s' : 'Copie bloquée',
      severity: ok ? 'success' : 'warning',
    });
  };

  return (
    <section
      aria-label="Résilience hors-ligne, Fiche de secours et Partage de Shamir"
      data-testid="offline-resilience-card"
      className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5"
    >
      {/* Top Row: Emergency Paper Kit */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 border-b border-[#E7E1D6] dark:border-[#26231F]">
        <div className="space-y-1 max-w-2xl">
          <div className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
            <Layers className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Continuité &amp; Anti-perte totale · Cryptographie GF(256)</span>
          </div>
          <h3 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
            Kit de Secours Hors-Ligne &amp; Partage de Secret de Shamir
          </h3>
          <p className="text-xs text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
            Protégez-vous contre l’oubli, le vol ou la perte de votre appareil : imprimez votre
            fiche papier de secours ou fractionnez votre phrase maîtresse en{' '}
            <strong className="text-[#1F1D1A] dark:text-[#F2EFE9]">3 parts mathématiques</strong> (1
            part seule ne révèle rien, 2 parts quelconques suffisent à tout récupérer hors-ligne).
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadEmergencyKit}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-full text-xs font-semibold bg-[#1F1D1A] text-white hover:bg-[#332F29] dark:bg-[#F2EFE9] dark:text-[#0E0D0C] dark:hover:bg-white transition-colors cursor-pointer shrink-0"
        >
          <FileText className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Fiche de secours papier (.txt)</span>
        </button>
      </div>

      {/* Mode Switcher: Split vs Reconstruct */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center p-1 rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#E7E1D6] dark:border-[#26231F]">
          <button
            type="button"
            onClick={() => setMode('split')}
            className={`px-3.5 py-1.5 rounded-full text-xs font-medium cursor-pointer transition-colors ${
              mode === 'split'
                ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] font-semibold'
                : 'text-[#5C554D] dark:text-[#A39B8F]'
            }`}
          >
            Fractionner un secret
          </button>
          <button
            type="button"
            onClick={() => setMode('reconstruct')}
            className={`px-3.5 py-1.5 rounded-full text-xs font-medium cursor-pointer transition-colors ${
              mode === 'reconstruct'
                ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] font-semibold'
                : 'text-[#5C554D] dark:text-[#A39B8F]'
            }`}
          >
            Reconstituer (récupération)
          </button>
        </div>

        {mode === 'split' && (
          <div className="inline-flex items-center gap-1.5 text-xs font-mono">
            {(
              [
                { id: '2of3', label: '2 parts sur 3 (Recommandé)' },
                { id: '3of5', label: '3 parts sur 5' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setScheme(opt.id)}
                className={`px-3 py-1 rounded-full cursor-pointer transition-colors ${
                  scheme === opt.id
                    ? 'bg-[#1F5E43]/15 text-[#1F5E43] border border-[#1F5E43]/35 dark:bg-[#38C693]/15 dark:text-[#38C693] dark:border-[#38C693]/35'
                    : 'bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] text-[#5C554D] dark:text-[#A39B8F]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Mode 1: Split Secret */}
      {mode === 'split' ? (
        <div className="space-y-4">
          <form onSubmit={handleSplit} className="flex flex-col sm:flex-row gap-2">
            <input
              type="password"
              value={secretInput}
              onChange={(e) => setSecretInput(e.target.value)}
              placeholder="Phrase maîtresse ou clé Drive à protéger (100 % local, jamais envoyée)..."
              aria-label="Secret à fractionner en parts Shamir"
              className="flex-1 px-4 py-2.5 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
            <button
              type="submit"
              disabled={secretInput.trim().length < 4}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-45 shrink-0"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Générer les parts</span>
            </button>
          </form>

          {splitError && (
            <div
              role="alert"
              className="p-3 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 flex items-center gap-2 text-xs text-[#B83824] dark:text-[#E8B4AC]"
            >
              <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{splitError}</span>
            </div>
          )}

          {shares.length > 0 && (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                <span>
                  Distribuez ces {shares.length} parts dans des lieux séparés ({shares[0].threshold}{' '}
                  requises) :
                </span>
                <button
                  type="button"
                  onClick={() => {
                    const txt = shares
                      .map(
                        (s) =>
                          `Part #${s.index}/${s.total} (seuil ${s.threshold}) — À conserver séparément :\n${s.code}`
                      )
                      .join('\n\n');
                    const blob = new Blob([txt], { type: 'text/plain;charset=utf-8' });
                    const url = URL.createObjectURL(blob);
                    try {
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `vigilys-parts-shamir-${scheme}.txt`;
                      a.click();
                    } finally {
                      URL.revokeObjectURL(url);
                    }
                  }}
                  className="inline-flex items-center gap-1 text-[#1F5E43] dark:text-[#38C693] hover:underline cursor-pointer"
                >
                  <Download className="w-3 h-3" aria-hidden="true" />
                  <span>Télécharger les parts</span>
                </button>
              </div>
              <div className="grid grid-cols-1 gap-2">
                {shares.map((s) => (
                  <div
                    key={s.index}
                    className="p-3 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <p className="text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
                        Part #{s.index} sur {s.total}
                      </p>
                      <code className="text-xs font-mono text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                        {s.code}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() => void copyShare(s.index, s.code)}
                      aria-label={`Copier la part Shamir ${s.index}`}
                      className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-white dark:bg-[#1F1D1A] border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#38C693] cursor-pointer shrink-0"
                    >
                      {copiedIdx === s.index ? (
                        <Check className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        /* Mode 2: Reconstruct Secret */
        <form onSubmit={handleReconstruct} className="space-y-3">
          <div className="grid grid-cols-1 gap-2">
            {shareInputs.map((val, idx) => (
              <input
                key={idx}
                type="text"
                value={val}
                onChange={(e) => {
                  const next = [...shareInputs];
                  next[idx] = e.target.value;
                  setShareInputs(next);
                }}
                placeholder={`Collez la part Shamir #${idx + 1} (ex: VG-S23-1-...) ${
                  idx === 2 ? '(optionnelle en mode 2/3)' : ''
                }`}
                aria-label={`Part Shamir ${idx + 1}`}
                className="w-full px-4 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
              />
            ))}
          </div>

          <button
            type="submit"
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Reconstituer le secret hors-ligne</span>
          </button>

          {reconstructError && (
            <div
              role="alert"
              className="p-3 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/35 dark:border-[#E05A47]/40 flex items-center gap-2 text-xs text-[#B83824] dark:text-[#E8B4AC]"
            >
              <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{reconstructError}</span>
            </div>
          )}

          {reconstructedSecret && (
            <div className="p-4 rounded-2xl bg-[#EFF9F4] dark:bg-[#121D18] border border-[#1F5E43]/40 dark:border-[#38C693]/40 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-[10px] font-mono uppercase text-[#1F5E43] dark:text-[#38C693]">
                  Secret reconstitué avec succès
                </p>
                <code className="text-sm font-mono text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                  {reconstructedSecret}
                </code>
              </div>
              <button
                type="button"
                onClick={() => void copyRecoveredSecret()}
                className="px-3 py-1.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer shrink-0"
              >
                Copier
              </button>
            </div>
          )}
        </form>
      )}
    </section>
  );
}
