import React, { useEffect, useMemo, useState } from 'react';
import {
  AtSign,
  CalendarClock,
  Check,
  CheckCircle2,
  CloudUpload,
  Copy,
  Database,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileCheck2,
  FileLock2,
  Fingerprint,
  HardDrive,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  LockOpen,
  Mail,
  Plane,
  Plus,
  RefreshCw,
  RotateCcw,
  ScanFace,
  Send,
  Shield,
  ShieldCheck,
  Smartphone,
  Trash2,
  Usb,
  Wifi,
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
  buildDriveBackupFileName,
  getNextDriveBackupLabelFr,
  type DriveBackupFrequency,
} from '../../utils/driveBackup';
import {
  copySecretWithAutoWipe,
  getLockoutRemainingSeconds,
  isLockedOut,
  MAX_ATTEMPTS_BEFORE_LOCKOUT,
} from '../../utils/hardening';
import {
  evaluateFido2Redundancy,
  getRoleLabelFr,
} from '../../utils/fido2SyncWizard';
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
  resolveBrokerDpoContact,
  type GdprEmailStage,
} from '../../utils/gdprAutomation';
import {
  analyzePassword,
  checkPasswordPwned,
  createVaultVerifier,
  decryptVaultPayload,
  encryptVaultPayload,
  generateExtensionPackage,
  generateGdprErasureLetter,
  generatePassphrase,
  generateSecurePassword,
  verifyVaultPassphrase,
  type PwnedCheckResult,
} from '../../utils/security';
import { CryptographicAuditTool } from '../CryptographicAuditTool';
import { Fido2SyncWizardModal } from '../Fido2SyncWizardModal';
import { FileSecurityTool } from '../FileSecurityTool';
import { NetworkAuditTool } from '../NetworkAuditTool';
import { OfflineResilienceCard } from '../OfflineResilienceCard';
import { PhishingInspectorTool } from '../PhishingInspectorTool';
import { UniversalTwoFactorTool } from '../UniversalTwoFactorTool';
import { VisualRing } from '../VisualRing';

interface ToolsViewProps {
  activeTool: ToolTab;
  onChangeTool: (tab: ToolTab) => void;
}

const ESSENTIAL_TOOL_TABS: Array<{
  id: ToolTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'passwords', label: 'Mots de passe', icon: KeyRound },
  { id: 'vault', label: 'Coffre-fort', icon: Lock },
  { id: 'network', label: 'Réseau & Tunnel', icon: Wifi },
];

const ADVANCED_TOOL_TABS: Array<{
  id: ToolTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'twofactor', label: 'Double sécurité', icon: Smartphone },
  { id: 'phishing', label: 'Liens suspects', icon: Link2 },
  { id: 'files', label: 'Fichiers', icon: FileCheck2 },
  { id: 'privacy', label: 'Vie privée', icon: EyeOff },
  { id: 'audit', label: 'Audit E2E', icon: ShieldCheck },
];

export function ToolsView({ activeTool, onChangeTool }: ToolsViewProps) {
  const isAdvancedActive = ADVANCED_TOOL_TABS.some((t) => t.id === activeTool);
  const [showAllTools, setShowAllTools] = useState(isAdvancedActive);

  useEffect(() => {
    if (isAdvancedActive) setShowAllTools(true);
  }, [isAdvancedActive]);

  const visibleTabs = showAllTools
    ? [...ESSENTIAL_TOOL_TABS, ...ADVANCED_TOOL_TABS]
    : ESSENTIAL_TOOL_TABS;

  return (
    <div className="space-y-8">
      {/* Calm Progressive Tool Switcher: 4 Essential tools by default, +4 Advanced on demand */}
      <div className="flex items-center justify-between gap-3 border-b border-[#26231F]">
        <div
          role="tablist"
          aria-label="Outils de sécurité"
          className="flex-1 min-w-0 flex items-center gap-5 sm:gap-6 overflow-x-auto px-1"
        >
          {visibleTabs.map((t) => {
            const Icon = t.icon;
            const selected = activeTool === t.id;
            return (
              <button
                key={t.id}
                role="tab"
                type="button"
                aria-selected={selected}
                onClick={() => onChangeTool(t.id)}
                className={`relative pb-3 inline-flex items-center gap-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selected ? 'text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#CFC8BC]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t.label}</span>
                {selected && (
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 inset-x-0 h-[2px] rounded-full bg-[#38C693]"
                  />
                )}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          data-testid="toggle-advanced-tools-btn"
          aria-expanded={showAllTools}
          onClick={() => setShowAllTools((prev) => !prev)}
          className="pl-3 pb-3 border-l border-[#26231F] text-xs font-medium text-[#8E877C] hover:text-[#38C693] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {showAllTools ? 'Vue simple' : '+ Plus d’outils'}
        </button>
      </div>

      {activeTool === 'passwords' && <PasswordTool />}
      {activeTool === 'twofactor' && <UniversalTwoFactorTool />}
      {activeTool === 'vault' && <VaultTool />}
      {activeTool === 'phishing' && <PhishingInspectorTool />}
      {activeTool === 'network' && <NetworkAuditTool />}
      {activeTool === 'files' && <FileSecurityTool />}
      {activeTool === 'privacy' && <PrivacyTool />}
      {activeTool === 'audit' && <CryptographicAuditTool onSelectTool={onChangeTool} />}
    </div>
  );
}

/* ============================================================================
   1. PASSWORDS TOOL (Entropy + HIBP k-Anonymity + CSPRNG Proof + Google CSV)
   ============================================================================ */
function PasswordTool() {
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
      title: ok ? 'Copié · effacé dans 30s' : 'Copie bloquée',
      severity: ok ? 'success' : 'warning',
    });
  };

  return (
    <div className="divide-y divide-[#221F1B]">
      <div className="pb-8 grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B]">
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
              placeholder="Tester un mot de passe"
              aria-label="Tester un mot de passe"
              className="w-full pl-4 pr-12 py-3 text-sm font-mono rounded-xl border border-[#26231F] bg-[#131210] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
            />
            <button
              type="button"
              onClick={() => setVisible((v) => !v)}
              aria-label={visible ? 'Masquer' : 'Afficher'}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 text-[#8E877C] cursor-pointer"
            >
              {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-5">
            {[
              { ok: analysis.checks.length, label: '12+' },
              { ok: analysis.checks.uppercase, label: 'A-Z' },
              { ok: analysis.checks.digits, label: '0-9' },
              { ok: analysis.checks.symbols, label: '#@!' },
            ].map((c) => (
              <span
                key={c.label}
                className={`inline-flex items-center gap-1.5 text-xs font-mono transition-colors ${
                  c.ok ? 'text-[#38C693] font-medium' : 'text-[#6E685F]'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    c.ok ? 'bg-[#38C693]' : 'bg-[#3A352E]'
                  }`}
                  aria-hidden="true"
                />
                <span>{c.label}</span>
              </span>
            ))}
          </div>

          {input.length > 0 && (
            <p className="text-[11px] font-mono text-[#9B9488] text-center">
              Cluster GPU :{' '}
              <span className="text-[#F2EFE9] font-semibold">
                {estimateCrackTimeFr(analysis.entropyBits).offlineFastHash}
              </span>
              {' · PBKDF2 : '}
              <span className="text-[#38C693] font-semibold">
                {estimateCrackTimeFr(analysis.entropyBits).offlinePbkdf2}
              </span>
            </p>
          )}

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => void handleCheckHibp()}
              disabled={!input || checkingPwned}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] disabled:opacity-45 cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{checkingPwned ? 'Vérification...' : 'Vérifier fuites (HIBP)'}</span>
            </button>

            {pwned && (
              <span
                className={`text-xs font-mono font-semibold ${
                  pwned.breached ? 'text-[#E05A47]' : 'text-[#38C693]'
                }`}
              >
                {pwned.breached ? `Fuite (${pwned.count.toLocaleString('fr-FR')}×)` : '0 fuite'}
              </span>
            )}
          </div>
        </section>

        {/* Generator — directly linked beside Analyzer */}
        <section className="pt-8 lg:pt-0 lg:pl-8 flex flex-col justify-between gap-5">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
              Générateur CSPRNG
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
                    genMode === m ? 'bg-[#1D1B18] text-[#F2EFE9]' : 'text-[#8E877C] hover:text-[#CFC8BC]'
                  }`}
                >
                  {m === 'random' ? 'Aléatoire' : 'Mots'}
                </button>
              ))}
            </div>
          </div>

          <div className="py-4 px-4 border-y border-[#221F1B] bg-[#131210]/70 flex items-center justify-between gap-3">
            <code className="text-sm sm:text-base font-mono break-all text-[#F2EFE9]">
              {generated}
            </code>
            <button
              type="button"
              onClick={() => void copyValue(generated)}
              aria-label="Copier le mot de passe"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] shrink-0 cursor-pointer"
            >
              <Copy className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <div className="space-y-3">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs font-mono text-[#9B9488]">
                <span>Longueur</span>
                <span>{length}</span>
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
                className="w-full accent-[#38C693]"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={provingGen}
                onClick={() => regenerateAndProve(genMode, length)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
              >
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{provingGen ? 'Vérification...' : 'Générer & prouver (0 fuite)'}</span>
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
                        ? 'Envoyé à Google / Chrome Passwords'
                        : supported
                          ? 'Confirmation navigateur annulée'
                          : 'Utilisez Export CSV Google ci-dessous',
                      severity: saved ? 'success' : 'info',
                    });
                  });
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#2F2B25] text-[#CFC8BC] hover:bg-[#191815] cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sauver dans Google</span>
              </button>
            </div>

            {proofReport && (
              <div className="pt-2.5 border-t border-[#38C693]/25 text-[11px] font-mono space-y-0.5">
                <p className="text-[#38C693] font-semibold">
                  Preuve validée · {proofReport.verifiedAt}
                </p>
                <p className="text-[#CFC8BC]">
                  {proofReport.passwordLength} car. · {proofReport.entropyBits} bits · Score{' '}
                  {proofReport.score}/100 · {proofReport.hibpBreachCount} fuite HIBP
                </p>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* 1-Tap Automated Weak Password Rotation + Google Password Manager CSV Handoff */}
      {(services.length > 0 || rotatedPasswords.length > 0) && (
        <section className="py-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Zap className="w-4 h-4 text-[#38C693] shrink-0" aria-hidden="true" />
              <div>
                <h2 className="font-display text-base font-medium text-[#F2EFE9]">
                  Rotation automatique &amp; Google Passwords
                </h2>
                <p className="text-xs text-[#8E877C]">
                  {weakCount > 0
                    ? `${weakCount} compte${weakCount > 1 ? 's' : ''} à renforcer`
                    : 'Tous vos comptes connectés sont forts'}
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
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium bg-[#F2EFE9] text-[#0E0D0C] cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Exporter CSV Google</span>
                  </button>
                  <button
                    type="button"
                    onClick={clearRotatedPasswords}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-full text-xs font-medium border border-[#2F2B25] text-[#9B9488] cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Purger RAM</span>
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => void handleAutoRotate()}
                disabled={weakCount === 0 || rotating}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] disabled:opacity-45 cursor-pointer"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${rotating ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Auto-régénérer ({weakCount})</span>
              </button>
            </div>
          </div>

          {rotatedPasswords.length > 0 && (
            <>
              <div className="divide-y divide-[#1C1A17] border-t border-[#1C1A17]">
                {rotatedPasswords.map((entry) => {
                  const urls = getServiceUrls(entry.serviceName);
                  return (
                    <div
                      key={entry.serviceId}
                      className="py-3 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-[#F2EFE9] truncate">
                          {entry.serviceName}{' '}
                          <span className="font-mono font-normal text-[#8E877C]">
                            · {entry.entropyBits} bits
                          </span>
                        </p>
                        <code className="text-xs font-mono text-[#38C693] break-all">
                          {entry.newPassword}
                        </code>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <a
                          href={urls.changeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          aria-label={`Ouvrir ${entry.serviceName}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#CFC8BC] hover:bg-[#191815]"
                        >
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        </a>
                        <button
                          type="button"
                          onClick={() => void copyValue(entry.newPassword)}
                          aria-label={`Copier mot de passe ${entry.serviceName}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#221F1B] text-[11px] text-[#8E877C]">
                <span>Importez le CSV dans Google Passwords pour synchroniser vos clés.</span>
                <a
                  href="https://passwords.google.com/options"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-[#38C693] hover:underline shrink-0"
                >
                  <span>Ouvrir Google Passwords</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              </div>
            </>
          )}
        </section>
      )}

      {/* Market-Best Additions: Seamless 2-Column Hairline Split (Secret Key | Email Alias) */}
      <div className="pt-7 grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-[#221F1B]">
        <section className="pb-7 lg:pb-0 lg:pr-8 space-y-3.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-[11px] font-mono text-[#38C693]">Double secret · 128 bits</p>
              <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
                Clé secrète locale
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setSecretKey128(generateLocalSecretKey())}
              aria-label="Régénérer la clé secrète 128 bits"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#9B9488] hover:text-white hover:bg-[#191815] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="py-3 px-3.5 border-y border-[#221F1B] bg-[#131210]/70 flex items-center justify-between gap-3">
            <code className="text-xs font-mono text-[#38C693] break-all">{secretKey128}</code>
            <button
              type="button"
              onClick={() => void copyValue(secretKey128)}
              aria-label="Copier la clé secrète 128 bits"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] shrink-0 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </section>

        <section className="pt-7 lg:pt-0 lg:pl-8 space-y-3.5">
          <div>
            <p className="text-[11px] font-mono text-[#38C693]">Anti-traçage par site</p>
            <h3 className="font-display text-lg font-medium text-[#F2EFE9]">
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
              className="sm:col-span-5 px-3.5 py-2 text-xs rounded-full bg-[#131210] border border-[#26231F] text-[#F2EFE9]"
            />
            <input
              type="text"
              value={aliasService}
              onChange={(e) => setAliasService(e.target.value)}
              placeholder="Service"
              aria-label="Service cible de l'alias"
              className="sm:col-span-4 px-3.5 py-2 text-xs rounded-full bg-[#131210] border border-[#26231F] text-[#F2EFE9]"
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
              className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white cursor-pointer"
            >
              <AtSign className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Créer</span>
            </button>
          </div>
          {generatedAlias && (
            <div className="py-2.5 px-3.5 border-y border-[#38C693]/35 bg-[#131210]/70 flex items-center justify-between gap-2">
              <code className="text-xs font-mono text-[#F2EFE9] break-all">{generatedAlias}</code>
              <button
                type="button"
                onClick={() => void copyValue(generatedAlias)}
                aria-label="Copier l'alias email"
                className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] shrink-0 cursor-pointer"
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

/* ============================================================================
   2. ENCRYPTED VAULT, FIDO2 HARDWARE KEY + PIN & GOOGLE DRIVE BACKUP
   ============================================================================ */
function VaultTool() {
  const {
    profile,
    services,
    brokers,
    alerts,
    vaultItems,
    googleWorkspaceConnected,
    signInWithGoogle,
    lockNonce,
    lockoutState,
    webAuthnAvailable,
    passkeyRegistered,
    pinEnabled,
    pinLength,
    biometricSimEnabled,
    hardwareKeys,
    requireHardwareKeyWithPin,
    removeHardwareKey,
    setRequireHardwareKeyWithPin,
    driveBackupConfig,
    driveBackups,
    driveBackupBusy,
    updateDriveBackupConfig,
    runEncryptedDriveBackup,
    refreshDriveBackups,
    restoreFromDriveBackup,
    travelModeEnabled,
    toggleTravelMode,
    openLockSetupModal,
    removePinLock,
    toggleBiometricSim,
    saveVaultVerifier,
    addVaultItem,
    deleteVaultItem,
    enablePasskeyLock,
    disablePasskeyLock,
    recordVaultLockoutFailure,
    resetVaultLockout,
    pushToast,
  } = useSecurity();

  const [passphrase, setPassphrase] = useState('');
  const [unlockedKey, setUnlockedKey] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [title, setTitle] = useState('');
  const [secretText, setSecretText] = useState('');
  const [decryptedMap, setDecryptedMap] = useState<Record<string, string>>({});

  // Step-by-Step Physical FIDO2 / WebAuthn Synchronization & Test Wizard
  const [fido2WizardOpen, setFido2WizardOpen] = useState(false);

  // Encrypted Google Drive Scheduled Backup + Mandatory Confirmation Modal
  const [backupKey, setBackupKey] = useState('');
  const [confirmDriveModalOpen, setConfirmDriveModalOpen] = useState(false);
  const [restoreTargetId, setRestoreTargetId] = useState<string | null>(null);
  const [restoreKey, setRestoreKey] = useState('');

  const fido2Redundancy = useMemo(() => evaluateFido2Redundancy(hardwareKeys), [hardwareKeys]);

  const hasVerifier = Boolean(profile.vaultVerifier);
  const lockedOut = isLockedOut(lockoutState, nowMs);
  const remainingSec = getLockoutRemainingSeconds(lockoutState, nowMs);

  useEffect(() => {
    if (lockNonce > 0) {
      setUnlockedKey(null);
      setDecryptedMap({});
      setPassphrase('');
    }
  }, [lockNonce]);

  useEffect(() => {
    if (!lockedOut) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [lockedOut]);

  const handleUnlockOrInit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockedOut || busy) return;
    if (passphrase.length < 10) {
      setError('10 caractères min.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (!hasVerifier) {
        const verifier = await createVaultVerifier(passphrase);
        await saveVaultVerifier(verifier);
        resetVaultLockout();
        setUnlockedKey(passphrase);
        setPassphrase('');
        pushToast({ title: 'Coffre AES-256 · 600k créé', severity: 'success' });
        return;
      }
      const ok = await verifyVaultPassphrase(passphrase, profile.vaultVerifier);
      if (!ok) {
        const nextLock = recordVaultLockoutFailure();
        setNowMs(Date.now());
        setError(
          `Clé incorrecte (${Math.min(nextLock.failedAttempts, MAX_ATTEMPTS_BEFORE_LOCKOUT)}/${MAX_ATTEMPTS_BEFORE_LOCKOUT})`
        );
        return;
      }
      resetVaultLockout();
      setUnlockedKey(passphrase);
      setPassphrase('');
    } finally {
      setBusy(false);
    }
  };

  const handleEncrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockedKey || !title.trim() || !secretText.trim()) return;
    const blob = await encryptVaultPayload(secretText, unlockedKey);
    await addVaultItem({
      title: title.trim(),
      category: 'note',
      fileName: `${title.trim().toLowerCase().replace(/\s+/g, '-')}.enc`,
      mimeType: 'text/plain',
      sizeBytes: new TextEncoder().encode(secretText).length,
      cipher: 'AES-256-GCM',
      iv: blob.iv,
      salt: blob.salt,
      ciphertext: blob.ciphertext,
    });
    setTitle('');
    setSecretText('');
  };

  const toggleDecrypt = async (id: string) => {
    if (!unlockedKey) return;
    if (decryptedMap[id]) {
      setDecryptedMap((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }
    const item = vaultItems.find((i) => i.id === id);
    if (!item) return;
    try {
      const plain = await decryptVaultPayload(
        { iv: item.iv, salt: item.salt, ciphertext: item.ciphertext },
        unlockedKey
      );
      setDecryptedMap((prev) => ({ ...prev, [id]: plain }));
    } catch {
      pushToast({ title: 'Déchiffrement refusé', severity: 'critical' });
    }
  };

  const handleRequestDriveUpload = () => {
    if (backupKey.trim().length < 10) {
      pushToast({
        title: 'Saisissez une clé de chiffrement Drive d’au moins 10 caractères',
        severity: 'warning',
      });
      return;
    }
    setConfirmDriveModalOpen(true);
  };

  const handleConfirmDriveUpload = async () => {
    if (!googleWorkspaceConnected) {
      setConfirmDriveModalOpen(false);
      await signInWithGoogle();
      return;
    }
    const res = await runEncryptedDriveBackup(backupKey.trim());
    if (res.ok) {
      setConfirmDriveModalOpen(false);
      setBackupKey('');
    }
  };

  const handleRestoreBackup = async (fileId: string) => {
    if (restoreKey.trim().length < 10) {
      pushToast({ title: 'Clé de déchiffrement (10+ car.) requise', severity: 'warning' });
      return;
    }
    const res = await restoreFromDriveBackup(fileId, restoreKey.trim());
    if (res.ok) {
      setRestoreTargetId(null);
      setRestoreKey('');
    }
  };

  const pendingBackupFileName = useMemo(() => buildDriveBackupFileName(new Date()), []);

  const securityConfigPanels = (
    <div className="space-y-6">
      {/* 1. Hardening Strip + PIN / Biometrics / Passkey / Travel Mode */}
      <div className="bg-[#161513] border border-[#2A2723] rounded-3xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-mono text-[#38C693]">
            {['AES-256-GCM · 600k', 'Zéro clair', 'Anti-bruteforce', 'Auto-lock 5m', 'Wipe 30s'].map(
              (item) => (
                <span key={item} className="inline-flex items-center gap-1.5">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#38C693]" aria-hidden="true" />
                  <span>{item}</span>
                </span>
              )
            )}
          </div>

          <button
            type="button"
            onClick={toggleTravelMode}
            aria-pressed={travelModeEnabled}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
              travelModeEnabled
                ? 'bg-[#E8A849]/15 text-[#E8A849] border border-[#E8A849]/40'
                : 'border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A]'
            }`}
          >
            <Plane className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{travelModeEnabled ? 'Mode Voyage actif' : 'Mode Voyage'}</span>
          </button>
        </div>

        {/* Access Lock Controls: PIN + Biometrics + Passkey */}
        <div className="pt-3 border-t border-[#26231F] flex flex-wrap items-center gap-2.5">
          {pinEnabled ? (
            <div className="inline-flex items-center gap-1 rounded-full bg-[#38C693]/15 pl-3.5 pr-1.5 py-1 text-xs font-medium text-[#38C693]">
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>PIN ({pinLength} chiffres)</span>
              <button
                type="button"
                onClick={removePinLock}
                aria-label="Supprimer le code PIN"
                className="ml-1 w-5 h-5 rounded-full inline-flex items-center justify-center hover:bg-[#38C693]/20 cursor-pointer"
              >
                <X className="w-3 h-3" aria-hidden="true" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={openLockSetupModal}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] transition-colors cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Définir code PIN</span>
            </button>
          )}

          <button
            type="button"
            onClick={toggleBiometricSim}
            aria-pressed={biometricSimEnabled}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
              biometricSimEnabled
                ? 'bg-[#38C693]/15 text-[#38C693]'
                : 'border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A]'
            }`}
          >
            <ScanFace className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{biometricSimEnabled ? 'Biométrie active' : 'Biométrie FaceID'}</span>
          </button>

          {webAuthnAvailable && (
            <button
              type="button"
              onClick={() => void (passkeyRegistered ? disablePasskeyLock() : enablePasskeyLock())}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
                passkeyRegistered
                  ? 'bg-[#38C693]/15 text-[#38C693]'
                  : 'border border-[#3A352E] text-[#CFC8BC]'
              }`}
            >
              <Fingerprint className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{passkeyRegistered ? 'Passkey active' : 'Passkey rapide'}</span>
            </button>
          )}
        </div>
      </div>

      {/* 2. Physical Hardware Security Key (WebAuthn / FIDO2) + PIN Dual-Factor & Encrypted Google Drive Backup */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Physical FIDO2 Key + PIN Dual Factor Configuration */}
        <section
          aria-label="Authentification clé physique WebAuthn FIDO2"
          className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4"
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#38C693]">
                <Usb className="w-3.5 h-3.5" aria-hidden="true" />
                <span>WebAuthn / FIDO2 · Anti-Phishing matériel</span>
              </div>
              <h3 className="font-display text-lg font-medium text-[#F2EFE9] mt-0.5">
                Clé physique FIDO2 + Code PIN
              </h3>
            </div>
            <span className="text-xs font-mono text-[#9B9488] shrink-0">
              {hardwareKeys.length} clé{hardwareKeys.length > 1 ? 's' : ''}
            </span>
          </div>

          <p className="text-xs text-[#9B9488]">
            Enregistrez une clé matérielle USB/NFC (YubiKey, Google Titan, Feitian) et exigez la
            double vérification PIN + Clé physique au déverrouillage de Vigilys.
          </p>

          {/* Dual-Factor Enforcement Toggle */}
          <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-xs font-semibold text-[#F2EFE9]">
                Exiger Clé physique FIDO2 + Code PIN
              </p>
              <p className="text-[11px] text-[#8E877C]">
                {hardwareKeys.length === 0
                  ? 'Enregistrez d’abord une clé matérielle ci-dessous.'
                  : !pinEnabled
                    ? 'Activez aussi un code PIN ci-dessus pour le double facteur complet.'
                    : 'Déverrouillage 2 étapes actif (PIN puis touche physique FIDO2).'}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={requireHardwareKeyWithPin}
              aria-label="Exiger Clé physique FIDO2 en plus du code PIN"
              disabled={hardwareKeys.length === 0}
              onClick={() => setRequireHardwareKeyWithPin(!requireHardwareKeyWithPin)}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-40 ${
                requireHardwareKeyWithPin ? 'bg-[#38C693]' : 'bg-[#2E2A25]'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-[#0E0D0C] transition-transform ${
                  requireHardwareKeyWithPin ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>

          {/* Redundancy Status & Step-by-Step Additional Key Wizard Launcher */}
          <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span
                className={`font-semibold ${
                  fido2Redundancy.level === 'hardened' || fido2Redundancy.level === 'redundant'
                    ? 'text-[#38C693]'
                    : fido2Redundancy.level === 'single'
                      ? 'text-[#E8A849]'
                      : 'text-[#CFC8BC]'
                }`}
              >
                {fido2Redundancy.headlineFr}
              </span>
              <span className="font-mono tabular-nums text-[11px] text-[#8E877C]">
                {fido2Redundancy.verifiedCount}/{fido2Redundancy.totalKeys} testée
                {fido2Redundancy.totalKeys > 1 ? 's' : ''}
              </span>
            </div>
            <p className="text-[11px] text-[#8E877C] leading-relaxed">
              {fido2Redundancy.guidanceFr}
            </p>
            <button
              type="button"
              disabled={!webAuthnAvailable}
              data-testid="open-fido2-wizard-vault"
              onClick={() => setFido2WizardOpen(true)}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-45"
            >
              <Usb className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {!webAuthnAvailable
                  ? 'WebAuthn non disponible sur ce navigateur'
                  : hardwareKeys.length > 0
                    ? 'Synchroniser et tester une clé additionnelle'
                    : 'Assistant pas-à-pas : synchroniser une clé FIDO2'}
              </span>
            </button>
          </div>

          {hardwareKeys.length > 0 && (
            <div className="space-y-2 pt-1" data-testid="vault-hardware-keys-list">
              {hardwareKeys.map((k) => {
                const isVerified =
                  k.lastTestVerdict === 'verified_hardware' ||
                  k.lastTestVerdict === 'verified_presence';
                return (
                  <div
                    key={k.id}
                    className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-semibold text-[#F2EFE9] truncate">{k.label}</p>
                      <p className="text-[11px] font-mono text-[#8E877C] truncate">
                        {getRoleLabelFr(k.role)} · {k.transports.join('/').toUpperCase() || 'FIDO2'} ·{' '}
                        <span className={isVerified ? 'text-[#38C693]' : 'text-[#E8A849]'}>
                          {isVerified
                            ? `Certifiée${typeof k.lastSignCount === 'number' ? ` #${k.lastSignCount}` : ''}`
                            : 'À tester'}
                        </span>
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => removeHardwareKey(k.id)}
                      aria-label={`Supprimer ${k.label}`}
                      className="w-7 h-7 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#E05A47] cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <Fido2SyncWizardModal
          open={fido2WizardOpen}
          onClose={() => setFido2WizardOpen(false)}
        />

        {/* Encrypted Scheduled Google Drive Backup (drive.file) */}
        <section
          aria-label="Export régulier chiffré vers Google Drive"
          className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4"
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-[#38C693]">
                <HardDrive className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Google Drive · AES-256-GCM Zéro Connaissance</span>
              </div>
              <h3 className="font-display text-lg font-medium text-[#F2EFE9] mt-0.5">
                Export régulier vers Google Drive
              </h3>
            </div>
            <button
              type="button"
              onClick={() => void refreshDriveBackups()}
              disabled={driveBackupBusy}
              aria-label="Actualiser les sauvegardes Drive"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] hover:text-[#38C693] cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${driveBackupBusy ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            </button>
          </div>

          <p className="text-xs text-[#9B9488]">
            Sauvegardez automatiquement toutes vos données Vigilys chiffrées localement avant envoi
            dans votre dossier privé <code className="font-mono text-[#CFC8BC]">Vigilys Backups</code>.
          </p>

          {/* Schedule Controls */}
          <div className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-xs font-semibold text-[#F2EFE9]">Export régulier planifié</p>
                <p className="text-[11px] font-mono text-[#8E877C]">
                  {getNextDriveBackupLabelFr(driveBackupConfig)}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={driveBackupConfig.enabled}
                aria-label="Activer l'export régulier Google Drive"
                onClick={() =>
                  updateDriveBackupConfig({ enabled: !driveBackupConfig.enabled })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                  driveBackupConfig.enabled ? 'bg-[#38C693]' : 'bg-[#2E2A25]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-[#0E0D0C] transition-transform ${
                    driveBackupConfig.enabled ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="flex items-center gap-1.5">
              {(
                [
                  { id: 'manual', label: 'Manuel' },
                  { id: 'daily', label: 'Quotidien' },
                  { id: 'weekly', label: 'Hebdomadaire' },
                ] as Array<{ id: DriveBackupFrequency; label: string }>
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => updateDriveBackupConfig({ frequency: opt.id })}
                  className={`flex-1 py-1.5 rounded-full text-[11px] font-medium transition-colors cursor-pointer ${
                    driveBackupConfig.frequency === opt.id
                      ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                      : 'bg-[#0E0D0C] border border-[#26231F] text-[#9B9488] hover:text-[#F2EFE9]'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* Export Form -> triggers explicit confirmation modal */}
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="password"
              value={backupKey}
              onChange={(e) => setBackupKey(e.target.value)}
              placeholder="Clé de chiffrement Drive (10+ car.)"
              aria-label="Clé de chiffrement de la sauvegarde Google Drive"
              className="flex-1 px-3.5 py-2 text-xs rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
            <button
              type="button"
              disabled={driveBackupBusy}
              onClick={handleRequestDriveUpload}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              {driveBackupBusy ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CloudUpload className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>Exporter sur Drive</span>
            </button>
          </div>

          {driveBackupConfig.lastBackupAtIso && (
            <p className="text-[11px] font-mono text-[#8E877C]">
              Dernier export : {driveBackupConfig.lastBackupFileName || 'archive chiffrée'} ·{' '}
              {new Date(driveBackupConfig.lastBackupAtIso).toLocaleString('fr-FR', {
                day: '2-digit',
                month: 'short',
                hour: '2-digit',
                minute: '2-digit',
              })}
            </p>
          )}

          {/* Listed Encrypted Drive Backups + 1-Click Restore */}
          {driveBackups.length > 0 && (
            <div className="space-y-2 pt-2 border-t border-[#26231F]">
              <p className="text-[10px] font-mono uppercase text-[#8E877C]">
                Archives chiffrées sur Drive ({driveBackups.length})
              </p>
              <div className="space-y-2 max-h-40 overflow-y-auto pr-1">
                {driveBackups.slice(0, 6).map((b) => (
                  <div
                    key={b.id}
                    className="p-2.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-mono text-[11px] text-[#F2EFE9] truncate">{b.name}</p>
                        <p className="text-[10px] font-mono text-[#8E877C]">
                          {Math.max(1, Math.round(b.sizeBytes / 1024))} Ko ·{' '}
                          {new Date(b.modifiedTime).toLocaleDateString('fr-FR')}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          setRestoreTargetId(restoreTargetId === b.id ? null : b.id)
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-medium border border-[#3A352E] text-[#CFC8BC] hover:border-[#38C693] hover:text-[#38C693] cursor-pointer shrink-0"
                      >
                        <RotateCcw className="w-3 h-3" aria-hidden="true" />
                        <span>Restaurer</span>
                      </button>
                    </div>

                    {restoreTargetId === b.id && (
                      <div className="flex gap-2">
                        <input
                          type="password"
                          value={restoreKey}
                          onChange={(e) => setRestoreKey(e.target.value)}
                          placeholder="Clé de déchiffrement"
                          aria-label="Clé pour restaurer l'archive Drive"
                          className="flex-1 px-3 py-1.5 text-[11px] rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
                        />
                        <button
                          type="button"
                          disabled={driveBackupBusy}
                          onClick={() => void handleRestoreBackup(b.id)}
                          className="px-3 py-1.5 rounded-full text-[11px] font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                        >
                          Déchiffrer
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* 3. Offline Emergency Paper Kit & GF(256) Shamir Secret Sharing (2-of-3 / 3-of-5) */}
      <OfflineResilienceCard />

      {/* Mandatory Explicit User Confirmation Modal Before Uploading to Google Drive */}
      {confirmDriveModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Confirmer l'export chiffré vers Google Drive"
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
        >
          <div className="w-full max-w-md bg-[#161513] border border-[#2E2A25] rounded-3xl p-6 space-y-5 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-1">
                <h3 className="font-display text-xl font-medium text-[#F2EFE9]">
                  Confirmer l’export Google Drive
                </h3>
                <p className="text-xs text-[#9B9488]">
                  Vos données sont chiffrées dans votre navigateur avant tout transfert. Google ne
                  pourra jamais en lire le contenu.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setConfirmDriveModalOpen(false)}
                aria-label="Fermer"
                className="text-[#8E877C] hover:text-[#F2EFE9] cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="rounded-2xl bg-[#12110F] border border-[#26231F] p-4 space-y-2 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-[#8E877C]">Dossier Drive</span>
                <span className="text-[#F2EFE9]">Vigilys Backups</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#8E877C]">Fichier</span>
                <span className="text-[#38C693] truncate">{pendingBackupFileName}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#8E877C]">Chiffrement</span>
                <span className="text-[#F2EFE9]">AES-256-GCM · PBKDF2 600k</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#8E877C]">Données incluses</span>
                <span className="text-[#F2EFE9]">
                  {services.length} apps · {brokers.length} RGPD · {alerts.length} alertes ·{' '}
                  {vaultItems.length} coffre
                </span>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[#26231F]">
              <button
                type="button"
                onClick={() => setConfirmDriveModalOpen(false)}
                className="px-4 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
              >
                Annuler
              </button>
              <button
                type="button"
                disabled={driveBackupBusy}
                onClick={() => void handleConfirmDriveUpload()}
                className="inline-flex items-center gap-2 px-5 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] cursor-pointer disabled:opacity-50"
              >
                {driveBackupBusy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <CloudUpload className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>
                  {googleWorkspaceConnected
                    ? 'Chiffrer et envoyer sur Drive'
                    : 'Connecter Google Drive'}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );

  if (travelModeEnabled) {
    return (
      <div className="space-y-6">
        {securityConfigPanels}
        <section className="max-w-lg mx-auto bg-[#161513] border border-[#E8A849]/40 rounded-3xl p-8 flex flex-col items-center gap-4 text-center">
          <div className="w-14 h-14 rounded-full bg-[#E8A849]/15 text-[#E8A849] flex items-center justify-center">
            <Plane className="w-6 h-6" aria-hidden="true" />
          </div>
          <h2 className="font-display text-2xl font-medium text-[#F2EFE9]">
            Mode Voyage activé
          </h2>
          <p className="text-xs text-[#9B9488] max-w-sm">
            Vos secrets du coffre chiffré sont masqués sur cet appareil pendant vos déplacements.
            Désactivez le Mode Voyage ci-dessus pour y accéder de nouveau.
          </p>
        </section>
      </div>
    );
  }

  if (!unlockedKey) {
    return (
      <div className="space-y-6">
        {securityConfigPanels}
        <section className="max-w-md mx-auto bg-[#161513] border border-[#2A2723] rounded-3xl p-8 flex flex-col items-center gap-6 text-center">
          <div className="w-16 h-16 rounded-full bg-[#38C693]/15 text-[#38C693] flex items-center justify-center">
            <Lock className="w-7 h-7" aria-hidden="true" />
          </div>
          <h2 className="font-display text-2xl font-medium text-[#F2EFE9]">
            {hasVerifier ? 'Déverrouiller le coffre' : 'Créer le coffre chiffré'}
          </h2>
          <form onSubmit={(e) => void handleUnlockOrInit(e)} className="w-full space-y-3">
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={lockedOut || busy}
              placeholder="Phrase maîtresse (10+ car.)"
              aria-label="Phrase maîtresse"
              className="w-full px-4 py-3 text-sm rounded-2xl border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9] focus:outline-none focus:border-[#38C693] disabled:opacity-50"
            />
            {lockedOut ? (
              <p className="text-xs font-mono text-[#E05A47]">
                Pause anti-bruteforce · {remainingSec}s
              </p>
            ) : error ? (
              <p className="text-xs text-[#E05A47]">{error}</p>
            ) : null}
            <button
              type="submit"
              disabled={lockedOut || busy}
              className="w-full py-3 rounded-full text-sm font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Dérivation 600k...' : hasVerifier ? 'Ouvrir' : 'Activer AES-256'}
            </button>
          </form>
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {securityConfigPanels}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form
          onSubmit={(e) => void handleEncrypt(e)}
          className="lg:col-span-5 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4"
        >
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-medium text-[#F2EFE9]">Chiffrer</h2>
            <button
              type="button"
              onClick={() => {
                setUnlockedKey(null);
                setDecryptedMap({});
              }}
              aria-label="Refermer le coffre"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] cursor-pointer"
            >
              <LockOpen className="w-4 h-4 text-[#38C693]" />
            </button>
          </div>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Titre"
            aria-label="Titre du secret"
            className="w-full px-3.5 py-2.5 text-sm rounded-2xl border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
          />
          <textarea
            rows={4}
            value={secretText}
            onChange={(e) => setSecretText(e.target.value)}
            placeholder="Note ou clé à chiffrer localement"
            aria-label="Contenu à chiffrer"
            className="w-full px-3.5 py-2.5 text-sm rounded-2xl border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
          />
          <button
            type="submit"
            className="w-full py-2.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
          >
            Chiffrer AES-256
          </button>
        </form>

        <div className="lg:col-span-7 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-4">
          <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
            Coffre ({vaultItems.length})
          </h2>
          {vaultItems.length === 0 ? (
            <div className="py-12 flex flex-col items-center gap-2 text-[#8E877C]">
              <FileLock2 className="w-6 h-6" aria-hidden="true" />
              <span className="text-xs">Vide</span>
            </div>
          ) : (
            <div className="space-y-3">
              {vaultItems.map((item) => (
                <div
                  key={item.id}
                  className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2"
                >
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-sm font-semibold text-[#F2EFE9] truncate">
                      {item.title}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void toggleDecrypt(item.id)}
                        aria-label={decryptedMap[item.id] ? 'Masquer' : 'Déchiffrer'}
                        className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] cursor-pointer"
                      >
                        {decryptedMap[item.id] ? (
                          <EyeOff className="w-3.5 h-3.5" />
                        ) : (
                          <Eye className="w-3.5 h-3.5" />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => void deleteVaultItem(item.id)}
                        aria-label={`Supprimer ${item.title}`}
                        className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#E05A47] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  {decryptedMap[item.id] && (
                    <pre className="text-xs font-mono whitespace-pre-wrap p-3 rounded-xl bg-[#0E0D0C] border border-[#26231F] text-[#CFC8BC]">
                      {decryptedMap[item.id]}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/* ============================================================================
   7. UNIFIED PRIVACY TOOL (Bouclier Web MV3 + Courtiers RGPD Art. 17 + Social)
   ============================================================================ */
function PrivacyTool() {
  const {
    profile,
    brokers,
    socialAudits,
    googleWorkspaceConnected,
    signInWithGoogle,
    updateExtensionConfig,
    enableAllExtensionRules,
    addCustomBroker,
    updateBrokerStatus,
    removeBroker,
    runBrokerAutoScan,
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

  const [customBroker, setCustomBroker] = useState('');
  const [customDpoMap, setCustomDpoMap] = useState<Record<string, string>>({});
  const [scanningBrokers, setScanningBrokers] = useState(false);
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

  // Automatic Gmail reply verification when panel opens and pending dispatches exist
  useEffect(() => {
    const hasPending = brokers.some((b) => b.status !== 'removed' && gdprDispatches[b.id]);
    if (googleWorkspaceConnected && hasPending && !gdprSyncingReplies) {
      void syncGdprGmailReplies();
    }
    // Run on mount / workspace connect only
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [googleWorkspaceConnected]);

  const [customBlockDomain, setCustomBlockDomain] = useState('');
  const [customAllowDomain, setCustomAllowDomain] = useState('');
  const [showChromeSteps, setShowChromeSteps] = useState(false);

  const chromeBundlePreview = useMemo(
    () =>
      buildChromeAdblockExtensionBundle(
        profile.extensionRules,
        profile.extensionBlocklist,
        profile.extensionAllowlist
      ),
    [profile.extensionRules, profile.extensionBlocklist, profile.extensionAllowlist]
  );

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
    const bundle = buildChromeAdblockExtensionBundle(
      effectiveRules,
      profile.extensionBlocklist,
      profile.extensionAllowlist
    );
    const blob = new Blob([new Uint8Array(bundle.zipBytes)], { type: 'application/zip' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = bundle.fileName;
    a.click();
    URL.revokeObjectURL(url);
    setShowChromeSteps(true);
    pushToast({
      title: `Extension Chrome MV3 prête (${bundle.totalRulesCount} règles anti-pub) · Décompressez et chargez dans chrome://extensions`,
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
      pushToast({ title: 'Copie bloquée', severity: 'warning' });
    }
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

  const handlePrepareFullAutoGdpr = async () => {
    if (brokers.length === 0) {
      setScanningBrokers(true);
      try {
        await runBrokerAutoScan(false);
      } finally {
        setScanningBrokers(false);
      }
      pushToast({
        title: 'Courtiers détectés · cliquez à nouveau sur RGPD Full Auto pour confirmer les envois',
        severity: 'info',
      });
      return;
    }

    const targets = prepareGdprTargets();
    if (targets.length === 0) {
      pushToast({
        title:
          removedBrokerCount === brokers.length
            ? 'Tous les courtiers sont déjà effacés à 100%'
            : 'Renseignez une adresse DPO sur les courtiers personnalisés',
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
        title: 'Renseignez l’adresse email DPO de ce courtier pour envoyer via Gmail',
        severity: 'warning',
      });
      return;
    }
    setPendingGdprConfirm(targets);
  };

  const handleConfirmSendGdpr = async () => {
    if (pendingGdprConfirm.length === 0) return;
    if (!googleWorkspaceConnected) {
      await signInWithGoogle();
      return;
    }
    const batch = pendingGdprConfirm.map(({ brokerId, dpoEmail, stage }) => ({
      brokerId,
      dpoEmail,
      stage,
    }));
    const res = await sendGdprAutoBatch(batch);
    if (res.needsReauth) {
      await signInWithGoogle();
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
      {/* Unified Chrome / Brave / Edge Manifest V3 Ad-Blocker & Anti-Tracker Extension Builder */}
      <section
        data-testid="chrome-adblock-builder"
        className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5"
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
              <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                Extension Chrome Anti-Pub &amp; Anti-Traqueurs (MV3)
              </h2>
              <p className="text-xs text-[#9B9488]">
                Archive complète prête pour Chrome / Brave / Edge :{' '}
                <strong className="font-mono text-[#38C693]">
                  {chromeBundlePreview.totalRulesCount} règles natives
                </strong>{' '}
                + masquage cosmétique CSS + compteur en barre d’outils.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {activeCount < 6 && (
              <button
                type="button"
                onClick={() => void enableAllExtensionRules()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#F2EFE9] hover:bg-[#1F1D1A] cursor-pointer whitespace-nowrap"
              >
                <Zap className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                <span>Tout activer</span>
              </button>
            )}
            <button
              type="button"
              onClick={downloadChromeExtensionZip}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] hover:bg-[#49D3A2] text-[#0E0D0C] cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Installer sur Chrome (.zip)</span>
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
                    ? 'bg-[#38C693]/12 border-[#38C693]/35 text-[#38C693]'
                    : 'bg-[#12110F] border-[#26231F] text-[#8E877C]'
                }`}
              >
                <Shield className="w-5 h-5" aria-hidden="true" />
                <span className="text-xs font-medium text-[#F2EFE9]">{rule.label}</span>
              </button>
            );
          })}
        </div>

        {/* Custom Blocklist / Allowlist Quick Controls */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[#26231F]">
          <form onSubmit={handleAddBlockDomain} className="flex gap-2">
            <input
              type="text"
              value={customBlockDomain}
              onChange={(e) => setCustomBlockDomain(e.target.value)}
              placeholder="Bloquer un domaine (ex: regie-pub.fr)"
              aria-label="Domaine supplémentaire à bloquer"
              className="flex-1 px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
            <button
              type="submit"
              className="px-3.5 py-2 rounded-full text-xs font-medium bg-[#1F1D1A] border border-[#3A352E] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer shrink-0"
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
              className="flex-1 px-3.5 py-2 text-xs font-mono rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
            />
            <button
              type="submit"
              className="px-3.5 py-2 rounded-full text-xs font-medium bg-[#1F1D1A] border border-[#3A352E] text-[#F2EFE9] hover:border-[#38C693] cursor-pointer shrink-0"
            >
              + Autoriser
            </button>
          </form>
        </div>

        {/* Direct 3-Step Chrome Installation Guide */}
        <div className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[10px] font-mono uppercase text-[#38C693]">
              Installation directe dans Google Chrome ({showChromeSteps ? 'Archive téléchargée' : '30 secondes'})
            </span>
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText('chrome://extensions');
                  pushToast({ title: 'chrome://extensions copié · collez dans la barre Chrome', severity: 'info' });
                } catch {
                  // ignore
                }
              }}
              className="text-[11px] font-mono text-[#CFC8BC] hover:text-[#38C693] cursor-pointer"
            >
              Copier chrome://extensions
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs text-[#9B9488]">
            <p>
              <strong className="text-[#F2EFE9] font-mono">1.</strong> Cliquez sur{' '}
              <strong className="text-[#F2EFE9]">Installer sur Chrome (.zip)</strong> puis
              décompressez le dossier.
            </p>
            <p>
              <strong className="text-[#F2EFE9] font-mono">2.</strong> Ouvrez{' '}
              <code className="text-[#38C693]">chrome://extensions</code> et activez{' '}
              <strong className="text-[#F2EFE9]">Mode développeur</strong>.
            </p>
            <p>
              <strong className="text-[#F2EFE9] font-mono">3.</strong> Cliquez sur{' '}
              <strong className="text-[#F2EFE9]">Charger l’extension non empaquetée</strong> et
              choisissez le dossier.
            </p>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Data Brokers RGPD Full-Auto Pipeline (Gmail Send + Reply Tracking -> 100% Erasure) */}
        <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
                RGPD Full Auto ({removedBrokerCount}/{brokers.length} effacés)
              </h2>
              <p className="text-[11px] font-mono text-[#8E877C] mt-0.5">
                Envoi réel via Gmail, relances automatiques & suivi des confirmations DPO jusqu’à
                effacement total.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {brokers.length > 0 && (
                <button
                  type="button"
                  onClick={() => void syncGdprGmailReplies()}
                  disabled={gdprSyncingReplies}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer disabled:opacity-50"
                >
                  {gdprSyncingReplies ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Mail className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
                  )}
                  <span>Vérifier réponses</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handlePrepareFullAutoGdpr()}
                disabled={scanningBrokers || gdprSending}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] cursor-pointer disabled:opacity-50"
              >
                {scanningBrokers || gdprSending ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>
                  {scanningBrokers
                    ? 'Détection...'
                    : brokers.length === 0
                      ? 'Détecter courtiers'
                      : 'RGPD Full Auto'}
                </span>
              </button>
            </div>
          </div>

          {/* Total Erasure Progress Bar + Incogni-style Recurring Anti-Re-Listing Sweep */}
          {brokers.length > 0 && (
            <div className="space-y-2.5">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-[#9B9488]">Progression effacement total</span>
                  <span className={erasurePct === 100 ? 'text-[#38C693] font-semibold' : 'text-[#F2EFE9]'}>
                    {erasurePct}% ({removedBrokerCount}/{brokers.length})
                  </span>
                </div>
                <div className="h-2 rounded-full bg-[#0E0D0C] border border-[#26231F] overflow-hidden">
                  <div
                    className="h-full rounded-full bg-[#38C693] transition-all duration-300"
                    style={{ width: `${erasurePct}%` }}
                  />
                </div>
              </div>
              <GdprRecurringSweepStrip />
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
                      ? 'bg-[#38C693]/15 text-[#38C693] cursor-default'
                      : 'bg-[#1F1D1A] text-[#CFC8BC] hover:bg-[#2B2823]'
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
              className="flex-1 px-3.5 py-2 text-xs rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
            />
            <button
              type="submit"
              aria-label="Ajouter courtier"
              className="w-9 h-9 rounded-full inline-flex items-center justify-center bg-[#F2EFE9] text-[#0E0D0C] cursor-pointer"
            >
              <Plus className="w-4 h-4" />
            </button>
          </form>

          {brokers.length === 0 ? (
            <div className="py-6 flex flex-col items-center gap-2 text-[#8E877C]">
              <Database className="w-5 h-5" aria-hidden="true" />
              <span className="text-xs">
                Aucun courtier suivi · cliquez sur « Détecter courtiers » pour lancer l’effacement
                RGPD.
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
                    className="p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-[#F2EFE9] truncate">{b.name}</p>
                        <p className="text-[11px] font-mono text-[#8E877C] truncate">
                          {b.status === 'removed' ? (
                            <span className="text-[#38C693]">Effacé à 100%</span>
                          ) : b.status === 'verifying' ? (
                            <span className="text-[#E8A849]">Réponse DPO en cours</span>
                          ) : dispatch ? (
                            <span className="text-[#38C693]">
                              Envoyé Gmail ({stageLabelFr(dispatch.stage)})
                            </span>
                          ) : b.status === 'requested' ? (
                            'Demande Art. 17 en cours'
                          ) : (
                            'Exposé'
                          )}
                          {contact ? ` · ${contact.dpoEmail}` : ''}
                        </p>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {b.status !== 'removed' && (
                          <button
                            type="button"
                            onClick={() => handlePrepareSingleBrokerSend(b.id)}
                            disabled={gdprSending}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-[#38C693]/15 text-[#38C693] hover:bg-[#38C693] hover:text-[#0E0D0C] transition-colors cursor-pointer"
                          >
                            <Send className="w-3 h-3" aria-hidden="true" />
                            <span>{nextActionLabel}</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleCopyRgpd(b.id)}
                          aria-label={`Copier lettre RGPD ${b.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void updateBrokerStatus(
                              b.id,
                              b.status === 'exposed' ? 'requested' : 'removed'
                            )
                          }
                          aria-label={`Confirmer effacement ${b.name}`}
                          className={`w-8 h-8 rounded-full inline-flex items-center justify-center cursor-pointer ${
                            b.status === 'removed'
                              ? 'bg-[#38C693]/15 text-[#38C693]'
                              : 'bg-[#38C693] text-[#0E0D0C]'
                          }`}
                        >
                          <Check className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void removeBroker(b.id)}
                          aria-label={`Supprimer ${b.name}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#E05A47] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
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
                        className="w-full px-3 py-1.5 text-[11px] font-mono rounded-xl border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9] placeholder:text-[#756E64]"
                      />
                    )}

                    {dispatch?.replySnippet && (
                      <p className="text-[11px] text-[#CFC8BC] bg-[#161513] border border-[#26231F] rounded-xl px-3 py-2 leading-snug">
                        <span className="font-mono text-[#38C693]">Réponse Gmail : </span>
                        {dispatch.replySnippet}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Explicit User Confirmation Modal before Sending Real Gmail RGPD Emails */}
        {pendingGdprConfirm.length > 0 && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirmer l'envoi des demandes RGPD via Gmail"
            className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-lg bg-[#161513] border border-[#2E2A25] rounded-3xl p-6 space-y-5 shadow-2xl">
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1">
                  <h3 className="font-display text-xl font-medium text-[#F2EFE9]">
                    Confirmer l’envoi Gmail RGPD ({pendingGdprConfirm.length})
                  </h3>
                  <p className="text-xs text-[#9B9488]">
                    {googleWorkspaceConnected
                      ? 'Vérifiez les destinataires DPO ci-dessous avant l’envoi réel depuis votre compte Gmail.'
                      : 'Connectez votre compte Google pour autoriser l’envoi réel de ces courriers RGPD depuis Gmail.'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setPendingGdprConfirm([])}
                  aria-label="Fermer la confirmation"
                  className="text-[#8E877C] hover:text-[#F2EFE9] cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="max-h-60 overflow-y-auto space-y-2 pr-1">
                {pendingGdprConfirm.map((item) => (
                  <div
                    key={item.brokerId}
                    className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-semibold text-[#F2EFE9] truncate">{item.brokerName}</p>
                      <p className="font-mono text-[11px] text-[#38C693] truncate">
                        {item.dpoEmail}
                      </p>
                    </div>
                    <span className="text-[11px] font-mono text-[#CFC8BC] shrink-0">
                      {stageLabelFr(item.stage)}
                    </span>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-[#26231F]">
                <button
                  type="button"
                  onClick={() => setPendingGdprConfirm([])}
                  className="px-4 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
                >
                  Annuler
                </button>
                <button
                  type="button"
                  disabled={gdprSending}
                  onClick={() => void handleConfirmSendGdpr()}
                  className="inline-flex items-center gap-2 px-5 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] cursor-pointer disabled:opacity-50"
                >
                  {gdprSending ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {googleWorkspaceConnected
                      ? `Confirmer et envoyer (${pendingGdprConfirm.length})`
                      : 'Connecter Google & Gmail'}
                  </span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Social Privacy Switches */}
        <section className="bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-lg font-medium text-[#F2EFE9]">
              Audit Social ({socialAudits.length})
            </h2>
            {unhardenedSocialCount > 0 && (
              <button
                type="button"
                onClick={() => void hardenAllSocialChecks()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Tout durcir ({unhardenedSocialCount})</span>
              </button>
            )}
          </div>

          <div className="flex flex-wrap gap-1.5">
            {Object.keys(SOCIAL_PLATFORM_TEMPLATES).map((platform) => {
              const active = socialAudits.some((s) => s.platform === platform);
              return (
                <button
                  key={platform}
                  type="button"
                  disabled={active}
                  onClick={() => void addSocialPlatformAudit(platform)}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-medium cursor-pointer ${
                    active
                      ? 'bg-[#38C693]/15 text-[#38C693] cursor-default'
                      : 'bg-[#1F1D1A] text-[#CFC8BC] hover:bg-[#2B2823]'
                  }`}
                >
                  {active ? <Check className="w-3 h-3" /> : <Plus className="w-3 h-3" />}
                  <span>{platform}</span>
                </button>
              );
            })}
          </div>

          {socialAudits.length === 0 ? (
            <div className="py-6 flex flex-col items-center gap-2 text-[#8E877C]">
              <EyeOff className="w-5 h-5" aria-hidden="true" />
              <span className="text-xs">Sélectionnez un réseau à durcir</span>
            </div>
          ) : (
            <div className="space-y-2.5">
              {socialAudits.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => void hardenSocialCheck(c.id)}
                  className="w-full p-3.5 rounded-2xl bg-[#12110F] border border-[#26231F] flex items-center justify-between gap-3 text-left cursor-pointer hover:border-[#3A352E]"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-mono text-[#8E877C]">{c.platform}</p>
                    <p className="text-sm font-medium text-[#F2EFE9] truncate">{c.settingName}</p>
                  </div>
                  <span
                    className={`w-7 h-7 rounded-full inline-flex items-center justify-center shrink-0 ${
                      c.hardened
                        ? 'bg-[#38C693] text-[#0E0D0C]'
                        : 'border border-[#3A352E] text-transparent'
                    }`}
                  >
                    <Check className="w-3.5 h-3.5" />
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

const GDPR_RESWEEP_KEY = 'vigilys_gdpr_resweep_days_v1';

function GdprRecurringSweepStrip() {
  const [days, setDays] = useState<0 | 30 | 90>(() => {
    try {
      const raw = Number(localStorage.getItem(GDPR_RESWEEP_KEY));
      return raw === 30 || raw === 90 ? raw : 90;
    } catch {
      return 90;
    }
  });

  const selectCadence = (next: 0 | 30 | 90) => {
    setDays(next);
    try {
      localStorage.setItem(GDPR_RESWEEP_KEY, String(next));
    } catch {
      // ignore
    }
  };

  const nextDateLabel = useMemo(() => {
    if (days === 0) return 'Désactivé';
    const d = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
    return d.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short', year: 'numeric' });
  }, [days]);

  return (
    <div className="p-3 rounded-2xl bg-[#12110F] border border-[#26231F] flex flex-wrap items-center justify-between gap-2 text-[11px]">
      <div className="flex items-center gap-2 min-w-0">
        <CalendarClock className="w-3.5 h-3.5 text-[#38C693] shrink-0" aria-hidden="true" />
        <span className="text-[#CFC8BC]">
          Re-contrôle anti-réinscription :{' '}
          <strong className="font-mono text-[#38C693]">{nextDateLabel}</strong>
        </span>
      </div>
      <div className="flex items-center gap-1 font-mono">
        {([30, 90, 0] as const).map((opt) => (
          <button
            key={opt}
            type="button"
            onClick={() => selectCadence(opt)}
            className={`px-2 py-0.5 rounded-full cursor-pointer transition-colors ${
              days === opt
                ? 'bg-[#38C693] text-[#0E0D0C] font-semibold'
                : 'bg-[#1F1D1A] text-[#9B9488] hover:text-[#F2EFE9]'
            }`}
          >
            {opt === 0 ? 'Off' : `${opt}j`}
          </button>
        ))}
      </div>
    </div>
  );
}

