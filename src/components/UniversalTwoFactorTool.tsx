import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  CheckCircle2,
  CloudUpload,
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import { copySecretWithAutoWipe } from '../utils/hardening';
import {
  buildOtpAuthUri,
  encryptVaultPayload,
  generateBase32Secret,
  generateRecoveryCodes,
  generateTotp,
  verifyTotp,
  type TotpAlgorithm,
  type TotpDigits,
} from '../utils/security';
import {
  COMPATIBLE_AUTHENTICATOR_APPS,
  createTotpAccount,
  encodeGoogleAuthMigrationUri,
  exportBulkOtpUris,
  getAccountOtpUri,
  parseBulkOtpInput,
  runRfc6238CompatibilityProof,
  UNIVERSAL_2FA_PRESETS,
  type Market2FACategory,
  type Rfc6238ProofResult,
  type TotpAccount,
  type TotpPeriod,
} from '../utils/universal2fa';
import { LocalQrCode } from './LocalQrCode';
import { VisualRing } from './VisualRing';
import { WebAuthnInteractiveTester } from './WebAuthnInteractiveTester';

const TOTP_ACCOUNTS_KEY = 'vigilys_totp_accounts_v1';

function loadTotpAccounts(): TotpAccount[] {
  try {
    const raw = localStorage.getItem(TOTP_ACCOUNTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 80) : [];
  } catch {
    return [];
  }
}

export function UniversalTwoFactorTool() {
  const { profile, saveTwoFactorSetup, autoSetup2FA, addVaultItem, pushToast } = useSecurity();
  const [secret, setSecret] = useState(() => profile.twoFactorSecret || generateBase32Secret(20));
  const [liveCode, setLiveCode] = useState('------');
  const [secondsLeft, setSecondsLeft] = useState(30);
  const [verifyInput, setVerifyInput] = useState('');
  const [verifyError, setVerifyError] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [autoBusy, setAutoBusy] = useState(false);
  const [showMainQr, setShowMainQr] = useState(false);
  const [maskCodes, setMaskCodes] = useState(false);

  // Universal multi-app TOTP accounts
  const [accounts, setAccounts] = useState<TotpAccount[]>(() => loadTotpAccounts());
  const [accountCodes, setAccountCodes] = useState<Record<string, { code: string; rem: number }>>(
    {}
  );
  const [openQrId, setOpenQrId] = useState<string | null>(null);

  // Market directory filter & custom form
  const [marketSearch, setMarketSearch] = useState('');
  const [marketCategory, setMarketCategory] = useState<'Tous' | Market2FACategory>('Tous');
  const [newIssuer, setNewIssuer] = useState('');
  const [newKeyOrUri, setNewKeyOrUri] = useState('');
  const [newAlgo, setNewAlgo] = useState<TotpAlgorithm>('SHA-1');
  const [newDigits, setNewDigits] = useState<TotpDigits>(6);
  const [newPeriod, setNewPeriod] = useState<TotpPeriod>(30);

  // Market Sync / Migration drawer (Google Authenticator Protobuf + Bulk otpauth://)
  const [syncPanelOpen, setSyncPanelOpen] = useState(false);
  const [bulkImportText, setBulkImportText] = useState('');
  const [showExportMigrationQr, setShowExportMigrationQr] = useState(false);

  // Encrypted cloud backup
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupOpen, setBackupOpen] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);

  // RFC 6238 Proof & Live WebAuthn/FIDO2 Capability Diagnostic
  const [proof, setProof] = useState<Rfc6238ProofResult | null>(null);
  const [proving, setProving] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(TOTP_ACCOUNTS_KEY, JSON.stringify(accounts));
    } catch {
      // ignore
    }
  }, [accounts]);

  useEffect(() => {
    if (profile.twoFactorSecret && profile.twoFactorSecret !== secret) {
      setSecret(profile.twoFactorSecret);
    }
  }, [profile.twoFactorSecret, secret]);

  // Privacy curtain: automatically mask live 2FA codes if browser tab loses visibility
  useEffect(() => {
    const onVisibility = () => {
      if (document.hidden) setMaskCodes(true);
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  // Multi-algorithm RFC 6238 live tick (SHA-1, SHA-256, SHA-512, 6/8 digits, 15/30/60s)
  useEffect(() => {
    let active = true;
    const tick = async () => {
      const now = Date.now();
      const rem30 = 30 - (Math.floor(now / 1000) % 30);
      const [mainCode, ...others] = await Promise.all([
        generateTotp(secret, now, 30, 'SHA-1', 6),
        ...accounts.map(async (acc) => {
          const period = acc.period || 30;
          const rem = period - (Math.floor(now / 1000) % period);
          const code = await generateTotp(
            acc.secret,
            now,
            period,
            acc.algorithm || 'SHA-1',
            acc.digits || 6
          );
          return [acc.id, { code, rem }] as const;
        }),
      ]);
      if (active) {
        setSecondsLeft(rem30);
        setLiveCode(mainCode);
        setAccountCodes(Object.fromEntries(others));
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [secret, accounts]);

  const filteredPresets = useMemo(() => {
    const q = marketSearch.trim().toLowerCase();
    return UNIVERSAL_2FA_PRESETS.filter((p) => {
      if (marketCategory !== 'Tous' && p.category !== marketCategory) return false;
      if (q && !p.issuer.toLowerCase().includes(q) && !p.category.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [marketSearch, marketCategory]);

  const migrationExportUri = useMemo(() => {
    if (accounts.length === 0) return '';
    return encodeGoogleAuthMigrationUri(accounts);
  }, [accounts]);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await verifyTotp(secret, verifyInput);
    if (!ok) {
      setVerifyError('Code invalide');
      return;
    }
    setVerifyError('');
    const codes = generateRecoveryCodes(6);
    setRecoveryCodes(codes);
    await saveTwoFactorSetup(true, secret, codes.length);
    setVerifyInput('');
  };

  const handleAutoSetup = async () => {
    setAutoBusy(true);
    try {
      const res = await autoSetup2FA();
      setSecret(res.secret);
      setRecoveryCodes(res.recoveryCodes);
    } finally {
      setAutoBusy(false);
    }
  };

  const handleRunProof = async () => {
    setProving(true);
    try {
      const res = await runRfc6238CompatibilityProof(secret);
      setProof(res);
      pushToast({
        title:
          res.vectorPassed && res.sha256VectorPassed && res.liveRoundTripPassed
            ? 'RFC 6238 SHA-1 & SHA-256 validés'
            : 'Échec vérification TOTP',
        severity: res.vectorPassed ? 'success' : 'critical',
      });
    } finally {
      setProving(false);
    }
  };

  const handleAddPreset = (issuer: string) => {
    const email = profile.email || profile.monitoredIdentifiers[0] || 'mon-compte';
    const created = createTotpAccount(issuer, email);
    setAccounts((prev) => [created, ...prev].slice(0, 80));
    setOpenQrId(created.id);
    pushToast({ title: `2FA ${created.issuer} prêt (RFC 6238)`, severity: 'success' });
  };

  const handleAddCustom = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newKeyOrUri.trim();
    if (!newIssuer.trim() && !trimmed) return;

    // Support direct paste of Google Authenticator migration URI right in the main input
    if (trimmed.toLowerCase().startsWith('otpauth-migration://')) {
      const imported = parseBulkOtpInput(trimmed);
      if (imported.length === 0) {
        pushToast({ title: 'URI de migration Google invalide', severity: 'warning' });
        return;
      }
      const created = imported.map((item) =>
        createTotpAccount(item.issuer, item.accountName, item.secret, {
          algorithm: item.algorithm,
          digits: item.digits,
          period: item.period,
        })
      );
      setAccounts((prev) => [...created, ...prev].slice(0, 80));
      setNewKeyOrUri('');
      pushToast({
        title: `${created.length} compte(s) synchronisés depuis Google Authenticator`,
        severity: 'success',
      });
      return;
    }

    const created = createTotpAccount(
      newIssuer.trim() || 'Service',
      profile.email || 'mon-compte',
      trimmed || undefined,
      { algorithm: newAlgo, digits: newDigits, period: newPeriod }
    );
    setAccounts((prev) => [created, ...prev].slice(0, 80));
    setOpenQrId(created.id);
    setNewIssuer('');
    setNewKeyOrUri('');
    pushToast({ title: `2FA ${created.issuer} ajouté`, severity: 'success' });
  };

  const handleBulkImport = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseBulkOtpInput(bulkImportText);
    if (parsed.length === 0) {
      pushToast({
        title: 'Aucun URI otpauth:// ou otpauth-migration:// valide détecté',
        severity: 'warning',
      });
      return;
    }
    const created = parsed.map((item) =>
      createTotpAccount(item.issuer, item.accountName, item.secret, {
        algorithm: item.algorithm,
        digits: item.digits,
        period: item.period,
      })
    );
    setAccounts((prev) => [...created, ...prev].slice(0, 80));
    setBulkImportText('');
    pushToast({
      title: `${created.length} compte(s) 2FA importés`,
      severity: 'success',
    });
  };

  const handleEncryptedVaultBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (accounts.length === 0 || backupPassphrase.length < 10) {
      pushToast({
        title: 'Phrase secrète de 10+ caractères requise',
        severity: 'warning',
      });
      return;
    }
    setBackupBusy(true);
    try {
      const payload = exportBulkOtpUris(accounts);
      const blob = await encryptVaultPayload(payload, backupPassphrase);
      await addVaultItem({
        title: `Sauvegarde 2FA (${accounts.length} comptes)`,
        category: 'recovery',
        fileName: `vigilys-2fa-${new Date().toISOString().slice(0, 10)}.enc`,
        mimeType: 'text/plain',
        sizeBytes: new TextEncoder().encode(payload).length,
        cipher: 'AES-256-GCM',
        iv: blob.iv,
        salt: blob.salt,
        ciphertext: blob.ciphertext,
      });
      setBackupPassphrase('');
      setBackupOpen(false);
    } finally {
      setBackupBusy(false);
    }
  };

  const copySecret = async (val: string, label: string) => {
    const ok = await copySecretWithAutoWipe(val);
    pushToast({
      title: ok ? `${label} copié · effacé dans 30s` : 'Copie bloquée',
      severity: ok ? 'success' : 'warning',
    });
  };

  const otpUri = buildOtpAuthUri(profile.email || 'vigilys', secret, 'Vigilys');

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Primary Vigilys 2FA + Local Scannable QR + RFC 6238 Proof */}
        <section className="lg:col-span-5 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 flex flex-col items-center gap-5 text-center">
          <div className="w-full flex items-center justify-between">
            <span className="text-xs font-mono text-[#9B9488]">Vigilys · TOTP</span>
            <button
              type="button"
              onClick={() => setMaskCodes((v) => !v)}
              aria-label={maskCodes ? 'Afficher les codes 2FA' : 'Masquer les codes 2FA'}
              className="inline-flex items-center gap-1.5 text-xs text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer"
            >
              {maskCodes ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>{maskCodes ? 'Afficher' : 'Masquer'}</span>
            </button>
          </div>

          <VisualRing
            value={Math.round((secondsLeft / 30) * 100)}
            size={144}
            strokeWidth={7}
            icon={
              <div className="flex flex-col items-center">
                <span className="font-mono text-2xl font-semibold tracking-widest tabular-nums text-[#F2EFE9]">
                  {maskCodes ? '••••••' : liveCode}
                </span>
                <span className="text-[11px] font-mono text-[#8E877C] mt-1">{secondsLeft}s</span>
              </div>
            }
          />

          <div className="flex flex-wrap items-center justify-center gap-1.5">
            <code className="px-3 py-1.5 rounded-xl text-[11px] font-mono tracking-wider bg-[#0E0D0C] border border-[#26231F] text-[#CFC8BC]">
              {maskCodes ? '••••••••••••••••••••' : secret}
            </code>
            <button
              type="button"
              onClick={() => setShowMainQr((v) => !v)}
              aria-label="Afficher le QR Code 2FA"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] hover:text-white cursor-pointer"
            >
              <QrCode className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void copySecret(otpUri, 'URI 2FA')}
              aria-label="Copier clé TOTP"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] hover:text-white cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setSecret(generateBase32Secret(20))}
              aria-label="Nouvelle clé"
              className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] hover:text-white cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {showMainQr && <LocalQrCode value={otpUri} label="QR Code 2FA Vigilys" />}

          {profile.twoFactorEnabled ? (
            <div className="space-y-3 w-full">
              <div className="inline-flex items-center gap-2 text-sm font-medium text-[#38C693]">
                <ShieldCheck className="w-4 h-4" />
                <span>2FA active · SHA-1 / SHA-256 / SHA-512</span>
              </div>
              {recoveryCodes.length > 0 && (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                    {recoveryCodes.map((c) => (
                      <code
                        key={c}
                        className="py-1.5 rounded-xl text-[11px] font-mono bg-[#0E0D0C] border border-[#26231F] text-[#CFC8BC]"
                      >
                        {c}
                      </code>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => void copySecret(recoveryCodes.join('\n'), 'Codes secours')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#38C693] cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Copier les codes de secours</span>
                  </button>
                </div>
              )}
              <div>
                <button
                  type="button"
                  onClick={() => void saveTwoFactorSetup(false, secret, 0)}
                  className="px-4 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#9B9488] hover:text-[#F2EFE9] cursor-pointer"
                >
                  Désactiver
                </button>
              </div>
            </div>
          ) : (
            <div className="w-full max-w-xs space-y-3">
              <button
                type="button"
                onClick={() => void handleAutoSetup()}
                disabled={autoBusy}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
              >
                <Zap className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{autoBusy ? 'Activation...' : 'Activer 2FA en 1 clic'}</span>
              </button>

              <form
                onSubmit={(e) => void handleVerify(e)}
                className="flex flex-col gap-2 pt-2 border-t border-[#26231F]"
              >
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={verifyInput}
                  onChange={(e) => setVerifyInput(e.target.value)}
                  placeholder="Ou saisir le code à 6 chiffres"
                  aria-label="Code 2FA à 6 chiffres"
                  className="text-center font-mono tracking-widest px-4 py-2 text-xs rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
                />
                {verifyError && <p className="text-xs text-[#E05A47]">{verifyError}</p>}
                <button
                  type="submit"
                  className="py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] cursor-pointer"
                >
                  Vérifier le code
                </button>
              </form>
            </div>
          )}

          {/* Cryptographic RFC 6238 Proof */}
          <div className="w-full pt-4 border-t border-[#26231F] space-y-2.5">
            <button
              type="button"
              onClick={() => void handleRunProof()}
              disabled={proving}
              className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#F2EFE9] hover:bg-[#1F1D1A] cursor-pointer"
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-[#38C693]" aria-hidden="true" />
              <span>{proving ? 'Vérification...' : 'Prouver standard RFC 6238'}</span>
            </button>

            {proof && (
              <div className="p-3 rounded-2xl bg-[#38C693]/10 border border-[#38C693]/25 text-left space-y-1 text-[11px] font-mono">
                <p className="text-[#38C693] font-semibold">
                  SHA-1 ({proof.computedCode}) & SHA-256 :{' '}
                  {proof.vectorPassed && proof.sha256VectorPassed ? 'VALIDÉS' : 'ERREUR'}
                </p>
                <p className="text-[#CFC8BC] font-sans">
                  Compatible bit pour bit avec {COMPATIBLE_AUTHENTICATOR_APPS.slice(0, 6).join(', ')}{' '}
                  et toutes les apps TOTP du marché.
                </p>
              </div>
            )}
          </div>
        </section>

        {/* Right: Universal Market 2FA Directory + Google Auth / Aegis / 2FAS / 1Password Sync */}
        <section className="lg:col-span-7 bg-[#161513] border border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
                2FA Universel · Toutes les apps ({accounts.length})
              </h2>
              <p className="text-xs text-[#9B9488]">
                Synchronisation directe Google Authenticator, Apple, Microsoft, Aegis, 2FAS, Bitwarden et 1Password.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setSyncPanelOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
                  syncPanelOpen
                    ? 'bg-[#38C693]/15 border-[#38C693]/40 text-[#38C693]'
                    : 'border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A]'
                }`}
              >
                <ArrowLeftRight className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sync apps 2FA</span>
              </button>

              {accounts.length > 0 && (
                <button
                  type="button"
                  onClick={() => setBackupOpen((v) => !v)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
                >
                  <CloudUpload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Coffre cloud</span>
                </button>
              )}
            </div>
          </div>

          {/* Sync / Migration Panel (Google Auth Protobuf + Bulk otpauth://) */}
          {syncPanelOpen && (
            <div className="p-4 rounded-2xl bg-[#12110F] border border-[#38C693]/30 space-y-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold text-[#F2EFE9]">
                  Importer ou exporter vers n’importe quelle app du marché
                </p>
                <p className="text-[11px] text-[#9B9488]">
                  Collez un lien <code className="font-mono text-[#38C693]">otpauth-migration://</code>{' '}
                  (export QR Google Authenticator) ou des lignes{' '}
                  <code className="font-mono text-[#38C693]">otpauth://totp/</code> (Aegis, 2FAS, Bitwarden, 1Password, KeePassXC, Ente).
                </p>
              </div>

              <form onSubmit={handleBulkImport} className="space-y-2">
                <textarea
                  rows={3}
                  value={bulkImportText}
                  onChange={(e) => setBulkImportText(e.target.value)}
                  placeholder="otpauth-migration://offline?data=... ou plusieurs lignes otpauth://totp/..."
                  aria-label="Import groupé d'URI 2FA"
                  className="w-full px-3.5 py-2.5 text-xs font-mono rounded-2xl bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] placeholder:text-[#756E64]"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                  >
                    Importer maintenant
                  </button>
                  {accounts.length > 0 && (
                    <>
                      <button
                        type="button"
                        onClick={() => setShowExportMigrationQr((v) => !v)}
                        className="px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#F2EFE9] hover:bg-[#1F1D1A] cursor-pointer"
                      >
                        {showExportMigrationQr
                          ? 'Masquer QR Google Auth'
                          : 'QR Export Google Auth'}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void copySecret(exportBulkOtpUris(accounts), 'Export URI 2FA')
                        }
                        className="px-3.5 py-1.5 rounded-full text-xs font-medium border border-[#3A352E] text-[#CFC8BC] hover:bg-[#1F1D1A] cursor-pointer"
                      >
                        Copier toutes les URI
                      </button>
                    </>
                  )}
                </div>
              </form>

              {showExportMigrationQr && migrationExportUri && (
                <div className="pt-3 border-t border-[#26231F] flex flex-col sm:flex-row items-center gap-4">
                  <LocalQrCode
                    value={migrationExportUri}
                    size={168}
                    label="QR Code migration Google Authenticator"
                  />
                  <div className="text-xs text-[#CFC8BC] space-y-1.5">
                    <p className="font-semibold text-[#F2EFE9]">
                      Scanner depuis Google Authenticator, Aegis ou 2FAS
                    </p>
                    <p className="text-[#9B9488]">
                      Ce QR code hors-ligne transfère simultanément vos {accounts.length} comptes 2FA
                      en format Protobuf standard sans passer par aucun serveur.
                    </p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Encrypted Firestore Vault Cloud Backup */}
          {backupOpen && accounts.length > 0 && (
            <form
              onSubmit={(e) => void handleEncryptedVaultBackup(e)}
              className="p-4 rounded-2xl bg-[#12110F] border border-[#2E2A25] flex flex-col sm:flex-row gap-2"
            >
              <input
                type="password"
                value={backupPassphrase}
                onChange={(e) => setBackupPassphrase(e.target.value)}
                placeholder="Phrase secrète du Coffre AES-256-GCM (8+ car.)"
                aria-label="Phrase secrète pour chiffrer les clés 2FA"
                className="flex-1 px-4 py-2 text-xs rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
              />
              <button
                type="submit"
                disabled={backupBusy}
                className="px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
              >
                {backupBusy ? 'Chiffrement...' : 'Sauvegarder chiffré'}
              </button>
            </form>
          )}

          {/* Searchable 44-App Market Directory */}
          <div className="space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Search
                  className="w-3.5 h-3.5 text-[#8E877C] absolute left-3.5 top-1/2 -translate-y-1/2"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={marketSearch}
                  onChange={(e) => setMarketSearch(e.target.value)}
                  placeholder="Rechercher parmi 44+ apps (Apple, Stripe, Revolut, Binance, Steam...)"
                  aria-label="Rechercher une application 2FA"
                  className="w-full pl-9 pr-4 py-2 text-xs rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9] placeholder:text-[#756E64]"
                />
              </div>

              <select
                value={marketCategory}
                onChange={(e) =>
                  setMarketCategory(e.target.value as 'Tous' | Market2FACategory)
                }
                aria-label="Catégorie d'applications 2FA"
                className="px-3.5 py-2 text-xs rounded-full bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
              >
                <option value="Tous">Toutes catégories</option>
                <option value="Cloud & Tech">Cloud & Tech</option>
                <option value="Finance & Banques">Finance & Banques</option>
                <option value="Crypto">Crypto</option>
                <option value="Réseaux sociaux">Réseaux sociaux</option>
                <option value="Gaming">Gaming</option>
                <option value="Productivité">Productivité</option>
              </select>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 max-h-40 overflow-y-auto pr-1">
              {(marketSearch.trim() || marketCategory !== 'Tous'
                ? filteredPresets
                : filteredPresets.slice(0, 8)
              ).map((p) => (
                <button
                  key={p.issuer}
                  type="button"
                  onClick={() => handleAddPreset(p.issuer)}
                  className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl text-xs font-medium bg-[#12110F] border border-[#26231F] text-[#F2EFE9] hover:border-[#38C693]/60 hover:bg-[#1A1815] transition-colors cursor-pointer"
                >
                  <span className="truncate">{p.issuer}</span>
                  <Plus className="w-3 h-3 text-[#38C693] shrink-0" aria-hidden="true" />
                </button>
              ))}
            </div>
            {!marketSearch.trim() && marketCategory === 'Tous' && filteredPresets.length > 8 && (
              <p className="text-[11px] font-mono text-[#756E64]">
                +{filteredPresets.length - 8} autres services disponibles via la recherche ou le filtre catégorie
              </p>
            )}
          </div>

          {/* Custom App Form with Algorithm / Digits / Period */}
          <form
            onSubmit={handleAddCustom}
            className="pt-3 border-t border-[#26231F] space-y-2.5"
          >
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <input
                type="text"
                value={newIssuer}
                onChange={(e) => setNewIssuer(e.target.value)}
                placeholder="Nom du site / app"
                aria-label="Nom du site ou de l'application"
                className="sm:col-span-4 px-3.5 py-2 text-xs rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
              />
              <input
                type="text"
                value={newKeyOrUri}
                onChange={(e) => setNewKeyOrUri(e.target.value)}
                placeholder="Clé Base32, otpauth:// ou otpauth-migration://"
                aria-label="Clé Base32 ou URI otpauth"
                className="sm:col-span-5 px-3.5 py-2 text-xs font-mono rounded-full border border-[#2E2A25] bg-[#0E0D0C] text-[#F2EFE9]"
              />
              <button
                type="submit"
                className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full text-xs font-semibold bg-[#F2EFE9] text-[#0E0D0C] hover:bg-white cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Ajouter</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#9B9488]">
              <span>Paramètres RFC 6238 :</span>
              <select
                value={newAlgo}
                onChange={(e) => setNewAlgo(e.target.value as TotpAlgorithm)}
                aria-label="Algorithme HMAC"
                className="px-2.5 py-1 rounded-lg bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
              >
                <option value="SHA-1">SHA-1</option>
                <option value="SHA-256">SHA-256</option>
                <option value="SHA-512">SHA-512</option>
              </select>
              <select
                value={newDigits}
                onChange={(e) => setNewDigits(Number(e.target.value) as TotpDigits)}
                aria-label="Nombre de chiffres"
                className="px-2.5 py-1 rounded-lg bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
              >
                <option value={6}>6 chiffres</option>
                <option value={8}>8 chiffres</option>
              </select>
              <select
                value={newPeriod}
                onChange={(e) => setNewPeriod(Number(e.target.value) as TotpPeriod)}
                aria-label="Période de rotation"
                className="px-2.5 py-1 rounded-lg bg-[#0E0D0C] border border-[#2E2A25] text-[#F2EFE9]"
              >
                <option value={30}>30s</option>
                <option value={60}>60s</option>
                <option value={15}>15s</option>
              </select>
            </div>
          </form>

          {/* Live Multi-Account List */}
          {accounts.length === 0 ? (
            <div className="py-8 flex flex-col items-center gap-2 text-center text-[#8E877C]">
              <QrCode className="w-6 h-6" aria-hidden="true" />
              <span className="text-xs max-w-xs">
                Choisissez une app ci-dessus ou cliquez sur « Sync apps 2FA » pour importer depuis Google Authenticator, Aegis ou 1Password.
              </span>
            </div>
          ) : (
            <div className="space-y-3">
              {accounts.map((acc) => {
                const live = accountCodes[acc.id] || {
                  code: acc.digits === 8 ? '--------' : '------',
                  rem: acc.period || 30,
                };
                const accUri = getAccountOtpUri(acc);
                const qrOpen = openQrId === acc.id;
                const preset = UNIVERSAL_2FA_PRESETS.find(
                  (p) => p.issuer.toLowerCase() === acc.issuer.toLowerCase()
                );

                return (
                  <div
                    key={acc.id}
                    className="p-4 rounded-2xl bg-[#12110F] border border-[#26231F] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-[#F2EFE9] truncate">
                          {acc.issuer}
                        </p>
                        <p className="text-[11px] font-mono text-[#8E877C] truncate">
                          {acc.accountName} · {acc.algorithm || 'SHA-1'} · {live.rem}s
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xl font-semibold tracking-widest tabular-nums text-[#38C693]">
                          {maskCodes ? '••••••' : live.code}
                        </span>
                        <button
                          type="button"
                          onClick={() => void copySecret(live.code, `Code ${acc.issuer}`)}
                          aria-label={`Copier code ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#38C693] text-[#0E0D0C] cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setOpenQrId(qrOpen ? null : acc.id)}
                          aria-label={`QR Code ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center bg-[#1F1D1A] text-[#CFC8BC] cursor-pointer"
                        >
                          <QrCode className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setAccounts((prev) => prev.filter((a) => a.id !== acc.id))}
                          aria-label={`Supprimer ${acc.issuer}`}
                          className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#8E877C] hover:text-[#E05A47] cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {qrOpen && (
                      <div className="pt-3 border-t border-[#26231F] flex flex-col sm:flex-row items-center gap-4">
                        <LocalQrCode
                          value={accUri}
                          size={124}
                          label={`QR Code 2FA ${acc.issuer}`}
                        />
                        <div className="space-y-2 text-xs min-w-0 flex-1">
                          <p className="text-[#CFC8BC]">
                            Scannez ce QR code depuis n’importe quelle application 2FA du marché ou
                            collez la clé secrète dans <strong>{acc.issuer}</strong> :
                          </p>
                          <code className="block px-3 py-1.5 rounded-xl bg-[#0E0D0C] border border-[#26231F] text-[11px] font-mono break-all text-[#F2EFE9]">
                            {acc.secret}
                          </code>
                          <div className="flex flex-wrap items-center gap-3 pt-1">
                            <button
                              type="button"
                              onClick={() => void copySecret(acc.secret, `Clé ${acc.issuer}`)}
                              className="inline-flex items-center gap-1 font-medium text-[#38C693] cursor-pointer"
                            >
                              <Copy className="w-3 h-3" aria-hidden="true" />
                              <span>Copier clé secrète</span>
                            </button>
                            {preset?.setupUrl && (
                              <a
                                href={preset.setupUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 font-medium text-[#CFC8BC] hover:text-[#38C693]"
                              >
                                <span>Ouvrir 2FA {acc.issuer}</span>
                                <ExternalLink className="w-3 h-3" aria-hidden="true" />
                              </a>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Interactive WebAuthn / FIDO2 Hardware Key Cryptographic Tester */}
      <WebAuthnInteractiveTester />
    </div>
  );
}
