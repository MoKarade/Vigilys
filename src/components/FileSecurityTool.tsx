import React, { useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Download,
  FileCheck2,
  FileLock2,
  FileSearch,
  ImageOff,
  Lock,
  LockOpen,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import {
  decryptBinaryFileBuffer,
  encryptBinaryFileBuffer,
} from '../utils/marketSecurityTools';
import {
  computeBufferHashes,
  inspectImageBinaryMetadata,
  verifyHashConstantTime,
  type ImageMetadataAudit,
} from '../utils/securityTools';

const MAX_HASH_FILE_BYTES = 50 * 1024 * 1024;

export function FileSecurityTool() {
  const { pushToast } = useSecurity();

  // 1. Local Image EXIF/GPS Metadata Inspector & Scrubber
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [exifReport, setExifReport] = useState<ImageMetadataAudit | null>(null);
  const [scrubbing, setScrubbing] = useState(false);

  // 2. Local Cryptographic File Integrity Verifier (SHA-256 / SHA-512)
  const [hashFileName, setHashFileName] = useState('');
  const [hashResult, setHashResult] = useState<{ sha256: string; sha512: string } | null>(null);
  const [expectedHash, setExpectedHash] = useState('');

  // 3. Local AES-256-GCM Binary File Encryptor / Decryptor (.vigilys.enc)
  const [cryptoFile, setCryptoFile] = useState<File | null>(null);
  const [cryptoPassphrase, setCryptoPassphrase] = useState('');
  const [cryptoBusy, setCryptoBusy] = useState(false);

  const handleImageSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    if (file.size > 25 * 1024 * 1024) {
      pushToast({ title: 'Image trop volumineuse (max 25 Mo)', severity: 'warning' });
      return;
    }
    try {
      const buf = await file.arrayBuffer();
      setImageFile(file);
      setExifReport(inspectImageBinaryMetadata(new Uint8Array(buf), file.name, file.type));
    } catch {
      pushToast({ title: 'Impossible de lire cette image localement', severity: 'warning' });
    }
  };

  const handleScrubAndDownload = async () => {
    if (!imageFile) return;
    setScrubbing(true);
    try {
      const bitmapUrl = URL.createObjectURL(imageFile);
      const img = new Image();
      try {
        await new Promise<void>((resolve, reject) => {
          img.onload = () => resolve();
          img.onerror = () => reject(new Error('Impossible de décoder l’image'));
          img.src = bitmapUrl;
        });
      } finally {
        URL.revokeObjectURL(bitmapUrl);
      }

      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas indisponible');
      ctx.drawImage(img, 0, 0);

      const outType = imageFile.type === 'image/png' ? 'image/png' : 'image/jpeg';
      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), outType, 0.94)
      );
      if (!blob) throw new Error('Export impossible');

      const outUrl = URL.createObjectURL(blob);
      try {
        const link = document.createElement('a');
        link.href = outUrl;
        const cleanBase = imageFile.name.replace(/\.[^.]+$/, '');
        link.download = `${cleanBase}-sans-exif.${outType === 'image/png' ? 'png' : 'jpg'}`;
        link.click();
      } finally {
        URL.revokeObjectURL(outUrl);
      }

      pushToast({
        title: 'Métadonnées EXIF/GPS supprimées · image propre téléchargée',
        severity: 'success',
      });
    } catch {
      pushToast({ title: 'Impossible de nettoyer cette image', severity: 'warning' });
    } finally {
      setScrubbing(false);
    }
  };

  const handleIntegrityFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    if (file.size > MAX_HASH_FILE_BYTES) {
      pushToast({ title: 'Fichier trop volumineux (max 50 Mo)', severity: 'warning' });
      return;
    }
    try {
      const buf = await file.arrayBuffer();
      const res = await computeBufferHashes(buf);
      setHashFileName(file.name);
      setHashResult(res);
    } catch {
      pushToast({ title: 'Impossible de calculer l’empreinte du fichier', severity: 'warning' });
    }
  };

  const handleEncryptOrDecryptFile = async (mode: 'encrypt' | 'decrypt') => {
    if (!cryptoFile) {
      pushToast({ title: 'Choisissez d’abord un fichier local', severity: 'warning' });
      return;
    }
    if (cryptoPassphrase.length < 10) {
      pushToast({ title: 'Mot de passe de 10+ caractères requis', severity: 'warning' });
      return;
    }
    if (cryptoFile.size > 35 * 1024 * 1024) {
      pushToast({ title: 'Fichier trop volumineux (max 35 Mo)', severity: 'warning' });
      return;
    }

    setCryptoBusy(true);
    try {
      if (mode === 'encrypt') {
        const rawBuf = await cryptoFile.arrayBuffer();
        const envelope = await encryptBinaryFileBuffer(
          rawBuf,
          cryptoFile.name,
          cryptoFile.type || 'application/octet-stream',
          cryptoPassphrase
        );
        const blob = new Blob([JSON.stringify(envelope, null, 2)], {
          type: 'application/json',
        });
        const downloadName = `${cryptoFile.name}.vigilys.enc`;
        const url = URL.createObjectURL(blob);
        try {
          const a = document.createElement('a');
          a.href = url;
          a.download = downloadName;
          a.click();
        } finally {
          URL.revokeObjectURL(url);
        }
        pushToast({
          title: `Fichier chiffré AES-256-GCM téléchargé (${downloadName})`,
          severity: 'success',
        });
      } else {
        const envelopeText = await cryptoFile.text();
        const decrypted = await decryptBinaryFileBuffer(envelopeText, cryptoPassphrase);
        const rawCopy = new Uint8Array(decrypted.bytes.byteLength);
        rawCopy.set(decrypted.bytes);
        const blob = new Blob([rawCopy.buffer], { type: decrypted.mimeType });
        const url = URL.createObjectURL(blob);
        try {
          const a = document.createElement('a');
          a.href = url;
          a.download = decrypted.fileName;
          a.click();
        } finally {
          URL.revokeObjectURL(url);
        }
        pushToast({
          title: `Fichier déchiffré et vérifié (${decrypted.fileName})`,
          severity: 'success',
        });
      }
    } catch {
      pushToast({
        title:
          mode === 'decrypt'
            ? 'Déchiffrement impossible (mot de passe incorrect ou fichier non .vigilys.enc)'
            : 'Erreur lors du chiffrement local',
        severity: 'critical',
      });
    } finally {
      setCryptoBusy(false);
    }
  };

  const hashMatch =
    hashResult && expectedHash.trim()
      ? verifyHashConstantTime(hashResult.sha256, expectedHash) ||
        verifyHashConstantTime(hashResult.sha512, expectedHash)
      : null;

  const copyHash = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      pushToast({ title: `${label} copié`, severity: 'success' });
    } catch {
      pushToast({ title: 'Copie bloquée', severity: 'warning' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Tool 1: EXIF & GPS Metadata Scrubber */}
        <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#1F5E43] dark:text-[#38C693]">
              <ImageOff className="w-4 h-4" aria-hidden="true" />
              <span className="text-[11px] font-mono uppercase">100% Local · Hors-ligne</span>
            </div>
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Nettoyeur EXIF &amp; GPS Photo
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Détecte les coordonnées GPS, modèle d’appareil et blocs EXIF/XMP cachés dans une photo,
              puis génère une copie totalement vierge.
            </p>
          </div>

          <label className="flex flex-col items-center justify-center gap-2 p-6 rounded-2xl border border-dashed border-[#D5CEC2] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#12110F] hover:border-[#1F5E43] dark:hover:border-[#38C693] transition-colors cursor-pointer text-center">
            <Upload className="w-5 h-5 text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true" />
            <span className="text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              {imageFile ? imageFile.name : 'Choisir une image JPEG ou PNG'}
            </span>
            <span className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
              Aucun fichier n’est envoyé sur internet (max 25 Mo)
            </span>
            <input
              type="file"
              accept="image/jpeg,image/png"
              onChange={(e) => void handleImageSelected(e)}
              className="hidden"
            />
          </label>

          {exifReport && (
            <div className="p-4 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-3">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-[#5C554D] dark:text-[#A39B8F]">
                  {exifReport.mimeType.replace('image/', '').toUpperCase() || 'IMG'} ·{' '}
                  {(exifReport.sizeBytes / 1024).toFixed(1)} Ko
                </span>
                <span
                  className={
                    exifReport.hasGpsTag || exifReport.hasExifSegment || exifReport.hasXmpOrIptc
                      ? 'text-[#8F5A0C] dark:text-[#E8A849] font-semibold'
                      : 'text-[#1F5E43] dark:text-[#38C693]'
                  }
                >
                  {exifReport.hasGpsTag
                    ? 'GPS + EXIF détectés'
                    : exifReport.hasExifSegment
                      ? 'Métadonnées EXIF présentes'
                      : exifReport.hasXmpOrIptc
                        ? 'Blocs XMP / texte présents'
                        : 'Aucune métadonnée sensible'}
                </span>
              </div>

              {exifReport.detectedMarkers.length > 0 && (
                <ul className="space-y-1 text-xs text-[#1F1D1A] dark:text-[#CFC8BC]">
                  {exifReport.detectedMarkers.map((seg) => (
                    <li key={seg} className="flex items-center gap-2">
                      <ShieldAlert className="w-3.5 h-3.5 text-[#8F5A0C] dark:text-[#E8A849] shrink-0" />
                      <span>{seg}</span>
                    </li>
                  ))}
                </ul>
              )}

              {exifReport.extractedStrings.length > 0 && (
                <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] break-words">
                  Indices lus : {exifReport.extractedStrings.join(' · ')}
                </p>
              )}

              <button
                type="button"
                onClick={() => void handleScrubAndDownload()}
                disabled={scrubbing}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {scrubbing ? 'Nettoyage...' : 'Télécharger la copie sans EXIF / GPS'}
                </span>
              </button>
            </div>
          )}
        </section>

        {/* Tool 2: SHA-256 & SHA-512 Cryptographic Integrity Verifier */}
        <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#1F5E43] dark:text-[#38C693]">
              <FileCheck2 className="w-4 h-4" aria-hidden="true" />
              <span className="text-[11px] font-mono uppercase">Web Crypto · Temps constant</span>
            </div>
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Vérificateur d’intégrité SHA-256 / 512
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Vérifiez qu’un installateur, document ou archive n’a pas été altéré avant de l’ouvrir.
            </p>
          </div>

          <label className="flex flex-col items-center justify-center gap-2 p-6 rounded-2xl border border-dashed border-[#D5CEC2] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#12110F] hover:border-[#1F5E43] dark:hover:border-[#38C693] transition-colors cursor-pointer text-center">
            <FileSearch className="w-5 h-5 text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true" />
            <span className="text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              {hashFileName || 'Sélectionner n’importe quel fichier local'}
            </span>
            <span className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
              Calcul cryptographique local instantané (max 50 Mo)
            </span>
            <input
              type="file"
              onChange={(e) => void handleIntegrityFileSelected(e)}
              className="hidden"
            />
          </label>

          {hashResult && (
            <div className="space-y-3">
              <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                    SHA-256
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyHash(hashResult.sha256, 'SHA-256')}
                    className="inline-flex items-center gap-1 text-[11px] text-[#1F5E43] dark:text-[#38C693] cursor-pointer"
                  >
                    <Copy className="w-3 h-3" />
                    <span>Copier</span>
                  </button>
                </div>
                <code className="block text-[11px] font-mono text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                  {hashResult.sha256}
                </code>
              </div>

              <div className="p-3.5 rounded-2xl bg-[#FAF8F4] dark:bg-[#12110F] border border-[#E7E1D6] dark:border-[#26231F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase text-[#5C554D] dark:text-[#A39B8F]">
                    SHA-512
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyHash(hashResult.sha512, 'SHA-512')}
                    className="inline-flex items-center gap-1 text-[11px] text-[#1F5E43] dark:text-[#38C693] cursor-pointer"
                  >
                    <Copy className="w-3 h-3" />
                    <span>Copier</span>
                  </button>
                </div>
                <code className="block text-[11px] font-mono text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                  {hashResult.sha512}
                </code>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="expected-hash" className="text-xs text-[#1F1D1A] dark:text-[#CFC8BC]">
                  Comparer avec une empreinte officielle (SHA-256 ou SHA-512)
                </label>
                <input
                  id="expected-hash"
                  type="text"
                  value={expectedHash}
                  onChange={(e) => setExpectedHash(e.target.value)}
                  placeholder="Collez l'empreinte attendue pour vérifier..."
                  className="w-full px-4 py-2 text-xs font-mono rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
                />
              </div>

              {hashMatch !== null && (
                <div
                  className={`p-3 rounded-xl border text-xs flex items-center gap-2 ${
                    hashMatch
                      ? 'bg-[#EFF9F4] dark:bg-[#38C693]/10 border-[#1F5E43]/35 dark:border-[#38C693]/35 text-[#1F5E43] dark:text-[#38C693]'
                      : 'bg-[#FFF3F1] dark:bg-[#221614] border-[#B83824]/35 dark:border-[#E05A47]/35 text-[#B83824] dark:text-[#E57A61]'
                  }`}
                >
                  {hashMatch ? (
                    <>
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>Empreinte identique · fichier authentique et intact.</span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-4 h-4 shrink-0" />
                      <span>Empreinte différente · fichier modifié ou corrompu.</span>
                    </>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Tool 3: Client-side AES-256-GCM Binary File Encryptor / Decryptor (.vigilys.enc) */}
      <section className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-6 space-y-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-[#1F5E43] dark:text-[#38C693]">
            <FileLock2 className="w-4 h-4" aria-hidden="true" />
            <span className="text-[11px] font-mono uppercase">
              AES-256-GCM · PBKDF2 600k · Format .vigilys.enc
            </span>
          </div>
          <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
            Chiffrement / Déchiffrement de fichier local
          </h2>
          <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
            Protégez un PDF, passeport, facture ou archive avant de l’envoyer par email ou de le
            déposer dans le cloud — 100% chiffré dans votre navigateur.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
          <label className="lg:col-span-5 flex flex-col items-center justify-center gap-1.5 p-5 rounded-2xl border border-dashed border-[#D5CEC2] dark:border-[#3A352E] bg-[#FAF8F4] dark:bg-[#12110F] hover:border-[#1F5E43] dark:hover:border-[#38C693] transition-colors cursor-pointer text-center">
            <Upload className="w-4 h-4 text-[#5C554D] dark:text-[#A39B8F]" aria-hidden="true" />
            <span className="text-xs font-medium text-[#1F1D1A] dark:text-[#F2EFE9] truncate max-w-full">
              {cryptoFile ? cryptoFile.name : 'Choisir un fichier à chiffrer ou déchiffrer'}
            </span>
            <span className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
              {cryptoFile
                ? `${(cryptoFile.size / 1024).toFixed(1)} Ko`
                : 'Tout format accepté (max 35 Mo)'}
            </span>
            <input
              type="file"
              onChange={(e) => {
                const file = e.currentTarget.files?.[0] || null;
                e.currentTarget.value = '';
                setCryptoFile(file);
              }}
              className="hidden"
            />
          </label>

          <div className="lg:col-span-7 space-y-3">
            <input
              type="password"
              value={cryptoPassphrase}
              onChange={(e) => setCryptoPassphrase(e.target.value)}
              placeholder="Phrase de chiffrement / déchiffrement (10+ caractères)"
              aria-label="Phrase de chiffrement de fichier"
              className="w-full px-4 py-2.5 text-xs rounded-full bg-[#FAF8F4] dark:bg-[#0E0D0C] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9]"
            />
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={cryptoBusy || !cryptoFile}
                onClick={() => void handleEncryptOrDecryptFile('encrypt')}
                className="inline-flex items-center gap-1.5 px-5 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-45"
              >
                <Lock className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{cryptoBusy ? 'Traitement...' : 'Chiffrer (.vigilys.enc)'}</span>
              </button>
              <button
                type="button"
                disabled={cryptoBusy || !cryptoFile}
                onClick={() => void handleEncryptOrDecryptFile('decrypt')}
                className="inline-flex items-center gap-1.5 px-5 py-2 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#F2EFE9] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer disabled:opacity-45"
              >
                <LockOpen className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
                <span>Déchiffrer le fichier</span>
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
