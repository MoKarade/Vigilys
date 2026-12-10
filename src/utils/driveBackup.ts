/**
 * Encrypted Scheduled Google Drive Backup Engine (drive.file scope).
 *
 * Every backup payload is encrypted 100% client-side with AES-256-GCM
 * (PBKDF2-SHA256 600,000 iterations) + SHA-256 integrity checksum BEFORE
 * leaving the browser. Google Drive only ever stores opaque ciphertext.
 */

import { encryptVaultPayload, decryptVaultPayload } from './security';
import { sha256Hex, timingSafeEqual } from './hardening';

export type DriveBackupFrequency = 'manual' | 'daily' | 'weekly';

export interface DriveBackupConfig {
  enabled: boolean;
  frequency: DriveBackupFrequency;
  lastBackupAtIso: string | null;
  lastBackupFileName: string | null;
  lastBackupFileId: string | null;
  folderId: string | null;
}

export const DEFAULT_DRIVE_BACKUP_CONFIG: DriveBackupConfig = {
  enabled: false,
  frequency: 'weekly',
  lastBackupAtIso: null,
  lastBackupFileName: null,
  lastBackupFileId: null,
  folderId: null,
};

export interface DriveBackupFileEntry {
  id: string;
  name: string;
  modifiedTime: string;
  sizeBytes: number;
}

export interface VigilysBackupCounts {
  services: number;
  brokers: number;
  alerts: number;
  vaultItems: number;
  socialAudits: number;
  managedApps: number;
  managedDevices: number;
}

export interface VigilysEncryptedBackupEnvelope {
  app: 'Vigilys';
  schemaVersion: 2;
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256-600000';
  createdAtIso: string;
  sha256Checksum: string;
  itemCounts: VigilysBackupCounts;
  iv: string;
  salt: string;
  ciphertext: string;
}

export interface VigilysBackupSnapshot {
  exportedAtIso: string;
  profile: Record<string, unknown>;
  services: unknown[];
  brokers: unknown[];
  alerts: unknown[];
  socialAudits: unknown[];
  vaultItems: unknown[];
  managedAppAccess: unknown[];
  managedDevices: unknown[];
  scoreHistory: unknown[];
}

export const DRIVE_BACKUP_FOLDER_NAME = 'Vigilys Backups';

export function buildDriveBackupFileName(date: Date = new Date()): string {
  const iso = date.toISOString().replace(/[:.]/g, '-').slice(0, 19);
  return `vigilys-backup-${iso}.enc.json`;
}

export function isDriveBackupDue(
  config: DriveBackupConfig,
  nowMs: number = Date.now()
): boolean {
  if (!config.enabled || config.frequency === 'manual') return false;
  if (!config.lastBackupAtIso) return true;
  const lastMs = Date.parse(config.lastBackupAtIso);
  if (!Number.isFinite(lastMs)) return true;
  const intervalMs =
    config.frequency === 'daily' ? 24 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000;
  return nowMs - lastMs >= intervalMs;
}

export function getNextDriveBackupLabelFr(config: DriveBackupConfig): string {
  if (!config.enabled || config.frequency === 'manual') return 'Manuel uniquement';
  if (!config.lastBackupAtIso) return 'En attente de première sauvegarde';
  const lastMs = Date.parse(config.lastBackupAtIso);
  if (!Number.isFinite(lastMs)) return 'Planifié';
  const intervalMs =
    config.frequency === 'daily' ? 24 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000;
  const nextDate = new Date(lastMs + intervalMs);
  return nextDate.toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export async function encryptBackupEnvelope(
  snapshot: VigilysBackupSnapshot,
  passphrase: string
): Promise<VigilysEncryptedBackupEnvelope> {
  if (!passphrase || passphrase.length < 10) {
    throw new Error('Une clé de chiffrement d’au moins 10 caractères est requise.');
  }
  const plaintext = JSON.stringify(snapshot);
  const sha256Checksum = await sha256Hex(plaintext);
  const encrypted = await encryptVaultPayload(plaintext, passphrase);

  return {
    app: 'Vigilys',
    schemaVersion: 2,
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256-600000',
    createdAtIso: snapshot.exportedAtIso,
    sha256Checksum,
    itemCounts: {
      services: snapshot.services.length,
      brokers: snapshot.brokers.length,
      alerts: snapshot.alerts.length,
      vaultItems: snapshot.vaultItems.length,
      socialAudits: snapshot.socialAudits.length,
      managedApps: snapshot.managedAppAccess.length,
      managedDevices: snapshot.managedDevices.length,
    },
    iv: encrypted.iv,
    salt: encrypted.salt,
    ciphertext: encrypted.ciphertext,
  };
}

export async function decryptBackupEnvelope(
  envelope: VigilysEncryptedBackupEnvelope,
  passphrase: string
): Promise<VigilysBackupSnapshot> {
  if (
    !envelope ||
    envelope.app !== 'Vigilys' ||
    envelope.cipher !== 'AES-256-GCM' ||
    !envelope.iv ||
    !envelope.salt ||
    !envelope.ciphertext
  ) {
    throw new Error('Format de sauvegarde Vigilys invalide.');
  }

  const plaintext = await decryptVaultPayload(
    { iv: envelope.iv, salt: envelope.salt, ciphertext: envelope.ciphertext },
    passphrase
  );

  const computedHash = await sha256Hex(plaintext);
  if (envelope.sha256Checksum && !timingSafeEqual(computedHash, envelope.sha256Checksum)) {
    throw new Error('Intégrité compromise : empreinte SHA-256 non concordante.');
  }

  const parsed = JSON.parse(plaintext) as VigilysBackupSnapshot;
  if (!parsed || typeof parsed !== 'object' || !parsed.profile) {
    throw new Error('Contenu de sauvegarde corrompu.');
  }
  return parsed;
}

// ============================================================================
// Google Drive REST API v3 Integration (drive.file scope — strictly app-owned)
// ============================================================================

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 12_000
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function ensureVigilysBackupFolder(
  accessToken: string
): Promise<{ folderId: string | null; authError?: boolean; error?: string }> {
  try {
    const q = encodeURIComponent(
      `mimeType='application/vnd.google-apps.folder' and name='${DRIVE_BACKUP_FOLDER_NAME}' and trashed=false`
    );
    const searchRes = await fetchWithTimeout(
      `https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name)&pageSize=5`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      }
    );

    if (searchRes.status === 401 || searchRes.status === 403) {
      return {
        folderId: null,
        authError: true,
        error: 'Autorisation Google Drive (drive.file) requise. Reconnectez Google.',
      };
    }

    if (!searchRes.ok) {
      return { folderId: null, error: `Google Drive indisponible (${searchRes.status}).` };
    }

    const searchJson = (await searchRes.json()) as { files?: Array<{ id?: string }> };
    const existingId = searchJson.files?.[0]?.id;
    if (existingId) {
      return { folderId: existingId };
    }

    const createRes = await fetchWithTimeout('https://www.googleapis.com/drive/v3/files?fields=id,name', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: DRIVE_BACKUP_FOLDER_NAME,
        mimeType: 'application/vnd.google-apps.folder',
      }),
    });

    if (createRes.status === 401 || createRes.status === 403) {
      return {
        folderId: null,
        authError: true,
        error: 'Autorisation Google Drive (drive.file) requise.',
      };
    }

    if (!createRes.ok) {
      return { folderId: null, error: `Création du dossier Drive refusée (${createRes.status}).` };
    }

    const created = (await createRes.json()) as { id?: string };
    return { folderId: created.id || null };
  } catch {
    return { folderId: null, error: 'Impossible de contacter Google Drive.' };
  }
}

export async function uploadEncryptedBackupToDrive(
  accessToken: string,
  folderId: string,
  fileName: string,
  envelope: VigilysEncryptedBackupEnvelope
): Promise<{
  ok: boolean;
  fileId?: string;
  fileName?: string;
  authError?: boolean;
  error?: string;
}> {
  try {
    const boundary = `vigilys_drive_${Date.now().toString(36)}`;
    const metadata = {
      name: fileName,
      mimeType: 'application/json',
      parents: [folderId],
      description: 'Sauvegarde Vigilys chiffrée AES-256-GCM côté client',
    };
    const jsonBody = JSON.stringify(envelope, null, 2);

    const multipartBody = [
      `--${boundary}`,
      'Content-Type: application/json; charset=UTF-8',
      '',
      JSON.stringify(metadata),
      `--${boundary}`,
      'Content-Type: application/json; charset=UTF-8',
      '',
      jsonBody,
      `--${boundary}--`,
    ].join('\r\n');

    const res = await fetchWithTimeout(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,modifiedTime,size',
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body: multipartBody,
      }
    );

    if (res.status === 401 || res.status === 403) {
      return {
        ok: false,
        authError: true,
        error: 'Reconnectez Google pour autoriser la sauvegarde dans Google Drive.',
      };
    }

    if (!res.ok) {
      return { ok: false, error: `Échec de l’envoi Drive (${res.status}).` };
    }

    const data = (await res.json()) as { id?: string; name?: string };
    return {
      ok: true,
      fileId: data.id,
      fileName: data.name || fileName,
    };
  } catch {
    return { ok: false, error: 'Erreur réseau lors de la sauvegarde Google Drive.' };
  }
}

export async function listDriveBackups(
  accessToken: string
): Promise<{
  files: DriveBackupFileEntry[];
  authError?: boolean;
  error?: string;
}> {
  try {
    const q = encodeURIComponent(
      "name contains 'vigilys-backup-' and mimeType='application/json' and trashed=false"
    );
    const res = await fetchWithTimeout(
      `https://www.googleapis.com/drive/v3/files?q=${q}&orderBy=modifiedTime desc&pageSize=12&fields=files(id,name,modifiedTime,size)`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      }
    );

    if (res.status === 401 || res.status === 403) {
      return { files: [], authError: true };
    }
    if (!res.ok) {
      return { files: [], error: `Impossible de lister les sauvegardes (${res.status}).` };
    }
    const json = (await res.json()) as {
      files?: Array<{ id?: string; name?: string; modifiedTime?: string; size?: string }>;
    };
    const files: DriveBackupFileEntry[] = (json.files || [])
      .filter((f): f is { id: string; name: string; modifiedTime?: string; size?: string } =>
        Boolean(f.id && f.name)
      )
      .map((f) => ({
        id: f.id,
        name: f.name,
        modifiedTime: f.modifiedTime || new Date().toISOString(),
        sizeBytes: Number(f.size || 0) || 0,
      }));
    return { files };
  } catch {
    return { files: [], error: 'Erreur réseau lors de la lecture Drive.' };
  }
}

export async function downloadDriveBackup(
  accessToken: string,
  fileId: string
): Promise<{
  envelope: VigilysEncryptedBackupEnvelope | null;
  authError?: boolean;
  error?: string;
}> {
  try {
    const res = await fetchWithTimeout(
      `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      }
    );
    if (res.status === 401 || res.status === 403) {
      return { envelope: null, authError: true };
    }
    if (!res.ok) {
      return { envelope: null, error: `Téléchargement refusé (${res.status}).` };
    }
    const envelope = (await res.json()) as VigilysEncryptedBackupEnvelope;
    return { envelope };
  } catch {
    return { envelope: null, error: 'Impossible de télécharger cette sauvegarde.' };
  }
}
