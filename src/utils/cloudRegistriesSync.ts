import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  type Firestore,
} from 'firebase/firestore';
import type { ManagedAppAccess, ManagedDeviceSession, RadioSilenceState } from './controlCenter';
import type { CryptographicAuditCertificate } from './cryptoAudit';
import type { DarkWebResearchReport } from './darkwebParser';
import type { DriveBackupConfig } from './driveBackup';
import type { GdprDispatchRecord } from './gdprAutomation';
import type { ExternalAccountSecurityProof } from './gmailSecurityProof';
import type { GoogleServiceId } from './googleWorkspace';
import type { HardwareKeyRecord } from './hardening';
import type { MonitoringSettings } from './monitoring';
import { sealTotpSecret, unsealTotpSecret } from './security';
import type { TotpAccount } from './universal2fa';
import type { WifiDeviceEntry } from './wifiAudit';

export function sanitizeCloudDocId(raw: string, fallbackPrefix: string): string {
  const clean = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 128);
  return clean || `${fallbackPrefix}_default`;
}

function stripUndefined<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

async function upsertUserSubdoc(
  firestore: Firestore,
  pathSegments: [string, string, string, string],
  uid: string,
  payload: Record<string, unknown>,
  immutableKeysOnUpdate: string[] = []
): Promise<void> {
  const ref = doc(firestore, ...pathSegments);
  const existingSnap = await getDoc(ref);
  if (!existingSnap.exists()) {
    await setDoc(ref, {
      ...payload,
      ownerId: uid,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return;
  }
  const updatePayload: Record<string, unknown> = { ...payload, updatedAt: serverTimestamp() };
  for (const k of ['ownerId', 'createdAt', ...immutableKeysOnUpdate]) {
    delete updatePayload[k];
  }
  await updateDoc(ref, updatePayload);
}

// ---------------------------------------------------------------------------
// 1. private/operationalState
// ---------------------------------------------------------------------------
export interface OperationalStateCloudPayload {
  monitoringSettings: MonitoringSettings;
  radioSilence: RadioSilenceState;
  revokedGoogleScopes: GoogleServiceId[];
  driveBackupConfig: DriveBackupConfig;
  lastFullScanAt: string | null;
  lastGmailAutoDiscoveryAt: string | null;
}

export async function syncOperationalStateToCloud(
  firestore: Firestore,
  uid: string,
  state: OperationalStateCloudPayload
): Promise<void> {
  const interval =
    state.monitoringSettings.autoScanIntervalMinutes === 15 ||
    state.monitoringSettings.autoScanIntervalMinutes === 360
      ? state.monitoringSettings.autoScanIntervalMinutes
      : 60;

  const nextAutoScanAtMs =
    typeof state.monitoringSettings.nextAutoScanAtMs === 'number' &&
    Number.isFinite(state.monitoringSettings.nextAutoScanAtMs)
      ? Math.round(state.monitoringSettings.nextAutoScanAtMs)
      : null;

  const payload: Record<string, unknown> = {
    autoSyncEnabled: Boolean(state.monitoringSettings.autoSyncEnabled),
    autoScanEnabled: Boolean(state.monitoringSettings.autoScanEnabled),
    autoScanIntervalMinutes: interval,
    pushEnabled: Boolean(state.monitoringSettings.pushEnabled),
    soundEnabled: Boolean(state.monitoringSettings.soundEnabled),
    lastAutoSyncAt: state.monitoringSettings.lastAutoSyncAt
      ? String(state.monitoringSettings.lastAutoSyncAt).slice(0, 40)
      : null,
    lastAutoScanAt: state.monitoringSettings.lastAutoScanAt
      ? String(state.monitoringSettings.lastAutoScanAt).slice(0, 40)
      : null,
    nextAutoScanAtMs,
    radioSilence: {
      active: Boolean(state.radioSilence.active),
      activatedAt: state.radioSilence.activatedAt
        ? String(state.radioSilence.activatedAt).slice(0, 40)
        : null,
      receipt: state.radioSilence.receipt ?? null,
    },
    revokedGoogleScopes: state.revokedGoogleScopes.slice(0, 10).map((s) => String(s).slice(0, 40)),
    driveBackupConfig: {
      enabled: Boolean(state.driveBackupConfig.enabled),
      frequency: state.driveBackupConfig.frequency,
      folderId: state.driveBackupConfig.folderId ?? null,
      lastBackupAtIso: state.driveBackupConfig.lastBackupAtIso ?? null,
      lastBackupFileName: state.driveBackupConfig.lastBackupFileName ?? null,
      lastBackupFileId: state.driveBackupConfig.lastBackupFileId ?? null,
    },
    lastFullScanAt: state.lastFullScanAt ? String(state.lastFullScanAt).slice(0, 40) : null,
    lastGmailAutoDiscoveryAt: state.lastGmailAutoDiscoveryAt
      ? String(state.lastGmailAutoDiscoveryAt).slice(0, 40)
      : null,
  };

  await upsertUserSubdoc(firestore, ['users', uid, 'private', 'operationalState'], uid, payload);
}

export async function loadOperationalStateFromCloud(
  firestore: Firestore,
  uid: string
): Promise<Partial<OperationalStateCloudPayload> | null> {
  const snap = await getDoc(doc(firestore, 'users', uid, 'private', 'operationalState'));
  if (!snap.exists()) return null;
  const d = snap.data() as Record<string, unknown>;
  const interval =
    d.autoScanIntervalMinutes === 15 || d.autoScanIntervalMinutes === 360
      ? d.autoScanIntervalMinutes
      : 60;
  return {
    monitoringSettings: {
      autoSyncEnabled: Boolean(d.autoSyncEnabled),
      autoScanEnabled: Boolean(d.autoScanEnabled),
      autoScanIntervalMinutes: interval,
      pushEnabled: Boolean(d.pushEnabled),
      soundEnabled: Boolean(d.soundEnabled),
      lastAutoSyncAt: typeof d.lastAutoSyncAt === 'string' ? d.lastAutoSyncAt : null,
      lastAutoScanAt: typeof d.lastAutoScanAt === 'string' ? d.lastAutoScanAt : null,
      nextAutoScanAtMs: typeof d.nextAutoScanAtMs === 'number' ? d.nextAutoScanAtMs : null,
    },
    radioSilence:
      d.radioSilence && typeof d.radioSilence === 'object'
        ? (d.radioSilence as RadioSilenceState)
        : undefined,
    revokedGoogleScopes: Array.isArray(d.revokedGoogleScopes)
      ? (d.revokedGoogleScopes as GoogleServiceId[])
      : undefined,
    driveBackupConfig:
      d.driveBackupConfig && typeof d.driveBackupConfig === 'object'
        ? (d.driveBackupConfig as DriveBackupConfig)
        : undefined,
    lastFullScanAt: typeof d.lastFullScanAt === 'string' ? d.lastFullScanAt : null,
    lastGmailAutoDiscoveryAt:
      typeof d.lastGmailAutoDiscoveryAt === 'string' ? d.lastGmailAutoDiscoveryAt : null,
  };
}

// ---------------------------------------------------------------------------
// 2. gdprDispatches
// ---------------------------------------------------------------------------
export async function syncGdprDispatchToCloud(
  firestore: Firestore,
  uid: string,
  record: GdprDispatchRecord
): Promise<void> {
  const docId = sanitizeCloudDocId(record.brokerId, 'gdpr');
  const payload = stripUndefined({
    brokerId: docId,
    brokerName: String(record.brokerName || 'Courtier').slice(0, 100),
    dpoEmail: String(record.dpoEmail || 'dpo@example.com').slice(0, 160),
    stage:
      record.stage === 'followup' || record.stage === 'cnil_notice' ? record.stage : 'initial',
    gmailMessageId: record.gmailMessageId ? String(record.gmailMessageId).slice(0, 128) : undefined,
    gmailThreadId: record.gmailThreadId ? String(record.gmailThreadId).slice(0, 128) : undefined,
    sentAtIso: String(record.sentAtIso || new Date().toISOString()).slice(0, 40),
    lastCheckedReplyIso: record.lastCheckedReplyIso
      ? String(record.lastCheckedReplyIso).slice(0, 40)
      : undefined,
    replySnippet: record.replySnippet ? String(record.replySnippet).slice(0, 300) : undefined,
    replyStatus: record.replyStatus,
    followUpCount: Math.max(0, Math.min(50, Math.floor(record.followUpCount || 0))),
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'gdprDispatches', docId], uid, payload, [
    'brokerId',
  ]);
}

export async function loadGdprDispatchesFromCloud(
  firestore: Firestore,
  uid: string
): Promise<Record<string, GdprDispatchRecord>> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'gdprDispatches'), where('ownerId', '==', uid), limit(60))
  );
  const out: Record<string, GdprDispatchRecord> = {};
  for (const d of snap.docs) {
    const data = d.data() as GdprDispatchRecord;
    if (data.brokerId) out[data.brokerId] = data;
  }
  return out;
}

// ---------------------------------------------------------------------------
// 3. externalProofs
// ---------------------------------------------------------------------------
export async function syncExternalProofToCloud(
  firestore: Firestore,
  uid: string,
  proof: ExternalAccountSecurityProof
): Promise<void> {
  const docId = sanitizeCloudDocId(proof.normalizedKey, 'prf');
  const payload = stripUndefined({
    serviceName: String(proof.serviceName || 'Service').slice(0, 80),
    normalizedKey: String(proof.normalizedKey || docId).slice(0, 80),
    verified: Boolean(proof.verified),
    checkedAtIso: String(proof.checkedAtIso || new Date().toISOString()).slice(0, 40),
    proofTypes: (proof.proofTypes || []).slice(0, 10).map((t) => String(t).slice(0, 40)),
    latestSubject: proof.latestSubject ? String(proof.latestSubject).slice(0, 200) : null,
    latestFrom: proof.latestFrom ? String(proof.latestFrom).slice(0, 160) : null,
    latestDate: proof.latestDate ? String(proof.latestDate).slice(0, 60) : null,
    matchedCount: Math.max(0, Math.min(10000, Math.floor(proof.matchedCount || 0))),
    senderDomain: String(proof.senderDomain || '').slice(0, 120),
    explanation: String(proof.explanation || '').slice(0, 500),
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'externalProofs', docId], uid, payload, [
    'normalizedKey',
  ]);
}

export async function loadExternalProofsFromCloud(
  firestore: Firestore,
  uid: string
): Promise<Record<string, ExternalAccountSecurityProof>> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'externalProofs'), where('ownerId', '==', uid), limit(60))
  );
  const out: Record<string, ExternalAccountSecurityProof> = {};
  for (const d of snap.docs) {
    const data = d.data() as ExternalAccountSecurityProof;
    if (data.normalizedKey) out[data.normalizedKey] = data;
  }
  return out;
}

// ---------------------------------------------------------------------------
// 4. wifiDevices
// ---------------------------------------------------------------------------
export async function syncWifiDeviceToCloud(
  firestore: Firestore,
  uid: string,
  device: WifiDeviceEntry
): Promise<void> {
  const docId = sanitizeCloudDocId(device.id, 'wifi');
  const payload = {
    name: String(device.name || 'Appareil').slice(0, 80),
    type: device.type,
    ipHint: String(device.ipHint || '').slice(0, 45),
    wifiProtocol: device.wifiProtocol,
    defaultPasswordChanged: Boolean(device.defaultPasswordChanged),
    firmwareUpToDate: Boolean(device.firmwareUpToDate),
    upnpDisabled: Boolean(device.upnpDisabled),
    wpsDisabled: Boolean(device.wpsDisabled),
    isolatedGuestVlan: Boolean(device.isolatedGuestVlan),
    remoteWanDisabled: Boolean(device.remoteWanDisabled),
  };
  await upsertUserSubdoc(firestore, ['users', uid, 'wifiDevices', docId], uid, payload);
}

export async function deleteWifiDeviceFromCloud(
  firestore: Firestore,
  uid: string,
  deviceId: string
): Promise<void> {
  const docId = sanitizeCloudDocId(deviceId, 'wifi');
  await deleteDoc(doc(firestore, 'users', uid, 'wifiDevices', docId));
}

export async function loadWifiDevicesFromCloud(
  firestore: Firestore,
  uid: string
): Promise<WifiDeviceEntry[]> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'wifiDevices'), where('ownerId', '==', uid), limit(40))
  );
  return snap.docs.map((d) => ({
    ...(d.data() as Omit<WifiDeviceEntry, 'id'>),
    id: d.id,
  }));
}

// ---------------------------------------------------------------------------
// 5. cryptoAudits (immutable after create per firestore.vigilys.rules)
// ---------------------------------------------------------------------------
export async function syncCryptoAuditToCloud(
  firestore: Firestore,
  uid: string,
  cert: CryptographicAuditCertificate
): Promise<void> {
  const docId = sanitizeCloudDocId(cert.certificateId, 'crt');
  const ref = doc(firestore, 'users', uid, 'cryptoAudits', docId);
  const existing = await getDoc(ref);
  if (existing.exists()) return; // Immutable after create
  await setDoc(ref, {
    ownerId: uid,
    schemaVersion: 1,
    certificateId: String(cert.certificateId).slice(0, 128),
    auditedAtIso: String(cert.auditedAtIso).slice(0, 40),
    environment: cert.environment,
    summary: cert.summary,
    flows: cert.flows.slice(0, 12),
    signature: cert.signature,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });
}

export async function loadLatestCryptoAuditFromCloud(
  firestore: Firestore,
  uid: string
): Promise<CryptographicAuditCertificate | null> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'cryptoAudits'), where('ownerId', '==', uid), limit(10))
  );
  if (snap.empty) return null;
  const certs = snap.docs
    .map((d) => ({ app: 'Vigilys' as const, ...(d.data() as Omit<CryptographicAuditCertificate, 'app'>) }))
    .sort((a, b) => (b.auditedAtIso || '').localeCompare(a.auditedAtIso || ''));
  return certs[0] ?? null;
}

// ---------------------------------------------------------------------------
// 6. controlCenter (ManagedAppAccess & ManagedDeviceSession)
// ---------------------------------------------------------------------------
export async function syncControlCenterAppToCloud(
  firestore: Firestore,
  uid: string,
  app: ManagedAppAccess
): Promise<void> {
  const docId = sanitizeCloudDocId(app.id, 'app');
  const payload = stripUndefined({
    kind: 'app',
    name: String(app.appName || 'App').slice(0, 80),
    category: String(app.category || 'Application').slice(0, 40),
    accountEmail: String(app.accountEmail || '').slice(0, 160),
    status: app.status,
    permissions: (app.permissions || []).slice(0, 12),
    revocationUrl:
      typeof app.revocationUrl === 'string' && app.revocationUrl.startsWith('https://')
        ? app.revocationUrl.slice(0, 500)
        : undefined,
    lastUpdated: String(app.lastUpdated || '').slice(0, 40),
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'controlCenter', docId], uid, payload, ['kind']);
}

export async function syncControlCenterDeviceToCloud(
  firestore: Firestore,
  uid: string,
  device: ManagedDeviceSession
): Promise<void> {
  const docId = sanitizeCloudDocId(device.id, 'dev');
  const payload = stripUndefined({
    kind: 'device',
    name: String(device.name || 'Appareil').slice(0, 80),
    category: String(device.category || 'browser').slice(0, 40),
    osLabel: String(device.osLabel || '').slice(0, 50),
    browserOrClient: String(device.browserOrClient || '').slice(0, 60),
    locationHint: String(device.locationHint || '').slice(0, 80),
    isCurrent: Boolean(device.isCurrent),
    status: device.status,
    allowedApps: (device.allowedApps || []).slice(0, 20).map((a) => String(a).slice(0, 60)),
    capabilities: (device.capabilities || []).slice(0, 12),
    revocationUrl:
      typeof device.revocationUrl === 'string' && device.revocationUrl.startsWith('https://')
        ? device.revocationUrl.slice(0, 500)
        : undefined,
    lastUpdated: String(device.lastActiveAt || '').slice(0, 40),
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'controlCenter', docId], uid, payload, ['kind']);
}

export async function deleteControlCenterItemFromCloud(
  firestore: Firestore,
  uid: string,
  itemId: string
): Promise<void> {
  const docId = sanitizeCloudDocId(itemId, 'ctl');
  await deleteDoc(doc(firestore, 'users', uid, 'controlCenter', docId));
}

export async function loadControlCenterFromCloud(
  firestore: Firestore,
  uid: string
): Promise<{ apps: ManagedAppAccess[]; devices: ManagedDeviceSession[] }> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'controlCenter'), where('ownerId', '==', uid), limit(80))
  );
  const apps: ManagedAppAccess[] = [];
  const devices: ManagedDeviceSession[] = [];
  for (const d of snap.docs) {
    const raw = d.data() as Record<string, unknown>;
    if (raw.kind === 'app') {
      apps.push({
        id: d.id,
        appName: String(raw.name || d.id),
        category: String(raw.category || 'Application'),
        accountEmail: String(raw.accountEmail || ''),
        status: (raw.status as ManagedAppAccess['status']) || 'active',
        permissions: Array.isArray(raw.permissions) ? (raw.permissions as ManagedAppAccess['permissions']) : [],
        revocationUrl: typeof raw.revocationUrl === 'string' ? raw.revocationUrl : '',
        lastUpdated: String(raw.lastUpdated || ''),
      });
    } else if (raw.kind === 'device') {
      devices.push({
        id: d.id,
        name: String(raw.name || d.id),
        category: (raw.category as ManagedDeviceSession['category']) || 'browser',
        osLabel: String(raw.osLabel || ''),
        browserOrClient: String(raw.browserOrClient || ''),
        locationHint: String(raw.locationHint || ''),
        isCurrent: Boolean(raw.isCurrent),
        status: (raw.status as ManagedDeviceSession['status']) || 'active',
        lastActiveAt: String(raw.lastUpdated || ''),
        allowedApps: Array.isArray(raw.allowedApps) ? (raw.allowedApps as string[]) : [],
        capabilities: Array.isArray(raw.capabilities)
          ? (raw.capabilities as ManagedDeviceSession['capabilities'])
          : [],
        revocationUrl: typeof raw.revocationUrl === 'string' ? raw.revocationUrl : undefined,
      });
    }
  }
  return { apps, devices };
}

// ---------------------------------------------------------------------------
// 7. darkwebReports
// ---------------------------------------------------------------------------
export async function syncDarkwebReportToCloud(
  firestore: Firestore,
  uid: string,
  report: DarkWebResearchReport,
  status: 'in_progress' | 'completed' | 'failed' = 'completed',
  errorMsg?: string
): Promise<void> {
  const docId = sanitizeCloudDocId(report.interactionId || 'latest', 'dw');
  const payload = stripUndefined({
    interactionId: String(report.interactionId || docId).slice(0, 128),
    status,
    startedAtIso: String(report.startedAtIso || new Date().toISOString()).slice(0, 40),
    completedAtIso: report.completedAtIso ? String(report.completedAtIso).slice(0, 40) : undefined,
    emailsScanned: (report.emailsScanned || []).slice(0, 20).map((e) => String(e).slice(0, 160)),
    mentions: (report.mentions || []).slice(0, 100),
    executiveSummary: String(report.executiveSummary || '').slice(0, 20000),
    citations: (report.citations || []).slice(0, 50),
    error: errorMsg ? String(errorMsg).slice(0, 500) : undefined,
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'darkwebReports', docId], uid, payload, [
    'interactionId',
  ]);
}

export async function loadLatestDarkwebReportFromCloud(
  firestore: Firestore,
  uid: string
): Promise<DarkWebResearchReport | null> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'darkwebReports'), where('ownerId', '==', uid), limit(10))
  );
  if (snap.empty) return null;
  const reports = snap.docs
    .map((d) => d.data() as DarkWebResearchReport & { status?: string })
    .filter((r) => r.status === 'completed')
    .sort((a, b) => (b.startedAtIso || '').localeCompare(a.startedAtIso || ''));
  return reports[0] ?? null;
}

// ---------------------------------------------------------------------------
// 8. hardwareKeys
// ---------------------------------------------------------------------------
export async function syncHardwareKeyToCloud(
  firestore: Firestore,
  uid: string,
  key: HardwareKeyRecord
): Promise<void> {
  const docId = sanitizeCloudDocId(key.id, 'hwk');
  const payload = stripUndefined({
    id: docId,
    label: String(key.label || 'Clé FIDO2').slice(0, 80),
    credentialIdBase64: String(key.credentialIdBase64).slice(0, 512),
    attachment: key.attachment === 'platform' ? 'platform' : 'cross-platform',
    role: key.role === 'backup' ? 'backup' : 'primary',
    transports: Array.isArray(key.transports)
      ? key.transports.slice(0, 10).map((t) => String(t).slice(0, 30))
      : undefined,
    createdAtIso: String(key.registeredAtIso || new Date().toISOString()).slice(0, 40),
    lastTestedAtIso: key.lastTestedAtIso ? String(key.lastTestedAtIso).slice(0, 40) : undefined,
    lastTestVerdict: key.lastTestVerdict,
    lastSignCount:
      typeof key.lastSignCount === 'number' && Number.isFinite(key.lastSignCount)
        ? Math.max(0, Math.floor(key.lastSignCount))
        : undefined,
  });
  await upsertUserSubdoc(firestore, ['users', uid, 'hardwareKeys', docId], uid, payload, [
    'id',
    'credentialIdBase64',
    'attachment',
    'transports',
    'createdAtIso',
  ]);
}

export async function deleteHardwareKeyFromCloud(
  firestore: Firestore,
  uid: string,
  keyId: string
): Promise<void> {
  const docId = sanitizeCloudDocId(keyId, 'hwk');
  await deleteDoc(doc(firestore, 'users', uid, 'hardwareKeys', docId));
}

export async function loadHardwareKeysFromCloud(
  firestore: Firestore,
  uid: string
): Promise<HardwareKeyRecord[]> {
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'hardwareKeys'), where('ownerId', '==', uid), limit(20))
  );
  return snap.docs.map((d) => {
    const raw = d.data() as Record<string, unknown>;
    return {
      id: d.id,
      credentialIdBase64: String(raw.credentialIdBase64 || ''),
      label: String(raw.label || 'Clé FIDO2'),
      attachment: raw.attachment === 'platform' ? 'platform' : 'cross-platform',
      transports: Array.isArray(raw.transports) ? (raw.transports as string[]) : [],
      algorithm: 'ES256',
      registeredAtIso: String(raw.createdAtIso || new Date().toISOString()),
      role: (raw.role as HardwareKeyRecord['role']) || 'primary',
      lastTestedAtIso: typeof raw.lastTestedAtIso === 'string' ? raw.lastTestedAtIso : undefined,
      lastTestVerdict: raw.lastTestVerdict as HardwareKeyRecord['lastTestVerdict'] | undefined,
      lastSignCount: typeof raw.lastSignCount === 'number' ? raw.lastSignCount : undefined,
    };
  });
}

// ---------------------------------------------------------------------------
// 9. Sealed totpAccounts (sealTotpSecret enforced, zero plaintext secret)
// ---------------------------------------------------------------------------
export async function syncSealedTotpAccountsToCloud(
  firestore: Firestore,
  uid: string,
  accounts: TotpAccount[],
  passphrase: string
): Promise<void> {
  if (!passphrase) return;
  const existingSnap = await getDocs(
    query(collection(firestore, 'users', uid, 'totpAccounts'), where('ownerId', '==', uid), limit(100))
  );
  const currentIds = new Set(accounts.slice(0, 80).map((a) => sanitizeCloudDocId(a.id, 'totp')));

  await Promise.all([
    ...accounts.slice(0, 80).map(async (acc) => {
      const docId = sanitizeCloudDocId(acc.id, 'totp');
      const sealed = await sealTotpSecret(acc.secret, passphrase);
      const parts = sealed.split('.');
      // sealed format: enc.<salt>.<iv>.<cipher>
      const salt = parts[1] ?? '';
      const iv = parts[2] ?? '';
      const algo =
        acc.algorithm === 'SHA-256' || acc.algorithm === 'SHA-512' ? acc.algorithm : 'SHA-1';
      const digits = acc.digits === 8 ? 8 : 6;
      const period = acc.period === 15 || acc.period === 60 ? acc.period : 30;
      const payload = {
        issuer: String(acc.issuer || 'Service').slice(0, 100),
        accountName: String(acc.accountName || 'compte').slice(0, 160),
        cipher: 'AES-256-GCM',
        iv,
        salt,
        ciphertext: sealed,
        algorithm: algo,
        digits,
        period,
      };
      await upsertUserSubdoc(firestore, ['users', uid, 'totpAccounts', docId], uid, payload, [
        'cipher',
        'algorithm',
        'digits',
        'period',
      ]);
    }),
    ...existingSnap.docs
      .filter((d) => !currentIds.has(d.id))
      .map((d) => deleteDoc(d.ref)),
  ]);
}

export async function loadSealedTotpAccountsFromCloud(
  firestore: Firestore,
  uid: string,
  passphrase: string
): Promise<TotpAccount[]> {
  if (!passphrase) return [];
  const snap = await getDocs(
    query(collection(firestore, 'users', uid, 'totpAccounts'), where('ownerId', '==', uid), limit(100))
  );
  const out: TotpAccount[] = [];
  for (const d of snap.docs) {
    const raw = d.data() as Record<string, unknown>;
    const ciphertext = typeof raw.ciphertext === 'string' ? raw.ciphertext : '';
    if (!ciphertext.startsWith('enc.')) continue;
    const unsealed = await unsealTotpSecret(ciphertext, passphrase);
    if (!unsealed) continue;
    out.push({
      id: d.id,
      issuer: String(raw.issuer || 'Service'),
      accountName: String(raw.accountName || ''),
      secret: unsealed,
      algorithm: (raw.algorithm as TotpAccount['algorithm']) || 'SHA-1',
      digits: raw.digits === 8 ? 8 : 6,
      period: raw.period === 15 || raw.period === 60 ? raw.period : 30,
      createdAt: new Date().toISOString(),
    });
  }
  return out;
}
