export type GoogleServiceId = 'gmail' | 'drive' | 'calendar' | 'contacts' | 'tasks';

export interface GoogleServiceAuditItem {
  id: GoogleServiceId;
  name: string;
  shortName: string;
  category: string;
  status: 'connected' | 'disconnected' | 'error';
  accountLabel: string;
  metricValue: string;
  metricSummary: string;
  securityNote: string;
  privacyScore: number;
  exposedCount: number;
  lastSyncedAt: string | null;
}

export const DEFAULT_GOOGLE_SERVICES: GoogleServiceAuditItem[] = [
  {
    id: 'gmail',
    name: 'Gmail',
    shortName: 'Gmail',
    category: 'Messages',
    status: 'disconnected',
    accountLabel: '',
    metricValue: '—',
    metricSummary: 'Non connecté',
    securityNote: 'Alertes messagerie',
    privacyScore: 0,
    exposedCount: 0,
    lastSyncedAt: null,
  },
  {
    id: 'drive',
    name: 'Google Drive',
    shortName: 'Drive',
    category: 'Fichiers',
    status: 'disconnected',
    accountLabel: '',
    metricValue: '—',
    metricSummary: 'Non connecté',
    securityNote: 'Partages Drive',
    privacyScore: 0,
    exposedCount: 0,
    lastSyncedAt: null,
  },
  {
    id: 'calendar',
    name: 'Google Calendar',
    shortName: 'Agenda',
    category: 'Agendas',
    status: 'disconnected',
    accountLabel: '',
    metricValue: '—',
    metricSummary: 'Non connecté',
    securityNote: 'Visibilité agendas',
    privacyScore: 0,
    exposedCount: 0,
    lastSyncedAt: null,
  },
  {
    id: 'contacts',
    name: 'Google Contacts',
    shortName: 'Contacts',
    category: 'Carnet',
    status: 'disconnected',
    accountLabel: '',
    metricValue: '—',
    metricSummary: 'Non connecté',
    securityNote: 'Carnet synchronisé',
    privacyScore: 0,
    exposedCount: 0,
    lastSyncedAt: null,
  },
  {
    id: 'tasks',
    name: 'Google Tasks',
    shortName: 'Tâches',
    category: 'Listes',
    status: 'disconnected',
    accountLabel: '',
    metricValue: '—',
    metricSummary: 'Non connecté',
    securityNote: 'Listes actives',
    privacyScore: 0,
    exposedCount: 0,
    lastSyncedAt: null,
  },
];

async function fetchGoogleJson<T>(
  url: string,
  accessToken: string
): Promise<{ ok: boolean; status: number; data?: T }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${accessToken}` },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, status: res.status };
    }
    const data = (await res.json()) as T;
    return { ok: true, status: res.status, data };
  } catch {
    return { ok: false, status: 0 };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditGoogleWorkspaceServices(
  accessToken: string,
  fallbackEmail: string
): Promise<{ items: GoogleServiceAuditItem[]; authExpired: boolean }> {
  const syncedAt = new Date().toLocaleTimeString('fr-FR', {
    hour: '2-digit',
    minute: '2-digit',
  });

  const [
    gmailProfile,
    gmailAlerts,
    driveFiles,
    driveAbout,
    calendarList,
    contactsList,
    tasksLists,
  ] = await Promise.all([
    fetchGoogleJson<{ emailAddress?: string; messagesTotal?: number }>(
      'https://gmail.googleapis.com/gmail/v1/users/me/profile',
      accessToken
    ),
    fetchGoogleJson<{ resultSizeEstimate?: number }>(
      'https://gmail.googleapis.com/gmail/v1/users/me/messages?q=subject:(security+OR+alerte+OR+connexion+OR+breach)&maxResults=15',
      accessToken
    ),
    fetchGoogleJson<{ files?: Array<{ id: string; shared?: boolean }> }>(
      'https://www.googleapis.com/drive/v3/files?pageSize=50&fields=files(id,shared)&q=trashed=false',
      accessToken
    ),
    fetchGoogleJson<{ storageQuota?: { usage?: string; limit?: string } }>(
      'https://www.googleapis.com/drive/v3/about?fields=storageQuota',
      accessToken
    ),
    fetchGoogleJson<{ items?: Array<{ id: string; primary?: boolean; accessRole?: string }> }>(
      'https://www.googleapis.com/calendar/v3/users/me/calendarList?maxResults=25',
      accessToken
    ),
    fetchGoogleJson<{
      totalPeople?: number;
      connections?: Array<{ phoneNumbers?: unknown[]; emailAddresses?: unknown[] }>;
    }>(
      'https://people.googleapis.com/v1/people/me/connections?personFields=names,emailAddresses,phoneNumbers&pageSize=100',
      accessToken
    ),
    fetchGoogleJson<{ items?: Array<{ id: string; title?: string }> }>(
      'https://tasks.googleapis.com/tasks/v1/users/@me/lists?maxResults=20',
      accessToken
    ),
  ]);

  const statuses = [
    gmailProfile.status,
    driveFiles.status,
    calendarList.status,
    contactsList.status,
    tasksLists.status,
  ];
  const authExpired = statuses.every((s) => s === 401);

  const accountEmail = gmailProfile.data?.emailAddress || fallbackEmail;

  // 1. Gmail
  const gmailMsgTotal = gmailProfile.data?.messagesTotal ?? 0;
  const gmailSecAlerts = gmailAlerts.data?.resultSizeEstimate ?? 0;
  const gmailItem: GoogleServiceAuditItem = gmailProfile.ok
    ? {
        id: 'gmail',
        name: 'Gmail',
        shortName: 'Gmail',
        category: 'Messages',
        status: 'connected',
        accountLabel: accountEmail,
        metricValue: `${gmailSecAlerts}`,
        metricSummary: `${gmailMsgTotal.toLocaleString('fr-FR')} msg · ${gmailSecAlerts} alertes`,
        securityNote: gmailSecAlerts > 0 ? `${gmailSecAlerts} alertes` : 'RAS',
        privacyScore: Math.max(60, 96 - Math.min(25, gmailSecAlerts * 2)),
        exposedCount: gmailSecAlerts,
        lastSyncedAt: syncedAt,
      }
    : {
        ...DEFAULT_GOOGLE_SERVICES[0],
        status: 'error',
        accountLabel: accountEmail,
        metricValue: '!',
        metricSummary: 'Accès requis',
        lastSyncedAt: syncedAt,
      };

  // 2. Drive
  const files = driveFiles.data?.files ?? [];
  const sharedFiles = files.filter((f) => f.shared).length;
  const usageGb = driveAbout.data?.storageQuota?.usage
    ? (Number(driveAbout.data.storageQuota.usage) / 1024 ** 3).toFixed(1)
    : null;
  const driveItem: GoogleServiceAuditItem = driveFiles.ok
    ? {
        id: 'drive',
        name: 'Google Drive',
        shortName: 'Drive',
        category: 'Fichiers',
        status: 'connected',
        accountLabel: accountEmail,
        metricValue: `${sharedFiles}`,
        metricSummary: `${sharedFiles} partagés${usageGb ? ` · ${usageGb} Go` : ''}`,
        securityNote: sharedFiles > 0 ? `${sharedFiles} partagés` : 'Privé',
        privacyScore: Math.max(52, 95 - Math.min(35, sharedFiles * 3)),
        exposedCount: sharedFiles,
        lastSyncedAt: syncedAt,
      }
    : {
        ...DEFAULT_GOOGLE_SERVICES[1],
        status: 'error',
        accountLabel: accountEmail,
        metricValue: '!',
        metricSummary: 'Accès requis',
        lastSyncedAt: syncedAt,
      };

  // 3. Calendar
  const calendars = calendarList.data?.items ?? [];
  const externalCalendars = calendars.filter((c) => !c.primary).length;
  const calendarItem: GoogleServiceAuditItem = calendarList.ok
    ? {
        id: 'calendar',
        name: 'Google Calendar',
        shortName: 'Agenda',
        category: 'Agendas',
        status: 'connected',
        accountLabel: accountEmail,
        metricValue: `${calendars.length}`,
        metricSummary: `${calendars.length} agendas · ${externalCalendars} ext.`,
        securityNote: `${externalCalendars} partagés`,
        privacyScore: Math.max(68, 94 - Math.min(20, externalCalendars * 3)),
        exposedCount: externalCalendars,
        lastSyncedAt: syncedAt,
      }
    : {
        ...DEFAULT_GOOGLE_SERVICES[2],
        status: 'error',
        accountLabel: accountEmail,
        metricValue: '!',
        metricSummary: 'Accès requis',
        lastSyncedAt: syncedAt,
      };

  // 4. Contacts
  const totalContacts = contactsList.data?.totalPeople ?? contactsList.data?.connections?.length ?? 0;
  const contactsItem: GoogleServiceAuditItem = contactsList.ok
    ? {
        id: 'contacts',
        name: 'Google Contacts',
        shortName: 'Contacts',
        category: 'Carnet',
        status: 'connected',
        accountLabel: accountEmail,
        metricValue: `${totalContacts}`,
        metricSummary: `${totalContacts.toLocaleString('fr-FR')} contacts`,
        securityNote: 'Synchronisé',
        privacyScore: totalContacts > 200 ? 78 : 88,
        exposedCount: 0,
        lastSyncedAt: syncedAt,
      }
    : {
        ...DEFAULT_GOOGLE_SERVICES[3],
        status: 'error',
        accountLabel: accountEmail,
        metricValue: '!',
        metricSummary: 'Accès requis',
        lastSyncedAt: syncedAt,
      };

  // 5. Tasks
  const taskLists = tasksLists.data?.items ?? [];
  const tasksItem: GoogleServiceAuditItem = tasksLists.ok
    ? {
        id: 'tasks',
        name: 'Google Tasks',
        shortName: 'Tâches',
        category: 'Listes',
        status: 'connected',
        accountLabel: accountEmail,
        metricValue: `${taskLists.length}`,
        metricSummary: `${taskLists.length} listes`,
        securityNote: 'Synchronisé',
        privacyScore: 92,
        exposedCount: 0,
        lastSyncedAt: syncedAt,
      }
    : {
        ...DEFAULT_GOOGLE_SERVICES[4],
        status: 'error',
        accountLabel: accountEmail,
        metricValue: '!',
        metricSummary: 'Accès requis',
        lastSyncedAt: syncedAt,
      };

  return {
    items: [gmailItem, driveItem, calendarItem, contactsItem, tasksItem],
    authExpired,
  };
}
