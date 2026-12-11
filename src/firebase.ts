import { initializeApp, type FirebaseApp } from 'firebase/app';
import { initializeAppCheck, ReCaptchaV3Provider, type AppCheck } from 'firebase/app-check';
import {
  browserLocalPersistence,
  getAuth,
  getRedirectResult,
  GoogleAuthProvider,
  onAuthStateChanged,
  setPersistence,
  signInWithPopup,
  signInWithRedirect,
  type Auth,
  type User,
} from 'firebase/auth';
import { getFirestore, type Firestore } from 'firebase/firestore';
import { registerAuthTokenProvider } from './utils/safeApi';

export const GOOGLE_WORKSPACE_SCOPES = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/drive.metadata.readonly',
  'https://www.googleapis.com/auth/drive.file',
  'https://www.googleapis.com/auth/calendar.readonly',
  'https://www.googleapis.com/auth/contacts.readonly',
  'https://www.googleapis.com/auth/tasks.readonly',
] as const;

interface ResolvedFirebaseConfig {
  apiKey: string;
  authDomain?: string;
  projectId: string;
  storageBucket?: string;
  messagingSenderId?: string;
  appId?: string;
  firestoreDatabaseId: string;
  recaptchaSiteKey?: string;
}

function isRealConfigValue(val: unknown): val is string {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (
    lower.includes('placeholder') ||
    lower.includes('changeme') ||
    lower.includes('example') ||
    lower.startsWith('your_') ||
    lower.startsWith('your-') ||
    lower === 'demo' ||
    lower === 'none' ||
    lower === 'null' ||
    lower === 'undefined'
  ) {
    return false;
  }
  return true;
}

function resolveFirebaseConfig(): ResolvedFirebaseConfig | null {
  const env =
    (typeof import.meta !== 'undefined' &&
      (import.meta as { env?: Record<string, string | undefined> }).env) ||
    {};

  if (
    isRealConfigValue(env.VITE_FIREBASE_API_KEY) &&
    isRealConfigValue(env.VITE_FIREBASE_PROJECT_ID)
  ) {
    const dbId = isRealConfigValue(env.VITE_FIRESTORE_DB_ID)
      ? env.VITE_FIRESTORE_DB_ID.trim()
      : isRealConfigValue(env.VITE_FIREBASE_DATABASE_ID)
        ? env.VITE_FIREBASE_DATABASE_ID.trim()
        : 'vigilys';
    return {
      apiKey: env.VITE_FIREBASE_API_KEY.trim(),
      authDomain: isRealConfigValue(env.VITE_FIREBASE_AUTH_DOMAIN)
        ? env.VITE_FIREBASE_AUTH_DOMAIN.trim()
        : undefined,
      projectId: env.VITE_FIREBASE_PROJECT_ID.trim(),
      storageBucket: isRealConfigValue(env.VITE_FIREBASE_STORAGE_BUCKET)
        ? env.VITE_FIREBASE_STORAGE_BUCKET.trim()
        : undefined,
      messagingSenderId: isRealConfigValue(env.VITE_FIREBASE_MESSAGING_SENDER_ID)
        ? env.VITE_FIREBASE_MESSAGING_SENDER_ID.trim()
        : undefined,
      appId: isRealConfigValue(env.VITE_FIREBASE_APP_ID)
        ? env.VITE_FIREBASE_APP_ID.trim()
        : undefined,
      firestoreDatabaseId: dbId || 'vigilys',
      recaptchaSiteKey: isRealConfigValue(env.VITE_RECAPTCHA_SITE_KEY)
        ? env.VITE_RECAPTCHA_SITE_KEY.trim()
        : undefined,
    };
  }

  return null;
}

const resolvedConfig = resolveFirebaseConfig();

let firebaseApp: FirebaseApp | null = null;
let firestoreDb: Firestore | null = null;
let firebaseAuth: Auth | null = null;
let firebaseAppCheck: AppCheck | null = null;

if (resolvedConfig) {
  try {
    const { firestoreDatabaseId, recaptchaSiteKey, ...appOptions } = resolvedConfig;
    firebaseApp = initializeApp(appOptions);
    if (recaptchaSiteKey && typeof window !== 'undefined') {
      try {
        firebaseAppCheck = initializeAppCheck(firebaseApp, {
          provider: new ReCaptchaV3Provider(recaptchaSiteKey),
          isTokenAutoRefreshEnabled: true,
        });
      } catch (appCheckErr) {
        console.warn('App Check non initialisé :', appCheckErr);
      }
    }
    firestoreDb = getFirestore(firebaseApp, firestoreDatabaseId || 'vigilys');
    firebaseAuth = getAuth(firebaseApp);
    void setPersistence(firebaseAuth, browserLocalPersistence).catch(() => {});
    void getRedirectResult(firebaseAuth)
      .then((result) => {
        if (result) {
          const cred = GoogleAuthProvider.credentialFromResult(result);
          if (cred?.accessToken) {
            cachedGoogleAccessToken = cred.accessToken;
          }
        }
      })
      .catch(() => {});
  } catch (err) {
    console.warn('Firebase non initialisé (mode local actif) :', err);
    firebaseApp = null;
    firestoreDb = null;
    firebaseAuth = null;
    firebaseAppCheck = null;
  }
}

export const isFirebaseConfigured: boolean = Boolean(firebaseApp && firestoreDb && firebaseAuth);
export const app: FirebaseApp | null = firebaseApp;
export const db: Firestore | null = firestoreDb;
export const auth: Auth | null = firebaseAuth;
export const appCheck: AppCheck | null = firebaseAppCheck;

// Basic Google provider: strictly profile + email, zero Workspace scopes
export const googleBasicProvider = new GoogleAuthProvider();

// Incremental Google Workspace provider: opt-in only when user triggers Gmail/Drive features
export const googleWorkspaceProvider = new GoogleAuthProvider();
for (const scope of GOOGLE_WORKSPACE_SCOPES) {
  googleWorkspaceProvider.addScope(scope);
}

// Strict in-memory cache for Google Workspace OAuth access token (never persisted to storage)
let cachedGoogleAccessToken: string | null = null;
let isSigningIn = false;

if (auth) {
  onAuthStateChanged(auth, (user) => {
    if (!user && !isSigningIn) {
      cachedGoogleAccessToken = null;
    }
  });
}

export async function getFirebaseIdToken(): Promise<string | null> {
  if (!auth?.currentUser) return null;
  try {
    return await auth.currentUser.getIdToken();
  } catch {
    return null;
  }
}

registerAuthTokenProvider(getFirebaseIdToken);

export function getGoogleAccessToken(): string | null {
  return cachedGoogleAccessToken;
}

export function clearGoogleAccessToken(): void {
  cachedGoogleAccessToken = null;
}

/**
 * Real Google OAuth 2.0 token revocation via Google's official revocation endpoint,
 * followed by immediate RAM wipe of the cached access token.
 */
export async function revokeGoogleAccessToken(): Promise<{
  hadToken: boolean;
  revokedRemotely: boolean;
}> {
  const token = cachedGoogleAccessToken;
  cachedGoogleAccessToken = null;
  if (!token) {
    return { hadToken: false, revokedRemotely: false };
  }
  try {
    const body = new URLSearchParams({ token });
    const res = await fetch('https://oauth2.googleapis.com/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    return { hadToken: true, revokedRemotely: res.ok };
  } catch {
    return { hadToken: true, revokedRemotely: false };
  }
}

/**
 * Unified 1-click Google sign-in: authenticates Firebase Auth AND grants Google Workspace
 * access (Gmail / Drive / Calendar / Contacts / Tasks) in a single popup.
 */
export async function signInWithGoogleAllInOne(): Promise<{
  user: User;
  accessToken: string | null;
}> {
  if (!auth) {
    throw new Error('Firebase Auth non configuré (mode local actif).');
  }
  isSigningIn = true;
  try {
    const result = await signInWithPopup(auth, googleWorkspaceProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    cachedGoogleAccessToken = credential?.accessToken ?? null;
    return { user: result.user, accessToken: cachedGoogleAccessToken };
  } finally {
    isSigningIn = false;
  }
}

/**
 * Default Google sign-in: basic identity (profile + email) with zero Workspace scopes.
 */
export async function signInWithGoogleBasic(): Promise<{ user: User } | null> {
  if (!auth) {
    throw new Error('Firebase Auth non configuré (mode local actif).');
  }
  isSigningIn = true;
  try {
    const result = await signInWithPopup(auth, googleBasicProvider);
    return { user: result.user };
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code?: unknown }).code || '')
        : '';
    if (
      code === 'auth/popup-blocked' ||
      code === 'auth/operation-not-supported-in-this-environment'
    ) {
      await signInWithRedirect(auth, googleBasicProvider);
      return null;
    }
    throw err;
  } finally {
    isSigningIn = false;
  }
}

/**
 * Explicit incremental opt-in for Google Workspace scopes (Gmail / Drive / Calendar / Contacts / Tasks).
 * Only called when the user explicitly clicks a Drive or Gmail feature.
 */
export async function requestGoogleWorkspaceAccess(): Promise<{
  user: User;
  accessToken: string | null;
} | null> {
  if (!auth) {
    throw new Error('Firebase Auth non configuré (mode local actif).');
  }
  isSigningIn = true;
  try {
    if (auth.currentUser?.email) {
      googleWorkspaceProvider.setCustomParameters({
        login_hint: auth.currentUser.email,
      });
    }
    const result = await signInWithPopup(auth, googleWorkspaceProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    cachedGoogleAccessToken = credential?.accessToken ?? null;
    return { user: result.user, accessToken: cachedGoogleAccessToken };
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code?: unknown }).code || '')
        : '';
    if (
      code === 'auth/popup-blocked' ||
      code === 'auth/operation-not-supported-in-this-environment'
    ) {
      await signInWithRedirect(auth, googleWorkspaceProvider);
      return null;
    }
    throw err;
  } finally {
    isSigningIn = false;
  }
}

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth?.currentUser?.uid,
      email: auth?.currentUser?.email,
      emailVerified: auth?.currentUser?.emailVerified,
      isAnonymous: auth?.currentUser?.isAnonymous,
      tenantId: auth?.currentUser?.tenantId,
      providerInfo:
        auth?.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}
