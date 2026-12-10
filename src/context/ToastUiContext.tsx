import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import type { ThemeMode } from '../types/security';
import { secureRandomId } from '../utils/hardening';
import { safeApiFetchJson } from '../utils/safeApi';

const THEME_STORAGE_KEY = 'vigilys_theme_v1';

export interface LiveToast {
  id: string;
  title: string;
  severity: 'info' | 'success' | 'warning' | 'critical';
}

export interface ServerCapabilities {
  geminiConfigured: boolean;
  firebaseAuthConfigured: boolean;
  aiOwnerRestricted: boolean;
  aiAccessGranted: boolean;
  sentinelConfigured: boolean;
  webPushConfigured: boolean;
}

export interface ToastUiContextValue {
  theme: ThemeMode;
  setThemeMode: (next: ThemeMode) => void;
  toggleTheme: () => void;
  toasts: LiveToast[];
  pushToast: (toast: Omit<LiveToast, 'id'>) => void;
  dismissToast: (id: string) => void;
  serverCapabilities: ServerCapabilities;
  refreshServerCapabilities: () => Promise<void>;
}

const ToastUiContext = createContext<ToastUiContextValue | null>(null);

function resolveInitialTheme(): ThemeMode {
  try {
    const stored = localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === 'light' || stored === 'dark') {
      return stored;
    }
  } catch {
    // ignore storage errors
  }
  if (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: light)').matches
  ) {
    return 'light';
  }
  return 'dark';
}

export function ToastUiProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(() => resolveInitialTheme());
  const [toasts, setToasts] = useState<LiveToast[]>([]);
  const [serverCapabilities, setServerCapabilities] = useState<ServerCapabilities>({
    geminiConfigured: false,
    firebaseAuthConfigured: false,
    aiOwnerRestricted: false,
    aiAccessGranted: false,
    sentinelConfigured: false,
    webPushConfigured: false,
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage quota errors
    }
  }, [theme]);

  const refreshServerCapabilities = useCallback(async () => {
    const res = await safeApiFetchJson<{
      ok?: boolean;
      geminiConfigured?: boolean;
      firebaseAuthConfigured?: boolean;
      aiOwnerRestricted?: boolean;
      aiAccessGranted?: boolean;
      sentinelConfigured?: boolean;
      webPushConfigured?: boolean;
    }>('/api/health', {
      method: 'GET',
      requireSession: false,
    });
    if (!res.ok || !res.data) return;
    setServerCapabilities({
      geminiConfigured: Boolean(res.data.geminiConfigured),
      firebaseAuthConfigured: Boolean(res.data.firebaseAuthConfigured),
      aiOwnerRestricted: Boolean(res.data.aiOwnerRestricted),
      aiAccessGranted: Boolean(res.data.aiAccessGranted),
      sentinelConfigured: Boolean(res.data.sentinelConfigured),
      webPushConfigured: Boolean(res.data.webPushConfigured),
    });
  }, []);

  useEffect(() => {
    void refreshServerCapabilities();
  }, [refreshServerCapabilities]);

  const setThemeMode = useCallback((next: ThemeMode) => {
    setThemeState(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const pushToast = useCallback((toast: Omit<LiveToast, 'id'>) => {
    const id = secureRandomId('toast');
    setToasts([{ ...toast, id }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3000);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const value = useMemo<ToastUiContextValue>(
    () => ({
      theme,
      setThemeMode,
      toggleTheme,
      toasts,
      pushToast,
      dismissToast,
      serverCapabilities,
      refreshServerCapabilities,
    }),
    [
      theme,
      setThemeMode,
      toggleTheme,
      toasts,
      pushToast,
      dismissToast,
      serverCapabilities,
      refreshServerCapabilities,
    ]
  );

  return <ToastUiContext.Provider value={value}>{children}</ToastUiContext.Provider>;
}

export function useToastUi(): ToastUiContextValue {
  const ctx = useContext(ToastUiContext);
  if (!ctx) throw new Error('useToastUi doit être utilisé dans ToastUiProvider');
  return ctx;
}
