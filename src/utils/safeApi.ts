/**
 * Hardened client API helper:
 * - Obtains & caches an in-memory ephemeral HMAC-signed session proof (/api/security/session-token),
 *   deduplicating concurrent token requests
 * - Optionally attaches Firebase ID Token via registerAuthTokenProvider()
 * - Always attaches X-Vigilys-Client & X-Vigilys-Session headers (blocks unauthorized agent/CSRF requests)
 * - Enforces AbortController request timeouts (default 12000ms)
 * - Safely reads text & parses JSON so HTML error pages NEVER cause `Unexpected token '<', "<!doctype "...`
 */

const DEFAULT_TIMEOUT_MS = 12_000;
const SESSION_TOKEN_TIMEOUT_MS = 8_000;

export type AuthTokenProvider = () => Promise<string | null>;

let cachedSessionToken: string | null = null;
let cachedSessionExpiry = 0;
let inFlightSessionPromise: Promise<string | null> | null = null;
let authTokenProvider: AuthTokenProvider | null = null;

export function registerAuthTokenProvider(fn: AuthTokenProvider | null): void {
  authTokenProvider = fn;
}

async function fetchNewSessionToken(): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SESSION_TOKEN_TIMEOUT_MS);
  try {
    const res = await fetch('/api/security/session-token', {
      method: 'GET',
      headers: {
        'X-Vigilys-Client': 'web-ui-v2',
        Accept: 'application/json',
      },
      cache: 'no-store',
      signal: controller.signal,
    });
    const text = await res.text();
    if (!res.ok) return null;
    const data = JSON.parse(text) as { token?: string; expiresAt?: number };
    if (data.token) {
      cachedSessionToken = data.token;
      cachedSessionExpiry = data.expiresAt || Date.now() + 10 * 60_000;
      return cachedSessionToken;
    }
    return null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function ensureSessionToken(forceRefresh = false): Promise<string | null> {
  if (forceRefresh) {
    cachedSessionToken = null;
    cachedSessionExpiry = 0;
  } else if (cachedSessionToken && Date.now() < cachedSessionExpiry - 30_000) {
    return cachedSessionToken;
  } else if (inFlightSessionPromise) {
    return inFlightSessionPromise;
  }

  const promise = fetchNewSessionToken().finally(() => {
    if (inFlightSessionPromise === promise) {
      inFlightSessionPromise = null;
    }
  });
  inFlightSessionPromise = promise;
  return promise;
}

export function clearApiSessionToken(): void {
  cachedSessionToken = null;
  cachedSessionExpiry = 0;
  inFlightSessionPromise = null;
}

export interface SafeApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
}

export async function safeApiFetchJson<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST';
    body?: unknown;
    requireSession?: boolean;
    timeoutMs?: number;
  } = {}
): Promise<SafeApiResult<T>> {
  const method = options.method || 'GET';
  const requireSession = options.requireSession ?? method === 'POST';
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;

  const attempt = async (forceRefreshToken: boolean): Promise<SafeApiResult<T>> => {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Vigilys-Client': 'web-ui-v2',
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (requireSession) {
      const token = await ensureSessionToken(forceRefreshToken);
      if (token) {
        headers['X-Vigilys-Session'] = token;
      }
    }
    if (authTokenProvider) {
      try {
        const bearer = await authTokenProvider();
        if (bearer) {
          headers['Authorization'] = `Bearer ${bearer}`;
        }
      } catch {
        // Proceed without Bearer token; server handles 401 on auth-protected routes
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(path, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        cache: 'no-store',
        signal: controller.signal,
      });
      const text = await res.text();
      let parsed: Record<string, unknown> | null = null;
      try {
        parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
      } catch {
        // Server or upstream proxy returned HTML instead of JSON
        return {
          ok: false,
          status: res.status,
          error:
            res.status === 404
              ? 'Service API introuvable sur le serveur. Rechargez la page.'
              : res.status >= 500
                ? 'Le serveur d’analyse redémarre ou a renvoyé une réponse invalide. Réessayez dans quelques secondes.'
                : 'Réponse non-JSON reçue du serveur. Veuillez réessayer.',
        };
      }

      if (!res.ok) {
        return {
          ok: false,
          status: res.status,
          error:
            (parsed && typeof parsed.error === 'string' && parsed.error) ||
            `Erreur serveur (${res.status})`,
        };
      }

      return {
        ok: true,
        status: res.status,
        data: parsed as T,
      };
    } catch (err) {
      const isAbort = err instanceof Error && err.name === 'AbortError';
      return {
        ok: false,
        status: isAbort ? 408 : 0,
        error: isAbort
          ? 'Délai d’attente dépassé lors de la connexion au serveur.'
          : err instanceof Error
            ? err.message
            : 'Erreur réseau lors de la connexion au serveur.',
      };
    } finally {
      clearTimeout(timer);
    }
  };

  const first = await attempt(false);
  if (!first.ok && first.status === 403 && requireSession) {
    // Ephemeral token may have rotated after server restart — refresh once transparently
    return attempt(true);
  }
  return first;
}
