/**
 * Hardened client API helper:
 * - Obtains & caches an in-memory ephemeral HMAC-signed session proof (/api/security/session-token)
 * - Always attaches X-Vigilys-Client & X-Vigilys-Session headers (blocks unauthorized agent/CSRF requests)
 * - Safely reads text & parses JSON so HTML error pages NEVER cause `Unexpected token '<', "<!doctype "...`
 */

let cachedSessionToken: string | null = null;
let cachedSessionExpiry = 0;

async function ensureSessionToken(forceRefresh = false): Promise<string | null> {
  if (!forceRefresh && cachedSessionToken && Date.now() < cachedSessionExpiry - 30_000) {
    return cachedSessionToken;
  }
  try {
    const res = await fetch('/api/security/session-token', {
      method: 'GET',
      headers: {
        'X-Vigilys-Client': 'web-ui-v2',
        Accept: 'application/json',
      },
      cache: 'no-store',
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
  }
}

export function clearApiSessionToken(): void {
  cachedSessionToken = null;
  cachedSessionExpiry = 0;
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
  } = {}
): Promise<SafeApiResult<T>> {
  const method = options.method || 'GET';
  const requireSession = options.requireSession ?? method === 'POST';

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

    try {
      const res = await fetch(path, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        cache: 'no-store',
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
      return {
        ok: false,
        status: 0,
        error: err instanceof Error ? err.message : 'Erreur réseau lors de la connexion au serveur.',
      };
    }
  };

  const first = await attempt(false);
  if (!first.ok && first.status === 403 && requireSession) {
    // Ephemeral token may have rotated after server restart — refresh once transparently
    return attempt(true);
  }
  return first;
}
