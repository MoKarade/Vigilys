import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { Express, Request, Response } from 'express';
import express from 'express';
import { inspectUrlAndMessageLocal } from '../utils/securityTools.ts';
import type { SentinelSnapshot } from '../utils/sentinelEngine.ts';
import { sanitizeMcpOutput, assertZeroKnowledgeBoundary } from '../utils/zkBoundary.ts';

export const VIGILYS_MCP_PROTOCOL_LATEST = '2025-11-25';
export const VIGILYS_MCP_PROTOCOL_VERSIONS = [
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
  '2024-10-07',
] as const;

const OAUTH_GOOGLEUSERCONTENT_RE = /^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const ACCESS_TTL_MS = 60 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CODE_TTL_MS = 10 * 60 * 1000;
const PKCE_RE = /^[A-Za-z0-9_-]{43,128}$/;

const consumedCodes = new Map<string, number>();

export function __resetVigilysMcpForTests(): void {
  consumedCodes.clear();
}

export const VIGILYS_MCP_TOOLS = [
  {
    name: 'vigilys_overview',
    description:
      'État sécurité en direct de Vigilys : sentinelle des domaines, TLS minimum, fuites e-mail, alertes actives, posture services/brokers et coûts IA (jamais le coffre-fort ni le 2FA chiffré).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'vigilys_alerts',
    description:
      'Lister, acquitter (acknowledge) ou résoudre (resolve) les alertes sécurité actives.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'acknowledge', 'resolve'] },
        status: { type: 'string', enum: ['active', 'acknowledged', 'resolved', 'all'] },
        severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
        alertId: { type: 'string' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'vigilys_sentinel',
    description:
      'Lire le détail de la sentinelle 24/7, lancer un balayage complet en direct (run_now) ou mettre à jour les domaines/e-mails surveillés.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['status', 'run_now', 'update_config'] },
        monitoredDomains: { type: 'array', items: { type: 'string' } },
        monitoredEmails: { type: 'array', items: { type: 'string' } },
        autoTriageEnabled: { type: 'boolean' },
        pushEnabled: { type: 'boolean' },
      },
    },
  },
  {
    name: 'vigilys_check_site',
    description:
      'Auditer en direct les en-têtes HTTPS, certificat TLS, DNSSEC, CAA, SPF et DMARC d’un site ou domaine public (note A+ à F).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string' },
      },
    },
  },
  {
    name: 'vigilys_check_breaches',
    description:
      'Vérifier en direct si 1 à 5 adresses courriel apparaissent dans des fuites de données publiques connues (XposedOrNot).',
    inputSchema: {
      type: 'object',
      required: ['emails'],
      properties: {
        emails: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'vigilys_check_phishing',
    description:
      'Analyser une URL ou un message suspect (SMS, courriel) pour détecter un hameçonnage avec heuristiques locales et score IA Gemini.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string' },
        messageText: { type: 'string' },
        useAi: { type: 'boolean' },
      },
    },
  },
  {
    name: 'vigilys_posture',
    description:
      'Consulter la posture non-secrète de Vigilys par section : services connectés, demandes courtiers RGPD, audits sociaux ou vérification réseau serveur.',
    inputSchema: {
      type: 'object',
      properties: {
        section: { type: 'string', enum: ['services', 'brokers', 'social', 'network', 'all'] },
      },
    },
  },
] as const;

export interface VigilysMcpRuntimeDeps {
  getMcpToken?: () => string;
  now?: () => number;
  getOverview: () => Promise<{
    latest: SentinelSnapshot | null;
    servicesCount: number;
    brokersExposedCount: number;
    openAlertsCount: number;
  }>;
  manageAlerts: (input: {
    action: 'list' | 'acknowledge' | 'resolve';
    status?: string;
    severity?: string;
    alertId?: string;
    limit?: number;
  }) => Promise<unknown>;
  manageSentinel: (input: {
    action: 'status' | 'run_now' | 'update_config';
    monitoredDomains?: string[];
    monitoredEmails?: string[];
    autoTriageEnabled?: boolean;
    pushEnabled?: boolean;
  }) => Promise<unknown>;
  checkSite: (url: string) => Promise<unknown>;
  checkBreaches: (emails: string[]) => Promise<unknown>;
  scorePhishingAi?: (url: string, messageText: string) => Promise<unknown>;
  getPosture: (section: 'services' | 'brokers' | 'social' | 'network' | 'all') => Promise<unknown>;
}

function sha256Equal(a: string, b: string): boolean {
  return timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());
}

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function isAllowedVigilysRedirectUri(rawUri: string): boolean {
  if (!rawUri || typeof rawUri !== 'string') return false;
  try {
    const u = new URL(rawUri);
    if (u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    if (u.protocol === 'http:' && LOOPBACK_HOSTS.has(h)) return true;
    if (u.protocol !== 'https:') return false;
    return h === 'google.com' || h.endsWith('.google.com') || OAUTH_GOOGLEUSERCONTENT_RE.test(h);
  } catch {
    return false;
  }
}

function resolveIssuer(req: Request): string {
  const fwdHost =
    typeof req.headers['x-forwarded-host'] === 'string'
      ? req.headers['x-forwarded-host'].split(',')[0].trim()
      : '';
  const hostHdr = typeof req.headers.host === 'string' ? req.headers.host.trim() : '';
  const candidate = fwdHost || hostHdr;
  const host = /^[a-z0-9.-]+(:\d{1,5})?$/i.test(candidate) ? candidate : 'securite.hubperso.com';
  const hostname = host.split(':')[0].toLowerCase();
  const protoHdr =
    typeof req.headers['x-forwarded-proto'] === 'string'
      ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
      : '';
  const proto =
    hostname === 'localhost' || hostname === '127.0.0.1'
      ? protoHdr === 'https'
        ? 'https'
        : 'http'
      : 'https';
  return `${proto}://${host}`;
}

function applyMcpHeaders(res: Response): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, X-Mcp-Token',
  );
  res.setHeader('Access-Control-Max-Age', '3600');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function signingKey(mcpToken: string): Buffer {
  return createHmac('sha256', mcpToken).update('vigilys:mcp:oauth:v1').digest();
}

function signPayload(mcpToken: string, payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = createHmac('sha256', signingKey(mcpToken)).update(body).digest('base64url');
  return `vg1.${body}.${sig}`;
}

function verifyPayload(
  mcpToken: string,
  token: string,
  expectedType: string,
  nowMs: number,
): Record<string, unknown> | null {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 3 || parts[0] !== 'vg1' || !parts[1] || !parts[2]) return null;
  const expected = createHmac('sha256', signingKey(mcpToken)).update(parts[1]).digest();
  let given: Buffer;
  try {
    given = Buffer.from(parts[2], 'base64url');
  } catch {
    return null;
  }
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
    if (!parsed || parsed.t !== expectedType) return null;
    if (typeof parsed.exp !== 'number' || parsed.exp <= nowMs) return null;
    return parsed;
  } catch {
    return null;
  }
}

function clientSecretFor(mcpToken: string, clientId: string): string {
  return createHmac('sha256', signingKey(mcpToken)).update(`client:${clientId}`).digest('base64url');
}

function consumeCode(jti: string, expMs: number, nowMs: number): boolean {
  for (const [k, exp] of consumedCodes.entries()) {
    if (exp <= nowMs) consumedCodes.delete(k);
  }
  if (consumedCodes.has(jti)) return false;
  if (consumedCodes.size >= 1000) {
    const oldest = consumedCodes.keys().next().value;
    if (oldest !== undefined) consumedCodes.delete(oldest);
  }
  consumedCodes.set(jti, expMs);
  return true;
}

function extractBearer(req: Request): string {
  const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
  if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  return typeof req.headers['x-mcp-token'] === 'string' ? req.headers['x-mcp-token'].trim() : '';
}

function isAuthorized(req: Request, mcpToken: string, nowMs: number): boolean {
  const tok = extractBearer(req);
  if (!tok) return false;
  if (sha256Equal(tok, mcpToken)) return true;
  return verifyPayload(mcpToken, tok, 'acces', nowMs) !== null;
}

function consentHtml(params: Record<string, string>, errMsg = ''): string {
  const fields = ['client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method']
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(params[k] ?? '')}">`)
    .join('\n');
  const errHtml = errMsg
    ? `<p role="alert" style="color:#fda4af;margin:0 0 14px;font-weight:600">${escapeHtml(errMsg)}</p>`
    : '';
  return `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connexion MCP Vigilys</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#140b18;color:#f8fafc;margin:0;padding:24px;display:grid;place-items:center;min-height:100dvh">
<form method="POST" action="/api/mcp/oauth/authorize" style="width:min(100%,380px);background:#211229;border:1px solid rgba(255,255,255,.16);border-radius:18px;padding:24px">
<h1 style="margin:0 0 8px;font-size:20px">Autoriser Vigilys MCP</h1>
<p style="margin:0 0 18px;color:#cbd5e1;font-size:14px">Saisis ta clé d'accès personnelle pour autoriser l'accès à distance (coffre-fort et 2FA toujours exclus).</p>
${errHtml}
${fields}
<label style="display:block;font-size:13px;font-weight:600;margin-bottom:6px" for="cle">Clé d'accès</label>
<input id="cle" name="cle" type="password" required autocomplete="current-password" style="width:100%;box-sizing:border-box;min-height:44px;padding:10px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.25);background:#100815;color:#fff;margin-bottom:16px">
<button type="submit" style="width:100%;min-height:44px;border:0;border-radius:10px;background:#fb7185;color:#270611;font-weight:700;font-size:15px;cursor:pointer">Autoriser</button>
</form>
</body>
</html>`;
}

export function registerVigilysMcpRoutes(app: Express, deps: VigilysMcpRuntimeDeps): void {
  const getToken = deps.getMcpToken ?? (() => (process.env.VIGILYS_MCP_TOKEN ?? '').trim());
  const nowFn = deps.now ?? Date.now;
  const formParser = express.urlencoded({ extended: false });

  app.options(
    [
      '/api/mcp',
      '/api/mcp/*',
      '/.well-known/oauth-protected-resource',
      '/.well-known/oauth-protected-resource/api/mcp',
      '/.well-known/oauth-authorization-server',
    ],
    (_req, res) => {
      applyMcpHeaders(res);
      res.status(204).end();
    },
  );

  app.get(
    ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/api/mcp'],
    (req, res) => {
      applyMcpHeaders(res);
      const issuer = resolveIssuer(req);
      res.json({
        resource: `${issuer}/api/mcp`,
        authorization_servers: [issuer],
        bearer_methods_supported: ['header'],
      });
    },
  );

  app.get('/.well-known/oauth-authorization-server', (req, res) => {
    applyMcpHeaders(res);
    const issuer = resolveIssuer(req);
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/api/mcp/oauth/authorize`,
      token_endpoint: `${issuer}/api/mcp/oauth/token`,
      registration_endpoint: `${issuer}/api/mcp/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'none'],
      authorization_response_iss_parameter_supported: true,
    });
  });

  app.post('/api/mcp/oauth/register', (req, res) => {
    applyMcpHeaders(res);
    const mcpToken = getToken();
    if (!mcpToken) {
      res.status(503).json({ error: 'mcp_unconfigured' });
      return;
    }
    const body = req.body as { redirect_uris?: unknown };
    const uris = Array.isArray(body?.redirect_uris)
      ? body.redirect_uris.filter((u): u is string => typeof u === 'string')
      : [];
    if (uris.length === 0 || !uris.every(isAllowedVigilysRedirectUri)) {
      res.status(400).json({ error: 'invalid_redirect_uri' });
      return;
    }
    const clientId = randomUUID();
    res.status(201).json({
      client_id: clientId,
      client_secret: clientSecretFor(mcpToken, clientId),
      redirect_uris: uris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_post',
    });
  });

  const setHtmlSec = (res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://*.google.com https://*.googleusercontent.com http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'",
    );
  };

  app.get('/api/mcp/oauth/authorize', (req, res) => {
    setHtmlSec(res);
    if (!getToken()) {
      res.status(503).json({ error: 'mcp_unconfigured' });
      return;
    }
    const q = req.query as Record<string, unknown>;
    const p = {
      response_type: String(q.response_type ?? ''),
      client_id: String(q.client_id ?? ''),
      redirect_uri: String(q.redirect_uri ?? ''),
      state: String(q.state ?? ''),
      code_challenge: String(q.code_challenge ?? ''),
      code_challenge_method: String(q.code_challenge_method ?? ''),
    };
    if (
      p.response_type !== 'code' ||
      !p.client_id ||
      !isAllowedVigilysRedirectUri(p.redirect_uri) ||
      p.code_challenge_method !== 'S256' ||
      !PKCE_RE.test(p.code_challenge)
    ) {
      res.status(400).send('Paramètres OAuth invalides.');
      return;
    }
    res.type('html').send(consentHtml(p));
  });

  app.post('/api/mcp/oauth/authorize', formParser, (req, res) => {
    setHtmlSec(res);
    const mcpToken = getToken();
    if (!mcpToken) {
      res.status(503).json({ error: 'mcp_unconfigured' });
      return;
    }
    const b = (req.body ?? {}) as Record<string, unknown>;
    const p = {
      client_id: String(b.client_id ?? ''),
      redirect_uri: String(b.redirect_uri ?? ''),
      state: String(b.state ?? ''),
      code_challenge: String(b.code_challenge ?? ''),
      code_challenge_method: String(b.code_challenge_method ?? ''),
    };
    const cle = String(b.cle ?? '').trim();
    if (
      !p.client_id ||
      !isAllowedVigilysRedirectUri(p.redirect_uri) ||
      p.code_challenge_method !== 'S256' ||
      !PKCE_RE.test(p.code_challenge)
    ) {
      res.status(400).send('Requête OAuth invalide.');
      return;
    }
    if (!cle || !sha256Equal(cle, mcpToken)) {
      res.status(401).type('html').send(consentHtml(p, "Clé d'accès incorrecte."));
      return;
    }
    const nowMs = nowFn();
    const code = signPayload(mcpToken, {
      t: 'code',
      jti: randomUUID(),
      cid: p.client_id,
      ruri: p.redirect_uri,
      cch: p.code_challenge,
      exp: nowMs + CODE_TTL_MS,
    });
    const dest = new URL(p.redirect_uri);
    dest.searchParams.set('code', code);
    if (p.state) dest.searchParams.set('state', p.state);
    dest.searchParams.set('iss', resolveIssuer(req));
    res.redirect(302, dest.toString());
  });

  app.post('/api/mcp/oauth/token', formParser, (req, res) => {
    applyMcpHeaders(res);
    const mcpToken = getToken();
    if (!mcpToken) {
      res.status(503).json({ error: 'mcp_unconfigured' });
      return;
    }
    const b = (req.body ?? {}) as Record<string, unknown>;
    const grantType = String(b.grant_type ?? '');
    const clientId = String(b.client_id ?? '');
    const clientSecret = String(b.client_secret ?? '');
    if (!clientId) {
      res.status(400).json({ error: 'invalid_request' });
      return;
    }
    if (clientSecret && !sha256Equal(clientSecret, clientSecretFor(mcpToken, clientId))) {
      res.status(401).json({ error: 'invalid_client' });
      return;
    }
    const nowMs = nowFn();
    if (grantType === 'authorization_code') {
      const code = String(b.code ?? '');
      const verifier = String(b.code_verifier ?? '');
      const redirectUri = String(b.redirect_uri ?? '');
      const claim = verifyPayload(mcpToken, code, 'code', nowMs);
      if (!claim || claim.cid !== clientId || claim.ruri !== redirectUri || !PKCE_RE.test(verifier)) {
        res.status(400).json({ error: 'invalid_grant' });
        return;
      }
      const computedChallenge = createHash('sha256').update(verifier).digest('base64url');
      if (computedChallenge !== claim.cch || !consumeCode(String(claim.jti), Number(claim.exp), nowMs)) {
        res.status(400).json({ error: 'invalid_grant' });
        return;
      }
      res.json({
        access_token: signPayload(mcpToken, { t: 'acces', cid: clientId, exp: nowMs + ACCESS_TTL_MS }),
        token_type: 'Bearer',
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: signPayload(mcpToken, { t: 'refresh', cid: clientId, exp: nowMs + REFRESH_TTL_MS }),
      });
      return;
    }
    if (grantType === 'refresh_token') {
      const refresh = String(b.refresh_token ?? '');
      const claim = verifyPayload(mcpToken, refresh, 'refresh', nowMs);
      if (!claim || claim.cid !== clientId) {
        res.status(400).json({ error: 'invalid_grant' });
        return;
      }
      res.json({
        access_token: signPayload(mcpToken, { t: 'acces', cid: clientId, exp: nowMs + ACCESS_TTL_MS }),
        token_type: 'Bearer',
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: signPayload(mcpToken, { t: 'refresh', cid: clientId, exp: nowMs + REFRESH_TTL_MS }),
      });
      return;
    }
    res.status(400).json({ error: 'unsupported_grant_type' });
  });

  app.all('/api/mcp', async (req, res) => {
    applyMcpHeaders(res);
    const mcpToken = getToken();
    if (!mcpToken) {
      res.status(503).json({ error: 'mcp_unconfigured' });
      return;
    }
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST, OPTIONS');
      res.status(405).json({ error: 'method_not_allowed' });
      return;
    }
    const nowMs = nowFn();
    const issuer = resolveIssuer(req);
    if (!isAuthorized(req, mcpToken, nowMs)) {
      res.setHeader(
        'WWW-Authenticate',
        `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"`,
      );
      res.status(401).json({ error: 'unauthorized' });
      return;
    }

    const rpc = req.body as {
      jsonrpc?: unknown;
      id?: string | number | null;
      method?: unknown;
      params?: Record<string, unknown>;
    };
    if (!rpc || typeof rpc !== 'object' || rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
      res.status(400).json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
      return;
    }
    if (!('id' in rpc) || rpc.id === undefined) {
      res.status(202).end();
      return;
    }

    const id = rpc.id ?? null;
    if (rpc.method === 'initialize') {
      const reqVer = rpc.params?.protocolVersion;
      const protocolVersion =
        typeof reqVer === 'string' && (VIGILYS_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(reqVer)
          ? reqVer
          : VIGILYS_MCP_PROTOCOL_LATEST;
      res.json({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: 'vigilys', version: '1.0.0' },
        },
      });
      return;
    }
    if (rpc.method === 'ping') {
      res.json({ jsonrpc: '2.0', id, result: {} });
      return;
    }
    if (rpc.method === 'tools/list') {
      res.json({ jsonrpc: '2.0', id, result: { tools: VIGILYS_MCP_TOOLS } });
      return;
    }
    if (rpc.method === 'tools/call') {
      const toolName = String(rpc.params?.name ?? '');
      const args = (
        rpc.params?.arguments && typeof rpc.params.arguments === 'object' ? rpc.params.arguments : {}
      ) as Record<string, unknown>;
      try {
        let payload: unknown = null;
        if (toolName === 'vigilys_overview') {
          payload = await deps.getOverview();
        } else if (toolName === 'vigilys_alerts') {
          const action =
            args.action === 'acknowledge' || args.action === 'resolve' ? args.action : 'list';
          payload = await deps.manageAlerts({
            action,
            status: typeof args.status === 'string' ? args.status : undefined,
            severity: typeof args.severity === 'string' ? args.severity : undefined,
            alertId: typeof args.alertId === 'string' ? args.alertId : undefined,
            limit: typeof args.limit === 'number' ? Math.min(30, Math.max(1, Math.floor(args.limit))) : 15,
          });
        } else if (toolName === 'vigilys_sentinel') {
          const action =
            args.action === 'run_now' || args.action === 'update_config' ? args.action : 'status';
          payload = await deps.manageSentinel({
            action,
            monitoredDomains: Array.isArray(args.monitoredDomains)
              ? args.monitoredDomains.map(String)
              : undefined,
            monitoredEmails: Array.isArray(args.monitoredEmails)
              ? args.monitoredEmails.map(String)
              : undefined,
            autoTriageEnabled:
              typeof args.autoTriageEnabled === 'boolean' ? args.autoTriageEnabled : undefined,
            pushEnabled: typeof args.pushEnabled === 'boolean' ? args.pushEnabled : undefined,
          });
        } else if (toolName === 'vigilys_check_site') {
          const rawUrl = String(args.url ?? '').trim();
          if (!rawUrl) {
            res.json({
              jsonrpc: '2.0',
              id,
              result: { content: [{ type: 'text', text: 'URL ou domaine requis.' }], isError: true },
            });
            return;
          }
          payload = await deps.checkSite(rawUrl);
        } else if (toolName === 'vigilys_check_breaches') {
          const emails = Array.isArray(args.emails) ? args.emails.map(String).slice(0, 5) : [];
          if (emails.length === 0) {
            res.json({
              jsonrpc: '2.0',
              id,
              result: { content: [{ type: 'text', text: 'Au moins un courriel requis.' }], isError: true },
            });
            return;
          }
          payload = await deps.checkBreaches(emails);
        } else if (toolName === 'vigilys_check_phishing') {
          const url = typeof args.url === 'string' ? args.url.trim().slice(0, 2048) : '';
          const messageText =
            typeof args.messageText === 'string' ? args.messageText.trim().slice(0, 4000) : '';
          if (!url && !messageText) {
            res.json({
              jsonrpc: '2.0',
              id,
              result: { content: [{ type: 'text', text: 'URL ou messageText requis.' }], isError: true },
            });
            return;
          }
          const localReport = inspectUrlAndMessageLocal(url, messageText);
          let aiVerdict: unknown = null;
          if (args.useAi !== false && deps.scorePhishingAi) {
            try {
              aiVerdict = await deps.scorePhishingAi(url, messageText);
            } catch (aiErr) {
              console.error(
                '[vigilys-mcp] scorePhishingAi failed:',
                aiErr instanceof Error ? aiErr.message : aiErr,
              );
              aiVerdict = null;
            }
          }
          payload = { localReport, aiVerdict };
        } else if (toolName === 'vigilys_posture') {
          const section =
            args.section === 'services' ||
            args.section === 'brokers' ||
            args.section === 'social' ||
            args.section === 'network'
              ? args.section
              : 'all';
          payload = await deps.getPosture(section);
        } else {
          res.json({
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: `Outil inconnu : ${toolName}` }], isError: true },
          });
          return;
        }
        const safePayload = assertZeroKnowledgeBoundary(sanitizeMcpOutput(payload));
        res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(safePayload, null, 2) }], isError: false },
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Erreur interne Vigilys MCP.';
        res.json({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: msg }], isError: true },
        });
      }
      return;
    }

    res.json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${rpc.method}` } });
  });
}
