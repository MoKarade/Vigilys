// cloudrun/proxy/relais.mjs — Zero-dependency Node 24 Web Request router for Vigilys Cloud Run proxy.
import crypto from 'node:crypto';
import {
  DEFAULT_HUBPERSO_DOMAINS,
  extractDarkWebJsonFromOutput,
  isSameOriginRequest,
  isSuspiciousAutomatedAgentUa,
  issueSessionProofToken,
  normalizeSentinelDomain,
  PHISHING_VECTOR_LABELS_FR,
  sanitizeAgainstPromptInjection,
  THREAT_CATEGORY_LABELS_FR,
  verifySessionProofToken,
  wrapUntrustedPromptData,
} from './engines.bundle.mjs';
import {
  createMcpHandler,
  ECOSYSTEM_BUS_DB_ID,
  errorResponse,
  firestoreClient,
  handleAiGenerate,
  jsonResponse,
  reserveAndRecordAiSpend,
  verifyFirebaseOwnerJwt,
} from './mcp-core/index.mjs';
import {
  createVigilysMcpRuntime,
  probeDomainPublic,
  probeEmailsBreaches,
  scorePhishingWithSpendGuard,
} from './vigilys-mcp.mjs';

const EMAIL_STRICT_REGEX = /^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}$/i;
const RATE_BUCKETS = new Map();
const RESEARCH_CONTEXT_MAP = new Map();

function getClientIp(request) {
  const xff = request.headers.get('x-forwarded-for') ?? '';
  if (xff.trim()) return xff.split(',')[0].trim().slice(0, 80);
  return (request.headers.get('x-real-ip') ?? '127.0.0.1').replace(/^::ffff:/, '').slice(0, 80);
}

function checkRateLimit(bucket, key, maxRequests, windowMs, nowMs) {
  const fullKey = `${bucket}:${key}`;
  const recent = (RATE_BUCKETS.get(fullKey) ?? []).filter((t) => nowMs - t < windowMs);
  if (recent.length >= maxRequests) return false;
  recent.push(nowMs);
  RATE_BUCKETS.set(fullKey, recent);
  if (RATE_BUCKETS.size > 4000) {
    const oldest = RATE_BUCKETS.keys().next().value;
    if (oldest) RATE_BUCKETS.delete(oldest);
  }
  return true;
}

function checkHardenedWebSession(request) {
  const ua = request.headers.get('user-agent') ?? '';
  if (isSuspiciousAutomatedAgentUa(ua)) {
    return { ok: false, error: 'Accès automatisé non autorisé.' };
  }
  const clientHeader = request.headers.get('x-vigilys-client') ?? '';
  if (clientHeader !== 'web-ui-v2') {
    return { ok: false, error: 'En-tête client Vigilys requis.' };
  }
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || '';
  const secFetchSite = request.headers.get('sec-fetch-site') ?? undefined;
  const origin = request.headers.get('origin') ?? undefined;
  if (!isSameOriginRequest(origin, host, secFetchSite)) {
    return { ok: false, error: 'Origine cross-site bloquée.' };
  }
  const token = request.headers.get('x-vigilys-session') ?? '';
  const ip = getClientIp(request);
  if (!verifySessionProofToken(token, ip, ua)) {
    return { ok: false, error: 'Jeton de session expiré ou invalide. Rechargez la session.' };
  }
  return { ok: true };
}

function sanitizeStringArray(val, maxItems, maxLen) {
  if (!Array.isArray(val)) return [];
  const out = [];
  for (const item of val) {
    const clean = sanitizeAgainstPromptInjection(item, maxLen);
    if (clean && !out.includes(clean)) {
      out.push(clean);
      if (out.length >= maxItems) break;
    }
  }
  return out;
}

function computeCallerFingerprint(request) {
  const ip = getClientIp(request);
  const ua = (request.headers.get('user-agent') ?? '').slice(0, 200);
  return crypto.createHash('sha256').update(`${ip}|${ua}`).digest('hex').slice(0, 24);
}

function extractStepsAndOutput(interaction) {
  const steps = Array.isArray(interaction?.steps) ? interaction.steps : [];
  let fullOutput = '';
  const progressSteps = [];
  steps.forEach((step, index) => {
    if (!step || typeof step !== 'object') return;
    if (step.type === 'model_output') {
      const texts = (step.content ?? [])
        .filter((c) => c?.type === 'text' && typeof c.text === 'string')
        .map((c) => c.text);
      if (texts.length > 0) {
        const joined = texts.join('\n');
        fullOutput += (fullOutput ? '\n' : '') + joined;
        progressSteps.push({
          index,
          type: 'output',
          label: 'Synthèse rédigée',
          detail: `${joined.length} caractères analysés`,
        });
      }
    } else if (step.type === 'thought') {
      const summaryText = Array.isArray(step.summary)
        ? step.summary.map((p) => (typeof p?.text === 'string' ? p.text : '')).join(' ').trim()
        : '';
      if (summaryText) {
        progressSteps.push({ index, type: 'thought', label: 'Raisonnement enquêteur', detail: summaryText.slice(0, 220) });
      }
    } else if (step.type === 'google_search_call') {
      const queryList = Array.isArray(step.queries) ? step.queries.join(' · ') : (step.query || 'Recherche OSINT');
      progressSteps.push({ index, type: 'search', label: 'Recherche OSINT / Dark Web', detail: String(queryList).slice(0, 200) });
    } else if (step.type === 'url_context_call') {
      const target = Array.isArray(step.urls) ? step.urls[0] : (step.url || 'Inspection source');
      progressSteps.push({ index, type: 'url', label: 'Vérification de source', detail: String(target).slice(0, 180) });
    }
  });
  if (!fullOutput && typeof interaction?.output_text === 'string') {
    fullOutput = interaction.output_text;
  }
  return { fullOutput, progressSteps: progressSteps.slice(-24) };
}

export function createVigilysProxyHandler(opts = {}) {
  const nowFn = opts.now ?? Date.now;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const projectId = String(
    opts.projectId ?? process.env.ECOSYSTEM_PROJECT_ID ?? process.env.FIREBASE_PROJECT_ID ?? ''
  ).trim();
  const dbId = String(opts.firestoreDbId ?? process.env.FIRESTORE_DB_ID ?? 'vigilys').trim() || 'vigilys';
  const ownerUid = String(opts.ownerUid ?? process.env.OWNER_UID ?? '').trim();
  const ownerEmail = String(
    opts.ownerEmail ?? process.env.OWNER_EMAIL ?? process.env.SENTINEL_OWNER_EMAIL ?? ''
  ).trim().toLowerCase();
  const geminiApiKey = String(opts.geminiApiKey ?? process.env.GEMINI_API_KEY ?? '').trim();
  const mcpToken = String(opts.mcpToken ?? process.env.MCP_TOKEN ?? process.env.VIGILYS_MCP_TOKEN ?? '').trim();
  const cronSecret = String(opts.cronSecret ?? process.env.SENTINEL_CRON_SECRET ?? '').trim();
  const vapidPublicKey = String(opts.vapidPublicKey ?? process.env.VAPID_PUBLIC_KEY ?? '').trim();
  const vapidPrivateKey = String(opts.vapidPrivateKey ?? process.env.VAPID_PRIVATE_KEY ?? '').trim();

  const vigilysDb = opts.vigilysDb ?? (projectId
    ? firestoreClient(projectId, dbId, { fetchImpl, now: nowFn, staticToken: opts.staticToken })
    : null);
  const busDb = opts.busDb ?? (vigilysDb ? vigilysDb.sibling(ECOSYSTEM_BUS_DB_ID) : null);

  const mcpRuntime = opts.mcpRuntime ?? createVigilysMcpRuntime({
    projectId,
    firestoreDbId: dbId,
    ownerUid,
    ownerEmail,
    geminiApiKey,
    vigilysDb,
    busDb,
    fetchImpl,
    now: nowFn,
    dnsLookup: opts.dnsLookup,
  });

  const mcpHandler = createMcpHandler({
    appId: 'vigilys',
    appName: 'Vigilys',
    version: '2.0.0',
    tokenPrefix: 'vg',
    defaultHost: 'securite.hubperso.com',
    mcpToken,
    projectId,
    busFirestore: busDb,
    firestore: vigilysDb,
    replayStore: opts.replayStore,
    fetchImpl,
    now: nowFn,
    tools: mcpRuntime.tools,
    callTool: mcpRuntime.callTool,
  });

  async function verifyOwnerAuth(request) {
    return verifyFirebaseOwnerJwt(request.headers.get('authorization'), {
      projectId,
      ownerUid,
      ownerEmail,
      certsUrl: opts.certsUrl,
      certsStore: opts.certsStore,
      fetchImpl,
      now: nowFn,
      signal: request.signal,
    });
  }

  return async function handleVigilysRequest(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    // 1. MCP + OAuth 2.1 Discovery & Endpoints
    if (
      pathname === '/api/mcp' ||
      pathname.startsWith('/api/mcp/') ||
      pathname === '/.well-known/oauth-protected-resource' ||
      pathname === '/.well-known/oauth-protected-resource/api/mcp' ||
      pathname === '/.well-known/oauth-authorization-server'
    ) {
      return mcpHandler(request, { mcpToken });
    }

    // 2. Unified AI Proxy Route (Firebase RS256 Owner JWT + aiSpendGuard)
    if (pathname === '/api/ai/generate') {
      return handleAiGenerate(request, {
        projectId,
        hubProjectId: projectId,
        ownerUid,
        ownerEmail,
        geminiApiKey,
        busFirestore: busDb,
        firestore: vigilysDb,
        certsUrl: opts.certsUrl,
        certsStore: opts.certsStore,
        fetchImpl,
        now: nowFn,
      });
    }

    if (!pathname.startsWith('/api/')) {
      return errorResponse(404, 'Not found.', 'not_found');
    }

    const nowMs = nowFn();
    const ip = getClientIp(request);
    if (!checkRateLimit('api', ip, 60, 60_000, nowMs)) {
      return jsonResponse({ error: 'Trop de requêtes. Patientez quelques instants.' }, 429);
    }

    // 3. Health endpoint
    if (pathname === '/api/health' && request.method === 'GET') {
      let aiAccessGranted = Boolean(geminiApiKey) && !(ownerUid || ownerEmail);
      if (geminiApiKey && (ownerUid || ownerEmail) && request.headers.get('authorization')) {
        const verified = await verifyOwnerAuth(request);
        aiAccessGranted = verified.ok;
      }
      return jsonResponse({
        ok: true,
        service: 'vigilys-proxy',
        geminiConfigured: Boolean(geminiApiKey),
        firebaseAuthConfigured: Boolean(projectId),
        aiOwnerRestricted: Boolean(ownerUid || ownerEmail),
        aiAccessGranted,
        sentinelConfigured: Boolean(cronSecret),
        webPushConfigured: Boolean(vapidPublicKey && vapidPrivateKey),
      });
    }

    // 4. Ephemeral HMAC session token for Web UI
    if (pathname === '/api/security/session-token' && request.method === 'GET') {
      const ua = request.headers.get('user-agent') ?? '';
      const clientHeader = request.headers.get('x-vigilys-client') ?? '';
      const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || '';
      const secFetchSite = request.headers.get('sec-fetch-site') ?? undefined;
      if (
        clientHeader !== 'web-ui-v2' ||
        isSuspiciousAutomatedAgentUa(ua) ||
        !isSameOriginRequest(request.headers.get('origin') ?? undefined, host, secFetchSite)
      ) {
        return jsonResponse({ error: 'Accès refusé.' }, 403);
      }
      const issued = issueSessionProofToken(ip, ua);
      return jsonResponse(issued);
    }

    // 5. Server Anonymity / DoH DNSSEC Check
    if (pathname === '/api/network/anonymity-check' && request.method === 'GET') {
      const ipVersion = ip.includes(':') ? 'IPv6' : /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) ? 'IPv4' : 'Inconnue';
      const isPrivateOrLoopback =
        ip === '::1' ||
        ip === 'localhost' ||
        /^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[0-1])\./.test(ip);
      const proxyHeadersDetected = [];
      const xff = request.headers.get('x-forwarded-for') ?? '';
      if (xff) proxyHeadersDetected.push('X-Forwarded-For');
      if (request.headers.get('via')) proxyHeadersDetected.push('Via');
      if (request.headers.get('forwarded')) proxyHeadersDetected.push('Forwarded');
      if (request.headers.get('x-real-ip')) proxyHeadersDetected.push('X-Real-IP');
      const multiHopDetected = xff.split(',').filter(Boolean).length > 1 || Boolean(request.headers.get('via'));
      const proto = request.headers.get('x-forwarded-proto') || url.protocol;
      const transportEncrypted = proto.includes('https');

      const probeDoh = async (dohUrl, headers) => {
        const t0 = nowFn();
        try {
          const resp = await fetchImpl(dohUrl, { headers, signal: AbortSignal.timeout(3500) });
          const latencyMs = nowFn() - t0;
          if (!resp.ok) return { valid: false, latencyMs };
          const json = await resp.json();
          return { valid: Boolean(json?.AD) && json?.Status === 0, latencyMs };
        } catch {
          return { valid: false, latencyMs: null };
        }
      };

      const [cfProbe, ggProbe] = await Promise.all([
        probeDoh('https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A&do=1', { Accept: 'application/dns-json' }),
        probeDoh('https://dns.google/resolve?name=cloudflare.com&type=A&do=1'),
      ]);

      return jsonResponse({
        observedIp: ip,
        ipVersion,
        isPrivateOrLoopback,
        proxyHeadersDetected,
        multiHopDetected,
        transportEncrypted,
        acceptLanguage: sanitizeAgainstPromptInjection(request.headers.get('accept-language') ?? '', 80),
        userAgentReduced: /Chrome\/\d+\.0\.0\.0/.test(request.headers.get('user-agent') ?? ''),
        dnssecCloudflareValid: cfProbe.valid,
        dnssecGoogleValid: ggProbe.valid,
        cloudflareLatencyMs: cfProbe.latencyMs,
        googleLatencyMs: ggProbe.latencyMs,
        checkedAtIso: new Date(nowMs).toISOString(),
      });
    }

    // 6. Push VAPID public key
    if (pathname === '/api/push/vapid-public-key' && request.method === 'GET') {
      return jsonResponse({
        configured: Boolean(vapidPublicKey && vapidPrivateKey),
        publicKey: vapidPublicKey && vapidPrivateKey ? vapidPublicKey : '',
      });
    }

    // 7. Sentinel Cron (Cloud Scheduler secret)
    if (pathname === '/api/sentinel/cron' && request.method === 'POST') {
      const provided = (request.headers.get('x-sentinel-cron-secret') ?? '').trim();
      if (!cronSecret || !provided) {
        return jsonResponse({ error: 'Accès cron refusé.' }, 403);
      }
      const expBuf = Buffer.from(cronSecret);
      const provBuf = Buffer.from(provided);
      if (expBuf.length !== provBuf.length || !crypto.timingSafeEqual(expBuf, provBuf)) {
        return jsonResponse({ error: 'Secret cron invalide.' }, 403);
      }
      const uid = await mcpRuntime.resolveOwnerUid();
      if (!uid) {
        return jsonResponse({ error: 'Configuration Sentinelle serveur incomplète.' }, 503);
      }
      const result = await mcpRuntime.runSentinelSweepInternal(uid, 'cron');
      return jsonResponse({
        ok: true,
        runAtIso: result.latest.runAtIso,
        domainsChecked: result.latest.domains.length,
        emailsChecked: result.latest.emails.length,
        diffsCount: result.diffsCount,
        newAlertsCount: result.newAlertsCount,
      });
    }

    // All remaining Web UI routes enforce requireHardenedWebSession
    const sessionCheck = checkHardenedWebSession(request);
    if (!sessionCheck.ok) {
      return jsonResponse({ error: sessionCheck.error }, 403);
    }

    // 8. OSINT Public Breach Check
    if (pathname === '/api/osint/breach-check' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Corps JSON invalide.' }, 400);
      }
      const emails = sanitizeStringArray(body?.emails, 5, 160)
        .map((e) => e.trim().toLowerCase())
        .filter((e) => EMAIL_STRICT_REGEX.test(e));
      if (emails.length === 0) {
        return jsonResponse({ error: 'Aucune adresse email valide fournie.' }, 400);
      }
      const out = await probeEmailsBreaches(emails, { fetchImpl, now: nowFn });
      return jsonResponse(out);
    }

    // 9. Anti-SSRF Live Website Security Headers & TLS Audit
    if (pathname === '/api/security/site-audit' && request.method === 'POST') {
      let body = {};
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Corps JSON invalide.' }, 400);
      }
      const rawUrl = sanitizeAgainstPromptInjection(body?.url ?? '', 300).trim();
      if (!rawUrl) {
        return jsonResponse({ error: 'Saisissez un domaine ou une URL publique à auditer.' }, 400);
      }
      const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
      let parsed;
      try {
        parsed = new URL(normalized);
      } catch {
        return jsonResponse({ error: 'Format d’URL invalide.' }, 400);
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return jsonResponse({ error: 'Seuls les protocoles HTTP/HTTPS publics sont autorisés.' }, 400);
      }
      const hostname = parsed.hostname.toLowerCase();
      if (!normalizeSentinelDomain(hostname)) {
        return jsonResponse({ error: 'Seuls les noms de domaines publics valides sont autorisés.' }, 403);
      }
      const probe = await probeDomainPublic(hostname, { fetchImpl, dnsLookup: opts.dnsLookup, now: nowFn });
      if (!probe.httpsOk && probe.error) {
        return jsonResponse({ error: probe.error }, /anti-SSRF/i.test(probe.error) ? 403 : 502);
      }
      const report = gradeWebsiteSecurityHeaders({
        url: `https://${hostname}${parsed.pathname || '/'}`,
        hostname,
        httpStatus: probe.httpStatus,
        httpsEnforced: true,
        headers: {},
        dnssecValid: probe.dnssecValid,
        hasCaa: probe.hasCaa,
      });
      return jsonResponse({ report: { ...report, grade: probe.grade, score: probe.score } });
    }

    // Authenticated Firebase Owner routes below
    const auth = await verifyOwnerAuth(request);
    if (!auth.ok) {
      return jsonResponse({ error: 'Compte propriétaire authentifié requis.' }, 401);
    }
    const uid = auth.uid;

    // 10. Web Push subscribe / unsubscribe
    if (pathname === '/api/push/subscribe' && request.method === 'POST') {
      if (!vigilysDb) return jsonResponse({ error: 'Stockage serveur indisponible.' }, 503);
      const body = await request.json().catch(() => ({}));
      const rawSub = body?.subscription ?? {};
      const endpoint = typeof rawSub?.endpoint === 'string' ? rawSub.endpoint.trim() : '';
      const p256dh = typeof rawSub?.keys?.p256dh === 'string' ? rawSub.keys.p256dh.trim() : '';
      const authKey = typeof rawSub?.keys?.auth === 'string' ? rawSub.keys.auth.trim() : '';
      if (!endpoint || !/^https:\/\//i.test(endpoint) || endpoint.length > 600 || p256dh.length < 20 || authKey.length < 10) {
        return jsonResponse({ error: 'Abonnement Web Push invalide.' }, 400);
      }
      const existing = await vigilysDb.get(`users/${uid}/sentinel_private/push`);
      const prev = Array.isArray(existing?.data?.subscriptions) ? existing.data.subscriptions : [];
      const nextSub = { endpoint, expirationTime: rawSub.expirationTime ?? null, keys: { p256dh, auth: authKey } };
      const merged = [nextSub, ...prev.filter((s) => s.endpoint !== endpoint)].slice(0, 6);
      await vigilysDb.patch(
        `users/${uid}/sentinel_private/push`,
        { subscriptions: merged, updatedAt: new Date(nowMs).toISOString() },
        existing?.updateTime ? { updateTime: existing.updateTime } : { exists: false },
      );
      return jsonResponse({ ok: true, count: merged.length });
    }

    if (pathname === '/api/push/unsubscribe' && request.method === 'POST') {
      if (!vigilysDb) return jsonResponse({ ok: true });
      const body = await request.json().catch(() => ({}));
      const endpoint = typeof body?.endpoint === 'string' ? body.endpoint.trim() : '';
      const existing = await vigilysDb.get(`users/${uid}/sentinel_private/push`);
      if (existing) {
        const prev = Array.isArray(existing.data?.subscriptions) ? existing.data.subscriptions : [];
        const remaining = endpoint ? prev.filter((s) => s.endpoint !== endpoint) : [];
        await vigilysDb.patch(
          `users/${uid}/sentinel_private/push`,
          { subscriptions: remaining, updatedAt: new Date(nowMs).toISOString() },
          { updateTime: existing.updateTime },
        );
      }
      return jsonResponse({ ok: true });
    }

    // 11. Sentinel UI routes
    if (pathname === '/api/sentinel/status' && request.method === 'GET') {
      const [cfgDoc, latDoc, pushDoc] = vigilysDb
        ? await Promise.all([
            vigilysDb.get(`users/${uid}/sentinel/config`),
            vigilysDb.get(`users/${uid}/sentinel/latest`),
            vigilysDb.get(`users/${uid}/sentinel_private/push`),
          ])
        : [null, null, null];
      return jsonResponse({
        config: cfgDoc?.data ?? {
          ownerId: uid,
          monitoredDomains: [...DEFAULT_HUBPERSO_DOMAINS],
          monitoredEmails: auth.email ? [auth.email] : [],
          autoTriageEnabled: true,
          pushEnabled: true,
        },
        latest: latDoc?.data ?? null,
        pushSubscribed: Array.isArray(pushDoc?.data?.subscriptions) && pushDoc.data.subscriptions.length > 0,
      });
    }

    if (pathname === '/api/sentinel/config' && request.method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const monitoredDomains = Array.from(
        new Set((Array.isArray(body?.monitoredDomains) ? body.monitoredDomains : []).map((d) => normalizeSentinelDomain(String(d || ''))).filter(Boolean)),
      ).slice(0, 30);
      const monitoredEmails = Array.from(
        new Set((Array.isArray(body?.monitoredEmails) ? body.monitoredEmails : []).map((e) => String(e || '').trim().toLowerCase()).filter((e) => EMAIL_STRICT_REGEX.test(e))),
      ).slice(0, 15);
      const autoTriageEnabled = body?.autoTriageEnabled !== false;
      const pushEnabled = body?.pushEnabled !== false;
      const config = { ownerId: uid, monitoredDomains, monitoredEmails, autoTriageEnabled, pushEnabled };
      if (vigilysDb) {
        const prev = await vigilysDb.get(`users/${uid}/sentinel/config`);
        await vigilysDb.patch(
          `users/${uid}/sentinel/config`,
          { ...config, createdAt: prev?.data?.createdAt ?? new Date(nowMs), updatedAt: new Date(nowMs) },
          prev?.updateTime ? { updateTime: prev.updateTime } : { exists: false },
        );
      }
      return jsonResponse({ config });
    }

    if (pathname === '/api/sentinel/run-now' && request.method === 'POST') {
      const result = await mcpRuntime.runSentinelSweepInternal(uid, 'manual');
      return jsonResponse(result);
    }

    // 12. Phishing check (fallback direct endpoint backed by aiSpendGuard)
    if (pathname === '/api/security/phishing-check' && request.method === 'POST') {
      if (!geminiApiKey) return jsonResponse({ error: 'Clé API Gemini absente sur le serveur.' }, 503);
      const body = await request.json().catch(() => ({}));
      const urlArg = sanitizeAgainstPromptInjection(body?.url ?? '', 2048);
      const msgArg = sanitizeAgainstPromptInjection(body?.messageText ?? '', 4000);
      if (!urlArg && !msgArg) return jsonResponse({ error: 'Saisissez une URL ou un message suspect.' }, 400);
      const res = await scorePhishingWithSpendGuard({
        url: urlArg,
        messageText: msgArg,
        geminiApiKey,
        busFirestore: busDb,
        firestore: vigilysDb,
        projectId,
        fetchImpl,
        now: nowFn,
      });
      if (res?.blockedByBudget) return jsonResponse({ error: 'Budget IA mensuel atteint.', ...res }, 429);
      return jsonResponse({
        verdict: {
          isPhishing: Boolean(res?.isPhishing),
          phishingProb: res?.phishingProb ?? 0.5,
          phishingConfidence: 0.85,
          attackVector: 'other',
          attackVectorLabel: PHISHING_VECTOR_LABELS_FR.other ?? 'Suspect',
          attackVectorConfidence: 0.8,
          dangerScore: Math.round((res?.phishingProb ?? 0.5) * 4),
          dangerNormalized: Math.round((res?.phishingProb ?? 0.5) * 100),
          dangerLabel: res?.dangerLabel ?? 'Suspect',
          dangerConfidence: 0.85,
          totalOutputTokens: 0,
        },
      });
    }

    // 13. Security Triage (backed by aiSpendGuard)
    if (pathname === '/api/security/triage' && request.method === 'POST') {
      if (!geminiApiKey) return jsonResponse({ error: 'Clé API Gemini absente sur le serveur.' }, 503);
      const body = await request.json().catch(() => ({}));
      const rawItems = Array.isArray(body?.items) ? body.items.slice(0, 10) : [];
      if (rawItems.length === 0) return jsonResponse({ error: 'Aucun élément à évaluer.' }, 400);
      const fenced = wrapUntrustedPromptData(rawItems);
      const outcome = await reserveAndRecordAiSpend({
        busFirestore: busDb,
        firestore: vigilysDb,
        projectId,
        fetchImpl,
        appId: 'vigilys',
        model: 'gemini-2.5-flash-lite',
        now: nowFn,
        execute: async () => {
          const rep = await fetchImpl(
            'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent',
            {
              method: 'POST',
              headers: { 'content-type': 'application/json', 'x-goog-api-key': geminiApiKey },
              body: JSON.stringify({
                contents: [{
                  role: 'user',
                  parts: [{
                    text: `Évalue ces expositions passives dans <${fenced.boundary}>:\n${fenced.block}\nRetourne JSON {"verdicts":[{"itemId":string,"requiresImmediateAction":boolean,"immediateActionProb":number,"threatCategory":"credential_dump|infostealer_log|data_broker_scrape|domain_spoofing|third_party_breach|other","severityScore":number}]}.`,
                  }],
                }],
                generationConfig: { responseMimeType: 'application/json', maxOutputTokens: 512 },
              }),
              signal: AbortSignal.timeout(25_000),
            },
          );
          if (!rep.ok) throw new Error(`Gemini HTTP ${rep.status}`);
          return rep.json();
        },
      });
      if (!outcome.ok) return jsonResponse({ error: 'Budget IA mensuel atteint.', ...outcome }, 429);
      const rawText = outcome.result?.candidates?.[0]?.content?.parts?.[0]?.text ?? '{}';
      let parsed = {};
      try { parsed = JSON.parse(rawText); } catch { parsed = {}; }
      const sevLabels = ['Bruit', 'Faible', 'Modéré', 'Élevé', 'Critique'];
      const verdicts = (Array.isArray(parsed.verdicts) ? parsed.verdicts : []).map((v) => {
        const score = Math.max(0, Math.min(4, Number(v.severityScore) || 2));
        const cat = String(v.threatCategory || 'other');
        return {
          itemId: String(v.itemId || ''),
          requiresImmediateAction: Boolean(v.requiresImmediateAction),
          immediateActionProb: Number(v.immediateActionProb) || 0.5,
          immediateActionConfidence: 0.85,
          threatCategory: cat,
          threatCategoryLabel: THREAT_CATEGORY_LABELS_FR[cat] || 'Autre exposition',
          threatCategoryConfidence: 0.85,
          threatCategoryProbabilities: {},
          severityScore: Number(score.toFixed(2)),
          severityNormalized: Math.round((score / 4) * 100),
          severityLabel: sevLabels[Math.round(score)],
          severityConfidence: 0.85,
          totalOutputTokens: outcome.usage?.outputTokens ?? 0,
          evaluatedAt: new Date(nowMs).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }),
        };
      });
      return jsonResponse({ verdicts });
    }

    // 14. Dark Web Deep Research (Gemini Interactions API backed by aiSpendGuard)
    if (pathname === '/api/darkweb/deep-research' && request.method === 'POST') {
      if (!geminiApiKey) return jsonResponse({ error: 'Clé API Gemini absente sur le serveur.' }, 503);
      if (!checkRateLimit('deep-research', uid, 3, 24 * 60 * 60_000, nowMs)) {
        return jsonResponse({ error: 'Quota quotidien de recherches atteint.' }, 429);
      }
      const body = await request.json().catch(() => ({}));
      const emails = sanitizeStringArray(body?.emails, 8, 160);
      const services = sanitizeStringArray(body?.services, 12, 80);
      if (emails.length === 0 && services.length === 0) {
        return jsonResponse({ error: 'Ajoutez au moins une adresse email ou un service connecté.' }, 400);
      }
      const fenced = wrapUntrustedPromptData({ monitored_emails: emails, connected_services: services });
      const outcome = await reserveAndRecordAiSpend({
        busFirestore: busDb,
        firestore: vigilysDb,
        projectId,
        fetchImpl,
        appId: 'vigilys',
        model: 'gemini-2.5-pro',
        estimatedCad: 0.25,
        now: nowFn,
        execute: async () => {
          const rep = await fetchImpl('https://generativelanguage.googleapis.com/v1beta/interactions', {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-goog-api-key': geminiApiKey },
            body: JSON.stringify({
              agent: 'deep-research-preview-04-2026',
              input: `Analyste CTI Vigilys. Enquête factuelle sur <${fenced.boundary}>:\n${fenced.block}\nInclure bloc JSON final {executiveSummary, mentions, citations}.`,
              agent_config: { type: 'deep-research', thinking_summaries: 'auto' },
              background: true,
            }),
            signal: AbortSignal.timeout(25_000),
          });
          if (!rep.ok) throw new Error(`Gemini Interactions HTTP ${rep.status}`);
          return rep.json();
        },
      });
      if (!outcome.ok) return jsonResponse({ error: 'Budget IA mensuel atteint.', ...outcome }, 429);
      const interaction = outcome.result;
      const startedAtIso = new Date(nowMs).toISOString();
      RESEARCH_CONTEXT_MAP.set(interaction.id, {
        emails,
        startedAtIso,
        ownerFingerprint: computeCallerFingerprint(request),
        ownerUid: uid,
      });
      return jsonResponse({
        interactionId: interaction.id,
        status: interaction.status || 'in_progress',
        startedAtIso,
        emailsScanned: emails,
      }, 202);
    }

    if (pathname.startsWith('/api/darkweb/deep-research/') && request.method === 'GET') {
      if (!geminiApiKey) return jsonResponse({ error: 'Clé API Gemini absente.' }, 503);
      const id = sanitizeAgainstPromptInjection(pathname.slice('/api/darkweb/deep-research/'.length), 160);
      const meta = RESEARCH_CONTEXT_MAP.get(id);
      if (!meta || meta.ownerUid !== uid || meta.ownerFingerprint !== computeCallerFingerprint(request)) {
        return jsonResponse({ error: 'Session de recherche introuvable ou expirée.' }, 404);
      }
      const rep = await fetchImpl(`https://generativelanguage.googleapis.com/v1beta/interactions/${encodeURIComponent(id)}`, {
        headers: { 'x-goog-api-key': geminiApiKey },
        signal: AbortSignal.timeout(15_000),
      });
      if (!rep.ok) return jsonResponse({ error: 'Erreur lors du suivi de recherche.' }, 502);
      const interaction = await rep.json();
      const { fullOutput, progressSteps } = extractStepsAndOutput(interaction);
      if (interaction.status === 'completed') {
        const extracted = extractDarkWebJsonFromOutput(fullOutput, meta.emails);
        return jsonResponse({
          interactionId: id,
          status: 'completed',
          startedAtIso: meta.startedAtIso,
          completedAtIso: new Date(nowMs).toISOString(),
          emailsScanned: meta.emails,
          steps: progressSteps,
          mentions: extracted.mentions,
          executiveSummary: extracted.executiveSummary,
          rawMarkdown: fullOutput,
          citations: extracted.citations,
        });
      }
      return jsonResponse({
        interactionId: id,
        status: interaction.status || 'in_progress',
        startedAtIso: meta.startedAtIso,
        emailsScanned: meta.emails,
        steps: progressSteps,
        mentions: [],
        executiveSummary: '',
        rawMarkdown: '',
        citations: [],
      });
    }

    return jsonResponse({ error: 'Route API introuvable.' }, 404);
  };
}
