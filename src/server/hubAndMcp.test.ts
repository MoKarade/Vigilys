import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import {
  createVigilysProxyHandler,
} from '../../cloudrun/proxy/relais.mjs';
import {
  VIGILYS_MCP_TOOLS,
} from '../../cloudrun/proxy/vigilys-mcp.mjs';
import {
  encodeFirestoreFields,
  redirectUriAdmises,
  resetOauthTestState,
  resetSecurityGuardCache,
} from '../../cloudrun/proxy/mcp-core/index.mjs';
import {
  assertZeroKnowledgeBoundary,
} from '../utils/zkBoundary.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PUBLIC_PEM = publicKey.export({ type: 'spki', format: 'pem' }).toString();
const NOW_MS = Date.parse('2026-12-11T17:00:00Z');
const PROJECT_ID = 'ecosystem-hubperso';
const OWNER_UID = 'owner-uid-1';
const OWNER_EMAIL = 'owner@example.com';

function signOwnerJwt(overrides: Record<string, unknown> = {}, kid = 'vig-kid-1'): string {
  const nowSec = Math.floor(NOW_MS / 1000);
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid, typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(
    JSON.stringify({
      aud: PROJECT_ID,
      iss: `https://securetoken.google.com/${PROJECT_ID}`,
      sub: OWNER_UID,
      email: OWNER_EMAIL,
      email_verified: true,
      iat: nowSec - 15,
      exp: nowSec + 3600,
      ...overrides,
    }),
  ).toString('base64url');
  const s = createSign('RSA-SHA256');
  s.update(`${h}.${p}`);
  s.end();
  return `${h}.${p}.${s.sign(privateKey).toString('base64url')}`;
}

function createInMemoryFirestoreMock(initialDocs: Record<string, Record<string, Record<string, unknown>>> = {}) {
  const store = new Map<string, Map<string, { data: Record<string, unknown>; updateTime: string }>>();
  let seq = 1;

  const ensureDb = (dbId: string) => {
    let dbMap = store.get(dbId);
    if (!dbMap) {
      dbMap = new Map();
      store.set(dbId, dbMap);
    }
    return dbMap;
  };

  for (const [dbId, docs] of Object.entries(initialDocs)) {
    const dbMap = ensureDb(dbId);
    for (const [docPath, data] of Object.entries(docs)) {
      dbMap.set(docPath, { data: structuredClone(data), updateTime: `2026-12-11T16:00:0${seq++}.000Z` });
    }
  }

  const makeClient = (dbId: string): ReturnType<typeof Object> & {
    dbId: string;
    projectId: string;
    get: (p: string) => Promise<unknown>;
    list: (p: string) => Promise<{ documents: unknown[]; nextPageToken: null }>;
    patch: (p: string, data: Record<string, unknown>, opts?: { exists?: boolean; updateTime?: string; updateMask?: string[] }) => Promise<unknown>;
    delete: (p: string, opts?: { updateTime?: string }) => Promise<{ deleted: true; path: string }>;
    sibling: (peer: string) => unknown;
  } => ({
    dbId,
    projectId: PROJECT_ID,
    async get(docPath: string) {
      const dbMap = ensureDb(dbId);
      const entry = dbMap.get(docPath);
      if (!entry) return null;
      return {
        id: docPath.split('/').pop(),
        name: `projects/${PROJECT_ID}/databases/${dbId}/documents/${docPath}`,
        path: docPath,
        updateTime: entry.updateTime,
        data: structuredClone(entry.data),
        fields: encodeFirestoreFields(entry.data),
      };
    },
    async list(colPath: string) {
      const dbMap = ensureDb(dbId);
      const prefix = `${colPath.replace(/\/+$/, '')}/`;
      const documents = [];
      for (const [k, entry] of dbMap.entries()) {
        if (k.startsWith(prefix) && !k.slice(prefix.length).includes('/')) {
          documents.push({
            id: k.split('/').pop(),
            name: `projects/${PROJECT_ID}/databases/${dbId}/documents/${k}`,
            path: k,
            updateTime: entry.updateTime,
            data: structuredClone(entry.data),
            fields: encodeFirestoreFields(entry.data),
          });
        }
      }
      return { documents, nextPageToken: null };
    },
    async patch(docPath: string, data: Record<string, unknown>, opts: { exists?: boolean; updateTime?: string; updateMask?: string[] } = {}) {
      const dbMap = ensureDb(dbId);
      const existing = dbMap.get(docPath);
      if (opts.exists === false && existing) {
        throw Object.assign(new Error('OCC exists=false conflict'), { code: 'OCC_CONFLICT', status: 409 });
      }
      if (opts.updateTime && (!existing || existing.updateTime !== opts.updateTime)) {
        throw Object.assign(new Error('OCC updateTime conflict'), { code: 'OCC_CONFLICT', status: 412 });
      }
      const nextData = opts.updateMask && existing
        ? { ...existing.data, ...Object.fromEntries(opts.updateMask.map((k) => [k, data[k]]).filter(([, v]) => v !== undefined)) }
        : structuredClone(data);
      const nextUpdateTime = `2026-12-11T17:00:${String(seq++).padStart(2, '0')}.000Z`;
      dbMap.set(docPath, { data: nextData, updateTime: nextUpdateTime });
      return {
        id: docPath.split('/').pop(),
        path: docPath,
        updateTime: nextUpdateTime,
        data: structuredClone(nextData),
      };
    },
    async delete(docPath: string, opts: { updateTime?: string } = {}) {
      const dbMap = ensureDb(dbId);
      const existing = dbMap.get(docPath);
      if (!opts.updateTime || !existing || existing.updateTime !== opts.updateTime) {
        throw Object.assign(new Error('OCC delete conflict'), { code: 'OCC_CONFLICT', status: 412 });
      }
      dbMap.delete(docPath);
      return { deleted: true as const, path: docPath };
    },
    sibling(peerDbId: string) {
      return makeClient(peerDbId);
    },
  });

  return makeClient;
}

describe('Vigilys Cloud Run proxy, OAuth 2.1, aiSpendGuard, 11 MCP tools & ZK boundary', () => {
  beforeEach(() => {
    resetOauthTestState();
    resetSecurityGuardCache();
  });

  it('rejette claude.ai/claude.com en OAuth MCP et autorise PKCE S256 + anti-replay Firestore', async () => {
    assert.equal(redirectUriAdmises('https://gemini.google.com/oauth/callback'), true);
    assert.equal(redirectUriAdmises('https://oauth-redirect.googleusercontent.com/r/123'), true);
    assert.equal(redirectUriAdmises('http://127.0.0.1:4321/cb'), true);
    assert.equal(redirectUriAdmises('https://claude.ai/api/mcp/auth_callback'), false);
    assert.equal(redirectUriAdmises('https://claude.com/api/mcp/auth_callback'), false);

    const dbFactory = createInMemoryFirestoreMock({
      vigilys: { [`users/${OWNER_UID}`]: { ownerId: OWNER_UID } },
      'ecosystem-bus': {},
    });
    const handler = createVigilysProxyHandler({
      projectId: PROJECT_ID,
      ownerUid: OWNER_UID,
      ownerEmail: OWNER_EMAIL,
      mcpToken: 'vg-test-secret-1234',
      vigilysDb: dbFactory('vigilys'),
      busDb: dbFactory('ecosystem-bus'),
      now: () => NOW_MS,
    });

    const badDcr = await handler(
      new Request('https://securite.hubperso.com/api/mcp/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['https://claude.ai/api/mcp/auth_callback'] }),
      }),
    );
    assert.equal(badDcr.status, 400);

    const regRes = await handler(
      new Request('https://securite.hubperso.com/api/mcp/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['https://gemini.google.com/oauth/callback'] }),
      }),
    );
    assert.equal(regRes.status, 201);
    const reg = (await regRes.json()) as { client_id: string; client_secret: string };

    const verifier = 'v'.repeat(48);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authRes = await handler(
      new Request('https://securite.hubperso.com/api/mcp/oauth/authorize', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: reg.client_id,
          redirect_uri: 'https://gemini.google.com/oauth/callback',
          state: 'st-1',
          code_challenge: challenge,
          code_challenge_method: 'S256',
          cle: 'vg-test-secret-1234',
        }).toString(),
      }),
    );
    assert.equal(authRes.status, 302);
    const code = new URL(authRes.headers.get('location')!).searchParams.get('code')!;

    const tokRes1 = await handler(
      new Request('https://securite.hubperso.com/api/mcp/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: reg.client_id,
          client_secret: reg.client_secret,
          code,
          redirect_uri: 'https://gemini.google.com/oauth/callback',
          code_verifier: verifier,
        }).toString(),
      }),
    );
    assert.equal(tokRes1.status, 200);
    const tokJson = (await tokRes1.json()) as { access_token: string };
    assert.ok(tokJson.access_token.startsWith('vg1.'));

    // Single-use jti anti-replay in ecosystem-bus/oauthReplay/{jti}
    const tokResReplay = await handler(
      new Request('https://securite.hubperso.com/api/mcp/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: reg.client_id,
          client_secret: reg.client_secret,
          code,
          redirect_uri: 'https://gemini.google.com/oauth/callback',
          code_verifier: verifier,
        }).toString(),
      }),
    );
    assert.equal(tokResReplay.status, 400);
  });

  it('applique requireHardenedWebSession sur les routes Web UI et aiSpendGuard sur /api/ai/generate', async () => {
    const dbFactory = createInMemoryFirestoreMock({
      vigilys: { [`users/${OWNER_UID}`]: { ownerId: OWNER_UID } },
      'ecosystem-bus': {
        'governance/aiSpendGuard': {
          month: '2026-12',
          capCadGlobal: 30,
          appCapsCad: { vigilys: 3 },
          totalCad: 0.5,
          totalUsd: 0.35,
          byApp: { vigilys: { spendCad: 0.1, spendUsd: 0.07, inputTokens: 10, outputTokens: 5, requests: 1 } },
        },
      },
    });

    const mockFetch = async (url: string | URL) => {
      const s = String(url);
      if (s.includes('generativelanguage.googleapis.com')) {
        return new Response(
          JSON.stringify({
            candidates: [{ content: { parts: [{ text: '{"isPhishing":false,"phishingProb":0.05}' }] } }],
            usageMetadata: { promptTokenCount: 120, candidatesTokenCount: 40 },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const handler = createVigilysProxyHandler({
      projectId: PROJECT_ID,
      ownerUid: OWNER_UID,
      ownerEmail: OWNER_EMAIL,
      geminiApiKey: 'mock-gemini-server-key-for-unit-test',
      mcpToken: 'vg-test-secret-1234',
      vigilysDb: dbFactory('vigilys'),
      busDb: dbFactory('ecosystem-bus'),
      certsStore: { 'vig-kid-1': PUBLIC_PEM },
      fetchImpl: mockFetch,
      now: () => NOW_MS,
    });

    // Missing session headers -> 403
    const unhardened = await handler(
      new Request('https://securite.hubperso.com/api/osint/breach-check', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0 Chrome/130' },
        body: JSON.stringify({ emails: ['a@example.com'] }),
      }),
    );
    assert.equal(unhardened.status, 403);

    // Issue ephemeral session token then call /api/security/site-audit without valid public domain -> 403
    const sessRes = await handler(
      new Request('https://securite.hubperso.com/api/security/session-token', {
        method: 'GET',
        headers: {
          host: 'securite.hubperso.com',
          origin: 'https://securite.hubperso.com',
          'user-agent': 'Mozilla/5.0 Chrome/130',
          'x-vigilys-client': 'web-ui-v2',
        },
      }),
    );
    assert.equal(sessRes.status, 200);
    const { token } = (await sessRes.json()) as { token: string };

    const ssrfRes = await handler(
      new Request('https://securite.hubperso.com/api/security/site-audit', {
        method: 'POST',
        headers: {
          host: 'securite.hubperso.com',
          origin: 'https://securite.hubperso.com',
          'user-agent': 'Mozilla/5.0 Chrome/130',
          'x-vigilys-client': 'web-ui-v2',
          'x-vigilys-session': token,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ url: 'http://127.0.0.1/admin' }),
      }),
    );
    assert.equal(ssrfRes.status, 403);

    // /api/ai/generate succeeds with Owner JWT and records spend
    const aiOk = await handler(
      new Request('https://securite.hubperso.com/api/ai/generate', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${signOwnerJwt()}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          appId: 'vigilys',
          model: 'gemini-2.5-flash-lite',
          contents: [{ role: 'user', parts: [{ text: 'Ping' }] }],
        }),
      }),
    );
    assert.equal(aiOk.status, 200);
    const aiBody = (await aiOk.json()) as { ok: boolean; budget: { appSpendCad: number } };
    assert.equal(aiBody.ok, true);
    assert.ok(aiBody.budget.appSpendCad > 0.1);

    // Exceed Vigilys $3 CAD cap -> 429 budget_cap_reached
    const bus = dbFactory('ecosystem-bus');
    await bus.patch(
      'governance/aiSpendGuard',
      {
        month: '2026-12',
        capCadGlobal: 30,
        appCapsCad: { vigilys: 3 },
        totalCad: 3.0,
        totalUsd: 2.1,
        byApp: { vigilys: { spendCad: 2.99, spendUsd: 2.1, inputTokens: 100, outputTokens: 50, requests: 5 } },
      },
      { updateTime: ((await bus.get('governance/aiSpendGuard')) as { updateTime: string }).updateTime },
    );

    const aiCapped = await handler(
      new Request('https://securite.hubperso.com/api/ai/generate', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${signOwnerJwt()}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          appId: 'vigilys',
          model: 'gemini-2.5-flash-lite',
          contents: [{ role: 'user', parts: [{ text: 'Ping' }] }],
        }),
      }),
    );
    assert.equal(aiCapped.status, 429);
    const cappedJson = (await aiCapped.json()) as { error: { type: string } };
    assert.equal(cappedJson.error.type, 'budget_cap_reached');
  });

  it('expose les 11 outils MCP composites, redige zéro donnée ZK et applique confirmToken + OCC', async () => {
    assert.equal(VIGILYS_MCP_TOOLS.length, 11);
    const expectedNames = [
      'vigilys_overview',
      'vigilys_accounts_and_proofs',
      'vigilys_alerts_and_forensics',
      'vigilys_brokers_and_gdpr',
      'vigilys_network_and_wifi',
      'vigilys_threat_intelligence',
      'vigilys_mitre_and_crypto_audit',
      'vigilys_vault_and_resilience_meta',
      'vigilys_manage_alerts_and_posture',
      'vigilys_manage_gdpr_and_access',
      'vigilys_manage_emergency',
    ];
    assert.deepEqual(
      VIGILYS_MCP_TOOLS.map((t) => t.name),
      expectedNames,
    );
    for (const writeName of [
      'vigilys_manage_alerts_and_posture',
      'vigilys_manage_gdpr_and_access',
      'vigilys_manage_emergency',
    ]) {
      const def = VIGILYS_MCP_TOOLS.find((t) => t.name === writeName)!;
      assert.ok(def.description.startsWith('[Vigilys] ÉCRIT.'));
    }

    const dbFactory = createInMemoryFirestoreMock({
      vigilys: {
        [`users/${OWNER_UID}`]: { ownerId: OWNER_UID },
        [`users/${OWNER_UID}/private/profile`]: {
          ownerId: OWNER_UID,
          displayName: 'Owner',
          email: OWNER_EMAIL,
          theme: 'dark',
          twoFactorEnabled: true,
          twoFactorSecret: 'enc.SALTVAL1234567890.IVVAL1234567890.CIPHERSECRET',
          recoveryCodesCount: 6,
          weeklyDigestEnabled: true,
          realtimeAlertsEnabled: true,
          vaultVerifier: 'v2.SALT123456789012.IV123456789012.v2:VERIFIERSECRET12345',
          extensionEnabled: true,
          extensionRules: { ads: true, fingerprinting: true, analytics: true, cookies: true, cryptominers: true, social: true },
          extensionAllowlist: [],
          extensionBlocklist: [],
          monitoredIdentifiers: [OWNER_EMAIL],
        },
        [`users/${OWNER_UID}/private/operationalState`]: {
          ownerId: OWNER_UID,
          autoSyncEnabled: true,
          autoScanEnabled: true,
          autoScanIntervalMinutes: 60,
          pushEnabled: false,
          soundEnabled: true,
          radioSilence: { active: false, activatedAt: null, receipt: null, travelMode: false },
          driveBackupConfig: { enabled: true, frequency: 'weekly', lastBackupAtIso: '2026-12-10T10:00:00Z' },
        },
        [`users/${OWNER_UID}/vault/vlt_1`]: {
          ownerId: OWNER_UID,
          title: 'Clé Maîtresse',
          category: 'recovery',
          fileName: 'codes.txt',
          mimeType: 'text/plain',
          sizeBytes: 128,
          cipher: 'AES-256-GCM',
          iv: 'SECRETIV12345678',
          salt: 'SECRETSALT123456',
          ciphertext: 'v2:SUPERSECRETCIPHERTEXTDATA',
        },
        [`users/${OWNER_UID}/totpAccounts/totp_1`]: {
          ownerId: OWNER_UID,
          issuer: 'GitHub',
          accountName: OWNER_EMAIL,
          cipher: 'AES-256-GCM',
          iv: 'TOTPIV1234567890',
          salt: 'TOTPSALT12345678',
          ciphertext: 'enc.TOTPSALT12345678.TOTPIV1234567890.TOTPCIPHER',
          algorithm: 'SHA-1',
          digits: 6,
          period: 30,
        },
        [`users/${OWNER_UID}/services/svc_1`]: {
          ownerId: OWNER_UID,
          name: 'GitHub',
          category: 'Dev',
          accountEmail: OWNER_EMAIL,
          passwordStrength: 'strong',
          passwordReused: false,
          twoFactorEnabled: true,
          privacyScore: 95,
          breachCount: 0,
          lastAudited: '11/12/2026',
        },
        [`users/${OWNER_UID}/alerts/alt_open`]: {
          ownerId: OWNER_UID,
          title: 'Tentative connexion suspecte',
          source: 'Gmail',
          identifier: OWNER_EMAIL,
          severity: 'high',
          category: 'breach',
          exposedData: ['IP'],
          status: 'active',
          detectedAt: '11/12/2026',
          remediation: 'Vérifier les sessions.',
        },
        [`users/${OWNER_UID}/alerts/alt_resolved`]: {
          ownerId: OWNER_UID,
          title: 'Ancienne alerte',
          source: 'XposedOrNot',
          identifier: OWNER_EMAIL,
          severity: 'low',
          category: 'breach',
          exposedData: ['Email'],
          status: 'resolved',
          detectedAt: '01/12/2026',
          remediation: 'OK.',
        },
        [`users/${OWNER_UID}/brokers/brk_1`]: {
          ownerId: OWNER_UID,
          name: 'Criteo',
          category: 'AdTech',
          region: 'UE',
          status: 'exposed',
          exposedFields: ['Email'],
          legalBasis: 'RGPD Art. 17',
          lastChecked: '10/12/2026',
        },
        [`users/${OWNER_UID}/wifiDevices/wifi_1`]: {
          ownerId: OWNER_UID,
          name: 'Routeur Principal',
          type: 'router',
          ipHint: '192.168.1.1',
          wifiProtocol: 'WPA3',
          defaultPasswordChanged: true,
          firmwareUpToDate: true,
          upnpDisabled: true,
          wpsDisabled: true,
          isolatedGuestVlan: true,
          remoteWanDisabled: true,
        },
        [`users/${OWNER_UID}/hardwareKeys/hwk_1`]: {
          ownerId: OWNER_UID,
          id: 'hwk_1',
          label: 'YubiKey 5C',
          credentialIdBase64: 'CREDENTIALIDBASE64PUBLIC',
          attachment: 'cross-platform',
          role: 'primary',
          createdAtIso: '2026-12-01T10:00:00Z',
        },
      },
      financeai: {
        [`workspaces/${OWNER_UID}`]: { netWorthCad: 120000 },
      },
      driveai: {
        'state/engine': { updatedAt: '2026-12-11T15:00:00Z', totalFiles: 250 },
      },
      'ecosystem-bus': {
        'governance/aiSpendGuard': { month: '2026-12', capCadGlobal: 30, totalCad: 1.25, byApp: { vigilys: { spendCad: 0.2 } } },
        'snapshots/vigilys': { appId: 'vigilys', updatedAt: '2026-12-11T16:30:00Z', updatedAtMs: NOW_MS - 1800_000 },
        'snapshots/financeai': { appId: 'financeai', updatedAt: '2026-12-11T16:00:00Z', updatedAtMs: NOW_MS - 3600_000, accountsCount: 4 },
        'snapshots/driveai': { appId: 'driveai', updatedAt: '2026-12-08T10:00:00Z', updatedAtMs: NOW_MS - 78 * 3600_000, pendingActionsCount: 2 },
      },
    });

    const handler = createVigilysProxyHandler({
      projectId: PROJECT_ID,
      ownerUid: OWNER_UID,
      ownerEmail: OWNER_EMAIL,
      mcpToken: 'vg-test-secret-1234',
      vigilysDb: dbFactory('vigilys'),
      busDb: dbFactory('ecosystem-bus'),
      now: () => NOW_MS,
    });

    const callMcp = async (name: string, args: Record<string, unknown> = {}) => {
      const res = await handler(
        new Request('https://securite.hubperso.com/api/mcp', {
          method: 'POST',
          headers: {
            authorization: 'Bearer vg-test-secret-1234',
            'content-type': 'application/json',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
        }),
      );
      assert.equal(res.status, 200);
      const rpc = (await res.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
      return rpc.result;
    };

    // Call all 8 read tools and verify strict Zero-Knowledge boundary on every payload
    for (const toolName of [
      'vigilys_overview',
      'vigilys_accounts_and_proofs',
      'vigilys_alerts_and_forensics',
      'vigilys_brokers_and_gdpr',
      'vigilys_network_and_wifi',
      'vigilys_threat_intelligence',
      'vigilys_mitre_and_crypto_audit',
      'vigilys_vault_and_resilience_meta',
    ]) {
      const r = await callMcp(toolName);
      assert.equal(r.isError, false, `${toolName} failed: ${r.content[0]?.text}`);
      const txt = r.content[0]!.text;
      const parsed = JSON.parse(txt);
      assertZeroKnowledgeBoundary(parsed);
      assert.ok(!txt.includes('SUPERSECRETCIPHERTEXTDATA'), `${toolName} leaked vault ciphertext`);
      assert.ok(!txt.includes('CIPHERSECRET'), `${toolName} leaked twoFactorSecret`);
      assert.ok(!txt.includes('VERIFIERSECRET12345'), `${toolName} leaked vaultVerifier`);
      assert.ok(!txt.includes('TOTPCIPHER'), `${toolName} leaked totpAccounts ciphertext`);
    }

    // Verify overview includes aiSpendGuard + snapshot staleness
    const ov = JSON.parse((await callMcp('vigilys_overview')).content[0]!.text);
    assert.equal(ov.aiSpendGuard.capCadGlobal, 30);
    assert.ok(ov.staleSnapshotsCount >= 1);
    const driveFresh = ov.ecosystemSnapshotsFreshness.find((s: { appId: string }) => s.appId === 'driveai');
    assert.equal(driveFresh.stale, true);

    // Verify cross-reads
    const acc = JSON.parse((await callMcp('vigilys_accounts_and_proofs')).content[0]!.text);
    assert.equal(acc.financeaiCrossRead.available, true);
    const al = JSON.parse((await callMcp('vigilys_alerts_and_forensics')).content[0]!.text);
    assert.equal(al.driveaiCrossRead.available, true);
    assert.equal(al.driveaiCrossRead.adr0007ZeroRawText, true);

    // Verify immutable resolved alert rule
    const immutableErr = await callMcp('vigilys_manage_alerts_and_posture', {
      action: 'acknowledge_alert',
      alertId: 'alt_resolved',
    });
    assert.equal(immutableErr.isError, true);

    // Verify 2-step confirmToken for Travel Mode / Silence Radio
    const step1 = JSON.parse(
      (await callMcp('vigilys_manage_emergency', { action: 'activate_travel_mode' })).content[0]!.text,
    );
    assert.equal(step1.status, 'confirmation_required');
    assert.ok(step1.confirmToken);

    const step2 = JSON.parse(
      (
        await callMcp('vigilys_manage_emergency', {
          action: 'activate_travel_mode',
          confirmToken: step1.confirmToken,
        })
      ).content[0]!.text,
    );
    assert.equal(step2.ok, true);

    // Replay of consumed confirmToken must fail
    const replayErr = await callMcp('vigilys_manage_emergency', {
      action: 'activate_travel_mode',
      confirmToken: step1.confirmToken,
    });
    assert.equal(replayErr.isError, true);
  });
});
