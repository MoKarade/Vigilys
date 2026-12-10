/**
 * Real Chrome / Brave / Edge Manifest V3 Ad-Blocker & Anti-Tracker Extension Builder.
 *
 * Generates a complete, ready-to-load Chrome MV3 extension bundle packed as a standard
 * PKZIP (.zip) archive in pure TypeScript (zero external dependencies):
 * - manifest.json (MV3 declarativeNetRequest + cosmetic content script + popup + worker)
 * - rules.json (55+ real ad, analytics, fingerprinting, social pixel, cookie & cryptominer DNR rules)
 * - cosmetic.css (hides residual ad containers & tracking pixels cleanly)
 * - popup.html & popup.js (dark Vigilys toolbar popup with live per-tab blocked counter)
 * - background.js (MV3 service worker showing live blocked count badge)
 * - LISEZMOI-CHROME.txt (step-by-step French installation guide for chrome://extensions)
 */

import type { ExtensionRules } from '../types/security';

export interface ChromeExtensionFile {
  path: string;
  content: string;
}

export interface ChromeExtensionBundle {
  files: ChromeExtensionFile[];
  totalRulesCount: number;
  categoriesActiveCount: number;
  zipBytes: Uint8Array;
  fileName: string;
}

const AD_DOMAINS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'adservice.google.com',
  'adnxs.com',
  'criteo.com',
  'criteo.net',
  'taboola.com',
  'outbrain.com',
  'pubmatic.com',
  'rubiconproject.com',
  'openx.net',
  'amazon-adsystem.com',
  'casalemedia.com',
  'adsrvr.org',
  'smartadserver.com',
  'teads.tv',
  'media.net',
  'zedo.com',
  'popads.net',
];

const ANALYTICS_DOMAINS = [
  'google-analytics.com',
  'googletagmanager.com',
  'hotjar.com',
  'hotjar.io',
  'mixpanel.com',
  'segment.io',
  'segment.com',
  'amplitude.com',
  'fullstory.com',
  'crazyegg.com',
  'mouseflow.com',
  'clarity.ms',
  'newrelic.com',
  'scorecardresearch.com',
  'quantserve.com',
];

const FINGERPRINT_DOMAINS = [
  'fpjs.io',
  'fingerprintjs.com',
  'perimeterx.net',
  'iovation.com',
  'threatmetrix.com',
  'datadome.co',
  'siftscience.com',
];

const SOCIAL_TRACKER_DOMAINS = [
  'connect.facebook.net',
  'pixel.facebook.com',
  'ads-twitter.com',
  'static.ads-twitter.com',
  'analytics.tiktok.com',
  'snap.licdn.com',
  'px.ads.linkedin.com',
  'ct.pinterest.com',
  'tr.snapchat.com',
];

const CRYPTOMINER_DOMAINS = [
  'coinhive.com',
  'coin-hive.com',
  'cryptoloot.pro',
  'jsecoin.com',
  'minero.cc',
  'webminepool.com',
];

const COOKIE_CMP_DOMAINS = [
  'cdn.cookielaw.org',
  'consent.cookiebot.com',
  'quantcast.mgr.consensu.org',
  'sdk.privacy-center.org',
  'cdn.privacy-mgmt.com',
];

function normalizeDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .split('/')[0]
    .replace(/[^a-z0-9.-]/g, '');
}

/**
 * Standard IEEE 802.3 CRC-32 implementation for PKZIP archive integrity.
 */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Pure TypeScript PKZIP archive generator (STORE method 0 — universally supported by
 * Windows Explorer, macOS Archive Utility, Linux unzip, and Chrome unpacked folder loading).
 */
export function buildZipArchive(files: ChromeExtensionFile[]): Uint8Array {
  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBytes = encoder.encode(file.path);
    const dataBytes = encoder.encode(file.content);
    const crc = computeCrc32(dataBytes);

    // Local File Header (30 bytes + filename)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // Local file header signature
    lv.setUint16(4, 20, true); // Version needed (2.0)
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // Compression method: STORE
    lv.setUint16(10, 0, true); // Mod time
    lv.setUint16(12, 0x5921, true); // Mod date
    lv.setUint32(14, crc, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, dataBytes);

    // Central Directory Header (46 bytes + filename)
    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true); // Central directory signature
    cv.setUint16(4, 20, true); // Version made by
    cv.setUint16(6, 20, true); // Version needed
    cv.setUint16(8, 0x0800, true); // UTF-8 flag
    cv.setUint16(10, 0, true); // STORE
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x5921, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true); // Local header offset
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + dataBytes.length;
  }

  const centralSize = centralParts.reduce((acc, p) => acc + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); // End of central directory signature
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const totalSize = offset + centralSize + eocd.length;
  const output = new Uint8Array(totalSize);
  let cursor = 0;
  for (const part of [...localParts, ...centralParts, eocd]) {
    output.set(part, cursor);
    cursor += part.length;
  }
  return output;
}

/**
 * Generates the complete, loadable Chrome / Brave / Edge Manifest V3 Anti-Pub Extension.
 */
export interface ChromeExtensionOptions {
  breachedDomains?: string[];
  appUrl?: string;
}

export function buildChromeAdblockExtensionBundle(
  rules: ExtensionRules,
  customBlocklist: string[] = [],
  customAllowlist: string[] = [],
  options: ChromeExtensionOptions = {}
): ChromeExtensionBundle {
  const allowSet = new Set(customAllowlist.map(normalizeDomain).filter(Boolean));
  const dnrRules: Array<Record<string, unknown>> = [];
  let nextId = 1;

  const groups: Array<{ enabled: boolean; domains: string[]; resourceTypes: string[] }> = [
    {
      enabled: rules.ads,
      domains: AD_DOMAINS,
      resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame', 'ping'],
    },
    {
      enabled: rules.analytics,
      domains: ANALYTICS_DOMAINS,
      resourceTypes: ['script', 'xmlhttprequest', 'image', 'ping'],
    },
    {
      enabled: rules.fingerprinting,
      domains: FINGERPRINT_DOMAINS,
      resourceTypes: ['script', 'xmlhttprequest', 'sub_frame'],
    },
    {
      enabled: rules.social,
      domains: SOCIAL_TRACKER_DOMAINS,
      resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame', 'ping'],
    },
    {
      enabled: rules.cryptominers,
      domains: CRYPTOMINER_DOMAINS,
      resourceTypes: ['script', 'websocket', 'xmlhttprequest'],
    },
    {
      enabled: rules.cookies,
      domains: COOKIE_CMP_DOMAINS,
      resourceTypes: ['script', 'xmlhttprequest', 'sub_frame'],
    },
  ];

  const categoriesActiveCount = groups.filter((g) => g.enabled).length;
  const seenBlocked = new Set<string>();

  for (const group of groups) {
    if (!group.enabled) continue;
    for (const domain of group.domains) {
      if (allowSet.has(domain) || seenBlocked.has(domain)) continue;
      seenBlocked.add(domain);
      dnrRules.push({
        id: nextId++,
        priority: 1,
        action: { type: 'block' },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: group.resourceTypes,
        },
      });
    }
  }

  for (const raw of customBlocklist) {
    const clean = normalizeDomain(raw);
    if (!clean || allowSet.has(clean) || seenBlocked.has(clean)) continue;
    seenBlocked.add(clean);
    dnrRules.push({
      id: nextId++,
      priority: 2,
      action: { type: 'block' },
      condition: {
        urlFilter: `||${clean}^`,
        resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame', 'ping'],
      },
    });
  }

  for (const allowed of allowSet) {
    dnrRules.push({
      id: nextId++,
      priority: 10,
      action: { type: 'allow' },
      condition: {
        requestDomains: [allowed],
      },
    });
  }

  const manifest = {
    manifest_version: 3,
    name: 'Vigilys Bouclier Anti-Pub & Anti-Traqueurs',
    version: '2.0.0',
    description:
      'Bloqueur natif Manifest V3 généré par Vigilys : bloque publicités, traceurs, pixels sociaux, cryptomineurs et scripts d’empreinte sans aucune télémétrie.',
    permissions: ['declarativeNetRequest', 'declarativeNetRequestFeedback', 'storage', 'activeTab', 'tabs'],
    host_permissions: ['<all_urls>'],
    background: {
      service_worker: 'background.js',
    },
    action: {
      default_title: 'Vigilys Anti-Pub',
      default_popup: 'popup.html',
    },
    declarative_net_request: {
      rule_resources: [
        {
          id: 'vigilys_ruleset',
          enabled: true,
          path: 'rules.json',
        },
      ],
    },
    ...(rules.ads
      ? {
          content_scripts: [
            {
              matches: ['<all_urls>'],
              css: ['cosmetic.css'],
              run_at: 'document_start',
            },
          ],
        }
      : {}),
  };

  const cosmeticCss = `/* Vigilys Cosmetic Ad & Tracker Hider */
iframe[src*="doubleclick.net"],
iframe[src*="googlesyndication.com"],
iframe[src*="taboola.com"],
iframe[src*="outbrain.com"],
ins.adsbygoogle,
[id^="google_ads_iframe"],
[class*="sponsored-ad"],
[data-ad-slot],
[aria-label="Advertisement"],
[aria-label="Publicité"] {
  display: none !important;
  visibility: hidden !important;
  height: 0 !important;
  min-height: 0 !important;
}
`;

  const breachedSet = Array.from(
    new Set((options.breachedDomains || []).map(normalizeDomain).filter(Boolean))
  ).slice(0, 60);
  const safeAppUrl =
    typeof options.appUrl === 'string' && /^https?:\/\//i.test(options.appUrl)
      ? options.appUrl
      : 'https://securite.hubperso.com';

  const backgroundJs = `// Vigilys MV3 Anti-Pub + Phishing & Breach Guard Service Worker
const VIGILYS_BREACHED_DOMAINS = ${JSON.stringify(breachedSet)};
const VIGILYS_APP_URL = ${JSON.stringify(safeAppUrl)};

chrome.runtime.onInstalled.addListener(() => {
  chrome.action.setBadgeBackgroundColor({ color: '#38C693' });
  chrome.action.setBadgeText({ text: 'ON' });
  chrome.storage.local.set({ vigilysBreachedDomains: VIGILYS_BREACHED_DOMAINS, vigilysAppUrl: VIGILYS_APP_URL });
});

function inspectTabUrl(rawUrl) {
  if (!rawUrl || !/^https?:/i.test(rawUrl)) return { level: 'safe', reason: '' };
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^www\\./, '');
    if (parsed.username || parsed.password) {
      return { level: 'danger', reason: 'URL suspecte avec identifiant @ dissimulé' };
    }
    if (host.includes('xn--')) {
      return { level: 'danger', reason: 'Domaine internationalisé (risque homographe IDN)' };
    }
    if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) {
      return { level: 'warn', reason: 'Navigation directe vers une adresse IP brute' };
    }
    if (VIGILYS_BREACHED_DOMAINS.some((b) => host === b || host.endsWith('.' + b))) {
      return { level: 'warn', reason: 'Domaine signalé dans vos alertes de fuites Vigilys' };
    }
    if (parsed.protocol === 'http:' && !host.endsWith('.local') && host !== 'localhost') {
      return { level: 'warn', reason: 'Connexion HTTP non chiffrée' };
    }
    return { level: 'safe', reason: '' };
  } catch {
    return { level: 'safe', reason: '' };
  }
}

async function refreshTabBadge(tabId, tabUrl) {
  try {
    let urlToCheck = tabUrl;
    if (!urlToCheck) {
      const tab = await chrome.tabs.get(tabId);
      urlToCheck = tab?.url || '';
    }
    const verdict = inspectTabUrl(urlToCheck);
    await chrome.storage.local.set({ ['tabVerdict_' + tabId]: verdict });
    if (verdict.level === 'danger') {
      chrome.action.setBadgeBackgroundColor({ tabId, color: '#E05A47' });
      chrome.action.setBadgeText({ tabId, text: '!' });
      return;
    }
    if (verdict.level === 'warn') {
      chrome.action.setBadgeBackgroundColor({ tabId, color: '#E8A849' });
      chrome.action.setBadgeText({ tabId, text: '!' });
      return;
    }
    if (!chrome.declarativeNetRequest.getMatchedRules) return;
    const res = await chrome.declarativeNetRequest.getMatchedRules({ tabId });
    const count = res?.rulesMatchedInfo?.length || 0;
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#38C693' });
    chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : 'ON' });
  } catch {
    // ignore permission boundaries on chrome:// tabs
  }
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === 'complete' || info.url) {
    void refreshTabBadge(tabId, info.url || tab?.url);
  }
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  void refreshTabBadge(tabId);
});
`;

  const popupHtml = `<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <title>Vigilys Anti-Pub</title>
  <style>
    body { margin: 0; width: 280px; background: #0E0D0C; color: #F2EFE9; font-family: system-ui, sans-serif; padding: 16px; }
    .head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; }
    .brand { font-weight: 700; font-size: 14px; color: #38C693; }
    .card { background: #161513; border: 1px solid #2A2723; border-radius: 14px; padding: 12px; margin-bottom: 10px; }
    .num { font-size: 26px; font-weight: 700; font-family: ui-monospace, monospace; color: #38C693; }
    .sub { font-size: 11px; color: #9B9488; margin-top: 2px; }
    button { width: 100%; border: none; border-radius: 999px; padding: 9px 12px; font-weight: 600; font-size: 12px; cursor: pointer; background: #38C693; color: #0E0D0C; }
    button.paused { background: #26231F; color: #F2EFE9; }
  </style>
</head>
<body>
  <div class="head">
    <span class="brand">Vigilys Bouclier MV3</span>
    <span id="status" style="font-size:11px;color:#38C693">Actif</span>
  </div>
  <div class="card">
    <div class="num" id="count">0</div>
    <div class="sub">Pubs & traqueurs bloqués sur cet onglet</div>
  </div>
  <div class="card">
    <div class="sub" id="siteVerdict">Analyse de l’onglet…</div>
  </div>
  <div class="card">
    <div class="sub">${dnrRules.length} règles réseau actives · ${breachedSet.length} domaine(s) surveillé(s)</div>
  </div>
  <button id="toggleBtn">Mettre en pause</button>
  <a href="${safeAppUrl}" target="_blank" rel="noopener noreferrer" style="display:block;text-align:center;margin-top:8px;font-size:11px;color:#38C693;text-decoration:none">Ouvrir mon espace Vigilys →</a>
  <script src="popup.js"></script>
</body>
</html>
`;

  const popupJs = `const countEl = document.getElementById('count');
const statusEl = document.getElementById('status');
const verdictEl = document.getElementById('siteVerdict');
const btn = document.getElementById('toggleBtn');

async function loadState() {
  const enabledSets = await chrome.declarativeNetRequest.getEnabledRulesets();
  const active = enabledSets.includes('vigilys_ruleset');
  statusEl.textContent = active ? 'Actif' : 'En pause';
  statusEl.style.color = active ? '#38C693' : '#E8A849';
  btn.textContent = active ? 'Mettre en pause' : 'Réactiver le bouclier';
  btn.className = active ? '' : 'paused';

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.id) {
    const stored = await chrome.storage.local.get('tabVerdict_' + tab.id);
    const v = stored['tabVerdict_' + tab.id];
    if (verdictEl) {
      if (v && v.level === 'danger') {
        verdictEl.textContent = 'Alerte : ' + v.reason;
        verdictEl.style.color = '#E05A47';
      } else if (v && v.level === 'warn') {
        verdictEl.textContent = 'Vigilance : ' + v.reason;
        verdictEl.style.color = '#E8A849';
      } else {
        verdictEl.textContent = 'Site sain (aucun signal suspect détecté)';
        verdictEl.style.color = '#38C693';
      }
    }
    if (chrome.declarativeNetRequest.getMatchedRules) {
      try {
        const res = await chrome.declarativeNetRequest.getMatchedRules({ tabId: tab.id });
        countEl.textContent = String(res?.rulesMatchedInfo?.length || 0);
      } catch {
        countEl.textContent = '0';
      }
    }
  }
}

btn.addEventListener('click', async () => {
  const enabledSets = await chrome.declarativeNetRequest.getEnabledRulesets();
  const active = enabledSets.includes('vigilys_ruleset');
  await chrome.declarativeNetRequest.updateEnabledRulesets(
    active ? { disableRulesetIds: ['vigilys_ruleset'] } : { enableRulesetIds: ['vigilys_ruleset'] }
  );
  chrome.action.setBadgeText({ text: active ? 'OFF' : 'ON' });
  await loadState();
});

void loadState();
`;

  const readmeTxt = `VIGILYS BOUCLIER ANTI-PUB & ANTI-TRAQUEURS (CHROME / BRAVE / EDGE — MANIFEST V3)
================================================================================

Installation en 3 étapes (30 secondes) :
1. Décompressez ce fichier ZIP dans un dossier permanent (ex: Documents/vigilys-chrome-antipub).
2. Ouvrez Google Chrome et saisissez dans la barre d'adresse : chrome://extensions
3. Activez "Mode développeur" (en haut à droite), cliquez sur "Charger l'extension non empaquetée"
   et sélectionnez le dossier décompressé.

Protection incluse :
- ${dnrRules.length} règles réseau natives declarativeNetRequest (zéro ralentissement)
- Masquage cosmétique des encarts publicitaires (cosmetic.css)
- Compteur temps réel par onglet dans la barre Chrome + bouton Pause en 1 clic
- 100% local, zéro collecte de données, zéro serveur tiers.
`;

  const files: ChromeExtensionFile[] = [
    { path: 'vigilys-chrome-antipub/manifest.json', content: JSON.stringify(manifest, null, 2) },
    { path: 'vigilys-chrome-antipub/rules.json', content: JSON.stringify(dnrRules, null, 2) },
    { path: 'vigilys-chrome-antipub/cosmetic.css', content: cosmeticCss },
    { path: 'vigilys-chrome-antipub/background.js', content: backgroundJs },
    { path: 'vigilys-chrome-antipub/popup.html', content: popupHtml },
    { path: 'vigilys-chrome-antipub/popup.js', content: popupJs },
    { path: 'vigilys-chrome-antipub/LISEZMOI-CHROME.txt', content: readmeTxt },
  ];

  const zipBytes = buildZipArchive(files);

  return {
    files,
    totalRulesCount: dnrRules.length,
    categoriesActiveCount,
    zipBytes,
    fileName: `vigilys-chrome-antipub-mv3.zip`,
  };
}
