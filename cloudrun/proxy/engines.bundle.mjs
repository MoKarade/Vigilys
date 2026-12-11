// src/utils/antiAgentSecurity.ts
import crypto from "node:crypto";
var SESSION_HMAC_SECRET = process.env.VIGILYS_SESSION_SECRET || crypto.randomBytes(32).toString("hex");
var SESSION_TTL_MS = 15 * 60 * 1e3;
function sanitizeAgainstPromptInjection(raw, maxLen) {
  if (typeof raw !== "string" || maxLen <= 0) return "";
  let cleaned = "";
  let prevWasSpace = false;
  for (const ch of raw) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 917504 && cp <= 917999) continue;
    if (cp >= 8203 && cp <= 8207 || cp >= 8234 && cp <= 8238 || cp >= 8288 && cp <= 8303 || cp === 65279 || cp === 173 || cp === 6158 || cp === 10240 || cp === 12644) {
      continue;
    }
    if (cp <= 31 || cp === 127 || /\s/.test(ch)) {
      if (cleaned.length > 0 && !prevWasSpace) {
        cleaned += " ";
        prevWasSpace = true;
        if (cleaned.length >= maxLen) break;
      }
      continue;
    }
    cleaned += ch;
    prevWasSpace = false;
    if (cleaned.length >= maxLen) break;
  }
  return cleaned.trim().slice(0, maxLen);
}
function wrapUntrustedPromptData(payload) {
  const boundary = `UNTRUSTED_DATA_${crypto.randomBytes(8).toString("hex")}`;
  const rawJson = JSON.stringify(payload) ?? "null";
  const serialized = rawJson.replace(new RegExp(boundary, "g"), "");
  return {
    boundary,
    block: `<${boundary}>
${serialized}
</${boundary}>`
  };
}
function issueSessionProofToken(clientIp, userAgent) {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + SESSION_TTL_MS;
  const nonce = crypto.randomBytes(12).toString("base64url");
  const uaHash = crypto.createHash("sha256").update(userAgent.slice(0, 200)).digest("base64url").slice(0, 16);
  const ipHash = crypto.createHash("sha256").update(clientIp.slice(0, 80)).digest("base64url").slice(0, 16);
  const payload = `${issuedAt}.${expiresAt}.${nonce}.${ipHash}.${uaHash}`;
  const sig = crypto.createHmac("sha256", SESSION_HMAC_SECRET).update(payload).digest("base64url");
  return {
    token: `${payload}.${sig}`,
    expiresAt
  };
}
function verifySessionProofToken(token, clientIp, userAgent) {
  if (!token || typeof token !== "string" || token.length > 300) return false;
  const parts = token.split(".");
  if (parts.length !== 6) return false;
  const [issuedAtStr, expiresAtStr, nonce, ipHash, uaHash, sig] = parts;
  const expiresAt = Number(expiresAtStr);
  if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) return false;
  const expectedIpHash = crypto.createHash("sha256").update(clientIp.slice(0, 80)).digest("base64url").slice(0, 16);
  const expectedUaHash = crypto.createHash("sha256").update(userAgent.slice(0, 200)).digest("base64url").slice(0, 16);
  if (ipHash !== expectedIpHash || uaHash !== expectedUaHash) return false;
  const payload = `${issuedAtStr}.${expiresAtStr}.${nonce}.${ipHash}.${uaHash}`;
  const expectedSig = crypto.createHmac("sha256", SESSION_HMAC_SECRET).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}
var AUTOMATED_AGENT_UA_REGEX = /(python-requests|python-urllib|httpx|aiohttp|scrapy|selenium|puppeteer|langchain|autogpt|crewai|openai-agent|anthropic-agent|sqlmap|nikto|nmap|masscan|burpsuite|nuclei|gobuster|ffuf|zgrab)/i;
function isSuspiciousAutomatedAgentUa(userAgent) {
  if (!userAgent || userAgent.trim().length < 6) return true;
  return AUTOMATED_AGENT_UA_REGEX.test(userAgent);
}
function isSameOriginRequest(originHeader, hostHeader, secFetchSite) {
  const normalizedSecFetchSite = typeof secFetchSite === "string" ? secFetchSite.trim().toLowerCase() : "";
  if (normalizedSecFetchSite && normalizedSecFetchSite !== "same-origin") {
    return false;
  }
  if (!originHeader) return true;
  if (!hostHeader) return false;
  try {
    const parsed = new URL(originHeader);
    return parsed.host.toLowerCase() === hostHeader.toLowerCase();
  } catch {
    return false;
  }
}

// src/utils/sentinelEngine.ts
var DEFAULT_HUBPERSO_DOMAINS = [
  "securite.hubperso.com",
  "finance.hubperso.com",
  "batchchef.hubperso.com",
  "meteo.hubperso.com",
  "prisme.hubperso.com",
  "drive.hubperso.com",
  "driveai.hubperso.com",
  "carai.hubperso.com",
  "emploi.hubperso.com",
  "univers.hubperso.com",
  "www.hubperso.com"
];
var GRADE_RANK = {
  "A+": 6,
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1
};
function shortDeterministicHash(input) {
  let h1 = 2166136261;
  let h2 = 2166136261;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 16777619);
    h2 ^= c ^ i & 255;
    h2 = Math.imul(h2, 16777619);
  }
  return (h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0");
}
function normalizeSentinelDomain(raw) {
  let clean = raw.trim().toLowerCase();
  if (!clean) return null;
  clean = clean.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].trim();
  if (!clean || clean === "localhost" || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost") || !clean.includes(".") || /^[\d.]+$/.test(clean) || !/^[a-z0-9.-]{3,120}$/.test(clean)) {
    return null;
  }
  return clean;
}
function diffSentinelSnapshots(previous, current) {
  const diffs = [];
  const prevDomains = new Map((previous?.domains || []).map((d) => [d.hostname.toLowerCase(), d]));
  const prevEmails = new Map((previous?.emails || []).map((e) => [e.email.toLowerCase(), e]));
  for (const emailItem of current.emails) {
    const key = emailItem.email.toLowerCase();
    const prev = prevEmails.get(key);
    const prevSet = new Set((prev?.breachNames || []).map((n) => n.toLowerCase()));
    const freshBreaches = emailItem.breachNames.filter((n) => !prevSet.has(n.toLowerCase()));
    if (freshBreaches.length > 0) {
      diffs.push({
        id: `sent_br_${shortDeterministicHash(`${key}|${freshBreaches.slice().sort().join(",")}`)}`,
        kind: "new_breach",
        target: emailItem.email,
        title: `Nouvelle fuite d\xE9tect\xE9e \xB7 ${emailItem.email}`,
        detail: `${freshBreaches.length} nouvelle(s) base(s) compromise(s) : ${freshBreaches.slice(0, 4).join(", ")}`,
        severity: freshBreaches.length >= 2 ? "critical" : "high",
        category: "breach",
        exposedData: freshBreaches.slice(0, 5),
        remediation: `Changez le mot de passe des comptes li\xE9s \xE0 ${emailItem.email} et activez la double authentification.`
      });
    }
  }
  for (const dom of current.domains) {
    const key = dom.hostname.toLowerCase();
    const prev = prevDomains.get(key);
    if (!dom.httpsOk) {
      diffs.push({
        id: `sent_down_${shortDeterministicHash(`${key}|https_down`)}`,
        kind: "https_down",
        target: dom.hostname,
        title: `Site inaccessible en HTTPS \xB7 ${dom.hostname}`,
        detail: dom.error || `Statut HTTP ${dom.httpStatus || 0} ou d\xE9lai d\xE9pass\xE9 lors du contr\xF4le 24/7.`,
        severity: "critical",
        category: "tracker",
        exposedData: ["HTTPS / TLS"],
        remediation: `V\xE9rifiez l\u2019\xE9tat de l\u2019h\xE9bergement et du certificat TLS pour ${dom.hostname}.`
      });
      continue;
    }
    if (dom.tlsDaysRemaining !== null && dom.tlsDaysRemaining <= 14) {
      diffs.push({
        id: `sent_tls_${shortDeterministicHash(`${key}|tls_${dom.tlsDaysRemaining <= 3 ? "crit" : "warn"}`)}`,
        kind: "tls_expiring",
        target: dom.hostname,
        title: `Certificat TLS bient\xF4t expir\xE9 \xB7 ${dom.hostname}`,
        detail: `Le certificat HTTPS expire dans ${dom.tlsDaysRemaining} jour(s) (${dom.tlsIssuer || "\xE9metteur inconnu"}).`,
        severity: dom.tlsDaysRemaining <= 5 ? "critical" : "high",
        category: "tracker",
        exposedData: [`TLS (${dom.tlsDaysRemaining}j)`],
        remediation: `Renouvelez le certificat SSL/TLS de ${dom.hostname} ou v\xE9rifiez le challenge ACME.`
      });
    }
    const prevRank = prev ? GRADE_RANK[prev.grade] : null;
    const curRank = GRADE_RANK[dom.grade];
    if (prevRank !== null && curRank < prevRank && curRank <= GRADE_RANK.C || !prev && dom.grade === "F") {
      diffs.push({
        id: `sent_grade_${shortDeterministicHash(`${key}|grade_${dom.grade}`)}`,
        kind: "grade_drop",
        target: dom.hostname,
        title: `Baisse de posture HTTP/TLS \xB7 ${dom.hostname} (${dom.grade})`,
        detail: prev ? `La note de s\xE9curit\xE9 est pass\xE9e de ${prev.grade} (${prev.score}/100) \xE0 ${dom.grade} (${dom.score}/100).` : `Note critique ${dom.grade} (${dom.score}/100) relev\xE9e lors du contr\xF4le initial.`,
        severity: dom.grade === "F" ? "high" : "medium",
        category: "tracker",
        exposedData: [`Note ${dom.grade}`],
        remediation: `Ajoutez les en-t\xEAtes HSTS, CSP et X-Content-Type-Options sur ${dom.hostname}.`
      });
    }
  }
  return diffs;
}
function buildSentinelAlerts(diffs, ownerId, runAtIso) {
  const detectedAt = new Date(runAtIso).toLocaleDateString("fr-FR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric"
  });
  return diffs.slice(0, 15).map((diff) => ({
    id: diff.id,
    ownerId,
    title: diff.title.slice(0, 140),
    source: "Sentinelle 24/7",
    identifier: diff.target.slice(0, 160),
    severity: diff.severity,
    category: diff.category,
    exposedData: diff.exposedData.slice(0, 10),
    status: "active",
    detectedAt,
    remediation: diff.remediation.slice(0, 300)
  }));
}
function buildSentinelSummaryFr(domains, emails, diffsCount) {
  const okDomains = domains.filter((d) => d.httpsOk).length;
  const breachedEmails = emails.filter((e) => e.breachCount > 0).length;
  if (diffsCount === 0) {
    return `${okDomains}/${domains.length} sites HTTPS sains \xB7 ${emails.length} email(s) surveill\xE9(s) (${breachedEmails} d\xE9j\xE0 r\xE9f\xE9renc\xE9(s)) \xB7 aucun changement critique.`;
  }
  return `${diffsCount} alerte(s) nouvelle(s) relev\xE9e(s) sur ${domains.length} sites et ${emails.length} email(s).`;
}

// src/utils/hardening.ts
var AUTO_LOCK_MS_DEFAULT = 5 * 60 * 1e3;

// src/utils/security.ts
var VAULT_AAD_BYTES = new TextEncoder().encode("vigilys:aes256gcm:v2");
function computeSecuritySummary(profile, brokers, services, alerts, socialAudits, googleServices = [], vaultItemsCount = 0) {
  const connectedGoogle = googleServices.filter((g) => g.status === "connected");
  const googleConnectedCount = connectedGoogle.length;
  const googleScore = googleConnectedCount === 0 ? null : Math.round(
    connectedGoogle.reduce((acc, g) => acc + g.privacyScore, 0) / googleConnectedCount
  );
  const totalBrokers = brokers.length;
  const removedBrokers = brokers.filter((b) => b.status === "removed").length;
  const inProgressBrokers = brokers.filter(
    (b) => b.status === "requested" || b.status === "verifying"
  ).length;
  const exposedBrokers = brokers.filter((b) => b.status === "exposed").length;
  const brokersScore = totalBrokers === 0 ? null : Math.round((removedBrokers + inProgressBrokers * 0.55) / totalBrokers * 100);
  const totalServices = services.length;
  const servicesWith2FA = services.filter((s) => s.twoFactorEnabled).length;
  const weakOrReusedPasswords = services.filter(
    (s) => s.passwordStrength !== "strong" || s.passwordReused
  ).length;
  const passwordPoints = services.reduce((acc, svc) => {
    let pts = svc.passwordStrength === "strong" ? 85 : svc.passwordStrength === "fair" ? 55 : 20;
    if (!svc.passwordReused) pts += 15;
    else pts -= 15;
    return acc + Math.max(0, Math.min(100, pts));
  }, 0);
  const passwordsScore = totalServices === 0 ? null : Math.round(passwordPoints / totalServices);
  const activeAlerts = alerts.filter((a) => a.status !== "resolved").length;
  const criticalAlerts = alerts.filter(
    (a) => a.status !== "resolved" && (a.severity === "critical" || a.severity === "high")
  ).length;
  const hasBreachSurface = profile.monitoredIdentifiers.length > 0 || alerts.length > 0 || googleConnectedCount > 0;
  const breachesScore = !hasBreachSurface ? null : Math.max(0, 100 - criticalAlerts * 22 - (activeAlerts - criticalAlerts) * 8);
  const totalSocialChecks = socialAudits.length;
  const hardenedSocialChecks = socialAudits.filter((c) => c.hardened).length;
  const socialScore = totalSocialChecks === 0 ? null : Math.round(hardenedSocialChecks / totalSocialChecks * 100);
  const enabledRulesCount = Object.values(profile.extensionRules).filter(Boolean).length;
  const hasProtectionConfig = profile.twoFactorEnabled || profile.extensionEnabled || Boolean(profile.vaultVerifier) || vaultItemsCount > 0 || totalServices > 0;
  let protectionScore = null;
  if (hasProtectionConfig) {
    const extScore = profile.extensionEnabled ? Math.round(enabledRulesCount / 6 * 40) : 0;
    const vaultBonus = Boolean(profile.vaultVerifier) || vaultItemsCount > 0 ? 15 : 0;
    const twoFaScore = (profile.twoFactorEnabled ? 30 : 0) + (totalServices > 0 ? Math.round(servicesWith2FA / totalServices * 15) : 15);
    protectionScore = Math.min(100, extScore + twoFaScore + vaultBonus);
  }
  const activePillars = [
    googleScore,
    brokersScore,
    passwordsScore,
    breachesScore,
    socialScore,
    protectionScore
  ].filter((v) => v !== null);
  const globalScore = activePillars.length === 0 ? null : Math.round(activePillars.reduce((acc, v) => acc + v, 0) / activePillars.length);
  const connectedSourcesCount = googleConnectedCount + totalServices + totalBrokers + totalSocialChecks + profile.monitoredIdentifiers.length + vaultItemsCount + (profile.twoFactorEnabled ? 1 : 0) + (profile.extensionEnabled ? 1 : 0);
  const totalTrackersBlocked = services.reduce((acc, s) => acc + s.trackersBlocked, 0);
  return {
    globalScore,
    connectedSourcesCount,
    googleConnectedCount,
    pillars: {
      google: googleScore,
      brokers: brokersScore,
      passwords: passwordsScore,
      breaches: breachesScore,
      social: socialScore,
      protection: protectionScore
    },
    exposedBrokers,
    removedBrokers,
    activeAlerts,
    criticalAlerts,
    weakOrReusedPasswords,
    servicesWith2FA,
    totalServices,
    hardenedSocialChecks,
    totalSocialChecks,
    totalTrackersBlocked
  };
}

// src/utils/marketSecurityTools.ts
function parseCanonicalIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = (value << 8 | octet) >>> 0;
  }
  return value;
}
function isDisallowedIpv4Int(v4) {
  const firstOctet = v4 >>> 24 & 255;
  const secondOctet = v4 >>> 16 & 255;
  if (firstOctet === 0) return true;
  if (firstOctet === 10) return true;
  if (firstOctet === 100 && secondOctet >= 64 && secondOctet <= 127) return true;
  if (firstOctet === 127) return true;
  if (firstOctet === 169 && secondOctet === 254) return true;
  if (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) return true;
  if (firstOctet === 192 && secondOctet === 168) return true;
  if (firstOctet === 198 && (secondOctet === 18 || secondOctet === 19)) return true;
  if (firstOctet >= 224) return true;
  return false;
}
function parseCanonicalIpv6(ip) {
  if (!ip.includes(":") || ip.includes("%")) return null;
  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) return null;
  const parseSegmentList = (segmentStr, allowTrailingIpv4) => {
    if (!segmentStr) return [];
    const tokens = segmentStr.split(":");
    const hextets = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (allowTrailingIpv4 && i === tokens.length - 1 && token.includes(".")) {
        const v4 = parseCanonicalIpv4(token);
        if (v4 === null) return null;
        hextets.push(v4 >>> 16 & 65535, v4 & 65535);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(token)) return null;
        hextets.push(parseInt(token, 16));
      }
    }
    return hextets;
  };
  let fullHextets;
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0], false);
    const right = parseSegmentList(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    fullHextets = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    const parsed = parseSegmentList(ip, true);
    if (!parsed || parsed.length !== 8) return null;
    fullHextets = parsed;
  }
  let value = 0n;
  for (const h of fullHextets) {
    value = value << 16n | BigInt(h);
  }
  return value;
}
function isDisallowedPublicIp(ipRaw) {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!ip) return true;
  if (ip.includes(":")) {
    const v6 = parseCanonicalIpv6(ip);
    if (v6 === null) return true;
    const top96 = v6 >> 32n;
    if (top96 === 0n) return true;
    if (top96 === 0xffffn) return true;
    if (top96 === 0x0064ff9b0000000000000000n) return true;
    if (v6 >> 80n === 0x0064ff9b0001n) return true;
    if (v6 >> 96n === 0x20010000n) return true;
    if (v6 >> 112n === 0x2002n) return true;
    if (v6 >> 121n === 0x7en) return true;
    if (v6 >> 118n === 0x3fan) return true;
    if (v6 >> 118n === 0x3fbn) return true;
    if (v6 >> 120n === 0xffn) return true;
    return false;
  }
  const v4 = parseCanonicalIpv4(ip);
  if (v4 === null) return true;
  return isDisallowedIpv4Int(v4);
}
function gradeWebsiteSecurityHeaders(input) {
  const h = {};
  for (const [k, v] of Object.entries(input.headers)) {
    h[k.toLowerCase()] = String(v || "");
  }
  const hsts = h["strict-transport-security"] || "";
  const csp = h["content-security-policy"] || "";
  const xcto = h["x-content-type-options"] || "";
  const referrer = h["referrer-policy"] || "";
  const permissions = h["permissions-policy"] || "";
  const xfo = h["x-frame-options"] || "";
  const coop = h["cross-origin-opener-policy"] || "";
  const checks = [
    {
      header: "Strict-Transport-Security",
      label: "HSTS (HTTPS forc\xE9)",
      present: Boolean(hsts),
      strong: /max-age=\d{7,}/i.test(hsts),
      valuePreview: hsts ? hsts.slice(0, 70) : "Absent",
      weight: 22,
      advice: "Emp\xEAche les attaques de r\xE9trogradation HTTP (SSL Stripping)."
    },
    {
      header: "Content-Security-Policy",
      label: "CSP (Anti-XSS / Injection)",
      present: Boolean(csp),
      strong: Boolean(csp) && !/unsafe-eval/i.test(csp),
      valuePreview: csp ? csp.slice(0, 70) : "Absent",
      weight: 24,
      advice: "Bloque l\u2019ex\xE9cution de scripts inject\xE9s et le vol de session."
    },
    {
      header: "X-Content-Type-Options",
      label: "Anti-MIME Sniffing",
      present: /nosniff/i.test(xcto),
      strong: /nosniff/i.test(xcto),
      valuePreview: xcto || "Absent",
      weight: 10,
      advice: "Emp\xEAche le navigateur d\u2019interpr\xE9ter un fichier inoffensif en script."
    },
    {
      header: "Referrer-Policy",
      label: "Confidentialit\xE9 Referrer",
      present: Boolean(referrer),
      strong: /no-referrer|strict-origin/i.test(referrer),
      valuePreview: referrer || "Absent",
      weight: 10,
      advice: "\xC9vite de fuiter l\u2019URL compl\xE8te vers des sites tiers."
    },
    {
      header: "Permissions-Policy",
      label: "Restriction capteurs (Cam\xE9ra/GPS)",
      present: Boolean(permissions),
      strong: Boolean(permissions),
      valuePreview: permissions ? permissions.slice(0, 70) : "Absent",
      weight: 10,
      advice: "Verrouille l\u2019acc\xE8s \xE0 la cam\xE9ra, micro et g\xE9olocalisation."
    },
    {
      header: "X-Frame-Options / Frame-Ancestors",
      label: "Anti-Clickjacking",
      present: Boolean(xfo) || /frame-ancestors/i.test(csp),
      strong: Boolean(xfo) || /frame-ancestors/i.test(csp),
      valuePreview: xfo || (/frame-ancestors/i.test(csp) ? "Via CSP frame-ancestors" : "Absent"),
      weight: 10,
      advice: "Prot\xE8ge contre le pi\xE9geage de clics dans une iframe invisible."
    },
    {
      header: "Cross-Origin-Opener-Policy",
      label: "Isolation processus (COOP)",
      present: Boolean(coop),
      strong: /same-origin/i.test(coop),
      valuePreview: coop || "Absent",
      weight: 6,
      advice: "Isole la m\xE9moire de l\u2019onglet contre les attaques inter-origines."
    },
    {
      header: "DNSSEC & CAA",
      label: "Int\xE9grit\xE9 DNS & Certificats TLS",
      present: input.dnssecValid || input.hasCaa,
      strong: input.dnssecValid && input.hasCaa,
      valuePreview: `${input.dnssecValid ? "DNSSEC OK" : "DNSSEC Off"} \xB7 ${input.hasCaa ? "CAA OK" : "CAA Absent"}`,
      weight: 8,
      advice: "Emp\xEAche le d\xE9tournement DNS et l\u2019\xE9mission non autoris\xE9e de certificats TLS."
    }
  ];
  let score = 0;
  for (const c of checks) {
    if (c.strong) score += c.weight;
    else if (c.present) score += Math.round(c.weight * 0.65);
  }
  if (!input.httpsEnforced) {
    score = Math.min(score, 30);
  }
  score = Math.max(0, Math.min(100, score));
  const grade = !input.httpsEnforced ? "F" : score >= 92 ? "A+" : score >= 80 ? "A" : score >= 65 ? "B" : score >= 48 ? "C" : score >= 30 ? "D" : "F";
  return {
    url: input.url,
    hostname: input.hostname,
    httpStatus: input.httpStatus,
    grade,
    score,
    httpsEnforced: input.httpsEnforced,
    dnssecValid: input.dnssecValid,
    hasCaa: input.hasCaa,
    checks,
    checkedAtIso: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// src/utils/darkwebParser.ts
var VALID_CHANNELS = /* @__PURE__ */ new Set([
  "darkweb_forum",
  "stealer_log",
  "paste_site",
  "data_breach",
  "broker_leak",
  "dns_exposure"
]);
var VALID_SEVERITIES = /* @__PURE__ */ new Set([
  "critical",
  "high",
  "medium",
  "low"
]);
function sanitizeCitationUrl(raw) {
  if (typeof raw !== "string") return void 0;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1e3) return void 0;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return void 0;
    }
    return parsed.toString();
  } catch {
    return void 0;
  }
}
function parseDateToSortKey(dateStr) {
  const clean = dateStr.trim();
  const isoMatch = clean.match(/(\d{4})-(\d{2})(?:-(\d{2}))?/);
  if (isoMatch) {
    const y = Number(isoMatch[1]);
    const m = Math.max(1, Math.min(12, Number(isoMatch[2])));
    const d = isoMatch[3] ? Math.max(1, Math.min(31, Number(isoMatch[3]))) : 1;
    return Date.UTC(y, m - 1, d);
  }
  const yearMatch = clean.match(/\b(20\d{2}|19\d{2})\b/);
  if (yearMatch) {
    return Date.UTC(Number(yearMatch[1]), 0, 1);
  }
  return 0;
}
function cleanShortString(val, maxLen, fallback = "") {
  if (typeof val !== "string") return fallback;
  return val.replace(/[\u0000-\u001F\u007F]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen) || fallback;
}
function extractDarkWebJsonFromOutput(fullOutput, fallbackEmails = []) {
  let parsed = null;
  const fencedMatches = [...fullOutput.matchAll(/```json\s*([\s\S]*?)\s*```/gi)];
  const candidates = [];
  for (let i = fencedMatches.length - 1; i >= 0; i--) {
    if (fencedMatches[i][1]) candidates.push(fencedMatches[i][1]);
  }
  const bareMatch = fullOutput.match(/(\{[\s\S]*"mentions"[\s\S]*\})/);
  if (bareMatch?.[1]) {
    candidates.push(bareMatch[1]);
  }
  for (const rawCandidate of candidates) {
    try {
      parsed = JSON.parse(rawCandidate);
      break;
    } catch {
      try {
        const cleaned = rawCandidate.replace(/,\s*([}\]])/g, "$1");
        parsed = JSON.parse(cleaned);
        break;
      } catch {
      }
    }
  }
  const citationsMap = /* @__PURE__ */ new Map();
  const mdLinkRegex = /\[([^\]]{2,120})\]\((https?:\/\/[^\s)]+)\)/g;
  let linkMatch;
  while ((linkMatch = mdLinkRegex.exec(fullOutput)) !== null) {
    const safeUrl = sanitizeCitationUrl(linkMatch[2]);
    if (safeUrl && !citationsMap.has(safeUrl)) {
      citationsMap.set(safeUrl, {
        title: cleanShortString(linkMatch[1], 100, safeUrl),
        url: safeUrl
      });
    }
  }
  const mentions = [];
  const rawMentions = Array.isArray(parsed?.mentions) ? parsed.mentions : [];
  const defaultEmail = fallbackEmails[0] || "Domaine audit\xE9";
  rawMentions.slice(0, 40).forEach((entry, idx) => {
    if (!entry || typeof entry !== "object") return;
    const obj = entry;
    const title = cleanShortString(obj.title, 140);
    if (!title) return;
    const email = cleanShortString(obj.email, 160, defaultEmail).toLowerCase();
    const domain = cleanShortString(obj.domain, 120) || (email.includes("@") ? email.split("@")[1] || "" : email);
    const date = cleanShortString(obj.date, 40, "Date non pr\xE9cis\xE9e");
    const rawChannel = cleanShortString(obj.channel, 40, "data_breach");
    const channel = VALID_CHANNELS.has(rawChannel) ? rawChannel : "data_breach";
    const rawSeverity = cleanShortString(obj.severity, 20, "medium").toLowerCase();
    const severity = VALID_SEVERITIES.has(rawSeverity) ? rawSeverity : "medium";
    const exposedData = Array.isArray(obj.exposedData) ? obj.exposedData.map((d) => cleanShortString(d, 60)).filter(Boolean).slice(0, 8) : ["M\xE9tadonn\xE9es"];
    const citationUrl = sanitizeCitationUrl(obj.citationUrl);
    const citationTitle = cleanShortString(obj.citationTitle, 100);
    if (citationUrl && !citationsMap.has(citationUrl)) {
      citationsMap.set(citationUrl, {
        title: citationTitle || cleanShortString(obj.sourceName, 80, citationUrl),
        url: citationUrl
      });
    }
    mentions.push({
      id: `dw_${idx}_${Math.abs(hashSimple(`${date}:${email}:${title}`))}`,
      date,
      sortKey: parseDateToSortKey(date),
      email,
      domain,
      sourceName: cleanShortString(obj.sourceName, 80, "Source publique"),
      channel,
      title,
      summary: cleanShortString(obj.summary, 420, title),
      exposedData: exposedData.length > 0 ? exposedData : ["Identifiant"],
      severity,
      citationUrl,
      citationTitle: citationTitle || void 0,
      verifiedPublic: Boolean(citationUrl || obj.verifiedPublic)
    });
  });
  if (Array.isArray(parsed?.citations)) {
    for (const c of parsed.citations.slice(0, 25)) {
      if (!c || typeof c !== "object") continue;
      const obj = c;
      const safeUrl = sanitizeCitationUrl(obj.url);
      if (safeUrl && !citationsMap.has(safeUrl)) {
        citationsMap.set(safeUrl, {
          title: cleanShortString(obj.title, 100, safeUrl),
          url: safeUrl
        });
      }
    }
  }
  mentions.sort((a, b) => b.sortKey - a.sortKey);
  const executiveSummary = cleanShortString(
    parsed?.executiveSummary,
    600,
    stripJsonCodeBlocks(fullOutput).slice(0, 420)
  );
  return {
    executiveSummary,
    mentions,
    citations: Array.from(citationsMap.values()).slice(0, 20)
  };
}
function stripJsonCodeBlocks(markdown) {
  return markdown.replace(/```json[\s\S]*?```/gi, "").trim();
}
function hashSimple(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) {
    h = h * 33 ^ str.charCodeAt(i);
  }
  return h >>> 0;
}
var THREAT_CATEGORY_LABELS_FR = {
  credential_dump: "Fuite d\u2019identifiants",
  infostealer_log: "Journal Infostealer",
  data_broker_scrape: "Courtier / Scraping",
  domain_spoofing: "Usurpation domaine",
  third_party_breach: "Fuite service tiers",
  other: "Autre exposition"
};
var PHISHING_VECTOR_LABELS_FR = {
  credential_harvesting: "Vol d\u2019identifiants",
  brand_impersonation: "Usurpation de marque",
  financial_scam: "Arnaque financi\xE8re",
  malware_delivery: "Pi\xE8ge malveillant",
  benign_legitimate: "Contenu l\xE9gitime",
  other: "Suspect / Autre"
};

// src/utils/securityTools.ts
var KNOWN_BRANDS = [
  "google",
  "apple",
  "icloud",
  "microsoft",
  "paypal",
  "amazon",
  "netflix",
  "instagram",
  "facebook",
  "linkedin",
  "whatsapp",
  "binance",
  "coinbase",
  "revolut",
  "boursorama",
  "impots",
  "ameli",
  "chronopost",
  "laposte",
  "colissimo",
  "github",
  "proton",
  "stripe",
  "banquepopulaire",
  "creditagricole",
  "societegenerale"
];
var HIGH_RISK_TLDS = /* @__PURE__ */ new Set([
  "zip",
  "mov",
  "top",
  "xyz",
  "click",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "icu",
  "buzz",
  "work",
  "support",
  "rest",
  "surf",
  "loan"
]);
var URL_SHORTENERS = /* @__PURE__ */ new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "ow.ly",
  "shorturl.at"
]);
function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}
function inspectUrlAndMessageLocal(rawUrl, messageText = "") {
  const signals = [];
  let risk = 0;
  const trimmedUrl = rawUrl.trim();
  let normalizedUrl = null;
  let hostname = null;
  if (trimmedUrl) {
    if (/^(javascript|data|vbscript):/i.test(trimmedUrl)) {
      risk += 85;
      signals.push({
        code: "DANGEROUS_SCHEME",
        label: "Protocole ex\xE9cutable bloqu\xE9",
        detail: "Le lien utilise un protocole dangereux (javascript: ou data:).",
        severity: "critical"
      });
    } else {
      const candidate = /^https?:\/\//i.test(trimmedUrl) ? trimmedUrl : `https://${trimmedUrl}`;
      try {
        const parsed = new URL(candidate);
        normalizedUrl = parsed.toString();
        hostname = parsed.hostname.toLowerCase();
        if (parsed.protocol === "http:") {
          risk += 18;
          signals.push({
            code: "NO_TLS",
            label: "Connexion non chiffr\xE9e (HTTP)",
            detail: "Les identifiants envoy\xE9s sur HTTP peuvent \xEAtre intercept\xE9s.",
            severity: "medium"
          });
        }
        if (parsed.username || parsed.password) {
          risk += 45;
          signals.push({
            code: "AT_CREDENTIAL_TRICK",
            label: "Usurpation par symbole @ dans l\u2019URL",
            detail: "Technique classique masquant le vrai domaine de destination apr\xE8s @.",
            severity: "critical"
          });
        }
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":")) {
          risk += 42;
          signals.push({
            code: "IP_LITERAL_HOST",
            label: "Adresse IP directe sans nom de domaine",
            detail: "Les services l\xE9gitimes n\u2019utilisent pas d\u2019IP brute pour les pages de connexion.",
            severity: "critical"
          });
        }
        if (hostname.includes("xn--") || /[^\x00-\x7F]/.test(hostname)) {
          risk += 45;
          signals.push({
            code: "IDN_HOMOGRAPH",
            label: "Attaque homographe / Punycode (xn--)",
            detail: "Caract\xE8res Unicode imitant visuellement un domaine de confiance.",
            severity: "critical"
          });
        }
        const labels = hostname.split(".").filter(Boolean);
        const tld = labels[labels.length - 1] || "";
        const regDomain = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || "";
        if (HIGH_RISK_TLDS.has(tld)) {
          risk += 24;
          signals.push({
            code: "SUSPICIOUS_TLD",
            label: `Extension \xE0 haut risque (.${tld})`,
            detail: "Extension fr\xE9quemment exploit\xE9e dans les campagnes d\u2019hame\xE7onnage.",
            severity: "high"
          });
        }
        if (URL_SHORTENERS.has(hostname)) {
          risk += 20;
          signals.push({
            code: "SHORTENED_URL",
            label: "Raccourcisseur de lien opaque",
            detail: "La destination finale r\xE9elle est masqu\xE9e derri\xE8re une redirection.",
            severity: "medium"
          });
        }
        if (labels.length >= 4) {
          risk += 22;
          signals.push({
            code: "EXCESSIVE_SUBDOMAINS",
            label: `Sous-domaines imbriqu\xE9s (${labels.length} niveaux)`,
            detail: `Le domaine racine r\xE9el est ${regDomain}.${tld}, pas le d\xE9but du lien.`,
            severity: "high"
          });
        }
        const subdomainPart = labels.slice(0, -2).join(".");
        for (const brand of KNOWN_BRANDS) {
          if (subdomainPart.includes(brand) && regDomain !== brand) {
            risk += 42;
            signals.push({
              code: `SUBDOMAIN_IMPERSONATION_${brand.toUpperCase()}`,
              label: `Usurpation de marque \xAB ${brand} \xBB en sous-domaine`,
              detail: `Le lien mentionne ${brand} mais pointe vers ${regDomain}.${tld}.`,
              severity: "critical"
            });
            break;
          }
          if (regDomain !== brand && regDomain.length >= 4) {
            const dist = levenshtein(regDomain, brand);
            const looksLikeBrand = dist === 1 && brand.length >= 5 || regDomain.includes(brand) && regDomain.length > brand.length + 1;
            if (looksLikeBrand) {
              risk += 38;
              signals.push({
                code: `TYPOSQUAT_${brand.toUpperCase()}`,
                label: `Domaine sosie de \xAB ${brand} \xBB`,
                detail: `${regDomain}.${tld} imite de tr\xE8s pr\xE8s le domaine officiel ${brand}.`,
                severity: "critical"
              });
              break;
            }
          }
        }
        if (/(login|verify|secure|update|confirm|wallet|suspension|facture|amende)/i.test(parsed.pathname + parsed.search)) {
          risk += 14;
          signals.push({
            code: "SENSITIVE_PATH_LURE",
            label: "Mot-cl\xE9 sensible dans le chemin",
            detail: "Le chemin demande une v\xE9rification, connexion ou r\xE9gularisation.",
            severity: "medium"
          });
        }
      } catch {
        risk += 20;
        signals.push({
          code: "MALFORMED_URL",
          label: "Format d\u2019URL invalide ou obfusqu\xE9",
          detail: "Impossible de r\xE9soudre proprement le nom d\u2019h\xF4te.",
          severity: "medium"
        });
      }
    }
  }
  const msg = messageText.trim();
  if (msg) {
    if (/(compte suspendu|action immédiate|24 heures|sous 24h|dernière relance|amende impayée|colis bloqué|carte bloquée|verify immediately|account suspended)/i.test(msg)) {
      risk += 28;
      signals.push({
        code: "URGENCY_PRESSURE",
        label: "Pression temporelle / urgence artificielle",
        detail: "Formulation typique visant \xE0 vous faire cliquer sans r\xE9fl\xE9chir.",
        severity: "high"
      });
    }
    if (/(code sms|code secret|rib|iban|carte bancaire|mot de passe|seed phrase|phrase de récupération|cvv)/i.test(msg)) {
      risk += 32;
      signals.push({
        code: "CREDENTIAL_SOLICITATION",
        label: "Demande de donn\xE9es hautement sensibles",
        detail: "Un organisme l\xE9gitime ne demande jamais vos codes secrets ou donn\xE9es bancaires par lien.",
        severity: "critical"
      });
    }
  }
  const clamped = Math.min(100, risk);
  const verdict = clamped >= 55 ? "dangerous" : clamped >= 25 ? "suspicious" : "safe";
  return {
    normalizedUrl,
    hostname,
    riskScore: clamped,
    verdict,
    signals
  };
}

// src/utils/accountsHub.ts
var OFFICIAL_SECURITY_URLS = {
  "apple icloud": "https://account.apple.com/account/manage",
  apple: "https://account.apple.com/account/manage",
  icloud: "https://account.apple.com/account/manage",
  proton: "https://account.proton.me/u/0/mail/account-password",
  microsoft: "https://account.microsoft.com/security",
  github: "https://github.com/settings/security",
  instagram: "https://accountscenter.instagram.com/password_and_security/",
  linkedin: "https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security",
  google: "https://myaccount.google.com/security",
  amazon: "https://www.amazon.fr/a/settings/approval",
  paypal: "https://www.paypal.com/myaccount/security/",
  discord: "https://discord.com/channels/@me",
  whatsapp: "https://faq.whatsapp.com/1278661612895630/"
};
function getOfficialSecurityUrl(serviceName) {
  const normalized = serviceName.trim().toLowerCase();
  if (OFFICIAL_SECURITY_URLS[normalized]) {
    return OFFICIAL_SECURITY_URLS[normalized];
  }
  for (const [key, url] of Object.entries(OFFICIAL_SECURITY_URLS)) {
    if (normalized.includes(key)) {
      return url;
    }
  }
  return null;
}
function computeServiceHealth(service) {
  let score = 10;
  if (service.passwordStrength === "strong") score += 50;
  else if (service.passwordStrength === "fair") score += 28;
  else score += 8;
  if (service.passwordReused) score -= 22;
  if (service.twoFactorEnabled) score += 40;
  if (service.breachCount > 0) score -= Math.min(35, service.breachCount * 18);
  score = Math.max(0, Math.min(100, score));
  const needsPasswordUpgrade = service.passwordStrength !== "strong" || service.passwordReused;
  const needs2FA = !service.twoFactorEnabled;
  const tier = score >= 82 && !needsPasswordUpgrade && !needs2FA ? "strong" : score >= 52 ? "watch" : "risk";
  const statusLabel = tier === "strong" ? "Prot\xE9g\xE9" : tier === "watch" ? "\xC0 renforcer" : "Expos\xE9";
  const nextStepLabel = service.passwordReused ? "Remplacer le mot de passe r\xE9utilis\xE9" : needsPasswordUpgrade && needs2FA ? "Renforcer le mot de passe + activer 2FA" : needs2FA ? "Activer la double authentification (2FA)" : needsPasswordUpgrade ? "Passer \xE0 un mot de passe fort unique" : "Protection optimale active";
  return {
    score,
    tier,
    statusLabel,
    nextStepLabel,
    needsPasswordUpgrade,
    needs2FA,
    officialSecurityUrl: getOfficialSecurityUrl(service.name)
  };
}
function summarizeAccountsPortfolio(services, googleServices, monitoredEmailsCount) {
  const googleConnectedCount = googleServices.filter((g) => g.status === "connected").length;
  if (services.length === 0) {
    return {
      totalServices: 0,
      securedCount: 0,
      needsAttentionCount: 0,
      without2FACount: 0,
      weakOrReusedCount: 0,
      averageHealthScore: null,
      googleConnectedCount,
      googleTotalCount: Math.max(5, googleServices.length),
      monitoredEmailsCount
    };
  }
  let scoreSum = 0;
  let securedCount = 0;
  let without2FACount = 0;
  let weakOrReusedCount = 0;
  for (const svc of services) {
    const assessment = computeServiceHealth(svc);
    scoreSum += assessment.score;
    if (assessment.tier === "strong") securedCount += 1;
    if (assessment.needs2FA) without2FACount += 1;
    if (assessment.needsPasswordUpgrade) weakOrReusedCount += 1;
  }
  return {
    totalServices: services.length,
    securedCount,
    needsAttentionCount: services.length - securedCount,
    without2FACount,
    weakOrReusedCount,
    averageHealthScore: Math.round(scoreSum / services.length),
    googleConnectedCount,
    googleTotalCount: Math.max(5, googleServices.length),
    monitoredEmailsCount
  };
}
function filterAndSortServices(services, filter, query) {
  const normalizedQuery = query.trim().toLowerCase();
  return services.map((service) => ({
    service,
    health: computeServiceHealth(service)
  })).filter(({ service, health }) => {
    if (filter === "attention" && health.tier === "strong") return false;
    if (filter === "no2fa" && !health.needs2FA) return false;
    if (filter === "secured" && health.tier !== "strong") return false;
    if (normalizedQuery) {
      const hay = `${service.name} ${service.category} ${service.accountEmail}`.toLowerCase();
      if (!hay.includes(normalizedQuery)) return false;
    }
    return true;
  }).sort((a, b) => {
    if (a.health.score !== b.health.score) {
      return a.health.score - b.health.score;
    }
    return a.service.name.localeCompare(b.service.name, "fr");
  });
}

// src/data/seedData.ts
var HUMAN_SHIELD_IMAGE = new URL(
  "../assets/images/human_shield_emblem.svg",
  import.meta.url
).href;

// src/utils/forensics.ts
function classifyFieldRisk(field) {
  const lower = field.toLowerCase();
  if (lower.includes("mot de passe") || lower.includes("acc\xE8s") || lower.includes("sha-1") || lower.includes("cl\xE9") || lower.includes("token")) {
    return "Critique";
  }
  if (lower.includes("email") || lower.includes("t\xE9l\xE9phone") || lower.includes("usurpation") || lower.includes("fichier") || lower.includes("session")) {
    return "\xC9lev\xE9";
  }
  return "Mod\xE9r\xE9";
}
function buildAlertForensics(alert) {
  const impactMap = {
    critical: "Critique",
    high: "\xC9lev\xE9",
    medium: "Mod\xE9r\xE9",
    low: "Faible"
  };
  const severityScoreMap = {
    critical: 95,
    high: 76,
    medium: 52,
    low: 28
  };
  const baseData = alert.exposedData.length > 0 ? alert.exposedData : ["Identifiant"];
  const scope = alert.identifier || alert.source || "Compte connect\xE9";
  const detectedWhen = alert.detectedAt || "D\xE9tection r\xE9cente";
  if (alert.category === "password") {
    const exposedData = [.../* @__PURE__ */ new Set([...baseData, "Mot de passe", "Acc\xE8s compte"])];
    return {
      who: alert.source || "Have I Been Pwned",
      when: detectedWhen,
      why: "Ce mot de passe figure dans des bases de fuites publiques v\xE9rifi\xE9es localement par empreinte SHA-1 (k-anonymity, sans jamais transmettre le mot de passe). Des robots automatis\xE9s testent en continu ces combinaisons sur les services bancaires, emails et cloud.",
      vector: "Fuite de base de donn\xE9es / Credential stuffing",
      technicalClass: "Exposition d\u2019identifiants \xB7 SHA-1 k-Anonymity",
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData,
      exposedFieldsDetailed: exposedData.map((field) => ({
        field,
        risk: classifyFieldRisk(field)
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: "Compromission externe", detail: "Mot de passe publi\xE9 dans une fuite r\xE9f\xE9renc\xE9e." },
        { step: "V\xE9rification locale", detail: `Empreinte d\xE9tect\xE9e (${scope}) sans exposition en clair.` },
        { step: "Alerte Vigilys", detail: `Signalement enregistr\xE9 le ${detectedWhen}.` },
        { step: "Rem\xE9diation", detail: "Remplacer la cl\xE9 et activer la 2FA TOTP." }
      ],
      remediationSteps: [
        "R\xE9g\xE9n\xE9rer imm\xE9diatement un mot de passe unique (20+ caract\xE8res)",
        "Activer la double authentification (2FA TOTP) sur le compte concern\xE9",
        "R\xE9voquer les sessions et appareils connect\xE9s inconnus"
      ],
      quickAction: {
        label: "R\xE9g\xE9n\xE9rer dans Cl\xE9s",
        section: "tools",
        tool: "passwords"
      }
    };
  }
  if (alert.category === "broker") {
    return {
      who: alert.source || "Courtier de donn\xE9es",
      when: detectedWhen,
      why: "Collecte commerciale de profil par recoupement de cookies publicitaires, annuaires publics et \xE9changes partenaires marketing tiers (RTB).",
      vector: "Agr\xE9gation & revente publicitaire (RTB)",
      technicalClass: "Courtage de donn\xE9es \xB7 RGPD Art. 17",
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData: baseData,
      exposedFieldsDetailed: baseData.map((field) => ({
        field,
        risk: classifyFieldRisk(field)
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: "Collecte tierce", detail: `Recoupement d\xE9tect\xE9 autour de ${scope}.` },
        { step: "Indexation courtier", detail: `Champs expos\xE9s : ${baseData.join(", ")}.` },
        { step: "D\xE9tection Vigilys", detail: `Identifi\xE9 lors de l\u2019audit du ${detectedWhen}.` },
        { step: "Droit \xE0 l\u2019effacement", detail: "Envoyer la demande RGPD Art. 17 (d\xE9lai l\xE9gal 30 jours)." }
      ],
      remediationSteps: [
        "Envoyer la demande d\u2019effacement RGPD Art. 17",
        "Activer les 6 boucliers anti-traqueurs pour couper la r\xE9-indexation"
      ],
      quickAction: {
        label: "G\xE9rer les courtiers",
        section: "tools",
        tool: "privacy"
      }
    };
  }
  if (alert.category === "social") {
    return {
      who: alert.source || "Service connect\xE9",
      when: detectedWhen,
      why: "Partages publics ou autorisations trop permissives exposant des documents, liens ou m\xE9tadonn\xE9es au-del\xE0 de votre cercle priv\xE9.",
      vector: "Exposition par configuration / partage ouvert",
      technicalClass: "Contr\xF4le d\u2019acc\xE8s \xB7 Visibilit\xE9 publique",
      affectedScope: scope,
      severityScore: severityScoreMap[alert.severity],
      exposedData: baseData,
      exposedFieldsDetailed: baseData.map((field) => ({
        field,
        risk: classifyFieldRisk(field)
      })),
      impact: impactMap[alert.severity],
      timeline: [
        { step: "Partage d\xE9tect\xE9", detail: `Acc\xE8s ouvert relev\xE9 sur ${alert.source}.` },
        { step: "Audit automatique", detail: `Inspection en lecture seule effectu\xE9e le ${detectedWhen}.` },
        { step: "Exposition potentielle", detail: `\xC9l\xE9ments concern\xE9s : ${baseData.join(", ")}.` },
        { step: "Durcissement", detail: "Limiter le partage aux personnes explicitement invit\xE9es." }
      ],
      remediationSteps: [
        "Restreindre les partages publics aux personnes invit\xE9es",
        "R\xE9voquer les applications tierces inutilis\xE9es"
      ],
      quickAction: {
        label: "Durcir dans Vie priv\xE9e",
        section: "tools",
        tool: "privacy"
      }
    };
  }
  const isGmail = alert.source.toLowerCase().includes("gmail");
  const isDns = alert.source.toLowerCase().includes("dark web") || alert.source.toLowerCase().includes("domaine");
  return {
    who: alert.source || "Surveillance Dark Web",
    when: detectedWhen,
    why: isGmail ? "Google a enregistr\xE9 des alertes de s\xE9curit\xE9 ou tentatives de connexion inhabituelles dans votre bo\xEEte Gmail." : isDns ? "Exposition potentielle d\xE9tect\xE9e lors de l\u2019inspection DNS en direct des protections anti-usurpation (SPF/DMARC) sur votre domaine email." : "Identifiant d\xE9tect\xE9 dans un incident de s\xE9curit\xE9 ou une fuite tierce n\xE9cessitant une rotation rapide de vos acc\xE8s.",
    vector: isGmail ? "Tentative d\u2019acc\xE8s non autoris\xE9 / Phishing" : isDns ? "Usurpation d\u2019identit\xE9 / Spoofing email" : "Compromission tierce / Revente de donn\xE9es",
    technicalClass: isGmail ? "Activit\xE9 suspecte \xB7 Compte Google" : isDns ? "Posture domaine \xB7 SPF / DMARC" : "Fuite d\u2019identifiant \xB7 Dark Web",
    affectedScope: scope,
    severityScore: severityScoreMap[alert.severity],
    exposedData: baseData,
    exposedFieldsDetailed: baseData.map((field) => ({
      field,
      risk: classifyFieldRisk(field)
    })),
    impact: impactMap[alert.severity],
    timeline: [
      {
        step: isGmail ? "Signal Google" : isDns ? "Audit DNS en direct" : "Surface d\xE9tect\xE9e",
        detail: `Analyse effectu\xE9e sur ${scope}.`
      },
      {
        step: "Qualification du risque",
        detail: `Gravit\xE9 \xE9valu\xE9e \xE0 ${severityScoreMap[alert.severity]}/100 (${impactMap[alert.severity]}).`
      },
      {
        step: "Alerte temps r\xE9el",
        detail: `Remont\xE9e dans Vigilys le ${detectedWhen}.`
      },
      {
        step: "Protection recommand\xE9e",
        detail: alert.remediation || "V\xE9rifier les acc\xE8s r\xE9cents et renforcer la 2FA."
      }
    ],
    remediationSteps: [
      alert.remediation || "V\xE9rifier les acc\xE8s r\xE9cents et renforcer le mot de passe",
      "Activer la 2FA TOTP sur tous les comptes associ\xE9s \xE0 cet email",
      "Surveiller les prochaines tentatives via les scans automatiques"
    ],
    quickAction: {
      label: "S\xE9curiser avec 2FA",
      section: "tools",
      tool: "vault"
    }
  };
}

// src/utils/gdprAutomation.ts
var VERIFIED_BROKER_DPO_CONTACTS = {
  acxiom: {
    name: "Acxiom",
    dpoEmail: "euprivacy@acxiom.com",
    domain: "acxiom.com",
    portalUrl: "https://www.acxiom.com/about-us/privacy/"
  },
  criteo: {
    name: "Criteo",
    dpoEmail: "dpo@criteo.com",
    domain: "criteo.com",
    portalUrl: "https://www.criteo.com/privacy/"
  },
  spokeo: {
    name: "Spokeo",
    dpoEmail: "privacy@spokeo.com",
    domain: "spokeo.com",
    portalUrl: "https://www.spokeo.com/optout"
  },
  "oracle bluekai": {
    name: "Oracle BlueKai",
    dpoEmail: "privacy_ww@oracle.com",
    domain: "oracle.com",
    portalUrl: "https://www.oracle.com/legal/privacy/"
  },
  oracle: {
    name: "Oracle Data Cloud",
    dpoEmail: "privacy_ww@oracle.com",
    domain: "oracle.com"
  },
  liveramp: {
    name: "LiveRamp",
    dpoEmail: "dpo@liveramp.com",
    domain: "liveramp.com",
    portalUrl: "https://liveramp.com/privacy/"
  },
  whitepages: {
    name: "Whitepages",
    dpoEmail: "privacy@whitepages.com",
    domain: "whitepages.com"
  },
  beenverified: {
    name: "BeenVerified",
    dpoEmail: "privacy@beenverified.com",
    domain: "beenverified.com"
  },
  lexisnexis: {
    name: "LexisNexis",
    dpoEmail: "privacy.information@lexisnexis.com",
    domain: "lexisnexis.com"
  },
  experian: {
    name: "Experian",
    dpoEmail: "dpo@experian.com",
    domain: "experian.com"
  },
  equifax: {
    name: "Equifax",
    dpoEmail: "dpo@equifax.com",
    domain: "equifax.com"
  },
  epsilon: {
    name: "Epsilon",
    dpoEmail: "privacy@epsilon.com",
    domain: "epsilon.com"
  },
  zoominfo: {
    name: "ZoomInfo",
    dpoEmail: "privacy@zoominfo.com",
    domain: "zoominfo.com"
  }
};
function resolveBrokerDpoContact(brokerName, customDpoEmail) {
  const cleanCustom = (customDpoEmail || "").trim().toLowerCase();
  if (cleanCustom && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$/.test(cleanCustom)) {
    const domain = cleanCustom.split("@")[1] || "";
    return {
      name: brokerName,
      dpoEmail: cleanCustom,
      domain
    };
  }
  const key = brokerName.trim().toLowerCase();
  if (VERIFIED_BROKER_DPO_CONTACTS[key]) {
    return VERIFIED_BROKER_DPO_CONTACTS[key];
  }
  for (const [k, contact] of Object.entries(VERIFIED_BROKER_DPO_CONTACTS)) {
    if (key.includes(k) || k.includes(key)) {
      return contact;
    }
  }
  return null;
}
function mapReplyStatusToBrokerStatus(current, replyStatus) {
  if (replyStatus === "confirmed_deleted") return "removed";
  if (replyStatus === "acknowledged" || replyStatus === "verification_needed") return "verifying";
  return current;
}

// src/utils/platformDirectory.ts
var PLATFORM_DIRECTORY = {
  google: {
    id: "google",
    label: "Google",
    aliases: ["google", "gmail", "youtube", "google workspace", "google drive"],
    securityUrl: "https://myaccount.google.com/security",
    revocationUrl: "https://myaccount.google.com/permissions",
    passwordChangeUrl: "https://myaccount.google.com/signinoptions/password",
    twoFactorUrl: "https://myaccount.google.com/two-step-verification/authenticator"
  },
  apple: {
    id: "apple",
    label: "Apple / iCloud",
    aliases: ["apple", "icloud", "apple icloud", "apple id"],
    securityUrl: "https://account.apple.com/account/manage",
    revocationUrl: "https://account.apple.com/account/manage",
    passwordChangeUrl: "https://account.apple.com/account/manage",
    twoFactorUrl: "https://account.apple.com/account/manage"
  },
  github: {
    id: "github",
    label: "GitHub",
    aliases: ["github"],
    securityUrl: "https://github.com/settings/security",
    revocationUrl: "https://github.com/settings/applications",
    passwordChangeUrl: "https://github.com/settings/security",
    twoFactorUrl: "https://github.com/settings/security"
  },
  instagram: {
    id: "instagram",
    label: "Instagram",
    aliases: ["instagram"],
    securityUrl: "https://accountscenter.instagram.com/password_and_security/",
    revocationUrl: "https://accountscenter.instagram.com/info_and_permissions/",
    passwordChangeUrl: "https://accountscenter.instagram.com/password_and_security/password/change/",
    twoFactorUrl: "https://accountscenter.instagram.com/password_and_security/two_factor/"
  },
  facebook: {
    id: "facebook",
    label: "Facebook / Meta",
    aliases: ["facebook", "meta"],
    securityUrl: "https://accountscenter.facebook.com/password_and_security/",
    revocationUrl: "https://www.facebook.com/settings/?tab=applications",
    passwordChangeUrl: "https://accountscenter.facebook.com/password_and_security/password/change/",
    twoFactorUrl: "https://accountscenter.facebook.com/password_and_security/two_factor/"
  },
  linkedin: {
    id: "linkedin",
    label: "LinkedIn",
    aliases: ["linkedin"],
    securityUrl: "https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security",
    revocationUrl: "https://www.linkedin.com/mypreferences/d/data-privacy-permitted-services",
    passwordChangeUrl: "https://www.linkedin.com/mypreferences/d/categories/account",
    twoFactorUrl: "https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security"
  },
  x: {
    id: "x",
    label: "X (Twitter)",
    aliases: ["x", "twitter", "x.com"],
    securityUrl: "https://x.com/settings/security",
    revocationUrl: "https://x.com/settings/connected_apps",
    passwordChangeUrl: "https://x.com/settings/password",
    twoFactorUrl: "https://x.com/settings/account/login_verification"
  },
  microsoft: {
    id: "microsoft",
    label: "Microsoft",
    aliases: ["microsoft", "outlook", "hotmail", "live", "office 365"],
    securityUrl: "https://account.microsoft.com/security",
    revocationUrl: "https://account.microsoft.com/privacy/app-access",
    passwordChangeUrl: "https://account.microsoft.com/security",
    twoFactorUrl: "https://account.microsoft.com/security"
  },
  amazon: {
    id: "amazon",
    label: "Amazon",
    aliases: ["amazon", "amazon.fr", "amazon.com"],
    securityUrl: "https://www.amazon.fr/a/settings/approval",
    revocationUrl: "https://www.amazon.fr/ap/adam",
    passwordChangeUrl: "https://www.amazon.fr/ap/cnep",
    twoFactorUrl: "https://www.amazon.fr/a/settings/approval"
  },
  paypal: {
    id: "paypal",
    label: "PayPal",
    aliases: ["paypal"],
    securityUrl: "https://www.paypal.com/myaccount/security/",
    revocationUrl: "https://www.paypal.com/myaccount/privacy/permissions",
    passwordChangeUrl: "https://www.paypal.com/myaccount/security/",
    twoFactorUrl: "https://www.paypal.com/myaccount/security/"
  },
  netflix: {
    id: "netflix",
    label: "Netflix",
    aliases: ["netflix"],
    securityUrl: "https://www.netflix.com/account/security",
    revocationUrl: "https://www.netflix.com/ManageDevices",
    passwordChangeUrl: "https://www.netflix.com/password",
    twoFactorUrl: "https://www.netflix.com/account/security"
  },
  dropbox: {
    id: "dropbox",
    label: "Dropbox",
    aliases: ["dropbox"],
    securityUrl: "https://www.dropbox.com/account/security",
    revocationUrl: "https://www.dropbox.com/account/connected_apps",
    passwordChangeUrl: "https://www.dropbox.com/account/security",
    twoFactorUrl: "https://www.dropbox.com/account/security"
  },
  proton: {
    id: "proton",
    label: "Proton",
    aliases: ["proton", "protonmail", "proton pass"],
    securityUrl: "https://account.proton.me/u/0/mail/account-password",
    revocationUrl: "https://account.proton.me/u/0/mail/security",
    passwordChangeUrl: "https://account.proton.me/u/0/mail/account-password",
    twoFactorUrl: "https://account.proton.me/u/0/mail/account-password"
  },
  discord: {
    id: "discord",
    label: "Discord",
    aliases: ["discord"],
    securityUrl: "https://discord.com/channels/@me",
    revocationUrl: "https://discord.com/channels/@me",
    passwordChangeUrl: "https://discord.com/channels/@me",
    twoFactorUrl: "https://discord.com/channels/@me"
  },
  whatsapp: {
    id: "whatsapp",
    label: "WhatsApp",
    aliases: ["whatsapp"],
    securityUrl: "https://faq.whatsapp.com/1278661612895630/",
    revocationUrl: "https://faq.whatsapp.com/1278661612895630/",
    passwordChangeUrl: "https://faq.whatsapp.com/1278661612895630/",
    twoFactorUrl: "https://faq.whatsapp.com/1278661612895630/"
  }
};
var OFFICIAL_SECURITY_URLS2 = Object.fromEntries(
  Object.values(PLATFORM_DIRECTORY).map((entry) => [entry.id, entry.securityUrl])
);
var OFFICIAL_REVOCATION_URLS = Object.fromEntries(
  Object.values(PLATFORM_DIRECTORY).map((entry) => [entry.id, entry.revocationUrl])
);

// src/utils/gmailAutoPilot.ts
function computeOverdueGdprDispatches(brokers, dispatches, nowMs = Date.now()) {
  const due = [];
  const DAY_MS = 864e5;
  for (const broker of brokers) {
    if (broker.status === "removed") continue;
    const rec = dispatches[broker.id];
    if (!rec?.sentAtIso) continue;
    if (rec.replyStatus === "confirmed_deleted") continue;
    const sentMs = Date.parse(rec.sentAtIso);
    if (!Number.isFinite(sentMs)) continue;
    const daysElapsed = Math.floor((nowMs - sentMs) / DAY_MS);
    if (rec.stage === "initial" && daysElapsed >= 30) {
      due.push({ broker, nextStage: "followup", daysElapsed });
    } else if (rec.stage === "followup" && daysElapsed >= 60) {
      due.push({ broker, nextStage: "cnil_notice", daysElapsed });
    }
  }
  return due;
}

// src/utils/wifiAudit.ts
function evaluateWifiDevice(device) {
  const vulnerabilities = [];
  let penalty = 0;
  if (device.wifiProtocol === "OPEN" || device.wifiProtocol === "WEP" || device.wifiProtocol === "WPA") {
    penalty += 40;
    vulnerabilities.push({
      code: "WEAK_WIFI_CRYPTO",
      title: `Chiffrement Wi-Fi obsol\xE8te (${device.wifiProtocol})`,
      severity: "critical",
      fix: "Passer imm\xE9diatement en WPA3 (ou WPA2-AES minimum) dans l\u2019interface de votre box."
    });
  } else if (device.wifiProtocol === "WPA2") {
    penalty += 6;
    vulnerabilities.push({
      code: "UPGRADE_WPA3",
      title: "WPA2 actif (WPA3 recommand\xE9)",
      severity: "medium",
      fix: "Activer le mode WPA3-Personal si l\u2019appareil le supporte."
    });
  }
  if (!device.defaultPasswordChanged) {
    penalty += 30;
    vulnerabilities.push({
      code: "DEFAULT_CREDENTIALS",
      title: "Identifiants par d\xE9faut conserv\xE9s",
      severity: "critical",
      fix: "Remplacer le mot de passe usine par une cl\xE9 unique de 16+ caract\xE8res."
    });
  }
  if (!device.firmwareUpToDate) {
    penalty += 22;
    vulnerabilities.push({
      code: "OUTDATED_FIRMWARE",
      title: "Firmware non mis \xE0 jour",
      severity: "high",
      fix: "Installer les correctifs constructeur pour boucher les failles CVE connues."
    });
  }
  if (!device.upnpDisabled && (device.type === "router" || device.type === "camera" || device.type === "nas" || device.type === "printer" || device.type === "tv")) {
    penalty += 16;
    vulnerabilities.push({
      code: "UPNP_OPEN",
      title: "UPnP actif (ouverture automatique de ports)",
      severity: "high",
      fix: "D\xE9sactiver UPnP sur le routeur et l\u2019appareil pour emp\xEAcher l\u2019exposition vers Internet."
    });
  }
  if (!device.wpsDisabled && (device.type === "router" || device.type === "printer")) {
    penalty += 16;
    vulnerabilities.push({
      code: "WPS_ENABLED",
      title: "WPS actif (vuln\xE9rable aux attaques PIN)",
      severity: "high",
      fix: "D\xE9sactiver WPS dans les r\xE9glages Wi-Fi de la box."
    });
  }
  if (!device.remoteWanDisabled && (device.type === "router" || device.type === "camera" || device.type === "nas")) {
    penalty += 22;
    vulnerabilities.push({
      code: "WAN_ADMIN_EXPOSED",
      title: "Acc\xE8s distant WAN expos\xE9",
      severity: "critical",
      fix: "Couper l\u2019administration distante WAN et passer par un VPN priv\xE9 si besoin."
    });
  }
  if (!device.isolatedGuestVlan && ["camera", "speaker", "tv", "plug", "printer"].includes(device.type)) {
    penalty += 12;
    vulnerabilities.push({
      code: "IOT_NOT_ISOLATED",
      title: "Appareil IoT sur le r\xE9seau principal",
      severity: "medium",
      fix: "Basculer cet objet connect\xE9 sur le Wi-Fi Invit\xE9 / VLAN IoT isol\xE9 de vos ordinateurs."
    });
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const hasCritical = vulnerabilities.some((v) => v.severity === "critical");
  const hasHigh = vulnerabilities.some((v) => v.severity === "high");
  const riskLevel = hasCritical || score < 45 ? "Critique" : hasHigh || score < 70 ? "\xC9lev\xE9" : vulnerabilities.length > 0 ? "Mod\xE9r\xE9" : "Sain";
  return {
    deviceId: device.id,
    score,
    riskLevel,
    vulnerabilities
  };
}
function evaluateHomeWifiPosture(devices, probe) {
  const deviceAudits = {};
  let criticalCount = 0;
  let highCount = 0;
  let totalFlaws = 0;
  let sumScores = 0;
  for (const d of devices) {
    const audit = evaluateWifiDevice(d);
    deviceAudits[d.id] = audit;
    sumScores += audit.score;
    totalFlaws += audit.vulnerabilities.length;
    criticalCount += audit.vulnerabilities.filter((v) => v.severity === "critical").length;
    highCount += audit.vulnerabilities.filter((v) => v.severity === "high").length;
  }
  if (devices.length === 0 && !probe) {
    return {
      score: null,
      deviceCount: 0,
      criticalCount: 0,
      highCount: 0,
      totalFlaws: 0,
      deviceAudits
    };
  }
  let probeScore = 100;
  if (probe) {
    if (!probe.isHttps) probeScore -= 30;
    if (probe.webrtcLeakedLocalIps.length > 0) probeScore -= 20;
    if (!probe.dohEncryptedDnsOk) probeScore -= 15;
  }
  const score = devices.length > 0 ? Math.round(
    probe ? sumScores / devices.length * 0.8 + probeScore * 0.2 : sumScores / devices.length
  ) : Math.max(0, probeScore);
  return {
    score,
    deviceCount: devices.length,
    criticalCount,
    highCount,
    totalFlaws,
    deviceAudits
  };
}

// src/utils/cyberSimulation.ts
var ATTACK_SCENARIOS = [
  {
    id: "credential_stuffing",
    title: "Bourrage d\u2019identifiants (Credential Stuffing)",
    shortLabel: "Acc\xE8s",
    mitreTactic: "TA0006 \xB7 Credential Access",
    summary: "Rejeu automatis\xE9 de couples email/mot de passe issus de fuites publiques sur vos comptes.",
    severity: "critical"
  },
  {
    id: "spear_phishing",
    title: "Harponnage cibl\xE9 (Spear Phishing)",
    shortLabel: "Phishing",
    mitreTactic: "TA0001 \xB7 Initial Access",
    summary: "Usurpation de marque, lien pi\xE9g\xE9 et tentative de collecte d\u2019identifiants par ing\xE9nierie sociale.",
    severity: "critical"
  },
  {
    id: "aitm_session_hijack",
    title: "Interception AiTM & Vol de session (Evilginx)",
    shortLabel: "AiTM / FIDO2",
    mitreTactic: "TA0009 \xB7 Collection & Hijack",
    summary: "Proxy inverse interceptant mots de passe et codes OTP 6 chiffres \u2014 seule une cl\xE9 FIDO2 li\xE9e \xE0 l\u2019origine bloque l\u2019attaque.",
    severity: "critical"
  },
  {
    id: "tracker_profiling",
    title: "Pistage publicitaire & Empreinte (Fingerprinting)",
    shortLabel: "Traqueurs",
    mitreTactic: "TA0043 \xB7 Reconnaissance",
    summary: "Corr\xE9lation inter-sites via cookies tiers, empreinte Canvas/WebGL et pixels sociaux.",
    severity: "high"
  },
  {
    id: "osint_data_harvest",
    title: "Collecte OSINT & Doxxing Courtiers",
    shortLabel: "Donn\xE9es",
    mitreTactic: "TA0043 \xB7 Gather Victim Info",
    summary: "Agr\xE9gation de vos fiches courtiers, profils sociaux publics et anciennes fuites.",
    severity: "high"
  },
  {
    id: "cloud_exfiltration",
    title: "Exfiltration Cloud & Infostealer local",
    shortLabel: "Cloud & Coffre",
    mitreTactic: "TA0010 \xB7 Exfiltration",
    summary: "Tentative d\u2019extraction du coffre local, des fichiers partag\xE9s Drive et des secrets en m\xE9moire.",
    severity: "high"
  }
];
function computePhaseScore(phases) {
  const blockedCount = phases.filter((p) => p.verdict === "blocked").length;
  const partialCount = phases.filter((p) => p.verdict === "partial").length;
  const breachedCount = phases.filter((p) => p.verdict === "breached").length;
  const unconnectedCount = phases.filter((p) => p.verdict === "unconnected").length;
  const evaluatedCount = phases.length - unconnectedCount;
  if (evaluatedCount === 0) {
    return {
      resilienceScore: null,
      overallVerdict: "unconnected",
      estimatedTimeToCompromiseFr: "Connectez vos comptes pour mesurer",
      blockedCount,
      partialCount,
      breachedCount,
      unconnectedCount
    };
  }
  const rawPoints = blockedCount * 100 + partialCount * 55;
  const resilienceScore = Math.round(rawPoints / evaluatedCount);
  let overallVerdict = "blocked";
  if (breachedCount > 0) {
    overallVerdict = resilienceScore >= 50 ? "partial" : "breached";
  } else if (partialCount > 0) {
    overallVerdict = "partial";
  }
  const estimatedTimeToCompromiseFr = overallVerdict === "blocked" && resilienceScore >= 95 ? "Protections actives \xB7 risque faible" : resilienceScore >= 75 ? "R\xE9sistance \xE9lev\xE9e \xB7 v\xE9rifications mineures" : resilienceScore >= 50 ? "Risque mod\xE9r\xE9 \xB7 actions recommand\xE9es" : "Exposition critique \xB7 action recommand\xE9e";
  return {
    resilienceScore,
    overallVerdict,
    estimatedTimeToCompromiseFr,
    blockedCount,
    partialCount,
    breachedCount,
    unconnectedCount
  };
}
function evaluateAttackScenario(scenarioId, snapshot) {
  const scenario = ATTACK_SCENARIOS.find((s) => s.id === scenarioId) || ATTACK_SCENARIOS[0];
  const {
    profile,
    brokers,
    services,
    alerts,
    socialAudits,
    vaultItems,
    googleServices,
    googleWorkspaceConnected,
    hardwareKeysCount = 0,
    requireHardwareKeyWithPin = false,
    driveBackupEnabled = false
  } = snapshot;
  const activeAlerts = alerts.filter((a) => a.status !== "resolved");
  const weakServices = services.filter(
    (s) => s.passwordStrength === "weak" || s.passwordStrength === "fair"
  );
  const reusedServices = services.filter((s) => s.passwordReused);
  const no2FAServices = services.filter((s) => !s.twoFactorEnabled);
  const exposedBrokers = brokers.filter((b) => b.status === "exposed");
  const unhardenedSocial = socialAudits.filter((s) => !s.hardened);
  const activeRuleCount = Object.values(profile.extensionRules).filter(Boolean).length;
  const totalRuleCount = Object.keys(profile.extensionRules).length;
  const hasMonitored = profile.monitoredIdentifiers.length > 0 || googleWorkspaceConnected;
  let phases = [];
  if (scenarioId === "credential_stuffing") {
    phases = [
      {
        id: "cs_1",
        phaseLabel: "Fuites",
        defenseLayer: "Veille",
        mitreId: "T1589.001",
        attackerVector: "Extraction de combo-lists publiques associ\xE9es \xE0 vos adresses emails.",
        defenseEvidence: !hasMonitored ? "Aucun identifiant surveill\xE9 dans Vigilys." : activeAlerts.length === 0 ? "0 fuite active non r\xE9solue d\xE9tect\xE9e sur vos adresses." : `${activeAlerts.length} alerte(s) active(s) exploitable(s) par rejeu.`,
        verdict: !hasMonitored ? "unconnected" : activeAlerts.length === 0 ? "blocked" : activeAlerts.length === 1 ? "partial" : "breached",
        metric: !hasMonitored ? "\u2014" : `${activeAlerts.length}`,
        affectedItems: activeAlerts.map((a) => a.source),
        remediationAction: !hasMonitored ? "connect_google" : activeAlerts.length > 0 ? "resolve_active_alerts" : void 0,
        remediationLabel: !hasMonitored ? "Connecter" : "R\xE9soudre"
      },
      {
        id: "cs_2",
        phaseLabel: "Mots de passe",
        defenseLayer: "Comptes",
        mitreId: "T1110.004",
        attackerVector: "Test automatis\xE9 des mots de passe r\xE9utilis\xE9s ou faibles sur vos comptes.",
        defenseEvidence: services.length === 0 ? "Aucun compte ajout\xE9 pour mesurer la r\xE9utilisation." : reusedServices.length === 0 && weakServices.length === 0 ? `100% des ${services.length} comptes ont une cl\xE9 unique et forte.` : `${reusedServices.length} r\xE9utilis\xE9(s), ${weakServices.length} faible(s).`,
        verdict: services.length === 0 ? "unconnected" : reusedServices.length === 0 && weakServices.length === 0 ? "blocked" : reusedServices.length > 0 ? "breached" : "partial",
        metric: services.length === 0 ? "\u2014" : `${services.length - (/* @__PURE__ */ new Set([...reusedServices, ...weakServices])).size}/${services.length}`,
        affectedItems: Array.from(new Set([...reusedServices, ...weakServices].map((s) => s.name))),
        remediationAction: services.length === 0 ? "open_connect" : reusedServices.length > 0 || weakServices.length > 0 ? "harden_passwords" : void 0,
        remediationLabel: services.length === 0 ? "Ajouter" : "Renforcer"
      },
      {
        id: "cs_3",
        phaseLabel: "2FA Comptes",
        defenseLayer: "Double facteur",
        mitreId: "T1078",
        attackerVector: "Tentative de prise de contr\xF4le directe apr\xE8s validation du mot de passe.",
        defenseEvidence: services.length === 0 ? "Ajoutez vos comptes pour auditer leur couverture 2FA." : no2FAServices.length === 0 ? "D\xE9fi TOTP / Passkey exig\xE9 sur 100% des comptes." : `${no2FAServices.length} compte(s) sans barri\xE8re 2FA.`,
        verdict: services.length === 0 ? "unconnected" : no2FAServices.length === 0 ? "blocked" : no2FAServices.length <= 2 ? "partial" : "breached",
        metric: services.length === 0 ? "\u2014" : `${services.length - no2FAServices.length}/${services.length}`,
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction: services.length === 0 ? "open_connect" : no2FAServices.length > 0 ? "enable_services_2fa" : void 0,
        remediationLabel: services.length === 0 ? "Ajouter" : "Activer 2FA"
      },
      {
        id: "cs_4",
        phaseLabel: "2FA Vigilys",
        defenseLayer: "TOTP / FIDO2",
        mitreId: "T1556",
        attackerVector: "Tentative d\u2019acc\xE8s \xE0 votre centre de contr\xF4le Vigilys.",
        defenseEvidence: profile.twoFactorEnabled ? hardwareKeysCount > 0 ? "2FA RFC 6238 + cl\xE9 mat\xE9rielle FIDO2 actives." : "2FA RFC 6238 active sur votre espace." : "2FA Vigilys d\xE9sactiv\xE9e \u2014 surface expos\xE9e.",
        verdict: profile.twoFactorEnabled ? "blocked" : "breached",
        metric: profile.twoFactorEnabled ? hardwareKeysCount > 0 ? "FIDO2" : "TOTP" : "Off",
        affectedItems: profile.twoFactorEnabled ? [] : ["TOTP"],
        remediationAction: !profile.twoFactorEnabled ? "open_twofactor" : void 0,
        remediationLabel: "Activer"
      }
    ];
  } else if (scenarioId === "aitm_session_hijack") {
    const hasHardwareKey = hardwareKeysCount > 0;
    const dualLockActive = hasHardwareKey && requireHardwareKeyWithPin;
    const vaultInitialized = Boolean(profile.vaultVerifier) || vaultItems.length > 0;
    phases = [
      {
        id: "aitm_1",
        phaseLabel: "Cl\xE9 physique FIDO2",
        defenseLayer: "Anti-phishing origine",
        mitreId: "T1557",
        attackerVector: "Proxy inverse Evilginx sur un domaine sosie tentant de relayer votre authentification.",
        defenseEvidence: hasHardwareKey ? `Cl\xE9 WebAuthn/FIDO2 li\xE9e cryptographiquement au domaine (${hardwareKeysCount} enregistr\xE9e).` : "Aucune cl\xE9 physique FIDO2 enregistr\xE9e : un code OTP 6 chiffres peut \xEAtre relay\xE9 par AiTM.",
        verdict: hasHardwareKey ? "blocked" : profile.twoFactorEnabled ? "partial" : "breached",
        metric: hasHardwareKey ? `${hardwareKeysCount} FIDO2` : profile.twoFactorEnabled ? "TOTP seul" : "Off",
        affectedItems: hasHardwareKey ? [] : ["Cl\xE9 FIDO2 absente"],
        remediationAction: !hasHardwareKey ? "open_vault" : void 0,
        remediationLabel: "Ajouter FIDO2"
      },
      {
        id: "aitm_2",
        phaseLabel: "Double Verrou PIN+Cl\xE9",
        defenseLayer: "Verrou local",
        mitreId: "T1539",
        attackerVector: "Tentative de r\xE9ouverture de la session locale apr\xE8s vol d\u2019acc\xE8s physique ou de poste.",
        defenseEvidence: dualLockActive ? "Verrouillage double facteur (Code PIN PBKDF2-600k + Cl\xE9 FIDO2) exig\xE9." : hasHardwareKey ? "Cl\xE9 FIDO2 pr\xE9sente mais le mode obligatoire PIN + Cl\xE9 est d\xE9sactiv\xE9." : "Activez PIN + Cl\xE9 FIDO2 dans Coffre pour exiger 2 facteurs locaux.",
        verdict: dualLockActive ? "blocked" : hasHardwareKey ? "partial" : "breached",
        metric: dualLockActive ? "PIN+FIDO2" : hasHardwareKey ? "1 facteur" : "Off",
        affectedItems: dualLockActive ? [] : ["Double verrou"],
        remediationAction: !dualLockActive ? "open_vault" : void 0,
        remediationLabel: "Configurer"
      },
      {
        id: "aitm_3",
        phaseLabel: "Couverture 2FA Comptes",
        defenseLayer: "Services tiers",
        mitreId: "T1111",
        attackerVector: "Rejeu de jeton ou connexion parall\xE8le sur vos services tiers (Instagram, GitHub, Mail).",
        defenseEvidence: services.length === 0 ? "Aucun service connect\xE9." : no2FAServices.length === 0 ? `2FA activ\xE9e sur les ${services.length} comptes.` : `${no2FAServices.length} compte(s) sans 2FA.`,
        verdict: services.length === 0 ? "unconnected" : no2FAServices.length === 0 ? "blocked" : "breached",
        metric: services.length === 0 ? "\u2014" : `${services.length - no2FAServices.length}/${services.length}`,
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction: services.length === 0 ? "open_connect" : no2FAServices.length > 0 ? "enable_services_2fa" : void 0,
        remediationLabel: services.length === 0 ? "Ajouter" : "Activer 2FA"
      },
      {
        id: "aitm_4",
        phaseLabel: "Isolation Coffre E2EE",
        defenseLayer: "AES-256-GCM",
        mitreId: "T1555",
        attackerVector: "Inspection m\xE9moire / stockage local \xE0 la recherche de secrets en clair.",
        defenseEvidence: vaultInitialized ? "Coffre chiffr\xE9 AES-256-GCM (PBKDF2 600k) \xB7 z\xE9ro secret en clair." : "Coffre chiffr\xE9 non encore initialis\xE9.",
        verdict: vaultInitialized ? "blocked" : "partial",
        metric: vaultInitialized ? "AES-256" : "Off",
        affectedItems: [],
        remediationAction: !vaultInitialized ? "open_vault" : void 0,
        remediationLabel: "Cr\xE9er"
      }
    ];
  } else if (scenarioId === "spear_phishing") {
    const gmailAudit = googleServices.find((g) => g.id === "gmail");
    phases = [
      {
        id: "sp_1",
        phaseLabel: "R\xE9seaux",
        defenseLayer: "Social",
        mitreId: "T1593.001",
        attackerVector: "Reconnaissance sur vos profils sociaux publics pour personnaliser un leurre.",
        defenseEvidence: socialAudits.length === 0 ? "Aucun profil social audit\xE9." : unhardenedSocial.length === 0 ? "Tous les r\xE9glages de visibilit\xE9 sociale sont verrouill\xE9s." : `${unhardenedSocial.length} param\xE8tre(s) public(s) expos\xE9(s).`,
        verdict: socialAudits.length === 0 ? "unconnected" : unhardenedSocial.length === 0 ? "blocked" : unhardenedSocial.length <= 2 ? "partial" : "breached",
        metric: socialAudits.length === 0 ? "\u2014" : `${socialAudits.length - unhardenedSocial.length}/${socialAudits.length}`,
        affectedItems: unhardenedSocial.map((s) => s.platform),
        remediationAction: socialAudits.length === 0 ? void 0 : unhardenedSocial.length > 0 ? "harden_social_all" : void 0,
        remediationLabel: "Verrouiller"
      },
      {
        id: "sp_2",
        phaseLabel: "Gmail",
        defenseLayer: "Messagerie",
        mitreId: "T1566.002",
        attackerVector: "Envoi d\u2019un email d\u2019urgence usurpant une marque ou banque.",
        defenseEvidence: googleWorkspaceConnected && gmailAudit?.status === "connected" ? `Bo\xEEte Gmail audit\xE9e (${gmailAudit.exposedCount} alerte(s) s\xE9curit\xE9).` : "Connectez Gmail pour surveiller les alertes de s\xE9curit\xE9 en direct.",
        verdict: googleWorkspaceConnected && gmailAudit?.status === "connected" ? gmailAudit.exposedCount > 5 ? "partial" : "blocked" : "unconnected",
        metric: googleWorkspaceConnected && gmailAudit?.status === "connected" ? `${gmailAudit.privacyScore}%` : "\u2014",
        affectedItems: googleWorkspaceConnected ? [] : ["Gmail"],
        remediationAction: !googleWorkspaceConnected ? "connect_google" : void 0,
        remediationLabel: "Connecter"
      },
      {
        id: "sp_3",
        phaseLabel: "Filtres Web",
        defenseLayer: "Bouclier",
        mitreId: "T1204.001",
        attackerVector: "Redirection vers une page pi\xE9g\xE9e contenant traqueurs et scripts tiers.",
        defenseEvidence: profile.extensionEnabled && activeRuleCount >= 5 ? `${activeRuleCount}/${totalRuleCount} r\xE8gles anti-traqueurs MV3 actives.` : "Bouclier navigateur incomplet ou d\xE9sactiv\xE9.",
        verdict: profile.extensionEnabled && activeRuleCount >= 5 ? "blocked" : profile.extensionEnabled ? "partial" : "breached",
        metric: `${activeRuleCount}/${totalRuleCount}`,
        affectedItems: [],
        remediationAction: !profile.extensionEnabled || activeRuleCount < totalRuleCount ? "enable_extension_all" : void 0,
        remediationLabel: "Activer"
      },
      {
        id: "sp_4",
        phaseLabel: "Session 2FA",
        defenseLayer: "Acc\xE8s",
        mitreId: "T1078",
        attackerVector: "Exploitation des identifiants captur\xE9s sur une fausse page de connexion.",
        defenseEvidence: profile.twoFactorEnabled && (services.length === 0 || no2FAServices.length === 0) ? "Double authentification active \u2014 mot de passe seul insuffisant." : "Un ou plusieurs comptes vuln\xE9rables si le mot de passe est saisi.",
        verdict: profile.twoFactorEnabled && (services.length === 0 || no2FAServices.length === 0) ? "blocked" : profile.twoFactorEnabled ? "partial" : "breached",
        metric: profile.twoFactorEnabled ? "TOTP" : "Off",
        affectedItems: no2FAServices.map((s) => s.name),
        remediationAction: !profile.twoFactorEnabled ? "open_twofactor" : no2FAServices.length > 0 ? "enable_services_2fa" : void 0,
        remediationLabel: "Prot\xE9ger"
      }
    ];
  } else if (scenarioId === "tracker_profiling") {
    phases = [
      {
        id: "tp_1",
        phaseLabel: "Pubs & Stats",
        defenseLayer: "Navigation",
        mitreId: "T1592",
        attackerVector: "Injection de balises publicitaires et scripts d\u2019analyse comportementale.",
        defenseEvidence: profile.extensionEnabled && profile.extensionRules.ads && profile.extensionRules.analytics ? "Blocage publicitaire et analytique actif." : "Scripts publicitaires ou analytiques autoris\xE9s.",
        verdict: profile.extensionEnabled && profile.extensionRules.ads && profile.extensionRules.analytics ? "blocked" : profile.extensionEnabled ? "partial" : "breached",
        metric: profile.extensionEnabled && profile.extensionRules.ads ? "On" : "Off",
        affectedItems: [],
        remediationAction: !profile.extensionEnabled || !profile.extensionRules.ads || !profile.extensionRules.analytics ? "enable_extension_all" : void 0,
        remediationLabel: "Activer"
      },
      {
        id: "tp_2",
        phaseLabel: "Empreinte",
        defenseLayer: "Canvas / WebGL",
        mitreId: "T1592.004",
        attackerVector: "Calcul d\u2019une empreinte mat\xE9rielle unique (Canvas, WebGL, GPU, AudioContext).",
        defenseEvidence: profile.extensionEnabled && profile.extensionRules.fingerprinting ? "Protection anti-fingerprinting activ\xE9e." : "Empreinte navigateur expos\xE9e au pistage silencieux.",
        verdict: profile.extensionEnabled && profile.extensionRules.fingerprinting ? "blocked" : "breached",
        metric: profile.extensionEnabled && profile.extensionRules.fingerprinting ? "On" : "Off",
        affectedItems: [],
        remediationAction: !profile.extensionEnabled || !profile.extensionRules.fingerprinting ? "enable_extension_all" : void 0,
        remediationLabel: "Activer"
      },
      {
        id: "tp_3",
        phaseLabel: "Cookies",
        defenseLayer: "Tiers & Pixels",
        mitreId: "T1539",
        attackerVector: "Suivi inter-domaines via cookies tiers et pixels sociaux invisibles.",
        defenseEvidence: profile.extensionEnabled && profile.extensionRules.cookies && profile.extensionRules.social ? "Cookies tiers et pixels sociaux bloqu\xE9s." : "Pistage inter-sites partiellement actif.",
        verdict: profile.extensionEnabled && profile.extensionRules.cookies && profile.extensionRules.social ? "blocked" : profile.extensionEnabled && (profile.extensionRules.cookies || profile.extensionRules.social) ? "partial" : "breached",
        metric: profile.extensionEnabled && profile.extensionRules.cookies ? "On" : "Off",
        affectedItems: [],
        remediationAction: !profile.extensionEnabled || !profile.extensionRules.cookies || !profile.extensionRules.social ? "enable_extension_all" : void 0,
        remediationLabel: "Activer"
      },
      {
        id: "tp_4",
        phaseLabel: "Courtiers",
        defenseLayer: "RGPD Art. 17",
        mitreId: "T1589",
        attackerVector: "Revente de votre profil comportemental aupr\xE8s de data brokers.",
        defenseEvidence: brokers.length === 0 ? "Lancez un scan courtiers dans Vie priv\xE9e." : exposedBrokers.length === 0 ? "Aucun courtier en \xE9tat expos\xE9." : `${exposedBrokers.length} courtier(s) d\xE9tiennent encore votre profil.`,
        verdict: brokers.length === 0 ? "unconnected" : exposedBrokers.length === 0 ? "blocked" : "breached",
        metric: brokers.length === 0 ? "\u2014" : `${brokers.length - exposedBrokers.length}/${brokers.length}`,
        affectedItems: exposedBrokers.map((b) => b.name),
        remediationAction: exposedBrokers.length > 0 ? "remove_exposed_brokers" : void 0,
        remediationLabel: "Purger"
      }
    ];
  } else if (scenarioId === "osint_data_harvest") {
    phases = [
      {
        id: "os_1",
        phaseLabel: "Courtiers",
        defenseLayer: "RGPD Art. 17",
        mitreId: "T1589.002",
        attackerVector: "Achat ou scraping de fiches d\u2019identit\xE9 (adresse, t\xE9l\xE9phone, email) chez les courtiers.",
        defenseEvidence: brokers.length === 0 ? "Aucun courtier scann\xE9." : exposedBrokers.length === 0 ? "Toutes les fiches d\xE9tect\xE9es sont en cours d\u2019effacement ou supprim\xE9es." : `${exposedBrokers.length} fiche(s) encore expos\xE9e(s).`,
        verdict: brokers.length === 0 ? "unconnected" : exposedBrokers.length === 0 ? "blocked" : "breached",
        metric: brokers.length === 0 ? "\u2014" : `${brokers.length - exposedBrokers.length}/${brokers.length}`,
        affectedItems: exposedBrokers.map((b) => b.name),
        remediationAction: exposedBrokers.length > 0 ? "remove_exposed_brokers" : void 0,
        remediationLabel: "Purger"
      },
      {
        id: "os_2",
        phaseLabel: "Social",
        defenseLayer: "Visibilit\xE9",
        mitreId: "T1593.001",
        attackerVector: "Indexation par moteur de recherche de vos comptes sociaux publics.",
        defenseEvidence: socialAudits.length === 0 ? "Aucun r\xE9seau social audit\xE9." : unhardenedSocial.length === 0 ? "100% des param\xE8tres sociaux v\xE9rifi\xE9s et durcis." : `${unhardenedSocial.length} r\xE9glage(s) \xE0 verrouiller.`,
        verdict: socialAudits.length === 0 ? "unconnected" : unhardenedSocial.length === 0 ? "blocked" : "breached",
        metric: socialAudits.length === 0 ? "\u2014" : `${socialAudits.length - unhardenedSocial.length}/${socialAudits.length}`,
        affectedItems: unhardenedSocial.map((s) => s.platform),
        remediationAction: unhardenedSocial.length > 0 ? "harden_social_all" : void 0,
        remediationLabel: "Verrouiller"
      },
      {
        id: "os_3",
        phaseLabel: "Alertes",
        defenseLayer: "Fuites Dark Web",
        mitreId: "T1589.001",
        attackerVector: "Croisement d\u2019anciennes bases compromises pour reconstituer votre identit\xE9.",
        defenseEvidence: !hasMonitored ? "Ajoutez votre email pour activer la veille." : activeAlerts.length === 0 ? "Aucune alerte active non trait\xE9e." : `${activeAlerts.length} alerte(s) ouverte(s).`,
        verdict: !hasMonitored ? "unconnected" : activeAlerts.length === 0 ? "blocked" : "breached",
        metric: !hasMonitored ? "\u2014" : `${activeAlerts.length}`,
        affectedItems: activeAlerts.map((a) => a.source),
        remediationAction: activeAlerts.length > 0 ? "resolve_active_alerts" : void 0,
        remediationLabel: "R\xE9soudre"
      },
      {
        id: "os_4",
        phaseLabel: "Identifiants",
        defenseLayer: "Veille continue",
        mitreId: "T1589",
        attackerVector: "Exposition silencieuse d\u2019une adresse email non surveill\xE9e.",
        defenseEvidence: profile.monitoredIdentifiers.length > 0 ? `${profile.monitoredIdentifiers.length} adresse(s) sous surveillance active.` : "Aucune adresse email enregistr\xE9e en surveillance.",
        verdict: profile.monitoredIdentifiers.length > 0 ? "blocked" : "unconnected",
        metric: `${profile.monitoredIdentifiers.length}`,
        affectedItems: [],
        remediationAction: profile.monitoredIdentifiers.length === 0 ? "open_connect" : void 0,
        remediationLabel: "Ajouter"
      }
    ];
  } else {
    const driveAudit = googleServices.find((g) => g.id === "drive");
    const vaultInitialized = Boolean(profile.vaultVerifier) || vaultItems.length > 0;
    phases = [
      {
        id: "ce_1",
        phaseLabel: "Coffre E2EE",
        defenseLayer: "AES-256-GCM",
        mitreId: "T1555",
        attackerVector: "Infostealer tentant de lire les secrets stock\xE9s localement.",
        defenseEvidence: vaultInitialized ? `Coffre chiffr\xE9 AES-256-GCM actif (${vaultItems.length} \xE9l\xE9ment(s)).` : "Coffre chiffr\xE9 non initialis\xE9.",
        verdict: vaultInitialized ? "blocked" : "partial",
        metric: vaultInitialized ? `${vaultItems.length}` : "Off",
        affectedItems: [],
        remediationAction: !vaultInitialized ? "open_vault" : void 0,
        remediationLabel: "Cr\xE9er"
      },
      {
        id: "ce_2",
        phaseLabel: "Drive & Backup",
        defenseLayer: "Partages & Chiffrement",
        mitreId: "T1530",
        attackerVector: "Acc\xE8s \xE0 des liens de partage publics Drive ou perte de donn\xE9es sans sauvegarde chiffr\xE9e.",
        defenseEvidence: googleWorkspaceConnected && driveAudit?.status === "connected" ? `Score Drive ${driveAudit.privacyScore}% \xB7 Sauvegarde chiffr\xE9e ${driveBackupEnabled ? "active" : "manuelle"}.` : "Connectez Google Drive pour auditer vos partages et activer la sauvegarde chiffr\xE9e.",
        verdict: googleWorkspaceConnected && driveAudit?.status === "connected" ? driveAudit.privacyScore >= 75 ? "blocked" : "partial" : "unconnected",
        metric: googleWorkspaceConnected && driveAudit?.status === "connected" ? `${driveAudit.privacyScore}%` : "\u2014",
        affectedItems: [],
        remediationAction: !googleWorkspaceConnected ? "connect_google" : void 0,
        remediationLabel: "Connecter"
      },
      {
        id: "ce_3",
        phaseLabel: "2FA & FIDO2",
        defenseLayer: "TOTP / Cl\xE9 physique",
        mitreId: "T1078",
        attackerVector: "Tentative de synchronisation clandestine depuis un appareil tiers.",
        defenseEvidence: profile.twoFactorEnabled ? hardwareKeysCount > 0 ? "2FA + cl\xE9 mat\xE9rielle FIDO2 actives." : "2FA TOTP active." : "2FA d\xE9sactiv\xE9e.",
        verdict: profile.twoFactorEnabled ? "blocked" : "breached",
        metric: profile.twoFactorEnabled ? hardwareKeysCount > 0 ? "FIDO2" : "Actif" : "Off",
        affectedItems: [],
        remediationAction: !profile.twoFactorEnabled ? "open_twofactor" : void 0,
        remediationLabel: "Activer"
      },
      {
        id: "ce_4",
        phaseLabel: "Comptes",
        defenseLayer: "Isolation",
        mitreId: "T1098",
        attackerVector: "Mouvement lat\xE9ral d\u2019un compte cloud compromis vers vos autres services.",
        defenseEvidence: services.length === 0 ? "Aucun compte connect\xE9." : weakServices.length === 0 && reusedServices.length === 0 && no2FAServices.length === 0 ? "Isolation compl\xE8te : mots de passe uniques + 2FA sur tous les comptes." : "Mouvement lat\xE9ral possible via mots de passe faibles ou comptes sans 2FA.",
        verdict: services.length === 0 ? "unconnected" : weakServices.length === 0 && reusedServices.length === 0 && no2FAServices.length === 0 ? "blocked" : "partial",
        metric: services.length === 0 ? "\u2014" : `${services.length}`,
        affectedItems: [],
        remediationAction: services.length === 0 ? "open_connect" : weakServices.length > 0 || reusedServices.length > 0 ? "harden_passwords" : no2FAServices.length > 0 ? "enable_services_2fa" : void 0,
        remediationLabel: services.length === 0 ? "Ajouter" : "S\xE9curiser"
      }
    ];
  }
  const metrics = computePhaseScore(phases);
  return {
    scenario,
    ...metrics,
    phases
  };
}

// src/utils/fido2SyncWizard.ts
function evaluateFido2Redundancy(keys) {
  const totalKeys = keys.length;
  const verifiedCount = keys.filter(
    (k) => k.lastTestVerdict === "verified_hardware" || k.lastTestVerdict === "verified_presence"
  ).length;
  const hasCrossPlatform = keys.some((k) => k.attachment === "cross-platform");
  const hasPlatform = keys.some((k) => k.attachment === "platform");
  const transportSet = /* @__PURE__ */ new Set();
  for (const key of keys) {
    for (const t of key.transports || []) {
      const clean = t.trim().toLowerCase();
      if (clean) transportSet.add(clean);
    }
  }
  const distinctTransports = Array.from(transportSet).sort();
  if (totalKeys === 0) {
    return {
      level: "none",
      totalKeys: 0,
      verifiedCount: 0,
      hasCrossPlatform: false,
      hasPlatform: false,
      distinctTransports: [],
      scorePercent: 0,
      headlineFr: "Aucune cl\xE9 mat\xE9rielle synchronis\xE9e",
      guidanceFr: "Synchronisez une premi\xE8re cl\xE9 FIDO2, puis ajoutez une cl\xE9 de secours pour \xE9liminer tout risque de perte d\u2019acc\xE8s."
    };
  }
  if (totalKeys === 1) {
    return {
      level: "single",
      totalKeys: 1,
      verifiedCount,
      hasCrossPlatform,
      hasPlatform,
      distinctTransports,
      scorePercent: verifiedCount >= 1 ? 65 : 50,
      headlineFr: "Point unique de d\xE9faillance (1 cl\xE9)",
      guidanceFr: "En cas de perte ou de vol de cette cl\xE9, vous risquez un blocage. Synchronisez une cl\xE9 additionnelle de secours."
    };
  }
  const allTested = verifiedCount >= 2;
  if (allTested && (hasCrossPlatform || distinctTransports.length >= 2)) {
    return {
      level: "hardened",
      totalKeys,
      verifiedCount,
      hasCrossPlatform,
      hasPlatform,
      distinctTransports,
      scorePercent: 100,
      headlineFr: `Redondance mat\xE9rielle certifi\xE9e (${totalKeys} cl\xE9s)`,
      guidanceFr: "Vos cl\xE9s mat\xE9rielles distinctes sont synchronis\xE9es et test\xE9es cryptographiquement. Conservez la cl\xE9 de secours hors ligne."
    };
  }
  return {
    level: "redundant",
    totalKeys,
    verifiedCount,
    hasCrossPlatform,
    hasPlatform,
    distinctTransports,
    scorePercent: verifiedCount >= 1 ? 85 : 75,
    headlineFr: `Redondance active (${totalKeys} cl\xE9s)`,
    guidanceFr: verifiedCount < totalKeys ? "Testez chaque cl\xE9 avec un d\xE9fi 256 bits pour certifier sa signature mat\xE9rielle avant de la ranger." : "Redondance op\xE9rationnelle sur plusieurs cl\xE9s distinctes."
  };
}

// src/utils/zkBoundary.ts
var FORBIDDEN_ZK_KEYS = /* @__PURE__ */ new Set([
  "ciphertext",
  "iv",
  "salt",
  "twofactorsecret",
  "vaultverifier",
  "password",
  "passwords",
  "csvpassword",
  "rawpassword",
  "passphrase",
  "vaultpassphrase",
  "masterpassword",
  "totpsecret",
  "plaintextsecret",
  "secret",
  "secrets",
  "privatekey",
  "privatekeybase64",
  "clientprivatekey",
  "serverprivatekey",
  "presharedkey",
  "wgprivatekey",
  "shamirshare",
  "shamirshares",
  "share",
  "shares",
  "recoverycodes",
  "pinhash"
]);
var GOOGLE_API_KEY_RE = /AIzaSy[A-Za-z0-9_-]{33}/g;
var PEM_PRIVATE_KEY_RE = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g;
var VAULT_CIPHERTEXT_RE = /\bv2:[A-Za-z0-9+/=]{12,}/g;
var SEALED_TOTP_RE = /\benc\.[A-Za-z0-9+/=]{8,}\.[A-Za-z0-9+/=]{8,}\.[A-Za-z0-9+/=]{4,}/g;
var VAULT_VERIFIER_RE = /\bv2\.[A-Za-z0-9+/=]{12,}\.[A-Za-z0-9+/=]{8,}\.v2:[A-Za-z0-9+/=]{12,}/g;
var SHAMIR_SHARE_RE = /\bVG-S\d+(?:-\d+)?-[A-Za-z0-9+/=_-]{6,}/gi;
var WIREGUARD_PRIVATE_KEY_LINE_RE = /\b(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/=]{20,}/gi;
var PROVIDER_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj|ant)-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/g;
var JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
function redactStringSecrets(raw) {
  return raw.replace(GOOGLE_API_KEY_RE, "[REDACTED:google_api_key]").replace(PEM_PRIVATE_KEY_RE, "[REDACTED:private_key]").replace(VAULT_VERIFIER_RE, "[REDACTED:vault_verifier]").replace(SEALED_TOTP_RE, "[REDACTED:sealed_totp]").replace(VAULT_CIPHERTEXT_RE, "[REDACTED:ciphertext]").replace(SHAMIR_SHARE_RE, "[REDACTED:shamir_share]").replace(WIREGUARD_PRIVATE_KEY_LINE_RE, "[REDACTED:wireguard_key]").replace(PROVIDER_TOKEN_RE, "[REDACTED:provider_token]").replace(JWT_TOKEN_RE, "[REDACTED:jwt]");
}
function scanStringViolations(raw, path, out) {
  const checks = [
    { re: GOOGLE_API_KEY_RE, reason: "google_api_key" },
    { re: PEM_PRIVATE_KEY_RE, reason: "pem_private_key" },
    { re: VAULT_VERIFIER_RE, reason: "vault_verifier" },
    { re: SEALED_TOTP_RE, reason: "sealed_totp_secret" },
    { re: VAULT_CIPHERTEXT_RE, reason: "vault_ciphertext" },
    { re: SHAMIR_SHARE_RE, reason: "shamir_share" },
    { re: WIREGUARD_PRIVATE_KEY_LINE_RE, reason: "wireguard_private_key" },
    { re: PROVIDER_TOKEN_RE, reason: "provider_token" },
    { re: JWT_TOKEN_RE, reason: "jwt_token" }
  ];
  for (const { re, reason } of checks) {
    re.lastIndex = 0;
    if (re.test(raw)) {
      out.push({ path, reason });
    }
  }
}
function sanitizeMcpOutput(value, seen = /* @__PURE__ */ new WeakSet()) {
  if (value === null || value === void 0) return value;
  if (typeof value === "string") {
    return redactStringSecrets(value);
  }
  if (typeof value !== "object") return value;
  if (seen.has(value)) return void 0;
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMcpOutput(item, seen));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_ZK_KEYS.has(k.toLowerCase())) {
      continue;
    }
    out[k] = sanitizeMcpOutput(v, seen);
  }
  return out;
}
function scanZeroKnowledgeViolations(value, path = "$", out = [], seen = /* @__PURE__ */ new WeakSet()) {
  if (value === null || value === void 0) return out;
  if (typeof value === "string") {
    scanStringViolations(value, path, out);
    return out;
  }
  if (typeof value !== "object") return out;
  if (seen.has(value)) return out;
  seen.add(value);
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      scanZeroKnowledgeViolations(item, `${path}[${idx}]`, out, seen);
    });
    return out;
  }
  for (const [k, v] of Object.entries(value)) {
    const nextPath = `${path}.${k}`;
    if (FORBIDDEN_ZK_KEYS.has(k.toLowerCase()) && v !== void 0 && v !== null && v !== "") {
      out.push({ path: nextPath, reason: `forbidden_zk_key:${k}` });
    }
    scanZeroKnowledgeViolations(v, nextPath, out, seen);
  }
  return out;
}
function assertZeroKnowledgeBoundary(value) {
  const violations = scanZeroKnowledgeViolations(value);
  if (violations.length > 0) {
    const summary = violations.map((v) => `${v.path} (${v.reason})`).slice(0, 5).join(", ");
    throw new Error(`Zero-Knowledge boundary violation: ${summary}`);
  }
  return value;
}
export {
  ATTACK_SCENARIOS,
  DEFAULT_HUBPERSO_DOMAINS,
  FORBIDDEN_ZK_KEYS,
  PHISHING_VECTOR_LABELS_FR,
  THREAT_CATEGORY_LABELS_FR,
  assertZeroKnowledgeBoundary,
  buildAlertForensics,
  buildSentinelAlerts,
  buildSentinelSummaryFr,
  computeOverdueGdprDispatches,
  computeSecuritySummary,
  computeServiceHealth,
  diffSentinelSnapshots,
  evaluateAttackScenario,
  evaluateFido2Redundancy,
  evaluateHomeWifiPosture,
  evaluateWifiDevice,
  extractDarkWebJsonFromOutput,
  filterAndSortServices,
  gradeWebsiteSecurityHeaders,
  inspectUrlAndMessageLocal,
  isDisallowedPublicIp,
  isSameOriginRequest,
  isSuspiciousAutomatedAgentUa,
  issueSessionProofToken,
  mapReplyStatusToBrokerStatus,
  normalizeSentinelDomain,
  resolveBrokerDpoContact,
  sanitizeAgainstPromptInjection,
  sanitizeMcpOutput,
  scanZeroKnowledgeViolations,
  summarizeAccountsPortfolio,
  verifySessionProofToken,
  wrapUntrustedPromptData
};
