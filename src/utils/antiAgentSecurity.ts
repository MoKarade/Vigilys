/**
 * Pure Anti-AI-Agent, Anti-Prompt-Injection & Cryptographic Session Integrity Hardening.
 * Protects Vigilys APIs and Gemini prompts against:
 * 1. Hidden Unicode Tag-block prompt injection (U+E0000..U+E007F) & BiDi / zero-width steganography
 * 2. Cross-Origin & Automated Bot/Agent direct API scraping (HMAC-SHA256 IP-bound ephemeral session tokens)
 * 3. Header spoofing & replay attacks
 */

import crypto from 'node:crypto';

// Ephemeral per-process 256-bit HMAC key (never persisted, rotated on restart)
const SESSION_HMAC_SECRET = process.env.VIGILYS_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 15 * 60 * 1000; // 15 minutes

/**
 * Strips invisible prompt-injection vectors used by adversarial AI agents:
 * - Unicode Tag characters (U+E0000..U+E007F) & variation selectors supplement
 * - Zero-width spaces/joiners/marks (U+200B..U+200F, U+2060..U+206F, U+FEFF)
 * - Invisible filler/format chars (U+00AD, U+180E, U+2800, U+3164)
 * - Bidirectional override/isolate controls (U+202A..U+202E, U+2066..U+2069)
 * - ASCII control chars (0x00..0x1F, 0x7F)
 * Collapses whitespace before truncating to maxLen.
 */
export function sanitizeAgainstPromptInjection(raw: unknown, maxLen: number): string {
  if (typeof raw !== 'string' || maxLen <= 0) return '';
  let cleaned = '';
  let prevWasSpace = false;

  for (const ch of raw) {
    const cp = ch.codePointAt(0) ?? 0;
    // Block Unicode Tag block (U+E0000..U+E007F) & variation selectors supplement
    if (cp >= 0xe0000 && cp <= 0xe01ef) continue;
    // Block BiDi override, zero-width, and invisible filler stealth characters
    if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x206f) ||
      cp === 0xfeff ||
      cp === 0x00ad ||
      cp === 0x180e ||
      cp === 0x2800 ||
      cp === 0x3164
    ) {
      continue;
    }
    // Replace ASCII control chars & whitespace with a single collapsed space
    if (cp <= 0x1f || cp === 0x7f || /\s/.test(ch)) {
      if (cleaned.length > 0 && !prevWasSpace) {
        cleaned += ' ';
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

/**
 * Wraps untrusted user data in a random cryptographic nonce boundary so adversarial strings
 * inside emails, URLs, or messages cannot break out of the data fence and hijack LLM instructions.
 */
export function wrapUntrustedPromptData(payload: unknown): {
  boundary: string;
  block: string;
} {
  const boundary = `UNTRUSTED_DATA_${crypto.randomBytes(8).toString('hex')}`;
  const rawJson = JSON.stringify(payload) ?? 'null';
  const serialized = rawJson.replace(new RegExp(boundary, 'g'), '');
  return {
    boundary,
    block: `<${boundary}>\n${serialized}\n</${boundary}>`,
  };
}

/**
 * Issues a short-lived HMAC-SHA256 session proof bound to client IP & User-Agent hash.
 */
export function issueSessionProofToken(clientIp: string, userAgent: string): {
  token: string;
  expiresAt: number;
} {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + SESSION_TTL_MS;
  const nonce = crypto.randomBytes(12).toString('base64url');
  const uaHash = crypto.createHash('sha256').update(userAgent.slice(0, 200)).digest('base64url').slice(0, 16);
  const ipHash = crypto.createHash('sha256').update(clientIp.slice(0, 80)).digest('base64url').slice(0, 16);
  const payload = `${issuedAt}.${expiresAt}.${nonce}.${ipHash}.${uaHash}`;
  const sig = crypto.createHmac('sha256', SESSION_HMAC_SECRET).update(payload).digest('base64url');
  return {
    token: `${payload}.${sig}`,
    expiresAt,
  };
}

/**
 * Verifies the HMAC-SHA256 session proof in constant time and enforces expiration + IP/UA binding.
 */
export function verifySessionProofToken(
  token: string | undefined,
  clientIp: string,
  userAgent: string
): boolean {
  if (!token || typeof token !== 'string' || token.length > 300) return false;
  const parts = token.split('.');
  if (parts.length !== 6) return false;
  const [issuedAtStr, expiresAtStr, nonce, ipHash, uaHash, sig] = parts;
  const expiresAt = Number(expiresAtStr);
  if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) return false;

  const expectedIpHash = crypto
    .createHash('sha256')
    .update(clientIp.slice(0, 80))
    .digest('base64url')
    .slice(0, 16);
  const expectedUaHash = crypto
    .createHash('sha256')
    .update(userAgent.slice(0, 200))
    .digest('base64url')
    .slice(0, 16);

  if (ipHash !== expectedIpHash || uaHash !== expectedUaHash) return false;

  const payload = `${issuedAtStr}.${expiresAtStr}.${nonce}.${ipHash}.${uaHash}`;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_HMAC_SECRET)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

const AUTOMATED_AGENT_UA_REGEX =
  /(python-requests|python-urllib|httpx|aiohttp|scrapy|selenium|puppeteer|langchain|autogpt|crewai|openai-agent|anthropic-agent|sqlmap|nikto|nmap|masscan|burpsuite|nuclei|gobuster|ffuf|zgrab)/i;

export function isSuspiciousAutomatedAgentUa(userAgent: string): boolean {
  if (!userAgent || userAgent.trim().length < 6) return true;
  return AUTOMATED_AGENT_UA_REGEX.test(userAgent);
}

/**
 * Verifies Same-Origin on browser-originated state-changing API calls (CSRF / cross-origin agent protection).
 * When Origin is absent, checks Sec-Fetch-Site if provided (blocks cross-site / same-site requests).
 */
export function isSameOriginRequest(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  secFetchSite?: string | undefined
): boolean {
  const normalizedSecFetchSite =
    typeof secFetchSite === 'string' ? secFetchSite.trim().toLowerCase() : '';
  if (normalizedSecFetchSite && normalizedSecFetchSite !== 'same-origin') {
    return false;
  }
  if (!originHeader) return true; // Non-CORS same-origin or server health calls checked separately by session proof
  if (!hostHeader) return false;
  try {
    const parsed = new URL(originHeader);
    return parsed.host.toLowerCase() === hostHeader.toLowerCase();
  } catch {
    return false;
  }
}
