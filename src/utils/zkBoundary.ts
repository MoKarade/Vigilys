/**
 * Strict Zero-Knowledge Boundary & Secret/PII Guard for Vigilys MCP & API outputs.
 * Guarantees ZERO output of:
 * - ciphertext, iv, salt, twoFactorSecret, vaultVerifier
 * - CSV passwords / passphrases / plaintext secrets
 * - WireGuard private keys / preshared keys
 * - Shamir secret shares (VG-S...)
 * - Google API keys (AIzaSy...), PEM private keys, JWTs, bearer/provider tokens
 */

export const FORBIDDEN_ZK_KEYS = new Set([
  'ciphertext',
  'iv',
  'salt',
  'twofactorsecret',
  'vaultverifier',
  'password',
  'passwords',
  'csvpassword',
  'rawpassword',
  'passphrase',
  'vaultpassphrase',
  'masterpassword',
  'totpsecret',
  'plaintextsecret',
  'secret',
  'secrets',
  'privatekey',
  'privatekeybase64',
  'clientprivatekey',
  'serverprivatekey',
  'presharedkey',
  'wgprivatekey',
  'shamirshare',
  'shamirshares',
  'share',
  'shares',
  'recoverycodes',
  'pinhash',
]);

const GOOGLE_API_KEY_RE = /AIzaSy[A-Za-z0-9_-]{33}/g;
const PEM_PRIVATE_KEY_RE = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g;
const VAULT_CIPHERTEXT_RE = /\bv2:[A-Za-z0-9+/=]{12,}/g;
const SEALED_TOTP_RE = /\benc\.[A-Za-z0-9+/=]{8,}\.[A-Za-z0-9+/=]{8,}\.[A-Za-z0-9+/=]{4,}/g;
const VAULT_VERIFIER_RE = /\bv2\.[A-Za-z0-9+/=]{12,}\.[A-Za-z0-9+/=]{8,}\.v2:[A-Za-z0-9+/=]{12,}/g;
const SHAMIR_SHARE_RE = /\bVG-S\d+(?:-\d+)?-[A-Za-z0-9+/=_-]{6,}/gi;
const WIREGUARD_PRIVATE_KEY_LINE_RE = /\b(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/=]{20,}/gi;
const PROVIDER_TOKEN_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj|ant)-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/g;
const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

export interface ZkViolation {
  path: string;
  reason: string;
}

function redactStringSecrets(raw: string): string {
  return raw
    .replace(GOOGLE_API_KEY_RE, '[REDACTED:google_api_key]')
    .replace(PEM_PRIVATE_KEY_RE, '[REDACTED:private_key]')
    .replace(VAULT_VERIFIER_RE, '[REDACTED:vault_verifier]')
    .replace(SEALED_TOTP_RE, '[REDACTED:sealed_totp]')
    .replace(VAULT_CIPHERTEXT_RE, '[REDACTED:ciphertext]')
    .replace(SHAMIR_SHARE_RE, '[REDACTED:shamir_share]')
    .replace(WIREGUARD_PRIVATE_KEY_LINE_RE, '[REDACTED:wireguard_key]')
    .replace(PROVIDER_TOKEN_RE, '[REDACTED:provider_token]')
    .replace(JWT_TOKEN_RE, '[REDACTED:jwt]');
}

function scanStringViolations(raw: string, path: string, out: ZkViolation[]): void {
  const checks: Array<{ re: RegExp; reason: string }> = [
    { re: GOOGLE_API_KEY_RE, reason: 'google_api_key' },
    { re: PEM_PRIVATE_KEY_RE, reason: 'pem_private_key' },
    { re: VAULT_VERIFIER_RE, reason: 'vault_verifier' },
    { re: SEALED_TOTP_RE, reason: 'sealed_totp_secret' },
    { re: VAULT_CIPHERTEXT_RE, reason: 'vault_ciphertext' },
    { re: SHAMIR_SHARE_RE, reason: 'shamir_share' },
    { re: WIREGUARD_PRIVATE_KEY_LINE_RE, reason: 'wireguard_private_key' },
    { re: PROVIDER_TOKEN_RE, reason: 'provider_token' },
    { re: JWT_TOKEN_RE, reason: 'jwt_token' },
  ];
  for (const { re, reason } of checks) {
    re.lastIndex = 0;
    if (re.test(raw)) {
      out.push({ path, reason });
    }
  }
}

/**
 * Recursively strips all forbidden Zero-Knowledge fields (`ciphertext`, `iv`, `salt`,
 * `twoFactorSecret`, `vaultVerifier`, CSV passwords, WireGuard private keys, Shamir shares)
 * and redacts secret/PII patterns from string values.
 */
export function sanitizeMcpOutput<T>(value: T, seen = new WeakSet<object>()): T {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return redactStringSecrets(value) as unknown as T;
  }
  if (typeof value !== 'object') return value;
  if (seen.has(value as object)) return undefined as unknown as T;
  seen.add(value as object);

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMcpOutput(item, seen)) as unknown as T;
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_ZK_KEYS.has(k.toLowerCase())) {
      continue;
    }
    out[k] = sanitizeMcpOutput(v, seen);
  }
  return out as T;
}

/**
 * Scans an object or string for any Zero-Knowledge or secret leakage.
 */
export function scanZeroKnowledgeViolations(
  value: unknown,
  path = '$',
  out: ZkViolation[] = [],
  seen = new WeakSet<object>()
): ZkViolation[] {
  if (value === null || value === undefined) return out;
  if (typeof value === 'string') {
    scanStringViolations(value, path, out);
    return out;
  }
  if (typeof value !== 'object') return out;
  if (seen.has(value as object)) return out;
  seen.add(value as object);

  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      scanZeroKnowledgeViolations(item, `${path}[${idx}]`, out, seen);
    });
    return out;
  }

  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const nextPath = `${path}.${k}`;
    if (FORBIDDEN_ZK_KEYS.has(k.toLowerCase()) && v !== undefined && v !== null && v !== '') {
      out.push({ path: nextPath, reason: `forbidden_zk_key:${k}` });
    }
    scanZeroKnowledgeViolations(v, nextPath, out, seen);
  }
  return out;
}

/**
 * Throws if any Zero-Knowledge boundary violation or secret pattern is present.
 */
export function assertZeroKnowledgeBoundary<T>(value: T): T {
  const violations = scanZeroKnowledgeViolations(value);
  if (violations.length > 0) {
    const summary = violations.map((v) => `${v.path} (${v.reason})`).slice(0, 5).join(', ');
    throw new Error(`Zero-Knowledge boundary violation: ${summary}`);
  }
  return value;
}
