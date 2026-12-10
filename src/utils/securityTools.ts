/**
 * Pure local security inspection utilities:
 * 1. Structural Phishing URL & message inspector (IDN homographs, typosquatting, IP literals, etc.)
 * 2. Pure binary JPEG EXIF / APP1 metadata inspector (no external dependencies)
 * 3. Cryptographic SHA-256 / SHA-512 file integrity checker
 * 4. Browser fingerprint & surface audit
 */

import { timingSafeEqual } from './hardening';

// ============================================================================
// 1. Structural Phishing URL & Message Inspector
// ============================================================================

export interface PhishingSignal {
  code: string;
  label: string;
  detail: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface LocalPhishingReport {
  normalizedUrl: string | null;
  hostname: string | null;
  riskScore: number; // 0 (safe) .. 100 (high phishing risk)
  verdict: 'safe' | 'suspicious' | 'dangerous';
  signals: PhishingSignal[];
}

const KNOWN_BRANDS = [
  'google',
  'apple',
  'icloud',
  'microsoft',
  'paypal',
  'amazon',
  'netflix',
  'instagram',
  'facebook',
  'linkedin',
  'whatsapp',
  'binance',
  'coinbase',
  'revolut',
  'boursorama',
  'impots',
  'ameli',
  'chronopost',
  'laposte',
  'colissimo',
  'github',
  'proton',
  'stripe',
  'banquepopulaire',
  'creditagricole',
  'societegenerale',
];

const HIGH_RISK_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'icu',
  'buzz',
  'work',
  'support',
  'rest',
  'surf',
  'loan',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'ow.ly',
  'shorturl.at',
]);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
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

export function inspectUrlAndMessageLocal(
  rawUrl: string,
  messageText = ''
): LocalPhishingReport {
  const signals: PhishingSignal[] = [];
  let risk = 0;

  const trimmedUrl = rawUrl.trim();
  let normalizedUrl: string | null = null;
  let hostname: string | null = null;

  if (trimmedUrl) {
    if (/^(javascript|data|vbscript):/i.test(trimmedUrl)) {
      risk += 85;
      signals.push({
        code: 'DANGEROUS_SCHEME',
        label: 'Protocole exécutable bloqué',
        detail: 'Le lien utilise un protocole dangereux (javascript: ou data:).',
        severity: 'critical',
      });
    } else {
      const candidate = /^https?:\/\//i.test(trimmedUrl) ? trimmedUrl : `https://${trimmedUrl}`;
      try {
        const parsed = new URL(candidate);
        normalizedUrl = parsed.toString();
        hostname = parsed.hostname.toLowerCase();

        if (parsed.protocol === 'http:') {
          risk += 18;
          signals.push({
            code: 'NO_TLS',
            label: 'Connexion non chiffrée (HTTP)',
            detail: 'Les identifiants envoyés sur HTTP peuvent être interceptés.',
            severity: 'medium',
          });
        }

        if (parsed.username || parsed.password || trimmedUrl.includes('@')) {
          risk += 45;
          signals.push({
            code: 'AT_CREDENTIAL_TRICK',
            label: 'Usurpation par symbole @ dans l’URL',
            detail: 'Technique classique masquant le vrai domaine de destination après @.',
            severity: 'critical',
          });
        }

        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
          risk += 42;
          signals.push({
            code: 'IP_LITERAL_HOST',
            label: 'Adresse IP directe sans nom de domaine',
            detail: 'Les services légitimes n’utilisent pas d’IP brute pour les pages de connexion.',
            severity: 'critical',
          });
        }

        if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(trimmedUrl)) {
          risk += 45;
          signals.push({
            code: 'IDN_HOMOGRAPH',
            label: 'Attaque homographe / Punycode (xn--)',
            detail: 'Caractères Unicode imitant visuellement un domaine de confiance.',
            severity: 'critical',
          });
        }

        const labels = hostname.split('.').filter(Boolean);
        const tld = labels[labels.length - 1] || '';
        const regDomain = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || '';

        if (HIGH_RISK_TLDS.has(tld)) {
          risk += 24;
          signals.push({
            code: 'SUSPICIOUS_TLD',
            label: `Extension à haut risque (.${tld})`,
            detail: 'Extension fréquemment exploitée dans les campagnes d’hameçonnage.',
            severity: 'high',
          });
        }

        if (URL_SHORTENERS.has(hostname)) {
          risk += 20;
          signals.push({
            code: 'SHORTENED_URL',
            label: 'Raccourcisseur de lien opaque',
            detail: 'La destination finale réelle est masquée derrière une redirection.',
            severity: 'medium',
          });
        }

        if (labels.length >= 4) {
          risk += 22;
          signals.push({
            code: 'EXCESSIVE_SUBDOMAINS',
            label: `Sous-domaines imbriqués (${labels.length} niveaux)`,
            detail: `Le domaine racine réel est ${regDomain}.${tld}, pas le début du lien.`,
            severity: 'high',
          });
        }

        // Brand impersonation in subdomain or typosquatting in root domain
        const subdomainPart = labels.slice(0, -2).join('.');
        for (const brand of KNOWN_BRANDS) {
          if (subdomainPart.includes(brand) && regDomain !== brand) {
            risk += 42;
            signals.push({
              code: `SUBDOMAIN_IMPERSONATION_${brand.toUpperCase()}`,
              label: `Usurpation de marque « ${brand} » en sous-domaine`,
              detail: `Le lien mentionne ${brand} mais pointe vers ${regDomain}.${tld}.`,
              severity: 'critical',
            });
            break;
          }
          if (regDomain !== brand && regDomain.length >= 4) {
            const dist = levenshtein(regDomain, brand);
            const looksLikeBrand =
              (dist === 1 && brand.length >= 5) ||
              (regDomain.includes(brand) && regDomain.length > brand.length + 1);
            if (looksLikeBrand) {
              risk += 38;
              signals.push({
                code: `TYPOSQUAT_${brand.toUpperCase()}`,
                label: `Domaine sosie de « ${brand} »`,
                detail: `${regDomain}.${tld} imite de très près le domaine officiel ${brand}.`,
                severity: 'critical',
              });
              break;
            }
          }
        }

        if (/(login|verify|secure|update|confirm|wallet|suspension|facture|amende)/i.test(parsed.pathname + parsed.search)) {
          risk += 14;
          signals.push({
            code: 'SENSITIVE_PATH_LURE',
            label: 'Mot-clé sensible dans le chemin',
            detail: 'Le chemin demande une vérification, connexion ou régularisation.',
            severity: 'medium',
          });
        }
      } catch {
        risk += 20;
        signals.push({
          code: 'MALFORMED_URL',
          label: 'Format d’URL invalide ou obfusqué',
          detail: 'Impossible de résoudre proprement le nom d’hôte.',
          severity: 'medium',
        });
      }
    }
  }

  // Analyze suspicious message text (SMS / Email lures)
  const msg = messageText.trim();
  if (msg) {
    if (/(compte suspendu|action immédiate|24 heures|sous 24h|dernière relance|amende impayée|colis bloqué|carte bloquée|verify immediately|account suspended)/i.test(msg)) {
      risk += 28;
      signals.push({
        code: 'URGENCY_PRESSURE',
        label: 'Pression temporelle / urgence artificielle',
        detail: 'Formulation typique visant à vous faire cliquer sans réfléchir.',
        severity: 'high',
      });
    }
    if (/(code sms|code secret|rib|iban|carte bancaire|mot de passe|seed phrase|phrase de récupération|cvv)/i.test(msg)) {
      risk += 32;
      signals.push({
        code: 'CREDENTIAL_SOLICITATION',
        label: 'Demande de données hautement sensibles',
        detail: 'Un organisme légitime ne demande jamais vos codes secrets ou données bancaires par lien.',
        severity: 'critical',
      });
    }
  }

  const clamped = Math.min(100, risk);
  const verdict: LocalPhishingReport['verdict'] =
    clamped >= 55 ? 'dangerous' : clamped >= 25 ? 'suspicious' : 'safe';

  return {
    normalizedUrl,
    hostname,
    riskScore: clamped,
    verdict,
    signals,
  };
}

// ============================================================================
// 2. Binary JPEG EXIF / Metadata Inspector (Pure Uint8Array)
// ============================================================================

export interface ImageMetadataAudit {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  hasExifSegment: boolean;
  hasXmpOrIptc: boolean;
  hasGpsTag: boolean;
  detectedMarkers: string[];
  extractedStrings: string[];
}

export function inspectImageBinaryMetadata(
  bytes: Uint8Array,
  fileName: string,
  mimeType: string
): ImageMetadataAudit {
  const detectedMarkers: string[] = [];
  let hasExifSegment = false;
  let hasXmpOrIptc = false;
  let hasGpsTag = false;
  const extractedStrings: string[] = [];

  // Check JPEG SOI 0xFF 0xD8
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 < bytes.length) {
      if (bytes[offset] !== 0xff) break;
      const marker = bytes[offset + 1];
      if (marker === 0xda || marker === 0xd9) break; // SOS or EOI
      const segLen = (bytes[offset + 2] << 8) | bytes[offset + 3];
      if (segLen < 2 || offset + 2 + segLen > bytes.length) break;

      const payload = bytes.subarray(offset + 4, offset + 2 + segLen);
      const asciiPrefix = decodeAsciiSafe(payload.subarray(0, Math.min(32, payload.length)));

      if (marker === 0xe1) {
        if (asciiPrefix.startsWith('Exif')) {
          hasExifSegment = true;
          detectedMarkers.push('EXIF (APP1)');
          // Scan APP1 for GPS IFD pointer tag (0x8825) or ASCII GPS strings
          for (let i = 0; i + 1 < payload.length; i++) {
            if (
              (payload[i] === 0x88 && payload[i + 1] === 0x25) ||
              (payload[i] === 0x25 && payload[i + 1] === 0x88)
            ) {
              hasGpsTag = true;
              break;
            }
          }
          const readable = extractPrintableTokens(payload);
          for (const t of readable.slice(0, 6)) {
            if (!extractedStrings.includes(t)) extractedStrings.push(t);
          }
        } else if (asciiPrefix.includes('http://ns.adobe.com/xap')) {
          hasXmpOrIptc = true;
          detectedMarkers.push('XMP (Adobe)');
        }
      } else if (marker === 0xed) {
        hasXmpOrIptc = true;
        detectedMarkers.push('IPTC / Photoshop (APP13)');
      } else if (marker === 0xfe) {
        detectedMarkers.push('Commentaire JPEG (COM)');
        const comment = decodeAsciiSafe(payload.subarray(0, 80)).trim();
        if (comment) extractedStrings.push(comment);
      }

      offset += 2 + segLen;
    }
  } else if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    // PNG chunks: look for eXIf, tEXt, iTXt, zTXt
    let offset = 8;
    while (offset + 12 <= bytes.length) {
      const chunkLen =
        ((bytes[offset] << 24) |
          (bytes[offset + 1] << 16) |
          (bytes[offset + 2] << 8) |
          bytes[offset + 3]) >>>
        0;
      const type = decodeAsciiSafe(bytes.subarray(offset + 4, offset + 8));
      if (type === 'eXIf') {
        hasExifSegment = true;
        detectedMarkers.push('PNG eXIf');
      } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
        hasXmpOrIptc = true;
        if (!detectedMarkers.includes(`PNG ${type}`)) detectedMarkers.push(`PNG ${type}`);
      }
      if (type === 'IEND' || offset + 12 + chunkLen > bytes.length) break;
      offset += 12 + chunkLen;
    }
  }

  return {
    fileName,
    mimeType,
    sizeBytes: bytes.length,
    hasExifSegment,
    hasXmpOrIptc,
    hasGpsTag,
    detectedMarkers,
    extractedStrings: extractedStrings.slice(0, 6),
  };
}

function decodeAsciiSafe(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += b >= 32 && b <= 126 ? String.fromCharCode(b) : ' ';
  }
  return out;
}

function extractPrintableTokens(bytes: Uint8Array): string[] {
  const text = decodeAsciiSafe(bytes);
  const matches = text.match(/(?:Apple|iPhone|Samsung|Canon|Nikon|Sony|Google|Pixel|Fujifilm|Adobe|Photoshop|Lightroom|\d{4}:\d{2}:\d{2}\s\d{2}:\d{2}:\d{2})[A-Za-z0-9 ._/-]{0,30}/g);
  return matches ? Array.from(new Set(matches.map((s) => s.trim()))).slice(0, 6) : [];
}

// ============================================================================
// 3. Cryptographic File Integrity Hash (SHA-256 & SHA-512)
// ============================================================================

export async function computeBufferHashes(
  buffer: ArrayBuffer
): Promise<{ sha256: string; sha512: string }> {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.subtle) {
    throw new Error('Web Crypto API indisponible.');
  }
  const [d256, d512] = await Promise.all([
    cryptoApi.subtle.digest('SHA-256', buffer),
    cryptoApi.subtle.digest('SHA-512', buffer),
  ]);
  const toHex = (buf: ArrayBuffer) =>
    Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  return {
    sha256: toHex(d256),
    sha512: toHex(d512),
  };
}

export function verifyHashConstantTime(actualHex: string, expectedHex: string): boolean {
  const cleanActual = actualHex.trim().toLowerCase();
  const cleanExpected = expectedHex.trim().toLowerCase();
  if (!cleanExpected || !/^[a-f0-9]{64,128}$/.test(cleanExpected)) return false;
  return timingSafeEqual(cleanActual, cleanExpected);
}

// ============================================================================
// 4. Live Browser Fingerprint & Surface Audit
// ============================================================================

export interface BrowserFingerprintAudit {
  privacyScore: number; // 0..100
  signals: Array<{
    label: string;
    value: string;
    risk: 'low' | 'medium' | 'high';
  }>;
}

export function auditBrowserFingerprintSurface(): BrowserFingerprintAudit {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return { privacyScore: 70, signals: [] };
  }

  const nav = navigator as Navigator & {
    deviceMemory?: number;
    globalPrivacyControl?: boolean;
  };
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Inconnu';
  const cores = navigator.hardwareConcurrency || 0;
  const dpr = window.devicePixelRatio || 1;
  const gpc = Boolean(nav.globalPrivacyControl);
  const dnt = navigator.doNotTrack === '1';
  const cookiesEnabled = navigator.cookieEnabled;

  const signals: BrowserFingerprintAudit['signals'] = [
    {
      label: 'Global Privacy Control (GPC)',
      value: gpc ? 'Actif' : 'Inactif',
      risk: gpc ? 'low' : 'medium',
    },
    {
      label: 'Signal Do Not Track',
      value: dnt ? 'Envoyé' : 'Absent',
      risk: dnt ? 'low' : 'low',
    },
    {
      label: 'Fuseau & langue',
      value: `${tz} · ${navigator.language}`,
      risk: 'medium',
    },
    {
      label: 'Empreinte écran & matériel',
      value: `${window.screen.width}×${window.screen.height} @${dpr}x · ${cores} cœurs`,
      risk: cores > 8 ? 'medium' : 'low',
    },
    {
      label: 'Cookies navigateur',
      value: cookiesEnabled ? 'Autorisés' : 'Bloqués',
      risk: cookiesEnabled ? 'medium' : 'low',
    },
  ];

  let score = 88;
  if (!gpc) score -= 12;
  if (cookiesEnabled) score -= 8;
  if (cores > 8) score -= 6;
  return {
    privacyScore: Math.max(30, Math.min(100, score)),
    signals,
  };
}
