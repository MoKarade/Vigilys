/**
 * Real Cryptographic Shamir's Secret Sharing over GF(256) + Offline Emergency Kit.
 *
 * Implements finite-field polynomial evaluation and Lagrange interpolation at x = 0
 * over GF(2^8) using the standard AES / Rijndael irreducible polynomial
 * x^8 + x^4 + x^3 + x + 1 (0x11b).
 *
 * Security property (Information-Theoretic):
 * - Any k - 1 shares reveal mathematically ZERO bits of information about the secret.
 * - Any k distinct shares reconstruct the exact UTF-8 secret 100% offline.
 */

export interface ShamirShare {
  index: number; // 1..n
  threshold: number; // k
  total: number; // n
  code: string; // VG-S<k>-<n>-<i>-<hex>-<crc4>
}

export interface OfflineEmergencyKitParams {
  displayName: string;
  email: string;
  localSecretKey: string;
  driveFolderName: string;
  lastBackupFileName: string | null;
  hardwareKeyLabels: string[];
  generatedAtIso?: string;
}

// ============================================================================
// GF(256) Finite Field Arithmetic (AES polynomial 0x11b, generator 0x03)
// ============================================================================

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    // Multiply by generator 0x03 in GF(2^8) mod 0x11b: x = (x * 2) ^ x
    const x2 = (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x = (x2 ^ x) & 0xff;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error('Division par zéro dans GF(256).');
  if (a === 0) return 0;
  return GF_EXP[(GF_LOG[a] - GF_LOG[b] + 255) % 255];
}

function evalPoly(coeffs: Uint8Array, x: number): number {
  // Horner's method in GF(256)
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = gfMul(acc, x) ^ coeffs[i];
  }
  return acc;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Encodage hexadécimal de part invalide.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function shortChecksumHex(bytes: Uint8Array): string {
  // Lightweight FNV-1a 16-bit integrity tag to catch copy/paste typos immediately
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return ((h ^ (h >>> 16)) & 0xffff).toString(16).padStart(4, '0').toUpperCase();
}

/**
 * Splits a UTF-8 secret into `totalShares` mathematical shares where ANY
 * `threshold` shares reconstruct the exact secret and `threshold - 1` reveal nothing.
 */
export function splitSecretShamir(
  secretText: string,
  totalShares = 3,
  threshold = 2
): ShamirShare[] {
  const trimmed = secretText.trim();
  if (trimmed.length < 4) {
    throw new Error('Le secret à partager doit contenir au moins 4 caractères.');
  }
  if (
    !Number.isInteger(threshold) ||
    !Number.isInteger(totalShares) ||
    threshold < 2 ||
    totalShares < threshold ||
    totalShares > 255
  ) {
    throw new Error('Paramètres de seuil invalides (2 <= seuil <= total <= 255).');
  }

  const secretBytes = new TextEncoder().encode(trimmed);
  const cryptoApi = globalThis.crypto;
  const shareBuffers = Array.from({ length: totalShares }, () => new Uint8Array(secretBytes.length));
  const coeffs = new Uint8Array(threshold);

  for (let byteIdx = 0; byteIdx < secretBytes.length; byteIdx++) {
    coeffs[0] = secretBytes[byteIdx];
    const rand = new Uint8Array(threshold - 1);
    cryptoApi.getRandomValues(rand);
    for (let c = 1; c < threshold; c++) {
      // Uniform random byte in GF(256), including 0, for information-theoretic secrecy
      coeffs[c] = rand[c - 1];
    }

    for (let s = 0; s < totalShares; s++) {
      const x = s + 1;
      shareBuffers[s][byteIdx] = evalPoly(coeffs, x);
    }
  }

  // Wipe temporary polynomial coefficients
  coeffs.fill(0);

  return shareBuffers.map((buf, idx) => {
    const shareIndex = idx + 1;
    const hex = bytesToHex(buf);
    const tag = shortChecksumHex(new Uint8Array([threshold, totalShares, shareIndex, ...buf]));
    return {
      index: shareIndex,
      threshold,
      total: totalShares,
      code: `VG-S${threshold}-${totalShares}-${shareIndex}-${hex}-${tag}`,
    };
  });
}

interface ParsedShamirShare {
  threshold: number;
  total: number;
  index: number;
  data: Uint8Array;
}

function parseShamirShareCode(raw: string): ParsedShamirShare {
  const clean = raw.trim().toUpperCase();
  const modernMatch = /^VG-S(\d+)-(\d+)-(\d+)-([0-9A-F]+)-([0-9A-F]{4})$/.exec(clean);
  const legacyMatch = modernMatch
    ? null
    : /^VG-S(\d)(\d+)-(\d+)-([0-9A-F]+)-([0-9A-F]{4})$/.exec(clean);
  const match = modernMatch ?? legacyMatch;
  if (!match) {
    throw new Error('Format de part Shamir non reconnu (attendu : VG-S2-3-1-... ou VG-S23-1-...).');
  }
  const threshold = Number(match[1]);
  const total = Number(match[2]);
  const index = Number(match[3]);
  if (threshold < 2 || total < threshold || total > 255) {
    throw new Error(`Paramètres de seuil invalides dans la part #${index}.`);
  }
  const data = hexToBytes(match[4]);
  const expectedTag = shortChecksumHex(new Uint8Array([threshold, total, index, ...data]));
  if (expectedTag !== match[5]) {
    throw new Error(`La part #${index} est corrompue ou mal recopiée (échec contrôle d’intégrité).`);
  }
  if (index < 1 || index > total) {
    throw new Error(`Indice de part invalide (#${index}).`);
  }
  return { threshold, total, index, data };
}

/**
 * Reconstructs the original secret from at least `threshold` valid Shamir shares
 * using Lagrange interpolation at x = 0 in GF(256).
 */
export function reconstructSecretShamir(shareCodes: string[]): string {
  const nonEmpty = shareCodes.map((s) => s.trim()).filter(Boolean);
  if (nonEmpty.length < 2) {
    throw new Error('Saisissez au moins 2 parts Shamir distinctes pour reconstituer le secret.');
  }

  const parsed = nonEmpty.map(parseShamirShareCode);
  const { threshold, total } = parsed[0];
  const expectedLength = parsed[0].data.length;

  const seenIndices = new Set<number>();
  for (const p of parsed) {
    if (p.threshold !== threshold || p.total !== total || p.data.length !== expectedLength) {
      throw new Error('Les parts fournies ne proviennent pas du même fractionnement.');
    }
    if (seenIndices.has(p.index)) {
      throw new Error(`La part #${p.index} a été saisie en double : utilisez des parts distinctes.`);
    }
    seenIndices.add(p.index);
  }

  if (parsed.length < threshold) {
    throw new Error(
      `Seuil insuffisant : ${parsed.length} part${parsed.length > 1 ? 's' : ''} fournie${parsed.length > 1 ? 's' : ''}, ${threshold} parts requises.`
    );
  }

  const active = parsed.slice(0, threshold);
  const output = new Uint8Array(expectedLength);

  // Precompute Lagrange basis weights L_j(0) in GF(256)
  const weights = new Uint8Array(active.length);
  for (let j = 0; j < active.length; j++) {
    let num = 1;
    let den = 1;
    const xj = active[j].index;
    for (let m = 0; m < active.length; m++) {
      if (m === j) continue;
      const xm = active[m].index;
      // In GF(2^8), 0 - xm = xm and xj - xm = xj ^ xm
      num = gfMul(num, xm);
      den = gfMul(den, xj ^ xm);
    }
    weights[j] = gfDiv(num, den);
  }

  for (let byteIdx = 0; byteIdx < expectedLength; byteIdx++) {
    let value = 0;
    for (let j = 0; j < active.length; j++) {
      value ^= gfMul(active[j].data[byteIdx], weights[j]);
    }
    output[byteIdx] = value;
  }

  return new TextDecoder('utf-8', { fatal: false }).decode(output);
}

/**
 * Generates an offline, paper-ready Emergency Recovery Kit sheet.
 * Deliberately leaves blank handwriting lines for the user's master passphrase
 * so no raw passphrase ever appears in digital exports.
 */
export function buildOfflineEmergencyKitText(params: OfflineEmergencyKitParams): string {
  const dateFr = new Date(params.generatedAtIso || Date.now()).toLocaleDateString('fr-FR', {
    day: '2-digit',
    month: 'long',
    year: 'numeric',
  });
  const keysList =
    params.hardwareKeyLabels.length > 0
      ? params.hardwareKeyLabels.join(', ')
      : 'Aucune clé physique enregistrée (recommandé : 2 clés YubiKey / Titan)';

  return `====================================================================
VIGILYS — FICHE DE SECOURS HORS-LIGNE (KIT DE SURVIE NUMÉRIQUE)
À imprimer et conserver dans un lieu physique sûr — ne pas stocker en clair sur Internet
====================================================================

Date de création        : ${dateFr}
Titulaire               : ${params.displayName || 'Non renseigné'}
Compte principal        : ${params.email || 'Local uniquement'}
Clé Secrète Locale 128b : ${params.localSecretKey}
Dossier Google Drive    : ${params.driveFolderName}
Dernière sauvegarde     : ${params.lastBackupFileName || 'Aucune sauvegarde Drive enregistrée'}
Clés physiques FIDO2    : ${keysList}

--------------------------------------------------------------------
1. PHRASE MAÎTRESSE (À ÉCRIRE UNIQUEMENT AU STYLO CI-DESSOUS)
--------------------------------------------------------------------
Phrase maîtresse coffre : __________________________________________

Code PIN local          : ______

Clé chiffrement Drive   : __________________________________________

--------------------------------------------------------------------
2. EMPLACEMENT DE VOS PARTS DE SECRET DE SHAMIR (2 SUR 3)
--------------------------------------------------------------------
Part #1 (Domicile / coffre)    : ___________________________________
Part #2 (Proche de confiance)  : ___________________________________
Part #3 (Bureau / banque)      : ___________________________________

--------------------------------------------------------------------
3. EN CAS DE VOL, PERTE OU URGENCE NUMÉRIQUE
--------------------------------------------------------------------
- Localiser / effacer Google   : https://myaccount.google.com/find-your-phone
- Localiser / effacer Apple    : https://www.icloud.com/find
- Assistance officielle France : https://www.cybermalveillance.gouv.fr
- Fraude bancaire (Perceval)   : https://www.service-public.fr/particuliers/vosdroits/N31138
- Plainte en ligne (THÉSÉE)    : https://www.service-public.fr/particuliers/vosdroits/N31138
- Restauration Vigilys         : Outils -> Coffre -> Restaurer depuis Google Drive
`;
}
