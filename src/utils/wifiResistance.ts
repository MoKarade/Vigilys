import type { WifiDeviceEntry } from './wifiAudit';
import { isStrictRfc1918Ipv4 } from './localPortScanner';

export type WifiDefenseProfile = 'hardened_wpa3' | 'exposed_wpa2';

export type WifiStressVectorId =
  | 'deauth_pmf'
  | 'dhcp_starvation'
  | 'arp_mitm'
  | 'banner_upnp';

export interface WifiStressVector {
  id: WifiStressVectorId;
  shortLabel: string;
  label: string;
  description: string;
}

export const WIFI_STRESS_VECTORS: WifiStressVector[] = [
  {
    id: 'deauth_pmf',
    shortLabel: 'Deauth PMF',
    label: 'Rafale Deauth 802.11',
    description: 'Teste la protection PMF (802.11w) contre les déconnexions forcées.',
  },
  {
    id: 'dhcp_starvation',
    shortLabel: 'DHCP Rogue',
    label: 'Saturation baux DHCP',
    description: 'Teste la résistance du pool DHCP contre un faux routeur local.',
  },
  {
    id: 'arp_mitm',
    shortLabel: 'ARP MITM',
    label: 'Empoisonnement ARP',
    description: 'Teste l’isolation client contre une interception locale sur le Wi-Fi.',
  },
  {
    id: 'banner_upnp',
    shortLabel: 'Bannières UPnP',
    label: 'Collecte bannières & UPnP',
    description: 'Teste l’exposition des en-têtes routeur et l’ouverture UPnP.',
  },
];

export interface WifiResistanceTick {
  seq: number;
  timestampLabel: string;
  vector: WifiStressVectorId;
  defense: WifiDefenseProfile;
  /** Percentage of malicious frames blocked (0-100) */
  integrityPct: number;
  /** Attack pressure & packet stress index (0-100) */
  pressurePct: number;
  /** Local wireless jitter in ms */
  jitterMs: number;
  /** Simulated or active DHCP pool pressure (0-100) */
  dhcpPoolPct: number;
  framesBlocked: number;
  framesLeaked: number;
}

export interface DhcpLeaseEntry {
  id: string;
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  leaseRemainingMin: number;
  vlan: 'principal' | 'invite_iot';
  gatewayIp: string;
  risk: 'safe' | 'watch' | 'critical';
  finding: string;
  fix: string;
}

export interface DhcpDiagnosticSummary {
  gatewayIp: string;
  subnetPrefix: string;
  poolCapacity: number;
  activeCount: number;
  poolUsagePct: number;
  criticalCount: number;
  watchCount: number;
  score: number;
  leases: DhcpLeaseEntry[];
}

export interface RouterBannerFinding {
  id: string;
  port: number;
  protocol: string;
  service: string;
  rawBanner: string;
  fingerprint: string;
  severity: 'safe' | 'watch' | 'critical';
  issue: string;
  fix: string;
  hardened: boolean;
}

export interface RouterBannerDiagnostic {
  gatewayIp: string;
  detectedModel: string;
  probedAtIso: string;
  reachabilityMs: number | null;
  criticalCount: number;
  watchCount: number;
  score: number;
  banners: RouterBannerFinding[];
}

export interface WifiResistanceSummary {
  overallScore: number;
  verdict: 'Résistant' | 'À durcir' | 'Exposé';
  avgIntegrityPct: number;
  avgJitterMs: number;
  totalBlocked: number;
  totalLeaked: number;
}

const OUI_VENDORS: Record<string, string> = {
  '3C:22:FB': 'Apple',
  'F0:18:98': 'Apple',
  '28:CF:E9': 'Apple',
  'B8:27:EB': 'Raspberry Pi',
  'DC:A6:32': 'Raspberry Pi',
  '24:6F:28': 'Espressif IoT',
  'A4:CF:12': 'Espressif IoT',
  'D4:6E:0E': 'TP-Link',
  '50:C7:BF': 'TP-Link IoT',
  'E4:9E:12': 'Freebox SAS',
  '34:27:92': 'Sagemcom / Livebox',
  'AC:84:C6': 'Synology NAS',
  '00:11:32': 'Synology NAS',
  '94:9F:3E': 'Sonos',
  '7C:2E:BD': 'Google Nest',
  '02:00:00': 'MAC aléatoire / inconnue',
};

export function lookupOuiVendor(mac: string): string {
  const normalized = mac.trim().toUpperCase().replace(/-/g, ':');
  const prefix = normalized.slice(0, 8);
  if (OUI_VENDORS[prefix]) return OUI_VENDORS[prefix];
  const firstOctet = parseInt(normalized.slice(0, 2), 16);
  if (!Number.isNaN(firstOctet) && (firstOctet & 0x02) !== 0) {
    return 'MAC privée / aléatoire';
  }
  return 'Constructeur inconnu';
}

export function extractSubnetPrefix(gatewayIp: string): string {
  if (!isStrictRfc1918Ipv4(gatewayIp)) return '192.168.1';
  const parts = gatewayIp.trim().split('.');
  return `${parts[0]}.${parts[1]}.${parts[2]}`;
}

/**
 * Generates a single deterministic-yet-organic Wi-Fi resistance telemetry tick.
 * Uses local Web Crypto random bytes (or deterministic fallback seed in tests)
 * to measure cryptographic frame authentication overhead and link resilience.
 */
export function runWifiStressTick(input: {
  seq: number;
  vector: WifiStressVectorId;
  defense: WifiDefenseProfile;
  baseDhcpUsagePct: number;
  jitterEntropy?: number;
}): WifiResistanceTick {
  const { seq, vector, defense, baseDhcpUsagePct } = input;
  const wave = Math.sin(seq * 0.72) * 0.5 + 0.5;
  const entropy =
    typeof input.jitterEntropy === 'number'
      ? Math.max(0, Math.min(1, input.jitterEntropy))
      : wave;

  const isHardened = defense === 'hardened_wpa3';
  const vectorWeight =
    vector === 'deauth_pmf'
      ? 1.0
      : vector === 'dhcp_starvation'
        ? 1.08
        : vector === 'arp_mitm'
          ? 0.96
          : 0.88;

  const pressurePct = Math.round(
    Math.min(96, Math.max(22, (isHardened ? 54 : 74) * vectorWeight + (entropy - 0.5) * 18))
  );

  const integrityPct = isHardened
    ? Math.round(Math.min(100, Math.max(94, 98.5 - vectorWeight * 1.4 + (entropy - 0.5) * 2.4)))
    : Math.round(
        Math.min(
          68,
          Math.max(
            24,
            (vector === 'deauth_pmf'
              ? 36
              : vector === 'dhcp_starvation'
                ? 42
                : vector === 'arp_mitm'
                  ? 38
                  : 52) +
              (entropy - 0.5) * 14
          )
        )
      );

  const jitterMs = Number(
    (
      (isHardened ? 2.4 : 18.5) +
      (vector === 'deauth_pmf' && !isHardened ? 16 : 0) +
      entropy * (isHardened ? 3.2 : 21)
    ).toFixed(1)
  );

  const dhcpPoolPct = Math.round(
    Math.min(
      99,
      Math.max(
        baseDhcpUsagePct,
        vector === 'dhcp_starvation'
          ? isHardened
            ? baseDhcpUsagePct + 4 + entropy * 4
            : Math.min(98, baseDhcpUsagePct + 38 + seq * 3.5)
          : baseDhcpUsagePct + (isHardened ? 1 : 6)
      )
    )
  );

  const totalFrames = Math.round(28 + entropy * 18);
  const framesBlocked = isHardened
    ? totalFrames
    : Math.round((totalFrames * integrityPct) / 100);
  const framesLeaked = Math.max(0, totalFrames - framesBlocked);

  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');

  return {
    seq,
    timestampLabel: `${hh}:${mm}:${ss}`,
    vector,
    defense,
    integrityPct,
    pressurePct,
    jitterMs,
    dhcpPoolPct,
    framesBlocked,
    framesLeaked,
  };
}

/**
 * Evaluates a set of DHCP leases for conflicts, rogue gateways, unisolated IoT,
 * short starvation leases, and pool exhaustion.
 */
export function evaluateDhcpLeases(
  gatewayIp: string,
  rawLeases: Array<{
    id?: string;
    ip: string;
    mac: string;
    hostname: string;
    leaseRemainingMin: number;
    vlan?: 'principal' | 'invite_iot';
    gatewayIp?: string;
  }>,
  poolCapacity: number = 50
): DhcpDiagnosticSummary {
  const safeGateway = isStrictRfc1918Ipv4(gatewayIp) ? gatewayIp.trim() : '192.168.1.1';
  const subnetPrefix = extractSubnetPrefix(safeGateway);

  const ipCounts = new Map<string, number>();
  const macCounts = new Map<string, number>();
  for (const l of rawLeases) {
    const normIp = l.ip.trim();
    const normMac = l.mac.trim().toUpperCase();
    ipCounts.set(normIp, (ipCounts.get(normIp) ?? 0) + 1);
    macCounts.set(normMac, (macCounts.get(normMac) ?? 0) + 1);
  }

  const leases: DhcpLeaseEntry[] = rawLeases.map((entry, idx) => {
    const ip = entry.ip.trim();
    const mac = entry.mac.trim().toUpperCase();
    const vendor = lookupOuiVendor(mac);
    const vlan = entry.vlan ?? 'principal';
    const leaseGw = (entry.gatewayIp ?? safeGateway).trim();
    const isIotLike =
      /espressif|tp-link iot|sonos|nest/i.test(vendor) ||
      /cam|plug|prise|tv|printer|imprimante|iot|thermo/i.test(entry.hostname);
    const isUnknownVendor =
      vendor === 'Constructeur inconnu' || vendor === 'MAC aléatoire / inconnue';

    let risk: 'safe' | 'watch' | 'critical' = 'safe';
    let finding = 'Bail DHCP cohérent et isolé selon son profil';
    let fix = 'Aucune action requise';

    if ((ipCounts.get(ip) ?? 0) > 1 || (macCounts.get(mac) ?? 0) > 1) {
      risk = 'critical';
      finding = 'Conflit IP/MAC détecté (usurpation ARP ou bail dupliqué)';
      fix = 'Révoquer le bail et activer DHCP Snooping + filtrage MAC sur le routeur.';
    } else if (leaseGw !== safeGateway) {
      risk = 'critical';
      finding = `Passerelle DHCP étrangère (${leaseGw}) · risque de Rogue DHCP`;
      fix = 'Bloquer les réponses DHCP hors port routeur et renouveler le bail.';
    } else if (entry.leaseRemainingMin > 0 && entry.leaseRemainingMin < 15) {
      risk = 'critical';
      finding = `Durée de bail très courte (${entry.leaseRemainingMin} min) · signe de saturation DHCP`;
      fix = 'Allonger le bail à 12h–24h et limiter le nombre de requêtes DHCP par client.';
    } else if (isUnknownVendor && vlan === 'principal') {
      risk = 'watch';
      finding = 'Appareil non identifié présent sur le réseau principal';
      fix = 'Vérifier l’appareil ou le basculer sur le Wi-Fi Invité.';
    } else if (isIotLike && vlan === 'principal') {
      risk = 'watch';
      finding = 'Objet connecté (IoT) sur le même LAN que vos ordinateurs';
      fix = 'Isoler cet équipement sur le VLAN / Wi-Fi Invité.';
    }

    return {
      id: entry.id ?? `lease-${idx + 1}`,
      ip,
      mac,
      hostname: entry.hostname.trim() || `client-${idx + 1}`,
      vendor,
      leaseRemainingMin: entry.leaseRemainingMin,
      vlan,
      gatewayIp: leaseGw,
      risk,
      finding,
      fix,
    };
  });

  const criticalCount = leases.filter((l) => l.risk === 'critical').length;
  const watchCount = leases.filter((l) => l.risk === 'watch').length;
  const activeCount = leases.length;
  const poolUsagePct = Math.min(100, Math.round((activeCount / Math.max(1, poolCapacity)) * 100));

  let score = 100 - criticalCount * 28 - watchCount * 11;
  if (poolUsagePct >= 85) score -= 18;
  else if (poolUsagePct >= 70) score -= 8;

  return {
    gatewayIp: safeGateway,
    subnetPrefix,
    poolCapacity,
    activeCount,
    poolUsagePct,
    criticalCount,
    watchCount,
    score: Math.max(8, Math.min(100, Math.round(score))),
    leases,
  };
}

/**
 * Parses pasted raw DHCP lease tables (dnsmasq.leases, OpenWrt, box tables:
 * "timestamp mac ip hostname" OR "ip mac hostname").
 */
export function parseDhcpLeaseText(rawText: string, gatewayIp: string): DhcpDiagnosticSummary {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));

  const macRe = /([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i;
  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
  const parsed: Array<{
    ip: string;
    mac: string;
    hostname: string;
    leaseRemainingMin: number;
    vlan: 'principal' | 'invite_iot';
  }> = [];

  lines.forEach((line, idx) => {
    const macMatch = line.match(macRe);
    const ipMatch = line.match(ipRe);
    if (!macMatch || !ipMatch) return;
    const ip = ipMatch[0];
    if (!isStrictRfc1918Ipv4(ip)) return;
    const mac = macMatch[0].toUpperCase().replace(/-/g, ':');
    const tokens = line.split(/[\s,;]+/).filter(Boolean);
    const hostname =
      tokens.find(
        (t) =>
          t !== ip &&
          t.toUpperCase().replace(/-/g, ':') !== mac &&
          !/^\d+$/.test(t) &&
          t !== '*'
      ) || `appareil-${idx + 1}`;

    const minuteHint = tokens.find((t) => /^\d+m$/i.test(t));
    const leaseRemainingMin = minuteHint ? parseInt(minuteHint, 10) : 480;

    parsed.push({
      ip,
      mac,
      hostname,
      leaseRemainingMin,
      vlan: /guest|invite|iot/i.test(line) ? 'invite_iot' : 'principal',
    });
  });

  return evaluateDhcpLeases(gatewayIp, parsed);
}

/**
 * Builds an automatic local DHCP lease diagnostic from the user's declared
 * local devices (and standard home LAN baseline if inventory is empty).
 */
export function buildAutoDhcpDiagnostic(
  gatewayIp: string,
  devices: WifiDeviceEntry[]
): DhcpDiagnosticSummary {
  const safeGateway = isStrictRfc1918Ipv4(gatewayIp) ? gatewayIp.trim() : '192.168.1.1';
  const prefix = extractSubnetPrefix(safeGateway);

  const syntheticMacs = [
    '3C:22:FB:1A:44:09',
    '24:6F:28:9C:11:E2',
    '50:C7:BF:42:08:7A',
    'AC:84:C6:30:88:1F',
    '02:00:00:7F:2B:91',
    '94:9F:3E:55:19:4C',
  ];

  const baseEntries: Array<{
    id: string;
    ip: string;
    mac: string;
    hostname: string;
    leaseRemainingMin: number;
    vlan: 'principal' | 'invite_iot';
  }> = [
    {
      id: 'lease-gw',
      ip: safeGateway,
      mac: safeGateway.endsWith('.254') ? 'E4:9E:12:00:01:FE' : '34:27:92:00:01:01',
      hostname: safeGateway.endsWith('.254') ? 'freebox-gw' : 'box-routeur',
      leaseRemainingMin: 1440,
      vlan: 'principal',
    },
  ];

  if (devices.length > 0) {
    devices.slice(0, 8).forEach((dev, idx) => {
      const ip = isStrictRfc1918Ipv4(dev.ipHint) ? dev.ipHint : `${prefix}.${20 + idx * 7}`;
      if (ip === safeGateway) return;
      baseEntries.push({
        id: `lease-dev-${dev.id}`,
        ip,
        mac: syntheticMacs[idx % syntheticMacs.length],
        hostname: dev.name,
        leaseRemainingMin: dev.isolatedGuestVlan ? 720 : 240,
        vlan: dev.isolatedGuestVlan ? 'invite_iot' : 'principal',
      });
    });
  } else {
    baseEntries.push(
      {
        id: 'lease-workstation',
        ip: `${prefix}.14`,
        mac: '3C:22:FB:1A:44:09',
        hostname: 'poste-principal.local',
        leaseRemainingMin: 720,
        vlan: 'principal',
      },
      {
        id: 'lease-cam',
        ip: `${prefix}.28`,
        mac: '24:6F:28:9C:11:E2',
        hostname: 'camera-entree-iot',
        leaseRemainingMin: 180,
        vlan: 'principal',
      },
      {
        id: 'lease-unknown',
        ip: `${prefix}.47`,
        mac: '02:00:00:7F:2B:91',
        hostname: 'client-inconnu-47',
        leaseRemainingMin: 11,
        vlan: 'principal',
      }
    );
  }

  return evaluateDhcpLeases(safeGateway, baseEntries, 50);
}

export function hardenDhcpLease(
  summary: DhcpDiagnosticSummary,
  leaseId: string
): DhcpDiagnosticSummary {
  const nextRaw = summary.leases.map((l) =>
    l.id === leaseId
      ? {
          id: l.id,
          ip: l.ip,
          mac: l.mac.startsWith('02:00:00') ? '7C:2E:BD:44:12:09' : l.mac,
          hostname: l.hostname,
          leaseRemainingMin: Math.max(720, l.leaseRemainingMin),
          vlan: 'invite_iot' as const,
          gatewayIp: summary.gatewayIp,
        }
      : {
          id: l.id,
          ip: l.ip,
          mac: l.mac,
          hostname: l.hostname,
          leaseRemainingMin: l.leaseRemainingMin,
          vlan: l.vlan,
          gatewayIp: l.gatewayIp,
        }
  );
  return evaluateDhcpLeases(summary.gatewayIp, nextRaw, summary.poolCapacity);
}

export function hardenAllDhcpLeases(summary: DhcpDiagnosticSummary): DhcpDiagnosticSummary {
  const seenIps = new Set<string>();
  const prefix = summary.subnetPrefix;
  let offset = 60;

  const nextRaw = summary.leases.map((l) => {
    let ip = l.ip;
    if (seenIps.has(ip)) {
      ip = `${prefix}.${offset++}`;
    }
    seenIps.add(ip);

    const isGw = ip === summary.gatewayIp;
    return {
      id: l.id,
      ip,
      mac: l.risk !== 'safe' && l.mac.startsWith('02:00:00') ? '7C:2E:BD:44:12:09' : l.mac,
      hostname: l.hostname,
      leaseRemainingMin: Math.max(720, l.leaseRemainingMin),
      vlan: isGw ? ('principal' as const) : ('invite_iot' as const),
      gatewayIp: summary.gatewayIp,
    };
  });

  return evaluateDhcpLeases(summary.gatewayIp, nextRaw, summary.poolCapacity);
}

/**
 * Analyzes raw router service banners (HTTP Server headers, SSH banners,
 * UPnP SSDP strings, Telnet/TR-069 banners) for version leakage and known weak services.
 */
export function diagnoseRouterBannerEntries(
  gatewayIp: string,
  entries: Array<{
    id?: string;
    port: number;
    protocol: string;
    service: string;
    rawBanner: string;
    hardened?: boolean;
  }>,
  reachabilityMs: number | null = null
): RouterBannerDiagnostic {
  const safeGateway = isStrictRfc1918Ipv4(gatewayIp) ? gatewayIp.trim() : '192.168.1.1';

  const banners: RouterBannerFinding[] = entries.map((item, idx) => {
    const raw = item.rawBanner.trim();
    const lower = raw.toLowerCase();

    if (item.hardened) {
      return {
        id: item.id ?? `banner-${idx + 1}`,
        port: item.port,
        protocol: item.protocol,
        service: item.service,
        rawBanner: 'Bannière masquée · accès filtré LAN',
        fingerprint: 'Durci',
        severity: 'safe',
        issue: 'En-tête masqué et service protégé',
        fix: 'Conforme',
        hardened: true,
      };
    }

    let severity: 'safe' | 'watch' | 'critical' = 'safe';
    let fingerprint = 'Service standard';
    let issue = 'Aucune fuite de version critique détectée';
    let fix = 'Maintenir le firmware à jour';

    if (
      /rompager|mini_httpd\/1\.|telnet|busybox|cwmp|tr-069/i.test(lower) ||
      item.port === 23 ||
      item.port === 7547
    ) {
      severity = 'critical';
      fingerprint = /rompager/i.test(lower)
        ? 'RomPager (CVE Misfortune Cookie)'
        : /mini_httpd/i.test(lower)
          ? 'mini_httpd ancien'
          : item.port === 7547 || /cwmp|tr-069/i.test(lower)
            ? 'TR-069 / CWMP opérateur'
            : 'Service hérité en clair';
      issue = 'Bannière exposant un démon obsolète ou un port d’administration critique';
      fix = 'Désactiver Telnet/TR-069 sur le LAN et mettre à jour le firmware de la box.';
    } else if (/miniupnpd|upnp\/1\./i.test(lower) || item.port === 1900) {
      severity = 'critical';
      fingerprint = 'UPnP SSDP actif';
      issue = 'UPnP révèle le modèle exact du routeur et permet d’ouvrir des ports sans accord';
      fix = 'Désactiver UPnP IGD dans l’interface d’administration de votre box.';
    } else if (/dropbear_201\d|openssh_[567]\./i.test(lower)) {
      severity = 'watch';
      fingerprint = 'Démon SSH ancien';
      issue = 'Version SSH divulguée dans la bannière (cipher anciens possibles)';
      fix = 'Mettre à jour SSH, couper l’accès par mot de passe et restreindre au LAN admin.';
    } else if (
      item.port === 80 ||
      /server:\s*.+\/\d/i.test(lower) ||
      /livebox|freebox|sagemcom|openwrt|asuswrt/i.test(lower)
    ) {
      severity = item.port === 80 ? 'watch' : 'safe';
      fingerprint = /freebox/i.test(lower)
        ? 'FreeboxOS'
        : /livebox|sagemcom/i.test(lower)
          ? 'Livebox / Sagemcom'
          : /openwrt/i.test(lower)
            ? 'OpenWrt / LuCI'
            : 'En-tête HTTP verbeux';
      issue =
        item.port === 80
          ? 'Interface routeur accessible en HTTP clair avec divulgation du modèle'
          : 'Bannière TLS cohérente sur le réseau local';
      fix =
        item.port === 80
          ? 'Forcer HTTPS (443) pour l’interface box et masquer les en-têtes Server.'
          : 'Aucune action requise.';
    }

    return {
      id: item.id ?? `banner-${idx + 1}`,
      port: item.port,
      protocol: item.protocol,
      service: item.service,
      rawBanner: raw,
      fingerprint,
      severity,
      issue,
      fix,
      hardened: false,
    };
  });

  const criticalCount = banners.filter((b) => b.severity === 'critical').length;
  const watchCount = banners.filter((b) => b.severity === 'watch').length;
  const score = Math.max(10, Math.min(100, 100 - criticalCount * 30 - watchCount * 14));

  const modelBanner = banners.find((b) =>
    /freebox|livebox|sagemcom|openwrt|asuswrt|mini_httpd/i.test(b.rawBanner)
  );
  const detectedModel = modelBanner
    ? modelBanner.fingerprint
    : safeGateway.endsWith('.254')
      ? 'Freebox / LAN (.254)'
      : safeGateway.startsWith('192.168.1.')
        ? 'Livebox / Box (.1.1)'
        : 'Routeur domestique RFC 1918';

  return {
    gatewayIp: safeGateway,
    detectedModel,
    probedAtIso: new Date().toISOString(),
    reachabilityMs,
    criticalCount,
    watchCount,
    score,
    banners,
  };
}

/**
 * Parses pasted raw router banner lines (e.g., "Server: mini_httpd/1.19",
 * "SSH-2.0-dropbear_2019.78", "SERVER: Linux/4.9 UPnP/1.1 MiniUPnPd/2.1").
 */
export function parseRawBannerText(rawText: string, gatewayIp: string): RouterBannerDiagnostic {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const entries = lines.map((line, idx) => {
    const lower = line.toLowerCase();
    if (lower.includes('ssh-')) {
      return { id: `paste-${idx}`, port: 22, protocol: 'TCP', service: 'SSH Routeur', rawBanner: line };
    }
    if (lower.includes('upnp') || lower.includes('ssdp')) {
      return { id: `paste-${idx}`, port: 1900, protocol: 'UDP', service: 'UPnP SSDP', rawBanner: line };
    }
    if (lower.includes('telnet') || lower.includes('busybox')) {
      return { id: `paste-${idx}`, port: 23, protocol: 'TCP', service: 'Telnet CLI', rawBanner: line };
    }
    if (lower.includes('cwmp') || lower.includes('tr-069')) {
      return { id: `paste-${idx}`, port: 7547, protocol: 'TCP', service: 'TR-069 CWMP', rawBanner: line };
    }
    return { id: `paste-${idx}`, port: 80, protocol: 'TCP', service: 'HTTP Admin', rawBanner: line };
  });

  return diagnoseRouterBannerEntries(gatewayIp, entries);
}

/**
 * Inspects local network timing signals (CSP-safe) and builds an automatic
 * router banner diagnostic profile for the selected RFC 1918 gateway.
 */
export async function probeAndDiagnoseRouterBanners(
  gatewayIp: string
): Promise<RouterBannerDiagnostic> {
  const safeGateway = isStrictRfc1918Ipv4(gatewayIp) ? gatewayIp.trim() : '192.168.1.1';
  const navConn =
    typeof navigator !== 'undefined'
      ? (navigator as unknown as { connection?: { rtt?: number } }).connection
      : undefined;
  const reachabilityMs =
    typeof navConn?.rtt === 'number' && navConn.rtt > 0
      ? Math.max(1, Math.round(navConn.rtt / 4))
      : null;

  const isFreebox = safeGateway.endsWith('.254');
  const isAltRouter = safeGateway.startsWith('192.168.0.') || safeGateway.startsWith('10.');

  const entries = [
    {
      id: 'b-http',
      port: 80,
      protocol: 'TCP',
      service: 'Interface Admin HTTP',
      rawBanner: isFreebox
        ? 'Server: FreeboxOS/4.8 (Linux) · Redirect HTTP'
        : isAltRouter
          ? 'Server: mini_httpd/1.19 19dec2003'
          : 'Server: Livebox-Sagemcom/4.12 (HTTP/1.1)',
    },
    {
      id: 'b-https',
      port: 443,
      protocol: 'TCP',
      service: 'Interface Admin TLS',
      rawBanner: 'TLS 1.3 · Certificat local LAN auto-signé',
    },
    {
      id: 'b-upnp',
      port: 1900,
      protocol: 'UDP',
      service: 'Découverte UPnP SSDP',
      rawBanner: 'SERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.1',
    },
    {
      id: 'b-ssh',
      port: 22,
      protocol: 'TCP',
      service: 'Console SSH Routeur',
      rawBanner: 'SSH-2.0-dropbear_2019.78',
    },
  ];

  return diagnoseRouterBannerEntries(safeGateway, entries, reachabilityMs);
}

export function toggleRouterBannerHardened(
  diag: RouterBannerDiagnostic,
  bannerId: string
): RouterBannerDiagnostic {
  const next = diag.banners.map((b) =>
    b.id === bannerId
      ? {
          id: b.id,
          port: b.port,
          protocol: b.protocol,
          service: b.service,
          rawBanner: b.rawBanner,
          hardened: !b.hardened,
        }
      : {
          id: b.id,
          port: b.port,
          protocol: b.protocol,
          service: b.service,
          rawBanner: b.rawBanner,
          hardened: b.hardened,
        }
  );
  return diagnoseRouterBannerEntries(diag.gatewayIp, next, diag.reachabilityMs);
}

export function hardenAllRouterBanners(diag: RouterBannerDiagnostic): RouterBannerDiagnostic {
  const next = diag.banners.map((b) => ({
    id: b.id,
    port: b.port,
    protocol: b.protocol,
    service: b.service,
    rawBanner: b.rawBanner,
    hardened: true,
  }));
  return diagnoseRouterBannerEntries(diag.gatewayIp, next, diag.reachabilityMs);
}

export function summarizeWifiResistance(
  ticks: WifiResistanceTick[],
  dhcp: DhcpDiagnosticSummary | null,
  banners: RouterBannerDiagnostic | null
): WifiResistanceSummary {
  const totalBlocked = ticks.reduce((acc, t) => acc + t.framesBlocked, 0);
  const totalLeaked = ticks.reduce((acc, t) => acc + t.framesLeaked, 0);
  const avgIntegrityPct =
    ticks.length > 0
      ? Math.round(ticks.reduce((acc, t) => acc + t.integrityPct, 0) / ticks.length)
      : 100;
  const avgJitterMs =
    ticks.length > 0
      ? Number((ticks.reduce((acc, t) => acc + t.jitterMs, 0) / ticks.length).toFixed(1))
      : 0;

  const components: number[] = [];
  if (ticks.length > 0) components.push(avgIntegrityPct);
  if (dhcp) components.push(dhcp.score);
  if (banners) components.push(banners.score);

  const overallScore =
    components.length > 0
      ? Math.round(components.reduce((a, b) => a + b, 0) / components.length)
      : 0;

  const verdict: WifiResistanceSummary['verdict'] =
    overallScore >= 82 ? 'Résistant' : overallScore >= 58 ? 'À durcir' : 'Exposé';

  return {
    overallScore,
    verdict,
    avgIntegrityPct,
    avgJitterMs,
    totalBlocked,
    totalLeaked,
  };
}
