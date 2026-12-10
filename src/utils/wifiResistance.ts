import { isStrictRfc1918Ipv4 } from './localPortScanner';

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
