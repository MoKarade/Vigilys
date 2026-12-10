/**
 * Defensive Local Home Wi-Fi / LAN Port Checklist & CLI Verification Generator.
 *
 * Security & Ethics Guarantees:
 * - Strictly restricted to RFC 1918 private home LAN IPv4 addresses
 *   (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12). Public IPs, loopback,
 *   and cloud metadata addresses are unconditionally rejected.
 * - Browsers cannot reliably scan arbitrary local TCP/UDP ports (CSP, mixed content,
 *   and Fetch bad-port restrictions). Rather than simulating a scan, this module generates
 *   read-only local CLI commands (nmap, PowerShell Test-NetConnection, nc) and lets the
 *   user record verified open/closed port states to evaluate router exposure honestly.
 * - Zero exploitation payloads or offensive automation.
 */

export type PortProtocol = 'HTTP' | 'HTTPS' | 'TCP' | 'UDP';
export type PortRiskSeverity = 'critical' | 'high' | 'medium' | 'low';
export type PortProbeState = 'reachable' | 'closed' | 'browser_blocked' | 'untested';

export interface LocalPortDefinition {
  port: number;
  service: string;
  protocol: PortProtocol;
  browserTestable: boolean;
  defaultRisk: PortRiskSeverity;
  summary: string;
  remediation: string;
}

export interface LocalPortScanEntry {
  port: number;
  service: string;
  protocol: PortProtocol;
  browserTestable: boolean;
  state: PortProbeState;
  latencyMs: number | null;
  risk: PortRiskSeverity;
  summary: string;
  remediation: string;
}

export interface LocalPortAuditReport {
  targetIp: string;
  scannedAtIso: string;
  entries: LocalPortScanEntry[];
  testedCount: number;
  reachableCount: number;
  criticalExposedCount: number;
  highExposedCount: number;
  score: number | null;
  riskLevel: 'Non vérifié' | 'Sain' | 'Modéré' | 'Élevé' | 'Critique';
  routerHardeningSteps: string[];
}

export interface LocalPortCliCommands {
  targetIp: string;
  nmap: string;
  powershell: string;
  nc: string;
}

export const LOCAL_DEFENSIVE_PORT_CATALOG: LocalPortDefinition[] = [
  {
    port: 80,
    service: 'Administration HTTP (non chiffrée)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'high',
    summary: 'Interface web en clair : vos identifiants box/IoT circulent sans chiffrement sur le Wi-Fi.',
    remediation: 'Basculer l’interface d’administration sur HTTPS (443) et couper l’accès depuis le Wi-Fi invité.',
  },
  {
    port: 443,
    service: 'Administration HTTPS (TLS)',
    protocol: 'HTTPS',
    browserTestable: true,
    defaultRisk: 'low',
    summary: 'Portail d’administration chiffré en TLS sur le réseau local.',
    remediation: 'Conserver un mot de passe unique (16+ car.) et vérifier que l’accès WAN distant est coupé.',
  },
  {
    port: 8080,
    service: 'Console Web / Caméra IP (8080)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'high',
    summary: 'Port alternatif fréquemment utilisé par les caméras IP, routeurs et proxys locaux non chiffrés.',
    remediation: 'Désactiver le port 8080 si inutile ou isoler l’appareil sur un VLAN IoT séparé.',
  },
  {
    port: 8443,
    service: 'Interface TLS alternative (8443)',
    protocol: 'HTTPS',
    browserTestable: true,
    defaultRisk: 'medium',
    summary: 'Console de gestion avancée (NAS, point d’accès UniFi, box opérateur).',
    remediation: 'Activer la 2FA sur cette console et limiter son accès à votre poste administrateur.',
  },
  {
    port: 5000,
    service: 'NAS / Stockage HTTP (5000)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'high',
    summary: 'Port par défaut Synology/NAS en HTTP clair exposant vos sauvegardes locales.',
    remediation: 'Forcer la redirection automatique HTTP → HTTPS (5001) et activer la 2FA du NAS.',
  },
  {
    port: 5001,
    service: 'NAS / Stockage HTTPS (5001)',
    protocol: 'HTTPS',
    browserTestable: true,
    defaultRisk: 'low',
    summary: 'Portail NAS chiffré en TLS sur votre réseau local.',
    remediation: 'Désactiver le compte admin par défaut et bloquer l’exposition directe sur Internet (préférer WireGuard).',
  },
  {
    port: 8123,
    service: 'Domotique / Home Assistant (8123)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'medium',
    summary: 'Hub domotique local pilotant serrures, capteurs ou éclairages.',
    remediation: 'Activer la 2FA TOTP, le bannissement d’IP après échecs et l’accès distant exclusivement via VPN WireGuard.',
  },
  {
    port: 8000,
    service: 'Flux média / API IoT (8000)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'medium',
    summary: 'Serveur local IoT ou streaming souvent dépourvu d’authentification forte.',
    remediation: 'Vérifier la nécessité du service et le confiner au sous-réseau domotique.',
  },
  {
    port: 631,
    service: 'Imprimante réseau IPP (631)',
    protocol: 'HTTP',
    browserTestable: true,
    defaultRisk: 'medium',
    summary: 'File d’impression locale pouvant divulguer le nom des documents ou accepter des impressions non autorisées.',
    remediation: 'Désactiver AirPrint/IPP ouvert sur le Wi-Fi invité et mettre à jour le firmware de l’imprimante.',
  },
  {
    port: 23,
    service: 'Telnet (accès console en clair)',
    protocol: 'TCP',
    browserTestable: false,
    defaultRisk: 'critical',
    summary: 'Protocole obsolète sans chiffrement, cible n°1 des botnets IoT (type Mirai).',
    remediation: 'Désactiver Telnet immédiatement dans les réglages avancés de l’appareil et de la box.',
  },
  {
    port: 445,
    service: 'Partage fichiers SMB (445)',
    protocol: 'TCP',
    browserTestable: false,
    defaultRisk: 'critical',
    summary: 'Vecteur majeur de propagation de ransomwares sur réseau local (SMBv1).',
    remediation: 'Désactiver SMBv1, exiger SMBv3 signé avec mot de passe et ne jamais ouvrir le port 445 vers Internet.',
  },
  {
    port: 1900,
    service: 'UPnP / SSDP (ouverture auto ports)',
    protocol: 'UDP',
    browserTestable: false,
    defaultRisk: 'high',
    summary: 'Permet à n’importe quel appareil IoT compromis d’ouvrir un port entrant sur votre box sans accord.',
    remediation: 'Désactiver UPnP IGD dans l’interface de votre Livebox, Freebox, Bbox ou SFR Box.',
  },
  {
    port: 3389,
    service: 'Bureau à distance RDP (3389)',
    protocol: 'TCP',
    browserTestable: false,
    defaultRisk: 'critical',
    summary: 'Accès bureau Windows très ciblé par brute-force si accessible hors VPN.',
    remediation: 'Désactiver RDP si inutilisé ou n’y accéder qu’à travers votre VPN maison WireGuard.',
  },
];

/**
 * Strictly validates that an IPv4 string belongs to RFC 1918 private LAN space.
 * Unconditionally rejects public IPs, loopback (127.x), link-local/metadata (169.254.x),
 * broadcast, multicast, and malformed addresses.
 */
export function isStrictRfc1918Ipv4(ip: string): boolean {
  const clean = ip.trim();
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (!match) return false;
  const octets = match.slice(1).map((n) => Number(n));
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return false;
  const [a, b, , d] = octets;
  // Exclude network (.0) and broadcast (.255) host addresses on /24 LANs
  if (d === 0 || d === 255) return false;
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

/**
 * Computes a defensive local port exposure score & actionable router checklist.
 * Returns score=null and riskLevel='Non vérifié' when no ports have been verified yet.
 */
export function evaluateLocalPortAudit(
  targetIp: string,
  entries: LocalPortScanEntry[],
  scannedAtIso: string = new Date().toISOString()
): LocalPortAuditReport {
  let penalty = 0;
  let testedCount = 0;
  let reachableCount = 0;
  let criticalExposedCount = 0;
  let highExposedCount = 0;

  for (const entry of entries) {
    if (entry.state === 'reachable' || entry.state === 'closed') {
      testedCount += 1;
    }
    if (entry.state !== 'reachable') continue;
    reachableCount += 1;
    if (entry.risk === 'critical') {
      criticalExposedCount += 1;
      penalty += 35;
    } else if (entry.risk === 'high') {
      highExposedCount += 1;
      penalty += 20;
    } else if (entry.risk === 'medium') {
      penalty += 10;
    } else {
      penalty += 3;
    }
  }

  const routerHardeningSteps: string[] = [
    'Désactivez UPnP IGD et WPS dans les paramètres avancés de votre box (Freebox / Livebox / Bbox / SFR).',
    'Isolez vos caméras, prises et enceintes sur le réseau Wi-Fi Invité pour couper tout accès à votre PC/NAS.',
    'Remplacez les interfaces d’administration HTTP (80 / 5000 / 8080) par HTTPS uniquement et bloquez l’accès distant WAN.',
  ];

  if (testedCount === 0) {
    return {
      targetIp,
      scannedAtIso,
      entries,
      testedCount: 0,
      reachableCount: 0,
      criticalExposedCount: 0,
      highExposedCount: 0,
      score: null,
      riskLevel: 'Non vérifié',
      routerHardeningSteps,
    };
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  const riskLevel: LocalPortAuditReport['riskLevel'] =
    criticalExposedCount > 0 || score < 45
      ? 'Critique'
      : highExposedCount > 0 || score < 70
        ? 'Élevé'
        : reachableCount > 1 || score < 90
          ? 'Modéré'
          : 'Sain';

  if (criticalExposedCount > 0) {
    routerHardeningSteps.unshift(
      'Priorité absolue : fermez immédiatement les ports critiques exposés (Telnet 23, SMB 445 ou RDP 3389).'
    );
  }

  return {
    targetIp,
    scannedAtIso,
    entries,
    testedCount,
    reachableCount,
    criticalExposedCount,
    highExposedCount,
    score,
    riskLevel,
    routerHardeningSteps,
  };
}

const AUDIT_PORTS_SORTED = LOCAL_DEFENSIVE_PORT_CATALOG.map((p) => p.port).sort((a, b) => a - b);

/**
 * Generates safe, read-only local terminal commands (nmap, PowerShell Test-NetConnection, nc)
 * for verifying open ports on a strictly validated RFC 1918 home LAN IP.
 */
export function buildLocalPortCliCommands(targetIp: string): LocalPortCliCommands {
  const cleanIp = targetIp.trim();
  if (!isStrictRfc1918Ipv4(cleanIp)) {
    throw new Error(
      'Adresse refusée : seules les adresses privées de votre réseau domestique (192.168.x.x, 10.x.x.x, 172.16-31.x.x) sont autorisées.'
    );
  }
  const portCsv = AUDIT_PORTS_SORTED.join(',');
  const portSpaces = AUDIT_PORTS_SORTED.join(' ');
  return {
    targetIp: cleanIp,
    nmap: `nmap -sT -Pn -p ${portCsv} ${cleanIp}`,
    powershell: `${portCsv} | ForEach-Object { if (Test-NetConnection -ComputerName ${cleanIp} -Port $_ -InformationLevel Quiet) { "PORT $_ OUVERT" } }`,
    nc: `for p in ${portSpaces}; do nc -z -w 1 ${cleanIp} $p 2>/dev/null && echo "PORT $p OUVERT"; done`,
  };
}

/**
 * Generates a safe, read-only local netcat terminal command for verifying open ports
 * on the user's own RFC 1918 home LAN device.
 */
export function buildLocalPortVerifyCommand(targetIp: string): string {
  const ip = isStrictRfc1918Ipv4(targetIp) ? targetIp.trim() : '192.168.1.1';
  return buildLocalPortCliCommands(ip).nc;
}

/**
 * Builds an honest, unverified local LAN port checklist for a strictly validated RFC 1918 IP.
 * Every port starts in state 'untested' (no fake browser scan or fake 100/100 Sain verdict).
 */
export function buildLocalPortChecklist(targetIp: string): LocalPortAuditReport {
  const cleanIp = targetIp.trim();
  if (!isStrictRfc1918Ipv4(cleanIp)) {
    throw new Error(
      'Adresse refusée : seules les adresses privées de votre réseau domestique (192.168.x.x, 10.x.x.x, 172.16-31.x.x) sont autorisées.'
    );
  }

  const entries: LocalPortScanEntry[] = LOCAL_DEFENSIVE_PORT_CATALOG.map((def) => ({
    port: def.port,
    service: def.service,
    protocol: def.protocol,
    browserTestable: false,
    state: 'untested',
    latencyMs: null,
    risk: def.defaultRisk,
    summary: def.summary,
    remediation: def.remediation,
  }));

  return evaluateLocalPortAudit(cleanIp, entries);
}

/**
 * Prepares the local LAN port verification checklist without simulating a fake CSP-blocked scan.
 */
export async function runLocalLanPortScan(
  targetIp: string,
  onProgress?: (scannedCount: number, totalCount: number, currentPort: number) => void
): Promise<LocalPortAuditReport> {
  const report = buildLocalPortChecklist(targetIp);
  if (onProgress && report.entries.length > 0) {
    const last = report.entries[report.entries.length - 1];
    onProgress(report.entries.length, report.entries.length, last.port);
  }
  return report;
}
