/**
 * Local Wi-Fi & IoT Home Network Security Auditor.
 *
 * Browser-honest design:
 * - Runs real browser-safe local network probes (HTTPS/TLS, Network Information API,
 *   WebRTC local RFC-1918 IP leak test, and encrypted DoH DNS reachability).
 * - Audits user-declared home Wi-Fi & IoT devices (router, cameras, smart speakers,
 *   TVs, plugs, NAS, printers) with real vulnerability detection and zero fake defaults.
 */

import { secureRandomId } from './hardening';

export type WifiDeviceType =
  | 'router'
  | 'camera'
  | 'speaker'
  | 'tv'
  | 'plug'
  | 'nas'
  | 'printer'
  | 'phone'
  | 'laptop';

export type WifiSecurityMode = 'WPA3' | 'WPA2' | 'WPA' | 'WEP' | 'OPEN';

export interface WifiDeviceEntry {
  id: string;
  name: string;
  type: WifiDeviceType;
  ipHint: string;
  wifiProtocol: WifiSecurityMode;
  defaultPasswordChanged: boolean;
  firmwareUpToDate: boolean;
  upnpDisabled: boolean;
  wpsDisabled: boolean;
  isolatedGuestVlan: boolean;
  remoteWanDisabled: boolean;
}

export interface WifiDeviceVulnerability {
  code: string;
  title: string;
  severity: 'critical' | 'high' | 'medium';
  fix: string;
}

export interface WifiDeviceAuditResult {
  deviceId: string;
  score: number;
  riskLevel: 'Sain' | 'Modéré' | 'Élevé' | 'Critique';
  vulnerabilities: WifiDeviceVulnerability[];
}

export interface LocalNetworkProbeResult {
  probedAt: string;
  isHttps: boolean;
  online: boolean;
  effectiveType: string;
  downlinkMbps: number | null;
  rttMs: number | null;
  webrtcLeakedLocalIps: string[];
  dohEncryptedDnsOk: boolean;
}

export interface HomeWifiPosture {
  score: number | null;
  deviceCount: number;
  criticalCount: number;
  highCount: number;
  totalFlaws: number;
  deviceAudits: Record<string, WifiDeviceAuditResult>;
}

export interface WifiDevicePreset {
  label: string;
  type: WifiDeviceType;
  defaultIpHint: string;
  defaults: Omit<WifiDeviceEntry, 'id' | 'name' | 'type' | 'ipHint'>;
}

export const WIFI_DEVICE_PRESETS: WifiDevicePreset[] = [
  {
    label: 'Box Wi-Fi / Routeur',
    type: 'router',
    defaultIpHint: '192.168.1.1',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: false,
      firmwareUpToDate: true,
      upnpDisabled: false,
      wpsDisabled: false,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    },
  },
  {
    label: 'Caméra IP',
    type: 'camera',
    defaultIpHint: '192.168.1.24',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: false,
      firmwareUpToDate: false,
      upnpDisabled: false,
      wpsDisabled: true,
      isolatedGuestVlan: false,
      remoteWanDisabled: false,
    },
  },
  {
    label: 'Enceinte connectée',
    type: 'speaker',
    defaultIpHint: '192.168.1.31',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: true,
      firmwareUpToDate: true,
      upnpDisabled: true,
      wpsDisabled: true,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    },
  },
  {
    label: 'Smart TV',
    type: 'tv',
    defaultIpHint: '192.168.1.40',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: true,
      firmwareUpToDate: false,
      upnpDisabled: false,
      wpsDisabled: true,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    },
  },
  {
    label: 'NAS / Stockage',
    type: 'nas',
    defaultIpHint: '192.168.1.50',
    defaults: {
      wifiProtocol: 'WPA3',
      defaultPasswordChanged: true,
      firmwareUpToDate: true,
      upnpDisabled: false,
      wpsDisabled: true,
      isolatedGuestVlan: true,
      remoteWanDisabled: false,
    },
  },
  {
    label: 'Prise / Ampoule IoT',
    type: 'plug',
    defaultIpHint: '192.168.1.62',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: false,
      firmwareUpToDate: false,
      upnpDisabled: true,
      wpsDisabled: true,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    },
  },
  {
    label: 'Imprimante Wi-Fi',
    type: 'printer',
    defaultIpHint: '192.168.1.75',
    defaults: {
      wifiProtocol: 'WPA2',
      defaultPasswordChanged: false,
      firmwareUpToDate: false,
      upnpDisabled: false,
      wpsDisabled: false,
      isolatedGuestVlan: false,
      remoteWanDisabled: true,
    },
  },
];

export function createWifiDeviceFromPreset(preset: WifiDevicePreset): WifiDeviceEntry {
  return {
    id: secureRandomId('iot'),
    name: preset.label,
    type: preset.type,
    ipHint: preset.defaultIpHint,
    ...preset.defaults,
  };
}

export function hardenWifiDevice(device: WifiDeviceEntry): WifiDeviceEntry {
  return {
    ...device,
    wifiProtocol: 'WPA3',
    defaultPasswordChanged: true,
    firmwareUpToDate: true,
    upnpDisabled: true,
    wpsDisabled: true,
    isolatedGuestVlan: true,
    remoteWanDisabled: true,
  };
}

/**
 * Evaluates concrete IoT & Wi-Fi vulnerabilities for a single local device.
 */
export function evaluateWifiDevice(device: WifiDeviceEntry): WifiDeviceAuditResult {
  const vulnerabilities: WifiDeviceVulnerability[] = [];
  let penalty = 0;

  if (device.wifiProtocol === 'OPEN' || device.wifiProtocol === 'WEP' || device.wifiProtocol === 'WPA') {
    penalty += 40;
    vulnerabilities.push({
      code: 'WEAK_WIFI_CRYPTO',
      title: `Chiffrement Wi-Fi obsolète (${device.wifiProtocol})`,
      severity: 'critical',
      fix: 'Passer immédiatement en WPA3 (ou WPA2-AES minimum) dans l’interface de votre box.',
    });
  } else if (device.wifiProtocol === 'WPA2') {
    penalty += 6;
    vulnerabilities.push({
      code: 'UPGRADE_WPA3',
      title: 'WPA2 actif (WPA3 recommandé)',
      severity: 'medium',
      fix: 'Activer le mode WPA3-Personal si l’appareil le supporte.',
    });
  }

  if (!device.defaultPasswordChanged) {
    penalty += 30;
    vulnerabilities.push({
      code: 'DEFAULT_CREDENTIALS',
      title: 'Identifiants par défaut conservés',
      severity: 'critical',
      fix: 'Remplacer le mot de passe usine par une clé unique de 16+ caractères.',
    });
  }

  if (!device.firmwareUpToDate) {
    penalty += 22;
    vulnerabilities.push({
      code: 'OUTDATED_FIRMWARE',
      title: 'Firmware non mis à jour',
      severity: 'high',
      fix: 'Installer les correctifs constructeur pour boucher les failles CVE connues.',
    });
  }

  if (!device.upnpDisabled && (device.type === 'router' || device.type === 'camera' || device.type === 'nas' || device.type === 'printer' || device.type === 'tv')) {
    penalty += 16;
    vulnerabilities.push({
      code: 'UPNP_OPEN',
      title: 'UPnP actif (ouverture automatique de ports)',
      severity: 'high',
      fix: 'Désactiver UPnP sur le routeur et l’appareil pour empêcher l’exposition vers Internet.',
    });
  }

  if (!device.wpsDisabled && (device.type === 'router' || device.type === 'printer')) {
    penalty += 16;
    vulnerabilities.push({
      code: 'WPS_ENABLED',
      title: 'WPS actif (vulnérable aux attaques PIN)',
      severity: 'high',
      fix: 'Désactiver WPS dans les réglages Wi-Fi de la box.',
    });
  }

  if (!device.remoteWanDisabled && (device.type === 'router' || device.type === 'camera' || device.type === 'nas')) {
    penalty += 22;
    vulnerabilities.push({
      code: 'WAN_ADMIN_EXPOSED',
      title: 'Accès distant WAN exposé',
      severity: 'critical',
      fix: 'Couper l’administration distante WAN et passer par un VPN privé si besoin.',
    });
  }

  if (!device.isolatedGuestVlan && ['camera', 'speaker', 'tv', 'plug', 'printer'].includes(device.type)) {
    penalty += 12;
    vulnerabilities.push({
      code: 'IOT_NOT_ISOLATED',
      title: 'Appareil IoT sur le réseau principal',
      severity: 'medium',
      fix: 'Basculer cet objet connecté sur le Wi-Fi Invité / VLAN IoT isolé de vos ordinateurs.',
    });
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  const hasCritical = vulnerabilities.some((v) => v.severity === 'critical');
  const hasHigh = vulnerabilities.some((v) => v.severity === 'high');
  const riskLevel: WifiDeviceAuditResult['riskLevel'] =
    hasCritical || score < 45
      ? 'Critique'
      : hasHigh || score < 70
        ? 'Élevé'
        : vulnerabilities.length > 0
          ? 'Modéré'
          : 'Sain';

  return {
    deviceId: device.id,
    score,
    riskLevel,
    vulnerabilities,
  };
}

export function evaluateHomeWifiPosture(
  devices: readonly WifiDeviceEntry[],
  probe: LocalNetworkProbeResult | null
): HomeWifiPosture {
  const deviceAudits: Record<string, WifiDeviceAuditResult> = {};
  let criticalCount = 0;
  let highCount = 0;
  let totalFlaws = 0;
  let sumScores = 0;

  for (const d of devices) {
    const audit = evaluateWifiDevice(d);
    deviceAudits[d.id] = audit;
    sumScores += audit.score;
    totalFlaws += audit.vulnerabilities.length;
    criticalCount += audit.vulnerabilities.filter((v) => v.severity === 'critical').length;
    highCount += audit.vulnerabilities.filter((v) => v.severity === 'high').length;
  }

  if (devices.length === 0 && !probe) {
    return {
      score: null,
      deviceCount: 0,
      criticalCount: 0,
      highCount: 0,
      totalFlaws: 0,
      deviceAudits,
    };
  }

  let probeScore = 100;
  if (probe) {
    if (!probe.isHttps) probeScore -= 30;
    if (probe.webrtcLeakedLocalIps.length > 0) probeScore -= 20;
    if (!probe.dohEncryptedDnsOk) probeScore -= 15;
  }

  const score =
    devices.length > 0
      ? Math.round(
          probe ? (sumScores / devices.length) * 0.8 + probeScore * 0.2 : sumScores / devices.length
        )
      : Math.max(0, probeScore);

  return {
    score,
    deviceCount: devices.length,
    criticalCount,
    highCount,
    totalFlaws,
    deviceAudits,
  };
}

/**
 * Runs a real, browser-safe local network diagnostic:
 * TLS status, Network Information API, WebRTC local LAN IP leak detection, and DoH check.
 */
export async function probeLocalNetworkSignals(): Promise<LocalNetworkProbeResult> {
  const isHttps = typeof window !== 'undefined' && window.location.protocol === 'https:';
  const online = typeof navigator !== 'undefined' ? navigator.onLine : true;

  const navConn =
    typeof navigator !== 'undefined'
      ? (navigator as Navigator & {
          connection?: { effectiveType?: string; downlink?: number; rtt?: number };
        }).connection
      : undefined;

  const webrtcLeakedLocalIps = await detectWebRtcLocalIpLeak();

  let dohEncryptedDnsOk = false;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 2500);
    const res = await fetch('https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A', {
      headers: { Accept: 'application/dns-json' },
      signal: ctrl.signal,
    });
    clearTimeout(t);
    dohEncryptedDnsOk = res.ok;
  } catch {
    dohEncryptedDnsOk = false;
  }

  const now = new Date();
  const probedAt = `${now.toLocaleDateString('fr-FR')} · ${now.toLocaleTimeString('fr-FR', {
    hour: '2-digit',
    minute: '2-digit',
  })}`;

  return {
    probedAt,
    isHttps,
    online,
    effectiveType: navConn?.effectiveType || 'wifi / standard',
    downlinkMbps: typeof navConn?.downlink === 'number' ? navConn.downlink : null,
    rttMs: typeof navConn?.rtt === 'number' ? navConn.rtt : null,
    webrtcLeakedLocalIps,
    dohEncryptedDnsOk,
  };
}

function detectWebRtcLocalIpLeak(): Promise<string[]> {
  return new Promise((resolve) => {
    if (typeof window === 'undefined' || typeof window.RTCPeerConnection === 'undefined') {
      resolve([]);
      return;
    }
    const found = new Set<string>();
    let settled = false;
    let pc: RTCPeerConnection | null = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc?.close();
      } catch {
        // ignore
      }
      resolve(Array.from(found));
    };

    try {
      pc = new window.RTCPeerConnection({ iceServers: [] });
      pc.createDataChannel('vigilys-probe');
      pc.onicecandidate = (evt) => {
        if (!evt.candidate || !evt.candidate.candidate) {
          finish();
          return;
        }
        const matches = evt.candidate.candidate.match(
          /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b/g
        );
        if (matches) {
          for (const ip of matches) found.add(ip);
        }
      };
      void pc
        .createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => finish());
      window.setTimeout(finish, 1100);
    } catch {
      finish();
    }
  });
}
