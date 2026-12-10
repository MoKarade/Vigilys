/**
 * Proactive IP Drift & DNS Gateway Leak Surveillance Engine.
 *
 * Compares live network anonymity probes against a stored local baseline
 * to immediately detect suspicious IP variations, WebRTC VPN bypasses,
 * multi-hop proxy injection, and DNS gateway leaks.
 */

import type { NetworkAnonymityReport } from './networkLeak';

export type IpDnsRiskLevel = 'safe' | 'watch' | 'alert';

export interface IpDnsBaseline {
  baselineIp: string;
  baselineGateway: string;
  baselineTimezone: string;
  establishedAtIso: string;
}

export interface IpDnsAnomaly {
  id: string;
  kind: 'ip_drift' | 'webrtc_mismatch' | 'dns_leak' | 'dns_partial' | 'gateway_drift' | 'proxy_hop';
  severity: 'watch' | 'alert';
  shortLabelFr: string;
}

export interface IpDnsCheckPoint {
  checkedAtIso: string;
  timeLabel: string;
  observedIp: string;
  gatewayLabel: string;
  riskLevel: IpDnsRiskLevel;
}

export interface ProactiveIpDnsSnapshot {
  checkedAtIso: string;
  timeLabel: string;
  observedIp: string;
  ipVersion: string;
  gatewayLabel: string;
  dnsStatus: 'protected' | 'partial' | 'leak';
  webrtcStatus: 'masked' | 'local_leak' | 'public_leak';
  ipChanged: boolean;
  gatewayChanged: boolean;
  cloudflareMs: number | null;
  googleMs: number | null;
  riskLevel: IpDnsRiskLevel;
  statusLabelFr: string;
  anomalies: IpDnsAnomaly[];
  baseline: IpDnsBaseline;
  history: IpDnsCheckPoint[];
}

export const IP_DNS_BASELINE_STORAGE_KEY = 'vigilys_ip_dns_baseline_v1';
const MAX_WATCH_HISTORY = 10;

export function formatShortClock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '--:--';
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export function loadIpDnsBaseline(): IpDnsBaseline | null {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return null;
    const raw = window.localStorage.getItem(IP_DNS_BASELINE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<IpDnsBaseline>;
    if (typeof parsed.baselineIp !== 'string' || !parsed.baselineIp) return null;
    return {
      baselineIp: parsed.baselineIp,
      baselineGateway: typeof parsed.baselineGateway === 'string' ? parsed.baselineGateway : 'DoH',
      baselineTimezone: typeof parsed.baselineTimezone === 'string' ? parsed.baselineTimezone : 'UTC',
      establishedAtIso:
        typeof parsed.establishedAtIso === 'string'
          ? parsed.establishedAtIso
          : new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function saveIpDnsBaseline(baseline: IpDnsBaseline): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    window.localStorage.setItem(IP_DNS_BASELINE_STORAGE_KEY, JSON.stringify(baseline));
  } catch {
    // ignore private browsing storage errors
  }
}

export function createBaselineFromSnapshot(
  snapshot: Pick<ProactiveIpDnsSnapshot, 'observedIp' | 'gatewayLabel' | 'checkedAtIso'>,
  timezone = 'UTC'
): IpDnsBaseline {
  return {
    baselineIp: snapshot.observedIp,
    baselineGateway: snapshot.gatewayLabel,
    baselineTimezone: timezone,
    establishedAtIso: snapshot.checkedAtIso,
  };
}

/**
 * Pure deterministic evaluator turning a live NetworkAnonymityReport + baseline
 * into a concise proactive IP drift & DNS gateway leak snapshot.
 */
export function evaluateProactiveIpDnsWatch(params: {
  report: NetworkAnonymityReport;
  baseline: IpDnsBaseline | null;
  previousHistory?: IpDnsCheckPoint[];
}): ProactiveIpDnsSnapshot {
  const { report } = params;
  const checkedAtIso = report.server.checkedAtIso || new Date().toISOString();
  const timeLabel = formatShortClock(checkedAtIso);
  const observedIp = report.server.observedIp || 'Inconnue';
  const gatewayLabel =
    report.clientDoh.resolverIpHint ||
    (report.dnsLeakStatus === 'Protégé (DoH + DNSSEC)'
      ? 'DoH 1.1.1.1 / 8.8.8.8'
      : 'Passerelle locale');

  const activeBaseline: IpDnsBaseline = params.baseline ?? {
    baselineIp: observedIp,
    baselineGateway: gatewayLabel,
    baselineTimezone: report.clientDoh.timezone || 'UTC',
    establishedAtIso: checkedAtIso,
  };

  const anomalies: IpDnsAnomaly[] = [];

  // 1. Suspicious IP variation vs saved baseline
  const ipChanged =
    Boolean(params.baseline) &&
    observedIp !== 'Inconnue' &&
    activeBaseline.baselineIp !== 'Inconnue' &&
    observedIp !== activeBaseline.baselineIp;

  if (ipChanged) {
    anomalies.push({
      id: 'ip-drift',
      kind: 'ip_drift',
      severity: 'alert',
      shortLabelFr: `IP modifiée (${activeBaseline.baselineIp} → ${observedIp})`,
    });
  }

  // 2. WebRTC public/private IP bypass
  let webrtcStatus: ProactiveIpDnsSnapshot['webrtcStatus'] = 'masked';
  if (report.webrtc.leakedPublicIps.length > 0) {
    webrtcStatus = 'public_leak';
    anomalies.push({
      id: 'webrtc-public-mismatch',
      kind: 'webrtc_mismatch',
      severity: 'alert',
      shortLabelFr: `Fuite WebRTC (${report.webrtc.leakedPublicIps[0]})`,
    });
  } else if (report.webrtc.leakedPrivateIps.length > 0) {
    webrtcStatus = 'local_leak';
    anomalies.push({
      id: 'webrtc-local',
      kind: 'webrtc_mismatch',
      severity: 'watch',
      shortLabelFr: 'IP locale visible (WebRTC)',
    });
  }

  // 3. DNS Gateway leak / degradation
  let dnsStatus: ProactiveIpDnsSnapshot['dnsStatus'] = 'protected';
  if (report.dnsLeakStatus === 'Fuite / Non vérifié') {
    dnsStatus = 'leak';
    anomalies.push({
      id: 'dns-gateway-leak',
      kind: 'dns_leak',
      severity: 'alert',
      shortLabelFr: 'Fuite passerelle DNS',
    });
  } else if (report.dnsLeakStatus === 'DNSSEC partiel') {
    dnsStatus = 'partial';
    anomalies.push({
      id: 'dns-partial',
      kind: 'dns_partial',
      severity: 'watch',
      shortLabelFr: 'DNS chiffré partiel',
    });
  }

  // 4. DNS Gateway change vs saved baseline
  const gatewayChanged =
    Boolean(params.baseline) &&
    gatewayLabel !== activeBaseline.baselineGateway &&
    dnsStatus !== 'leak';

  if (gatewayChanged) {
    anomalies.push({
      id: 'dns-gateway-drift',
      kind: 'gateway_drift',
      severity: 'watch',
      shortLabelFr: 'Passerelle DNS modifiée',
    });
  }

  // 5. Multi-hop proxy chain
  if (report.server.multiHopDetected) {
    anomalies.push({
      id: 'proxy-hop',
      kind: 'proxy_hop',
      severity: 'watch',
      shortLabelFr: 'Relais proxy détecté',
    });
  }

  const hasAlert = anomalies.some((a) => a.severity === 'alert');
  const hasWatch = anomalies.some((a) => a.severity === 'watch');
  const riskLevel: IpDnsRiskLevel = hasAlert ? 'alert' : hasWatch ? 'watch' : 'safe';

  const statusLabelFr =
    riskLevel === 'safe'
      ? 'IP & DNS stables'
      : riskLevel === 'watch'
        ? 'Variation à surveiller'
        : 'Anomalie IP / DNS';

  const nextPoint: IpDnsCheckPoint = {
    checkedAtIso,
    timeLabel,
    observedIp,
    gatewayLabel,
    riskLevel,
  };

  const history = [...(params.previousHistory ?? []), nextPoint].slice(-MAX_WATCH_HISTORY);

  return {
    checkedAtIso,
    timeLabel,
    observedIp,
    ipVersion: report.server.ipVersion,
    gatewayLabel,
    dnsStatus,
    webrtcStatus,
    ipChanged,
    gatewayChanged,
    cloudflareMs: report.clientDoh.cloudflareLatencyMs ?? report.server.cloudflareLatencyMs,
    googleMs: report.clientDoh.googleLatencyMs ?? report.server.googleLatencyMs,
    riskLevel,
    statusLabelFr,
    anomalies,
    baseline: activeBaseline,
    history,
  };
}
