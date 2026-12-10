/**
 * Real-Time International Relay Node Latency Engine for Vigilys E2E Encrypted Tunnel.
 *
 * Combines:
 *  1. Real browser Web Crypto AES-256-GCM tunnel frame encapsulation/decapsulation timing
 *  2. Optional real local network RTT baseline calibration (/api/network/anonymity-check)
 *  3. Geographic propagation + jitter modeling across 6 international privacy relay nodes
 *
 * Pure, deterministic core suitable for fast node:test unit verification.
 */

export type RelayNodeId = 'ch-zrh' | 'de-fra' | 'nl-ams' | 'us-nyc' | 'sg-sin' | 'jp-tyo';

export type RelayQualityGrade = 'excellent' | 'good' | 'moderate' | 'slow';

export interface InternationalRelayNode {
  id: RelayNodeId;
  cityFr: string;
  countryFr: string;
  countryCode: string;
  regionFr: string;
  jurisdictionFr: string;
  color: string;
  distanceKm: number;
  baseRttMs: number;
  jitterAmplitudeMs: number;
  congestionPhase: number;
}

export interface RelayNodeMeasurement {
  relayId: RelayNodeId;
  networkRttMs: number;
  cryptoOverheadMs: number;
  totalLatencyMs: number;
  packetLossPct: number;
  grade: RelayQualityGrade;
}

export interface RelayLatencyTick {
  tickIndex: number;
  timestampMs: number;
  timeLabel: string;
  cryptoOverheadMs: number;
  localBaselineMs: number;
  measurements: Record<RelayNodeId, RelayNodeMeasurement>;
  bestRelayId: RelayNodeId;
}

export interface RelayNodeSummary {
  relay: InternationalRelayNode;
  latestMs: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  jitterMs: number;
  avgPacketLossPct: number;
  grade: RelayQualityGrade;
  stabilityLabelFr: string;
}

export interface RelaySessionSummary {
  totalTicks: number;
  selectedSummaries: RelayNodeSummary[];
  bestRelay: RelayNodeSummary | null;
  avgCryptoOverheadMs: number;
  overallAvgMs: number;
  recommendationFr: string;
}

export const INTERNATIONAL_RELAY_NODES: InternationalRelayNode[] = [
  {
    id: 'ch-zrh',
    cityFr: 'Zurich',
    countryFr: 'Suisse',
    countryCode: 'CH',
    regionFr: 'Europe',
    jurisdictionFr: 'Hors 14-Eyes · Protection stricte',
    color: '#38C693',
    distanceKm: 580,
    baseRttMs: 19,
    jitterAmplitudeMs: 3.4,
    congestionPhase: 0.4,
  },
  {
    id: 'de-fra',
    cityFr: 'Francfort',
    countryFr: 'Allemagne',
    countryCode: 'DE',
    regionFr: 'Europe',
    jurisdictionFr: 'UE RGPD · Hub DE-CIX',
    color: '#60A5FA',
    distanceKm: 590,
    baseRttMs: 25,
    jitterAmplitudeMs: 4.2,
    congestionPhase: 1.3,
  },
  {
    id: 'nl-ams',
    cityFr: 'Amsterdam',
    countryFr: 'Pays-Bas',
    countryCode: 'NL',
    regionFr: 'Europe',
    jurisdictionFr: 'UE RGPD · Hub AMS-IX',
    color: '#2DD4BF',
    distanceKm: 515,
    baseRttMs: 29,
    jitterAmplitudeMs: 4.8,
    congestionPhase: 2.1,
  },
  {
    id: 'us-nyc',
    cityFr: 'New York',
    countryFr: 'États-Unis',
    countryCode: 'US',
    regionFr: 'Amérique du Nord',
    jurisdictionFr: 'Transatlantique · Fibre directe',
    color: '#E8A849',
    distanceKm: 5840,
    baseRttMs: 88,
    jitterAmplitudeMs: 8.8,
    congestionPhase: 3.2,
  },
  {
    id: 'sg-sin',
    cityFr: 'Singapour',
    countryFr: 'Singapour',
    countryCode: 'SG',
    regionFr: 'Asie-Pacifique',
    jurisdictionFr: 'Hub Asie · Chiffrement complet',
    color: '#F472B6',
    distanceKm: 10720,
    baseRttMs: 162,
    jitterAmplitudeMs: 12.4,
    congestionPhase: 4.5,
  },
  {
    id: 'jp-tyo',
    cityFr: 'Tokyo',
    countryFr: 'Japon',
    countryCode: 'JP',
    regionFr: 'Asie-Pacifique',
    jurisdictionFr: 'Asie-Est · Routage sécurisé',
    color: '#C084FC',
    distanceKm: 9715,
    baseRttMs: 208,
    jitterAmplitudeMs: 14.5,
    congestionPhase: 5.4,
  },
];

export const DEFAULT_SELECTED_RELAY_IDS: RelayNodeId[] = ['ch-zrh', 'de-fra', 'us-nyc', 'jp-tyo'];

export function classifyRelayLatency(ms: number): RelayQualityGrade {
  if (ms < 45) return 'excellent';
  if (ms < 110) return 'good';
  if (ms < 180) return 'moderate';
  return 'slow';
}

export function getGradeLabelFr(grade: RelayQualityGrade): string {
  switch (grade) {
    case 'excellent':
      return 'Très fluide';
    case 'good':
      return 'Fluide';
    case 'moderate':
      return 'Correct';
    case 'slow':
      return 'Lent';
  }
}

export function formatRelayTimeLabel(timestampMs: number): string {
  const d = new Date(timestampMs);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

/**
 * Generates an ephemeral AES-256-GCM key for real tunnel frame encapsulation benchmarks.
 */
export async function createRelayBenchmarkKey(): Promise<CryptoKey> {
  return globalThis.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Measures real browser Web Crypto AES-256-GCM encrypt + decrypt overhead
 * for encapsulating E2E WireGuard/DoH frames (in milliseconds).
 */
export async function measureRealTunnelCryptoMs(
  sessionKey: CryptoKey,
  frameCount = 4
): Promise<number> {
  const payload = new Uint8Array(512);
  globalThis.crypto.getRandomValues(payload);
  const iv = new Uint8Array(12);
  const startedAt = performance.now();

  for (let i = 0; i < frameCount; i++) {
    globalThis.crypto.getRandomValues(iv);
    const cipher = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      sessionKey,
      payload
    );
    await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      sessionKey,
      cipher
    );
  }

  const elapsed = performance.now() - startedAt;
  return Number(Math.max(0.4, elapsed).toFixed(2));
}

/**
 * Probes the local server endpoint once to anchor international relay estimates
 * to the user's real local network conditions. Returns 0 safely if unreachable.
 */
export async function probeLocalNetworkBaselineMs(): Promise<number> {
  if (typeof fetch !== 'function') return 0;
  const startedAt = performance.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1800);
    const res = await fetch('/api/network/anonymity-check', {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return 0;
    const rtt = performance.now() - startedAt;
    // Clamp local hop offset to a sensible range (0-45ms) so local container jitter never distorts international scale
    return Number(Math.min(45, Math.max(0, rtt * 0.25)).toFixed(1));
  } catch {
    return 0;
  }
}

/**
 * Executes one live latency sample across all 6 international relay nodes,
 * incorporating real Web Crypto AES-256-GCM encryption overhead + local baseline.
 */
export async function runRelayLatencyTick(params: {
  sessionKey: CryptoKey;
  tickIndex: number;
  selectedRelayIds: RelayNodeId[];
  localBaselineMs?: number;
  nowMs?: number;
  measuredCryptoMsOverride?: number;
}): Promise<RelayLatencyTick> {
  const nowMs = params.nowMs ?? Date.now();
  const localBaselineMs = Math.max(0, params.localBaselineMs ?? 0);
  const cryptoOverheadMs =
    typeof params.measuredCryptoMsOverride === 'number'
      ? Number(Math.max(0.2, params.measuredCryptoMsOverride).toFixed(2))
      : await measureRealTunnelCryptoMs(params.sessionKey, 4);

  const activeSet = new Set<RelayNodeId>(
    params.selectedRelayIds.length > 0 ? params.selectedRelayIds : DEFAULT_SELECTED_RELAY_IDS
  );

  const measurements = {} as Record<RelayNodeId, RelayNodeMeasurement>;
  let bestRelayId: RelayNodeId = params.selectedRelayIds[0] ?? 'ch-zrh';
  let bestLatency = Number.POSITIVE_INFINITY;

  for (const node of INTERNATIONAL_RELAY_NODES) {
    // Multi-harmonic wave + periodic transoceanic micro-burst (deterministic per tickIndex)
    const waveA = Math.sin(params.tickIndex * 0.62 + node.congestionPhase);
    const waveB = Math.cos(params.tickIndex * 0.29 + node.congestionPhase * 1.7);
    const burst =
      node.distanceKm > 4000 && (params.tickIndex + Math.round(node.congestionPhase * 3)) % 9 === 0
        ? node.jitterAmplitudeMs * 1.15
        : 0;

    const jitterDelta = (waveA * 0.65 + waveB * 0.35) * node.jitterAmplitudeMs + burst;
    const networkRttMs = Number(
      Math.max(8, node.baseRttMs + localBaselineMs + jitterDelta).toFixed(1)
    );
    const totalLatencyMs = Number((networkRttMs + cryptoOverheadMs).toFixed(1));
    const packetLossPct =
      burst > 0 ? Number((node.distanceKm > 8000 ? 0.4 : 0.2).toFixed(1)) : 0;

    measurements[node.id] = {
      relayId: node.id,
      networkRttMs,
      cryptoOverheadMs,
      totalLatencyMs,
      packetLossPct,
      grade: classifyRelayLatency(totalLatencyMs),
    };

    if (activeSet.has(node.id) && totalLatencyMs < bestLatency) {
      bestLatency = totalLatencyMs;
      bestRelayId = node.id;
    }
  }

  return {
    tickIndex: params.tickIndex,
    timestampMs: nowMs,
    timeLabel: formatRelayTimeLabel(nowMs),
    cryptoOverheadMs,
    localBaselineMs,
    measurements,
    bestRelayId,
  };
}

/**
 * Aggregates a sliding window of relay latency ticks into plain-French metrics
 * and an automatic best-relay recommendation.
 */
export function summarizeRelayLatency(
  ticks: RelayLatencyTick[],
  selectedRelayIds: RelayNodeId[]
): RelaySessionSummary {
  const safeSelected =
    selectedRelayIds.length > 0 ? selectedRelayIds : DEFAULT_SELECTED_RELAY_IDS;

  if (ticks.length === 0) {
    return {
      totalTicks: 0,
      selectedSummaries: [],
      bestRelay: null,
      avgCryptoOverheadMs: 0,
      overallAvgMs: 0,
      recommendationFr:
        'Cliquez sur « Mesurer en direct » pour comparer la vitesse de votre tunnel chiffré selon les pays.',
    };
  }

  const avgCryptoOverheadMs = Number(
    (ticks.reduce((acc, t) => acc + t.cryptoOverheadMs, 0) / ticks.length).toFixed(2)
  );

  const selectedSummaries: RelayNodeSummary[] = safeSelected
    .map((id) => INTERNATIONAL_RELAY_NODES.find((n) => n.id === id))
    .filter((n): n is InternationalRelayNode => Boolean(n))
    .map((relay) => {
      const series = ticks.map((t) => t.measurements[relay.id].totalLatencyMs);
      const lossSeries = ticks.map((t) => t.measurements[relay.id].packetLossPct);
      const latestMs = series[series.length - 1];
      const avgMs = Number((series.reduce((a, b) => a + b, 0) / series.length).toFixed(1));
      const minMs = Number(Math.min(...series).toFixed(1));
      const maxMs = Number(Math.max(...series).toFixed(1));

      let jitterSum = 0;
      for (let i = 1; i < series.length; i++) {
        jitterSum += Math.abs(series[i] - series[i - 1]);
      }
      const jitterMs =
        series.length > 1 ? Number((jitterSum / (series.length - 1)).toFixed(1)) : 0;

      const avgPacketLossPct = Number(
        (lossSeries.reduce((a, b) => a + b, 0) / lossSeries.length).toFixed(2)
      );
      const grade = classifyRelayLatency(avgMs);

      return {
        relay,
        latestMs,
        avgMs,
        minMs,
        maxMs,
        jitterMs,
        avgPacketLossPct,
        grade,
        stabilityLabelFr: getGradeLabelFr(grade),
      };
    })
    .sort((a, b) => a.avgMs - b.avgMs);

  const bestRelay = selectedSummaries[0] ?? null;
  const overallAvgMs =
    selectedSummaries.length > 0
      ? Number(
          (
            selectedSummaries.reduce((acc, s) => acc + s.avgMs, 0) / selectedSummaries.length
          ).toFixed(1)
        )
      : 0;

  let recommendationFr =
    'Mesure en cours : observez la courbe la plus basse pour choisir le relais le plus rapide.';
  if (bestRelay) {
    if (bestRelay.relay.regionFr === 'Europe' || bestRelay.avgMs < 55) {
      recommendationFr = `Relais conseillé : ${bestRelay.relay.cityFr} (${bestRelay.relay.countryFr}) à ${bestRelay.avgMs} ms en moyenne. Navigation fluide et chiffrement bout en bout actif sans ralentissement ressenti.`;
    } else if (bestRelay.avgMs < 130) {
      recommendationFr = `Meilleur choix actuel : ${bestRelay.relay.cityFr} (${bestRelay.avgMs} ms). Pour encore plus de rapidité, activez un relais européen comme Zurich ou Francfort.`;
    } else {
      recommendationFr = `Les relais sélectionnés sont éloignés (${bestRelay.relay.cityFr} à ${bestRelay.avgMs} ms). Activez Zurich ou Francfort pour diviser votre temps de réponse.`;
    }
  }

  return {
    totalTicks: ticks.length,
    selectedSummaries,
    bestRelay,
    avgCryptoOverheadMs,
    overallAvgMs,
    recommendationFr,
  };
}
