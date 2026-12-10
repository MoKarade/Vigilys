import type { ConnectedService } from '../types/security';
import { computeServiceHealth, type AccountsPortfolioSummary } from './accountsHub';

export type ShieldNodeKind = 'service' | 'google' | 'identity' | 'breaches';
export type ShieldFiberTone = 'good' | 'watch' | 'alert' | 'ready';

export interface ShieldOrbitNode {
  id: string;
  kind: ShieldNodeKind;
  serviceId?: string;
  label: string;
  metric: string;
  score: number | null;
  tone: ShieldFiberTone;
  side: 'left' | 'right';
  x: number;
  y: number;
  /** Cubic Bezier path from the node directly into the central shield core */
  pathToShield: string;
  /** Staggered optical flow duration in seconds */
  durationSec: number;
  /** Staggered delay in seconds so impulses ripple organically */
  delaySec: number;
  hint: string;
}

export interface ShieldHubTopology {
  width: number;
  height: number;
  centerX: number;
  centerY: number;
  shieldScore: number | null;
  shieldTone: ShieldFiberTone;
  connectedCount: number;
  hiddenOverflowCount: number;
  nodes: ShieldOrbitNode[];
}

export const SHIELD_VIEWBOX_WIDTH = 960;
export const SHIELD_VIEWBOX_HEIGHT = 236;
export const SHIELD_CENTER_X = 480;
export const SHIELD_CENTER_Y = 118;

/**
 * Generates an organic horizontal-tangent cubic Bezier curve from a satellite
 * account node directly into the perimeter of the central shield ring.
 */
export function buildCurvedFiberPath(
  fromX: number,
  fromY: number,
  centerX: number = SHIELD_CENTER_X,
  centerY: number = SHIELD_CENTER_Y,
  shieldRadius: number = 46
): string {
  const isLeft = fromX < centerX;
  const startX = isLeft ? fromX + 6 : fromX - 6;
  const endX = isLeft ? centerX - shieldRadius : centerX + shieldRadius;
  const dx = Math.abs(endX - startX);
  const cp1x = isLeft ? startX + dx * 0.48 : startX - dx * 0.48;
  const cp2x = isLeft ? endX - dx * 0.46 : endX + dx * 0.46;
  // Slight organic pull toward vertical center near the shield entry
  const entryY = centerY + (fromY - centerY) * 0.16;

  return `M ${startX.toFixed(1)} ${fromY.toFixed(1)} C ${cp1x.toFixed(1)} ${fromY.toFixed(1)}, ${cp2x.toFixed(1)} ${entryY.toFixed(1)}, ${endX.toFixed(1)} ${entryY.toFixed(1)}`;
}

function distributeVerticalPositions(count: number, top: number, bottom: number): number[] {
  if (count <= 0) return [];
  if (count === 1) return [Math.round((top + bottom) / 2)];
  const step = (bottom - top) / (count - 1);
  return Array.from({ length: count }, (_, idx) => Math.round(top + idx * step));
}

function cadenceForTone(tone: ShieldFiberTone, index: number): { durationSec: number; delaySec: number } {
  const baseDuration =
    tone === 'alert' ? 2.1 : tone === 'watch' ? 2.6 : tone === 'good' ? 3.2 : 3.8;
  // Golden-ratio stagger avoids robotic synchronized marching
  const delaySec = Number(((index * 0.67) % baseDuration).toFixed(2));
  return { durationSec: baseDuration, delaySec };
}

export function buildShieldHubTopology(input: {
  services: ConnectedService[];
  portfolio: AccountsPortfolioSummary;
  globalScore: number | null;
  googleConnected: boolean;
  activeAlertsCount: number;
  criticalAlertsCount: number;
}): ShieldHubTopology {
  const {
    services,
    portfolio,
    globalScore,
    googleConnected,
    activeAlertsCount,
    criticalAlertsCount,
  } = input;

  // Build prioritized satellite candidates: real connected services + core pillars
  const rawLeft: Array<Omit<ShieldOrbitNode, 'side' | 'x' | 'y' | 'pathToShield' | 'durationSec' | 'delaySec'>> = [];
  const rawRight: Array<Omit<ShieldOrbitNode, 'side' | 'x' | 'y' | 'pathToShield' | 'durationSec' | 'delaySec'>> = [];

  // Always anchor Google Workspace on the left wing & Veille Fuites / Identité on the right wing
  rawLeft.push({
    id: 'core-google',
    kind: 'google',
    label: 'Google Workspace',
    metric: googleConnected
      ? `${portfolio.googleConnectedCount}/${portfolio.googleTotalCount} actifs`
      : 'Non connecté',
    score: googleConnected ? Math.round((portfolio.googleConnectedCount / portfolio.googleTotalCount) * 100) : null,
    tone: googleConnected ? 'good' : 'ready',
    hint: 'Synchronise Gmail, Drive, Calendrier et les preuves de sécurité',
  });

  rawRight.push({
    id: 'core-identity',
    kind: 'identity',
    label: 'Emails surveillés',
    metric:
      portfolio.monitoredEmailsCount > 0
        ? `${portfolio.monitoredEmailsCount} actif${portfolio.monitoredEmailsCount > 1 ? 's' : ''}`
        : 'Ajouter un email',
    score: portfolio.monitoredEmailsCount > 0 ? 100 : null,
    tone: portfolio.monitoredEmailsCount > 0 ? 'good' : 'ready',
    hint: 'Relie vos adresses email au bouclier contre les fuites',
  });

  rawRight.push({
    id: 'core-breaches',
    kind: 'breaches',
    label: 'Veille Fuites',
    metric:
      activeAlertsCount > 0
        ? `${activeAlertsCount} alerte${activeAlertsCount > 1 ? 's' : ''}`
        : 'Aucune fuite',
    score: criticalAlertsCount > 0 ? 25 : activeAlertsCount > 0 ? 60 : 100,
    tone: criticalAlertsCount > 0 ? 'alert' : activeAlertsCount > 0 ? 'watch' : 'good',
    hint: 'Analyse en continu les expositions liées à vos comptes',
  });

  // Sort real connected services (most urgent first so threats are always visible on the mesh)
  const assessedServices = services
    .map((svc) => ({ svc, health: computeServiceHealth(svc) }))
    .sort((a, b) => a.health.score - b.health.score);

  const MAX_VISIBLE_SERVICES = 5;
  const visibleServices = assessedServices.slice(0, MAX_VISIBLE_SERVICES);
  const hiddenOverflowCount = Math.max(0, assessedServices.length - visibleServices.length);

  visibleServices.forEach(({ svc, health }, idx) => {
    const tone: ShieldFiberTone =
      health.tier === 'strong' ? 'good' : health.tier === 'watch' ? 'watch' : 'alert';
    const item = {
      id: `svc-${svc.id}`,
      kind: 'service' as const,
      serviceId: svc.id,
      label: svc.name,
      metric: `${health.score}% · ${svc.twoFactorEnabled ? '2FA' : 'Sans 2FA'}`,
      score: health.score,
      tone,
      hint: `${svc.name} (${health.score}%) · ${health.nextStepLabel}`,
    };
    // Balance wings gracefully (left starts with 1, right starts with 2)
    if (rawLeft.length <= rawRight.length) {
      rawLeft.push(item);
    } else {
      rawRight.push(item);
    }
  });

  // If no services are added yet, add a calm ready slot on the left so both wings stay symmetric (2 vs 2)
  if (visibleServices.length === 0) {
    rawLeft.push({
      id: 'core-services-ready',
      kind: 'service',
      label: 'Services & 2FA',
      metric: 'Ajoutez en 1 tap',
      score: null,
      tone: 'ready',
      hint: 'Cliquez sur une app ci-dessous pour la relier en direct au bouclier',
    });
  }

  const leftYs = distributeVerticalPositions(rawLeft.length, 44, 192);
  const rightYs = distributeVerticalPositions(rawRight.length, 44, 192);

  // Slight inward arc on outer top/bottom nodes for organic orbital curvature
  const nodes: ShieldOrbitNode[] = [];

  rawLeft.forEach((item, idx) => {
    const y = leftYs[idx];
    const distFromMid = Math.abs(y - SHIELD_CENTER_Y) / 80;
    const x = Math.round(238 + distFromMid * 22);
    const { durationSec, delaySec } = cadenceForTone(item.tone, idx);
    nodes.push({
      ...item,
      side: 'left',
      x,
      y,
      pathToShield: buildCurvedFiberPath(x, y),
      durationSec,
      delaySec,
    });
  });

  rawRight.forEach((item, idx) => {
    const y = rightYs[idx];
    const distFromMid = Math.abs(y - SHIELD_CENTER_Y) / 80;
    const x = Math.round(SHIELD_VIEWBOX_WIDTH - 238 - distFromMid * 22);
    const { durationSec, delaySec } = cadenceForTone(item.tone, idx + rawLeft.length);
    nodes.push({
      ...item,
      side: 'right',
      x,
      y,
      pathToShield: buildCurvedFiberPath(x, y),
      durationSec,
      delaySec,
    });
  });

  const shieldScore = globalScore ?? portfolio.averageHealthScore;
  const hasAnyAlert = nodes.some((n) => n.tone === 'alert');
  const hasAnyWatch = nodes.some((n) => n.tone === 'watch');
  const shieldTone: ShieldFiberTone = hasAnyAlert
    ? 'alert'
    : hasAnyWatch
      ? 'watch'
      : shieldScore !== null
        ? 'good'
        : 'ready';

  return {
    width: SHIELD_VIEWBOX_WIDTH,
    height: SHIELD_VIEWBOX_HEIGHT,
    centerX: SHIELD_CENTER_X,
    centerY: SHIELD_CENTER_Y,
    shieldScore,
    shieldTone,
    connectedCount: services.length + (googleConnected ? 1 : 0),
    hiddenOverflowCount,
    nodes,
  };
}
