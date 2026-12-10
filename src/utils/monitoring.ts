/**
 * Pure real-time monitoring helpers:
 * - Case-insensitive identifier deduplication (prevents duplicate React keys & scans)
 * - Auto-sync & periodic auto-scan scheduling
 * - Real-time new-alert detection (for instant Push & in-app banners)
 * - Safe Web Notifications API + subtle acoustic chime wrappers
 * - Plain-text forensic incident report formatter
 */

import type { SecurityAlert } from '../types/security';
import type { BreachForensicDossier } from './forensics';

export type AutoScanIntervalMinutes = 15 | 60 | 360;

export interface MonitoringSettings {
  autoSyncEnabled: boolean;
  autoScanEnabled: boolean;
  autoScanIntervalMinutes: AutoScanIntervalMinutes;
  pushEnabled: boolean;
  soundEnabled: boolean;
  lastAutoSyncAt: string | null;
  lastAutoScanAt: string | null;
  nextAutoScanAtMs: number | null;
}

export const DEFAULT_MONITORING_SETTINGS: MonitoringSettings = {
  autoSyncEnabled: true,
  autoScanEnabled: true,
  autoScanIntervalMinutes: 60,
  pushEnabled: false,
  soundEnabled: true,
  lastAutoSyncAt: null,
  lastAutoScanAt: null,
  nextAutoScanAtMs: null,
};

/**
 * Normalizes and deduplicates email/identifier lists case-insensitively
 * while preserving first-seen order.
 */
export function deduplicateIdentifiers(list: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of list) {
    const clean = String(raw || '').trim().toLowerCase();
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

export function computeNextScanTimestamp(
  nowMs: number,
  intervalMinutes: AutoScanIntervalMinutes
): number {
  return nowMs + intervalMinutes * 60_000;
}

export function isAutoScanDue(
  settings: MonitoringSettings,
  nowMs: number,
  hasConnectedSources: boolean
): boolean {
  if (!settings.autoScanEnabled || !hasConnectedSources) return false;
  if (settings.nextAutoScanAtMs === null) return false;
  return nowMs >= settings.nextAutoScanAtMs;
}

export function formatRelativeNextScanFr(
  nextMs: number | null,
  nowMs: number = Date.now()
): string {
  if (!nextMs) return 'en attente';
  const diffMin = Math.ceil((nextMs - nowMs) / 60_000);
  if (diffMin <= 1) return 'imminent';
  if (diffMin < 60) return `dans ${diffMin} min`;
  const hours = Math.floor(diffMin / 60);
  const remMin = diffMin % 60;
  return remMin > 0 ? `dans ${hours}h${String(remMin).padStart(2, '0')}` : `dans ${hours}h`;
}

/**
 * Returns unresolved alerts that were NOT present in the previously seen ID set.
 */
export function detectNewLiveAlerts(
  seenIds: ReadonlySet<string>,
  alerts: readonly SecurityAlert[]
): SecurityAlert[] {
  return alerts.filter((a) => a.status !== 'resolved' && !seenIds.has(a.id));
}

export function formatIncidentReportText(
  alert: SecurityAlert,
  dossier: BreachForensicDossier
): string {
  const lines = [
    `RAPPORT D'INCIDENT VIGILYS`,
    `========================================`,
    `Alerte       : ${alert.title}`,
    `Gravité      : ${dossier.impact} (${dossier.severityScore}/100)`,
    `Catégorie    : ${dossier.technicalClass}`,
    `Qui / Source : ${dossier.who}`,
    `Quand        : ${dossier.when}`,
    `Périmètre    : ${dossier.affectedScope}`,
    `Vecteur      : ${dossier.vector}`,
    ``,
    `POURQUOI`,
    dossier.why,
    ``,
    `DONNÉES EXPOSÉES`,
    ...dossier.exposedFieldsDetailed.map((f) => `- ${f.field} (${f.risk})`),
    ``,
    `CHRONOLOGIE`,
    ...dossier.timeline.map((t) => `- ${t.step} : ${t.detail}`),
    ``,
    `PLAN D'ACTION`,
    ...dossier.remediationSteps.map((s, idx) => `${idx + 1}. ${s}`),
  ];
  return lines.join('\n');
}

export type BrowserPushPermission = 'granted' | 'denied' | 'default' | 'unsupported';

export function getNotificationPermissionSafe(): BrowserPushPermission {
  if (typeof window === 'undefined' || !('Notification' in window)) {
    return 'unsupported';
  }
  return window.Notification.permission;
}

export async function requestBrowserPushPermissionSafe(): Promise<BrowserPushPermission> {
  if (typeof window === 'undefined' || !('Notification' in window)) {
    return 'unsupported';
  }
  try {
    return await window.Notification.requestPermission();
  } catch {
    return window.Notification.permission;
  }
}

export function sendBrowserPushNotification(title: string, body: string): boolean {
  if (typeof window === 'undefined' || !('Notification' in window)) {
    return false;
  }
  if (window.Notification.permission !== 'granted') {
    return false;
  }
  try {
    const n = new window.Notification(title, {
      body,
      tag: 'vigilys-realtime-alert',
      silent: false,
    });
    window.setTimeout(() => n.close(), 9000);
    return true;
  } catch {
    return false;
  }
}

export function playSubtleAlertChime(): void {
  if (typeof window === 'undefined') return;
  try {
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(587.33, ctx.currentTime); // D5
    osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.14); // A5
    gain.gain.setValueAtTime(0.04, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.36);
    window.setTimeout(() => void ctx.close(), 500);
  } catch {
    // Ignore autoplay restriction when user hasn't interacted yet
  }
}
