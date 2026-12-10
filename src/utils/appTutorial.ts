/**
 * Visual-First Interactive App Tutorial Definition.
 *
 * Strictly minimal text (1 short headline + 1 crisp caption per step),
 * paired with custom interactive SVG scenes in AppTutorialModal.
 */

import type { NavSection, ToolTab } from '../types/security';

export type TutorialVisualSceneId = 'overview' | 'accounts' | 'tunnel' | 'vault';

export interface AppTutorialStep {
  id: TutorialVisualSceneId;
  stepNumber: number;
  labelFr: string;
  titleFr: string;
  captionFr: string;
  highlightsFr: [string, string, string];
  targetSection: NavSection;
  targetTool?: ToolTab;
  actionLabelFr: string;
}

export const APP_TUTORIAL_STORAGE_KEY = 'vigilys_app_tutorial_done_v1';

export const APP_TUTORIAL_STEPS: AppTutorialStep[] = [
  {
    id: 'overview',
    stepNumber: 1,
    labelFr: 'Accueil',
    titleFr: 'Tout voir en un coup d’œil',
    captionFr: 'Score, veille IP/DNS en direct et bouton d’urgence sur un seul écran.',
    highlightsFr: ['Score réel /100', 'Veille IP & DNS', '0 jargon'],
    targetSection: 'overview',
    actionLabelFr: 'Voir l’Accueil',
  },
  {
    id: 'accounts',
    stepNumber: 2,
    labelFr: 'Comptes',
    titleFr: 'Comptes, accès et fuites réunis',
    captionFr: 'Ajoutez vos comptes, suivez vos accès manuellement et vérifiez vos emails.',
    highlightsFr: ['OAuth Google', 'Suivi manuel', 'Fuites email'],
    targetSection: 'connect',
    actionLabelFr: 'Ouvrir Comptes',
  },
  {
    id: 'tunnel',
    stepNumber: 3,
    labelFr: 'Réseau',
    titleFr: 'Vérification réseau, DNS & Wi-Fi',
    captionFr: 'Contrôlez votre IP, les fuites WebRTC et les risques de votre Wi-Fi local.',
    highlightsFr: ['Vérification locale', 'Test DNS & WebRTC', 'Audit Wi-Fi'],
    targetSection: 'tools',
    targetTool: 'network',
    actionLabelFr: 'Vérifier le réseau',
  },
  {
    id: 'vault',
    stepNumber: 4,
    labelFr: 'Coffre',
    titleFr: 'Secrets verrouillés & plan d’urgence',
    captionFr: 'Code PIN, clé USB FIDO2 et sauvegarde chiffrée Google Drive.',
    highlightsFr: ['PIN + Clé USB', 'Drive chiffré', 'Plan de crise'],
    targetSection: 'tools',
    targetTool: 'vault',
    actionLabelFr: 'Ouvrir le Coffre',
  },
];

export function getTutorialStep(index: number): AppTutorialStep {
  const clamped = Math.max(0, Math.min(APP_TUTORIAL_STEPS.length - 1, Math.floor(index)));
  return APP_TUTORIAL_STEPS[clamped];
}

export function getTutorialProgressPercent(index: number): number {
  const clamped = Math.max(0, Math.min(APP_TUTORIAL_STEPS.length - 1, Math.floor(index)));
  return Math.round(((clamped + 1) / APP_TUTORIAL_STEPS.length) * 100);
}

export function loadAppTutorialDone(): boolean {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return false;
    return window.localStorage.getItem(APP_TUTORIAL_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function saveAppTutorialDone(done: boolean): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    if (done) {
      window.localStorage.setItem(APP_TUTORIAL_STORAGE_KEY, 'true');
    } else {
      window.localStorage.removeItem(APP_TUTORIAL_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}
