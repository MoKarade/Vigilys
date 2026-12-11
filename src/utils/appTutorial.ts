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
    titleFr: 'Comprendre votre situation en 3 secondes',
    captionFr: 'Un bilan simple, ce qu’il faut faire maintenant et la surveillance de vos 17 sites.',
    highlightsFr: ['Bilan clair', '1 action prioritaire', 'Zéro jargon'],
    targetSection: 'overview',
    actionLabelFr: 'Voir l’Accueil',
  },
  {
    id: 'accounts',
    stepNumber: 2,
    labelFr: 'Alertes & Comptes',
    titleFr: 'Être prévenu dès qu’un souci arrive',
    captionFr: 'Chaque alerte explique en français simple ce qui s’est passé et ce que vous risquez.',
    highlightsFr: ['Explication simple', 'Impact concret', 'Aide Google auto'],
    targetSection: 'connect',
    actionLabelFr: 'Voir mes comptes',
  },
  {
    id: 'tunnel',
    stepNumber: 3,
    labelFr: 'Liens & Sites',
    titleFr: 'Vérifier un SMS douteux ou vos sites',
    captionFr: 'Collez un lien suspect avant de cliquer ou contrôlez si vos sites restent en ligne.',
    highlightsFr: ['Anti-arnaque SMS', '17 sites suivis', 'Alertes 24/7'],
    targetSection: 'tools',
    targetTool: 'phishing',
    actionLabelFr: 'Vérifier un lien',
  },
  {
    id: 'vault',
    stepNumber: 4,
    labelFr: 'Codes & Coffre',
    titleFr: 'Garder vos codes secrets à l’abri',
    captionFr: 'Codes de connexion à 6 chiffres, notes verrouillées et sauvegarde de secours auto.',
    highlightsFr: ['Code PIN simple', 'Sauvegarde Drive', 'Guide urgence'],
    targetSection: 'tools',
    targetTool: 'vault',
    actionLabelFr: 'Ouvrir Codes & coffre',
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
