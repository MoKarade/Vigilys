import React, { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, X } from 'lucide-react';
import type { NavSection, ToolTab } from '../types/security';
import {
  APP_TUTORIAL_STEPS,
  getTutorialStep,
  saveAppTutorialDone,
  type TutorialVisualSceneId,
} from '../utils/appTutorial';
import { ModalDialog } from './ModalDialog';

interface AppTutorialModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

function TutorialVisualStage({
  scene,
  tunnelDemoProtected,
  onToggleTunnelDemo,
}: {
  scene: TutorialVisualSceneId;
  tunnelDemoProtected: boolean;
  onToggleTunnelDemo: () => void;
}) {
  if (scene === 'overview') {
    return (
      <svg
        viewBox="0 0 520 200"
        className="w-full h-auto block"
        role="img"
        aria-label="Aperçu visuel de l'écran d'accueil Vigilys : score sur 100 et veille IP/DoH en direct"
      >
        <rect x="8" y="8" width="504" height="184" rx="22" fill="#12110F" stroke="#26231F" />
        <circle cx="102" cy="100" r="46" fill="none" stroke="#24211D" strokeWidth="8" />
        <circle
          cx="102"
          cy="100"
          r="46"
          fill="none"
          stroke="#38C693"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray="248 289"
          transform="rotate(-90 102 100)"
        />
        <text
          x="102"
          y="98"
          textAnchor="middle"
          fill="#F2EFE9"
          fontSize="26"
          fontWeight="600"
          fontFamily="JetBrains Mono, monospace"
        >
          94
        </text>
        <text
          x="102"
          y="116"
          textAnchor="middle"
          fill="#38C693"
          fontSize="10"
          fontFamily="Manrope, sans-serif"
        >
          Serein
        </text>

        <rect x="176" y="34" width="312" height="66" rx="16" fill="#161513" stroke="#2A2723" />
        <circle cx="198" cy="54" r="4" fill="#38C693" className="vigilys-live-beacon" />
        <text x="210" y="58" fill="#F2EFE9" fontSize="11.5" fontWeight="600" fontFamily="Manrope, sans-serif">
          Veille IP &amp; DoH
        </text>
        <text x="472" y="58" textAnchor="end" fill="#38C693" fontSize="10" fontFamily="JetBrains Mono, monospace">
          Stable
        </text>
        <line
          x1="196"
          y1="78"
          x2="470"
          y2="78"
          stroke="#38C693"
          strokeWidth="2"
          strokeDasharray="6 6"
          className="vigilys-flow-dash"
        />
        <circle cx="196" cy="78" r="4" fill="#38C693" />
        <circle cx="333" cy="78" r="4" fill="#38C693" />
        <circle cx="470" cy="78" r="4" fill="#38C693" />

        <rect x="176" y="118" width="176" height="40" rx="20" fill="#38C693" />
        <text
          x="264"
          y="142"
          textAnchor="middle"
          fill="#0E0D0C"
          fontSize="12"
          fontWeight="700"
          fontFamily="Manrope, sans-serif"
        >
          Lancer un scan complet
        </text>
        <rect x="364" y="118" width="124" height="40" rx="20" fill="#161513" stroke="#2E2A25" />
        <text
          x="426"
          y="142"
          textAnchor="middle"
          fill="#E8B4AC"
          fontSize="11"
          fontWeight="600"
          fontFamily="Manrope, sans-serif"
        >
          Aide urgence
        </text>
      </svg>
    );
  }

  if (scene === 'accounts') {
    return (
      <svg
        viewBox="0 0 520 200"
        className="w-full h-auto block"
        role="img"
        aria-label="Schéma visuel des comptes protégés, des accès vérifiés et des fuites surveillées"
      >
        <rect x="8" y="8" width="504" height="184" rx="22" fill="#12110F" stroke="#26231F" />
        {[
          { y: 30, name: 'Google & Gmail', tag: 'Protégé', color: '#38C693' },
          { y: 82, name: 'Banque & Social', tag: '2FA active', color: '#38C693' },
          { y: 134, name: 'Fuites d’email', tag: 'Surveillé', color: '#60A5FA' },
        ].map((row) => (
          <g key={row.name}>
            <rect
              x="28"
              y={row.y}
              width="310"
              height="38"
              rx="13"
              fill="#161513"
              stroke="#2A2723"
            />
            <circle cx="50" cy={row.y + 19} r="5" fill={row.color} />
            <text
              x="66"
              y={row.y + 23}
              fill="#F2EFE9"
              fontSize="12"
              fontWeight="600"
              fontFamily="Manrope, sans-serif"
            >
              {row.name}
            </text>
            <text
              x="322"
              y={row.y + 23}
              textAnchor="end"
              fill={row.color}
              fontSize="10.5"
              fontFamily="JetBrains Mono, monospace"
            >
              {row.tag}
            </text>
          </g>
        ))}

        <line
          x1="338"
          y1="49"
          x2="394"
          y2="100"
          stroke="#38C693"
          strokeWidth="1.6"
          strokeDasharray="5 5"
          className="vigilys-flow-dash"
        />
        <line
          x1="338"
          y1="101"
          x2="394"
          y2="100"
          stroke="#38C693"
          strokeWidth="1.6"
          strokeDasharray="5 5"
          className="vigilys-flow-dash"
        />
        <line
          x1="338"
          y1="153"
          x2="394"
          y2="100"
          stroke="#60A5FA"
          strokeWidth="1.6"
          strokeDasharray="5 5"
          className="vigilys-flow-dash"
        />
        <circle cx="436" cy="100" r="42" fill="#161513" stroke="#38C693" strokeWidth="2" />
        <path
          d="M423 100 L432 109 L450 90"
          fill="none"
          stroke="#38C693"
          strokeWidth="3.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }

  if (scene === 'tunnel') {
    const color = tunnelDemoProtected ? '#38C693' : '#E05A47';
    return (
      <div className="space-y-3">
        <svg
          viewBox="0 0 520 176"
          className="w-full h-auto block"
          role="img"
          aria-label="Schéma montrant votre VPN maison WireGuard face à un Wi-Fi public exposé"
        >
          <rect x="8" y="8" width="504" height="160" rx="22" fill="#12110F" stroke="#26231F" />
          <path
            d="M 76 116 Q 260 28, 444 116"
            fill="none"
            stroke="#24211D"
            strokeWidth="2"
            strokeDasharray="4 6"
          />
          <path
            d={
              tunnelDemoProtected
                ? 'M 76 116 Q 260 54, 444 116'
                : 'M 76 116 L 260 116 L 444 116'
            }
            fill="none"
            stroke={color}
            strokeWidth="3"
            strokeDasharray="7 6"
            className="vigilys-flow-dash"
          />

          <circle cx="76" cy="116" r="22" fill="#161513" stroke="#3A352E" strokeWidth="1.5" />
          <text x="76" y="120" textAnchor="middle" fill="#F2EFE9" fontSize="11" fontWeight="600">
            Vous
          </text>

          <rect
            x="196"
            y={tunnelDemoProtected ? '42' : '92'}
            width="128"
            height="44"
            rx="14"
            fill="#161513"
            stroke={color}
            strokeWidth="1.6"
          />
          <text
            x="260"
            y={tunnelDemoProtected ? '62' : '112'}
            textAnchor="middle"
            fill="#F2EFE9"
            fontSize="11.5"
            fontWeight="600"
          >
            {tunnelDemoProtected ? 'VPN Maison' : 'Wi-Fi exposé'}
          </text>
          <text
            x="260"
            y={tunnelDemoProtected ? '77' : '127'}
            textAnchor="middle"
            fill={color}
            fontSize="10"
            fontFamily="JetBrains Mono, monospace"
          >
            {tunnelDemoProtected ? 'WireGuard X25519' : 'Trafic exposé'}
          </text>

          <circle cx="444" cy="116" r="22" fill="#161513" stroke={color} strokeWidth="1.5" />
          <text x="444" y="120" textAnchor="middle" fill="#F2EFE9" fontSize="11" fontWeight="600">
            Web
          </text>
        </svg>

        <div className="flex justify-center">
          <button
            type="button"
            data-testid="tutorial-tunnel-demo-toggle"
            onClick={onToggleTunnelDemo}
            className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full text-xs font-medium bg-[#FAF8F4] dark:bg-[#12110F] border border-[#DDD6C9] dark:border-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] hover:border-[#1F5E43] dark:hover:border-[#38C693] transition-colors cursor-pointer"
          >
            <span
              aria-hidden="true"
              className="w-2 h-2 rounded-full"
              style={{ backgroundColor: color }}
            />
            <span>
              {tunnelDemoProtected ? 'Voir sans protection' : 'Simuler avec VPN WireGuard'}
            </span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <svg
      viewBox="0 0 520 200"
      className="w-full h-auto block"
      role="img"
      aria-label="Schéma visuel du coffre verrouillé par code PIN et clé physique USB FIDO2"
    >
      <rect x="8" y="8" width="504" height="184" rx="22" fill="#12110F" stroke="#26231F" />
      <rect x="34" y="42" width="118" height="116" rx="18" fill="#161513" stroke="#2A2723" />
      <text x="93" y="70" textAnchor="middle" fill="#9B9488" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
        CODE PIN
      </text>
      {[0, 1, 2, 3].map((i) => (
        <circle key={i} cx={60 + i * 22} cy="100" r="6" fill="#38C693" />
      ))}
      <text x="93" y="138" textAnchor="middle" fill="#38C693" fontSize="10" fontFamily="Manrope, sans-serif">
        Verrouillé
      </text>

      <line
        x1="152"
        y1="100"
        x2="206"
        y2="100"
        stroke="#38C693"
        strokeWidth="2"
        strokeDasharray="5 5"
        className="vigilys-flow-dash"
      />
      <circle cx="260" cy="100" r="52" fill="#161513" stroke="#38C693" strokeWidth="2" />
      <rect x="242" y="96" width="36" height="26" rx="6" fill="#38C693" />
      <path
        d="M250 96 V86 A10 10 0 0 1 270 86 V96"
        fill="none"
        stroke="#38C693"
        strokeWidth="3.5"
        strokeLinecap="round"
      />

      <line
        x1="312"
        y1="100"
        x2="368"
        y2="100"
        stroke="#38C693"
        strokeWidth="2"
        strokeDasharray="5 5"
        className="vigilys-flow-dash"
      />
      <rect x="368" y="42" width="118" height="52" rx="14" fill="#161513" stroke="#2A2723" />
      <text x="427" y="65" textAnchor="middle" fill="#F2EFE9" fontSize="11.5" fontWeight="600">
        Clé USB FIDO2
      </text>
      <text x="427" y="81" textAnchor="middle" fill="#38C693" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
        Anti-phishing
      </text>

      <rect x="368" y="106" width="118" height="52" rx="14" fill="#161513" stroke="#2A2723" />
      <text x="427" y="129" textAnchor="middle" fill="#F2EFE9" fontSize="11.5" fontWeight="600">
        Copie Drive
      </text>
      <text x="427" y="145" textAnchor="middle" fill="#9B9488" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
        Chiffrée AES
      </text>
    </svg>
  );
}

export function AppTutorialModal({
  open,
  onClose,
  onNavigate,
}: AppTutorialModalProps) {
  const [stepIdx, setStepIdx] = useState(0);
  const [tunnelDemoProtected, setTunnelDemoProtected] = useState(true);

  useEffect(() => {
    if (open) {
      setStepIdx(0);
    }
  }, [open]);

  const step = getTutorialStep(stepIdx);
  const isFirst = stepIdx === 0;
  const isLast = stepIdx === APP_TUTORIAL_STEPS.length - 1;

  const handleFinish = () => {
    saveAppTutorialDone(true);
    onClose();
  };

  const handleJump = () => {
    saveAppTutorialDone(true);
    onNavigate(step.targetSection, step.targetTool);
    onClose();
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      labelledBy="vigilys-app-tutorial-title"
      maxWidthClass="max-w-lg"
      panelClassName="p-5 sm:p-7 space-y-5 my-auto"
    >
      <div data-testid="app-tutorial-modal" className="space-y-5">
        {/* Top Row: Step Switcher Tabs + Close */}
        <div className="flex items-center justify-between gap-3">
          <div
            role="tablist"
            aria-label="Étapes du guide visuel"
            className="flex-1 min-w-0 flex items-center gap-1.5 overflow-x-auto pb-1"
          >
            {APP_TUTORIAL_STEPS.map((s, idx) => (
              <button
                key={s.id}
                id={`tutorial-tab-${s.id}`}
                type="button"
                role="tab"
                aria-selected={idx === stepIdx}
                aria-controls={`tutorial-panel-${s.id}`}
                onClick={() => setStepIdx(idx)}
                className={`px-2.5 py-1 rounded-full text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  idx === stepIdx
                    ? 'bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] font-semibold'
                    : 'text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9]'
                }`}
              >
                {s.labelFr}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer le guide"
            className="w-8 h-8 rounded-full inline-flex items-center justify-center text-[#5C554D] hover:text-[#1F1D1A] hover:bg-[#FAF8F4] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9] dark:hover:bg-[#1F1D1A] transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Active Step Tabpanel */}
        <div
          role="tabpanel"
          id={`tutorial-panel-${step.id}`}
          aria-labelledby={`tutorial-tab-${step.id}`}
          className="space-y-5"
        >
          <TutorialVisualStage
            scene={step.id}
            tunnelDemoProtected={tunnelDemoProtected}
            onToggleTunnelDemo={() => setTunnelDemoProtected((v) => !v)}
          />

          <div className="text-center space-y-2 px-1">
            <h2
              id="vigilys-app-tutorial-title"
              className="font-display text-xl sm:text-2xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9] tracking-tight"
            >
              {step.titleFr}
            </h2>
            <p className="text-xs sm:text-sm text-[#5C554D] dark:text-[#A39B8F]">
              {step.captionFr}
            </p>
            <p className="text-[11px] font-mono text-[#1F5E43] dark:text-[#38C693] pt-0.5">
              {step.highlightsFr.join(' · ')}
            </p>
          </div>
        </div>

        {/* Action Footer */}
        <div className="pt-2 border-t border-[#E7E1D6] dark:border-[#24211D] flex items-center justify-between gap-3">
          <button
            type="button"
            data-testid="app-tutorial-jump-btn"
            onClick={handleJump}
            className="text-xs font-semibold text-[#1F5E43] dark:text-[#38C693] hover:underline cursor-pointer whitespace-nowrap"
          >
            {step.actionLabelFr} →
          </button>

          <div className="flex items-center gap-2">
            {!isFirst && (
              <button
                type="button"
                onClick={() => setStepIdx((i) => Math.max(0, i - 1))}
                aria-label="Étape précédente"
                className="w-9 h-9 rounded-full inline-flex items-center justify-center border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:text-[#F2EFE9] cursor-pointer"
              >
                <ArrowLeft className="w-4 h-4" aria-hidden="true" />
              </button>
            )}

            {!isLast ? (
              <button
                type="button"
                data-testid="app-tutorial-next-btn"
                onClick={() =>
                  setStepIdx((i) => Math.min(APP_TUTORIAL_STEPS.length - 1, i + 1))
                }
                className="inline-flex items-center gap-1.5 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer whitespace-nowrap"
              >
                <span>Suivant</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            ) : (
              <button
                type="button"
                data-testid="app-tutorial-finish-btn"
                onClick={handleFinish}
                className="inline-flex items-center gap-1.5 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] hover:bg-[#174A34] text-white dark:bg-[#38C693] dark:hover:bg-[#49D3A2] dark:text-[#0E0D0C] transition-colors cursor-pointer whitespace-nowrap"
              >
                <Check className="w-3.5 h-3.5" aria-hidden="true" />
                <span>C’est parti</span>
              </button>
            )}
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
