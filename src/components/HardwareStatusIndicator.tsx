import React, { useCallback, useEffect, useState } from 'react';
import {
  Cpu,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { ToolTab } from '../types/security';
import {
  probeHardwareSecurityStatus,
  type HardwareSecuritySnapshot,
} from '../utils/hardwareTelemetry';

interface HardwareStatusIndicatorProps {
  onSelectTool?: (tool: ToolTab) => void;
  probingExternal?: boolean;
}

const PROBE_INTERVAL_MS = 12_000;

export function HardwareStatusIndicator({
  onSelectTool,
  probingExternal = false,
}: HardwareStatusIndicatorProps) {
  const { hardwareKeys, pinEnabled, requireHardwareKeyWithPin, radioSilence } = useSecurity();
  const [snapshot, setSnapshot] = useState<HardwareSecuritySnapshot | null>(null);
  const [probing, setProbing] = useState(false);

  const runProbe = useCallback(async () => {
    setProbing(true);
    try {
      const next = await probeHardwareSecurityStatus({
        hardwareKeys,
        pinEnabled,
        requireHardwareKeyWithPin,
        radioSilenceActive: radioSilence.active,
      });
      setSnapshot(next);
    } finally {
      setProbing(false);
    }
  }, [hardwareKeys, pinEnabled, requireHardwareKeyWithPin, radioSilence.active]);

  useEffect(() => {
    void runProbe();

    const onNetworkChange = () => {
      void runProbe();
    };
    window.addEventListener('online', onNetworkChange);
    window.addEventListener('offline', onNetworkChange);

    const interval = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void runProbe();
      }
    }, PROBE_INTERVAL_MS);

    return () => {
      window.removeEventListener('online', onNetworkChange);
      window.removeEventListener('offline', onNetworkChange);
      window.clearInterval(interval);
    };
  }, [runProbe]);

  const tier = snapshot?.tier ?? 'partial';
  const beaconColor =
    tier === 'optimal'
      ? 'bg-[#1F5E43] dark:bg-[#38C693]'
      : tier === 'partial'
        ? 'bg-[#8F5A0C] dark:bg-[#E8A849]'
        : 'bg-[#B83824] dark:bg-[#E05A47]';
  const tierTextClass =
    tier === 'optimal'
      ? 'text-[#1F5E43] dark:text-[#38C693]'
      : tier === 'partial'
        ? 'text-[#8F5A0C] dark:text-[#E8A849]'
        : 'text-[#B83824] dark:text-[#E57A61]';

  const isBusy = probing || probingExternal;

  return (
    <section
      aria-label="État matériel cryptographique en temps réel"
      data-testid="hardware-status-indicator"
      className="bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2A2723] rounded-3xl p-5 space-y-4 transition-colors duration-300"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start sm:items-center gap-2.5 min-w-0">
          <span
            aria-hidden="true"
            className={`w-2 h-2 rounded-full shrink-0 mt-1 sm:mt-0 ${beaconColor} vigilys-live-beacon`}
          />
          <div className="flex flex-col sm:flex-row sm:items-center gap-0.5 sm:gap-2 min-w-0">
            <span className={`text-xs font-semibold leading-snug ${tierTextClass}`}>
              {snapshot ? snapshot.tierLabelFr : 'Sonde matérielle en cours…'}
            </span>
            {snapshot && (
              <>
                <span
                  className="hidden sm:inline text-xs text-[#5C554D] dark:text-[#A39B8F]"
                  aria-hidden="true"
                >
                  ·
                </span>
                <span
                  data-testid="hardware-probe-time"
                  className="text-xs font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]"
                >
                  Temps réel {snapshot.probedAtTimeLabel}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {snapshot && snapshot.registeredHardwareKeysCount < 2 && onSelectTool && (
            <button
              type="button"
              onClick={() => onSelectTool('vault')}
              className="text-xs font-medium text-[#1F5E43] dark:text-[#38C693] hover:underline whitespace-nowrap cursor-pointer"
            >
              {snapshot.registeredHardwareKeysCount === 0
                ? 'Associer une clé FIDO2'
                : 'Ajouter clé de secours'}
            </button>
          )}
          <button
            type="button"
            onClick={() => void runProbe()}
            disabled={isBusy}
            data-testid="hardware-reprobe-btn"
            aria-label="Sonder l'état matériel maintenant"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border border-[#DDD6C9] dark:border-[#3A352E] text-[#1F1D1A] dark:text-[#CFC8BC] hover:bg-[#FAF8F4] dark:hover:bg-[#1F1D1A] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${isBusy ? 'animate-spin text-[#1F5E43] dark:text-[#38C693]' : ''}`}
              aria-hidden="true"
            />
            <span>Sonder</span>
          </button>
        </div>
      </div>

      <div className="pt-4 border-t border-[#E7E1D6] dark:border-[#26231F] grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-1.5 text-[#5C554D] dark:text-[#A39B8F]">
            <Cpu className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0" aria-hidden="true" />
            <span className="truncate">Web Crypto Subtle</span>
          </div>
          <p className="font-mono tabular-nums text-[#1F1D1A] dark:text-[#F2EFE9] font-medium">
            {snapshot
              ? snapshot.webCryptoAvailable
                ? `Actif · ${snapshot.cryptoLatencyMs.toFixed(1)} ms`
                : 'Indisponible'
              : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
            {snapshot?.cpuConcurrency
              ? `${snapshot.cpuConcurrency} cœurs logiques`
              : 'Accélération SHA-256'}
          </p>
        </div>

        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-1.5 text-[#5C554D] dark:text-[#A39B8F]">
            <ShieldCheck
              className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0"
              aria-hidden="true"
            />
            <span className="truncate">Entropie CSPRNG</span>
          </div>
          <p className="font-mono tabular-nums text-[#1F1D1A] dark:text-[#F2EFE9] font-medium">
            {snapshot ? `${snapshot.csprngEntropyBits.toFixed(2)} bits/o` : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
            {snapshot && snapshot.csprngEntropyBits >= 6.5
              ? 'Distribution saine'
              : 'Contrôle entropie'}
          </p>
        </div>

        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-1.5 text-[#5C554D] dark:text-[#A39B8F]">
            <KeyRound
              className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0"
              aria-hidden="true"
            />
            <span className="truncate">FIDO2 / WebAuthn</span>
          </div>
          <p className="font-mono tabular-nums text-[#1F1D1A] dark:text-[#F2EFE9] font-medium truncate">
            {snapshot
              ? snapshot.registeredHardwareKeysCount > 0
                ? `${snapshot.registeredHardwareKeysCount} clé${snapshot.registeredHardwareKeysCount > 1 ? 's' : ''} active${snapshot.registeredHardwareKeysCount > 1 ? 's' : ''}`
                : snapshot.platformAuthenticatorAvailable
                  ? 'Enclave appareil prête'
                  : snapshot.webAuthnSupported
                    ? 'Prêt · 0 clé USB/NFC'
                    : 'Non supporté'
              : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
            {snapshot?.dualFactorHardwareActive
              ? 'Double facteur PIN + FIDO2'
              : pinEnabled
                ? 'PIN PBKDF2-600k actif'
                : 'PIN non configuré'}
          </p>
        </div>

        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-1.5 text-[#5C554D] dark:text-[#A39B8F]">
            {snapshot?.radioSilenceActive || snapshot?.online === false ? (
              <WifiOff
                className="w-3.5 h-3.5 text-[#8F5A0C] dark:text-[#E8A849] shrink-0"
                aria-hidden="true"
              />
            ) : (
              <Wifi
                className="w-3.5 h-3.5 text-[#1F5E43] dark:text-[#38C693] shrink-0"
                aria-hidden="true"
              />
            )}
            <span className="truncate">Canal &amp; Isolation</span>
          </div>
          <p className="font-mono text-[#1F1D1A] dark:text-[#F2EFE9] font-medium truncate">
            {snapshot
              ? snapshot.radioSilenceActive
                ? 'Silence Radio · Isolé'
                : snapshot.online
                  ? 'En ligne · Contexte sûr'
                  : 'Hors-ligne · Local'
              : '—'}
          </p>
          <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F] truncate">
            {snapshot?.secureContext ? 'Origin isolée HTTPS/Local' : 'Contexte non sécurisé'}
          </p>
        </div>
      </div>
    </section>
  );
}
