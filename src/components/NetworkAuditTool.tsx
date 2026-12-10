import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Loader2,
  Lock,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { inspectEmailDomainSecurity, type EmailDomainAuditResult } from '../utils/forensics';
import {
  evaluateNetworkAnonymity,
  runClientDohProbe,
  runWebRtcLeakProbe,
  type NetworkAnonymityReport,
  type ServerAnonymityProbe,
} from '../utils/networkLeak';
import { safeApiFetchJson } from '../utils/safeApi';
import { HomeVpnBuilder } from './HomeVpnBuilder';
import { SentinelDomainsPanel } from './SentinelDomainsPanel';
import { VisualRing } from './VisualRing';
import { WifiIotTool } from './WifiIotTool';

type NetworkSubSection = 'leak' | 'sites' | 'vpn' | 'dns' | 'wifi';

export function NetworkAuditTool() {
  const [sub, setSub] = useState<NetworkSubSection>('leak');
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Real-Time IP, WebRTC & DoH Reachability Probe
  const [leakTesting, setLeakTesting] = useState(false);
  const [leakError, setLeakError] = useState<string | null>(null);
  const [leakReport, setLeakReport] = useState<NetworkAnonymityReport | null>(null);

  const runLiveAnonymityTest = useCallback(async () => {
    setLeakTesting(true);
    setLeakError(null);
    try {
      const [serverRes, webrtc, clientDoh] = await Promise.all([
        safeApiFetchJson<ServerAnonymityProbe>('/api/network/anonymity-check', {
          method: 'GET',
          requireSession: false,
        }),
        runWebRtcLeakProbe(),
        runClientDohProbe(),
      ]);

      if (!mountedRef.current) return;

      if (!serverRes.ok || !serverRes.data) {
        setLeakError(
          serverRes.error || 'Impossible de joindre la sonde réseau du serveur.'
        );
        return;
      }

      const evaluated = evaluateNetworkAnonymity(serverRes.data, webrtc, clientDoh);
      setLeakReport(evaluated);
    } catch (err) {
      if (!mountedRef.current) return;
      setLeakError(
        err instanceof Error ? err.message : 'Erreur lors du test réseau IP / WebRTC / DoH.'
      );
    } finally {
      if (mountedRef.current) {
        setLeakTesting(false);
      }
    }
  }, []);

  useEffect(() => {
    if (sub === 'leak' && !leakReport && !leakTesting && !leakError) {
      void runLiveAnonymityTest();
    }
  }, [sub, leakReport, leakTesting, leakError, runLiveAnonymityTest]);

  // Live Domain DNS Security Inspector (SPF, DMARC, MX, CAA, DNSSEC, MTA-STS)
  const [domainInput, setDomainInput] = useState('');
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsResult, setDnsResult] = useState<EmailDomainAuditResult | null>(null);
  const [extraRecords, setExtraRecords] = useState<{
    mxCount: number;
    caaCount: number;
    dnssecValidated: boolean;
    hasMtaSts: boolean;
  } | null>(null);

  const handleInspectDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const rawTrimmed = domainInput.trim().toLowerCase();
    const withoutUser = rawTrimmed.includes('@') ? rawTrimmed.split('@').pop() || '' : rawTrimmed;
    const clean = withoutUser.replace(/^https?:\/\//, '').split('/')[0].trim();
    if (!clean) return;
    setDnsLoading(true);
    try {
      const [baseAudit, mxRes, caaRes, dnssecRes, mtaStsRes] = await Promise.all([
        inspectEmailDomainSecurity(clean),
        fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(clean)}&type=MX`,
          { headers: { Accept: 'application/dns-json' } }
        )
          .then((r) => (r.ok ? r.json() : { Answer: [] }))
          .catch(() => ({ Answer: [] })),
        fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(clean)}&type=CAA`,
          { headers: { Accept: 'application/dns-json' } }
        )
          .then((r) => (r.ok ? r.json() : { Answer: [] }))
          .catch(() => ({ Answer: [] })),
        fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(clean)}&type=A&do=1`,
          { headers: { Accept: 'application/dns-json' } }
        )
          .then((r) => (r.ok ? r.json() : { AD: false }))
          .catch(() => ({ AD: false })),
        fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(`_mta-sts.${clean}`)}&type=TXT`,
          { headers: { Accept: 'application/dns-json' } }
        )
          .then((r) => (r.ok ? r.json() : { Answer: [] }))
          .catch(() => ({ Answer: [] })),
      ]);

      if (!mountedRef.current) return;

      const mtaAnswers: Array<{ data?: string }> = Array.isArray(mtaStsRes?.Answer)
        ? mtaStsRes.Answer
        : [];
      const hasMtaSts = mtaAnswers.some((a) => String(a.data || '').includes('v=STSv1'));

      setDnsResult(baseAudit);
      setExtraRecords({
        mxCount: Array.isArray(mxRes?.Answer) ? mxRes.Answer.length : 0,
        caaCount: Array.isArray(caaRes?.Answer) ? caaRes.Answer.length : 0,
        dnssecValidated: Boolean(dnssecRes?.AD),
        hasMtaSts,
      });
    } finally {
      if (mountedRef.current) {
        setDnsLoading(false);
      }
    }
  };

  return (
    <div className="space-y-6">
      {/* Flat 4-Tab Underline Sub-Switcher */}
      <div
        role="tablist"
        aria-label="Outils réseau"
        className="flex items-center gap-4 sm:gap-6 border-b border-[#E7E1D6] dark:border-[#26231F] overflow-x-auto"
      >
        {(
          [
            { id: 'leak', label: 'IP, WebRTC & DoH', shortLabel: 'IP & WebRTC', icon: Radar },
            { id: 'sites', label: 'Mes sites (24/7)', shortLabel: 'Mes sites', icon: ShieldCheck },
            { id: 'vpn', label: 'VPN Maison', shortLabel: 'VPN', icon: Lock },
            { id: 'dns', label: 'Sécurité domaine', shortLabel: 'Domaine', icon: Globe },
            { id: 'wifi', label: 'Hygiène Wi-Fi & IoT', shortLabel: 'Wi-Fi', icon: Wifi },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          const active = sub === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setSub(item.id)}
              className={`inline-flex items-center gap-1.5 sm:gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px whitespace-nowrap shrink-0 transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693] ${
                active
                  ? 'border-[#1F5E43] text-[#1F1D1A] dark:border-[#38C693] dark:text-[#F2EFE9]'
                  : 'border-transparent text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="sm:hidden">{item.shortLabel}</span>
              <span className="hidden sm:inline">{item.label}</span>
            </button>
          );
        })}
      </div>

      {/* 1. Real-Time IP, WebRTC & DoH Reachability */}
      {sub === 'leak' && (
        <section
          aria-label="Diagnostic IP, WebRTC et joignabilité DoH"
          className="space-y-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-4 flex-1 min-w-[260px]">
              <VisualRing
                value={leakReport ? leakReport.score : null}
                size={84}
                strokeWidth={6}
                sublabel={leakReport ? leakReport.verdict : 'Test'}
              />
              <div className="space-y-1 min-w-0">
                <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                  IP publique, WebRTC &amp; joignabilité DoH
                </h2>
                <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                  Adresse IP observée, fuite ICE WebRTC et accessibilité des résolveurs DoH / DNSSEC
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void runLiveAnonymityTest()}
              disabled={leakTesting}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              {leakTesting ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{leakTesting ? 'Sonde...' : 'Relancer'}</span>
            </button>
          </div>

          {leakError && (
            <div
              role="alert"
              className="py-3 px-4 rounded-2xl bg-[#FFF3F1] dark:bg-[#221614] border border-[#B83824]/30 dark:border-[#E05A47]/35 flex items-center gap-2.5 text-xs text-[#B83824] dark:text-[#E8B4AC]"
            >
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{leakError}</span>
            </div>
          )}

          {leakTesting && !leakReport && (
            <div className="py-12 flex flex-col items-center justify-center gap-3 text-xs text-[#5C554D] dark:text-[#A39B8F]">
              <Loader2 className="w-6 h-6 animate-spin text-[#1F5E43] dark:text-[#38C693]" aria-hidden="true" />
              <span>Sonde IP, WebRTC et joignabilité DoH en cours...</span>
            </div>
          )}

          {leakReport && (
            <div className="divide-y divide-[#E7E1D6] dark:divide-[#221F1B]">
              {/* Primary Hairline-Divided Telemetry Strip */}
              <div className="py-5 border-t border-[#E7E1D6] dark:border-[#221F1B] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#E7E1D6] dark:divide-[#221F1B]">
                <div className="py-2 sm:py-0 sm:pr-5 space-y-1">
                  <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">IP observée</p>
                  <p className="text-sm font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] break-all">
                    {leakReport.server.observedIp}
                  </p>
                  <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                    {leakReport.server.ipVersion} ·{' '}
                    {leakReport.server.transportEncrypted ? 'TLS actif' : 'Local HTTP'}
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:px-5 space-y-1">
                  <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">Fuite WebRTC</p>
                  <p
                    className={`text-sm font-semibold ${
                      leakReport.webrtcStatus === 'Masqué (mDNS)'
                        ? 'text-[#1F5E43] dark:text-[#38C693]'
                        : leakReport.webrtcStatus === 'IP publique exposée'
                          ? 'text-[#B83824] dark:text-[#E57A61]'
                          : 'text-[#8F5A0C] dark:text-[#E8A849]'
                    }`}
                  >
                    {leakReport.webrtcStatus}
                  </p>
                  <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                    {leakReport.webrtc.candidateCount} candidat
                    {leakReport.webrtc.candidateCount > 1 ? 's' : ''} ICE
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:px-5 space-y-1">
                  <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                    Joignabilité DoH / DNSSEC
                  </p>
                  <p
                    className={`text-sm font-semibold ${
                      leakReport.dnsLeakStatus === 'Protégé (DoH + DNSSEC)'
                        ? 'text-[#1F5E43] dark:text-[#38C693]'
                        : leakReport.dnsLeakStatus === 'DNSSEC partiel'
                          ? 'text-[#8F5A0C] dark:text-[#E8A849]'
                          : 'text-[#B83824] dark:text-[#E57A61]'
                    }`}
                  >
                    {leakReport.clientDoh.cloudflareOk || leakReport.clientDoh.googleOk
                      ? 'DoH joignable (CF/Google)'
                      : 'DoH bloqué ou filtré'}
                  </p>
                  <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                    CF {leakReport.clientDoh.cloudflareLatencyMs ?? leakReport.server.cloudflareLatencyMs ?? '—'} ms ·
                    Google {leakReport.clientDoh.googleLatencyMs ?? leakReport.server.googleLatencyMs ?? '—'} ms
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:pl-5 space-y-1">
                  <p className="text-[11px] text-[#5C554D] dark:text-[#A39B8F]">
                    Indice résolveur &amp; GPC
                  </p>
                  <p className="text-sm font-mono font-semibold text-[#1F1D1A] dark:text-[#F2EFE9] truncate">
                    {leakReport.clientDoh.resolverIpHint || leakReport.clientDoh.timezone}
                  </p>
                  <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                    GPC {leakReport.clientDoh.gpcEnabled ? 'Actif' : 'Inactif'} ·{' '}
                    {leakReport.clientDoh.timezone}
                  </p>
                </div>
              </div>

              {/* Prioritized Live Findings */}
              <div className="py-5 space-y-3">
                <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
                  Diagnostic temps réel · {leakReport.findings.length} points (remarque : un navigateur
                  ne peut pas inspecter le résolveur DNS système du système d’exploitation)
                </p>
                <div className="divide-y divide-[#EDE7DC] dark:divide-[#1C1A17]">
                  {leakReport.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="py-3 flex items-start gap-3 text-xs"
                    >
                      {finding.severity === 'safe' ? (
                        <ShieldCheck
                          className="w-4 h-4 text-[#1F5E43] dark:text-[#38C693] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : finding.severity === 'high' ? (
                        <ShieldAlert
                          className="w-4 h-4 text-[#B83824] dark:text-[#E57A61] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : (
                        <AlertTriangle
                          className="w-4 h-4 text-[#8F5A0C] dark:text-[#E8A849] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      )}
                      <div className="space-y-0.5 min-w-0">
                        <p className="font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                          {finding.label}
                        </p>
                        <p className="text-[#5C554D] dark:text-[#A39B8F] leading-relaxed">
                          {finding.detail}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* 1b. 24/7 Sentinel Sites */}
      {sub === 'sites' && <SentinelDomainsPanel />}

      {/* 2. Self-Hosted Home VPN (WireGuard) */}
      {sub === 'vpn' && <HomeVpnBuilder />}

      {/* 3. Live Domain DNS Security Inspector (SPF / DMARC / MX / CAA / DNSSEC) */}
      {sub === 'dns' && (
        <section className="space-y-5">
          <div className="space-y-1">
            <h2 className="font-display text-xl font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
              Inspecteur DNS de domaine (SPF, DMARC, CAA, DNSSEC)
            </h2>
            <p className="text-xs text-[#5C554D] dark:text-[#A39B8F]">
              Vérification en direct des protections anti-usurpation email et certificats TLS via DoH
            </p>
          </div>

          <form
            onSubmit={(e) => void handleInspectDomain(e)}
            className="flex flex-col sm:flex-row gap-2"
          >
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-[#5C554D] dark:text-[#A39B8F] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="domaine.fr ou adresse@domaine.fr"
                aria-label="Nom de domaine à inspecter"
                className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-full bg-white dark:bg-[#141311] border border-[#DDD6C9] dark:border-[#2A2723] text-[#1F1D1A] dark:text-[#F2EFE9] focus:outline-none focus:border-[#1F5E43] dark:focus:border-[#38C693]"
              />
            </div>
            <button
              type="submit"
              disabled={dnsLoading || !domainInput.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#1F5E43] text-white dark:bg-[#38C693] dark:text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              {dnsLoading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>Inspecter DNS</span>
            </button>
          </form>

          {dnsResult && (
            <div className="pt-5 border-t border-[#E7E1D6] dark:border-[#221F1B] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3.5">
                  <VisualRing
                    value={Math.max(0, 100 - dnsResult.riskScore)}
                    size={64}
                    strokeWidth={5}
                  />
                  <div>
                    <p className="text-base font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">
                      {dnsResult.domain}
                    </p>
                    <p className="text-[11px] font-mono text-[#5C554D] dark:text-[#A39B8F]">
                      {dnsResult.dnsCheckedLive ? 'Résolu en direct via DoH' : 'Hors-ligne'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
                  <span
                    className={
                      dnsResult.hasSpf
                        ? 'text-[#1F5E43] dark:text-[#38C693]'
                        : 'text-[#B83824] dark:text-[#E57A61]'
                    }
                  >
                    SPF {dnsResult.hasSpf ? 'Actif' : 'Absent'}
                  </span>
                  <span
                    className={
                      dnsResult.dmarcPolicy === 'reject' || dnsResult.dmarcPolicy === 'quarantine'
                        ? 'text-[#1F5E43] dark:text-[#38C693]'
                        : 'text-[#8F5A0C] dark:text-[#E8A849]'
                    }
                  >
                    DMARC {dnsResult.hasDmarc ? dnsResult.dmarcPolicy : 'Absent'}
                  </span>
                  {extraRecords && (
                    <>
                      <span
                        className={
                          extraRecords.dnssecValidated
                            ? 'text-[#1F5E43] dark:text-[#38C693]'
                            : 'text-[#8F5A0C] dark:text-[#E8A849]'
                        }
                      >
                        DNSSEC {extraRecords.dnssecValidated ? 'Signé' : 'Absent'}
                      </span>
                      <span
                        className={
                          extraRecords.hasMtaSts
                            ? 'text-[#1F5E43] dark:text-[#38C693]'
                            : 'text-[#5C554D] dark:text-[#A39B8F]'
                        }
                      >
                        MTA-STS {extraRecords.hasMtaSts ? 'Actif' : 'Absent'}
                      </span>
                      <span className="text-[#1F1D1A] dark:text-[#CFC8BC]">
                        MX ({extraRecords.mxCount})
                      </span>
                      <span
                        className={
                          extraRecords.caaCount > 0
                            ? 'text-[#1F5E43] dark:text-[#38C693]'
                            : 'text-[#5C554D] dark:text-[#A39B8F]'
                        }
                      >
                        CAA ({extraRecords.caaCount})
                      </span>
                    </>
                  )}
                </div>
              </div>

              {dnsResult.findings.length === 0 ? (
                <div className="flex items-center gap-2 text-xs text-[#1F5E43] dark:text-[#38C693]">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  <span>Protections email anti-usurpation conformes.</span>
                </div>
              ) : (
                <ul className="divide-y divide-[#EDE7DC] dark:divide-[#1C1A17]">
                  {dnsResult.findings.map((f) => (
                    <li
                      key={f.title}
                      className="py-2.5 flex items-start gap-2 text-xs text-[#1F1D1A] dark:text-[#CFC8BC]"
                    >
                      <ShieldAlert
                        className="w-4 h-4 text-[#B83824] dark:text-[#E57A61] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <div>
                        <p className="font-semibold text-[#1F1D1A] dark:text-[#F2EFE9]">{f.title}</p>
                        <p className="text-[#5C554D] dark:text-[#A39B8F]">{f.why}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* 4. Local Wi-Fi Hygiene & IoT Checklist */}
      {sub === 'wifi' && <WifiIotTool />}
    </div>
  );
}
