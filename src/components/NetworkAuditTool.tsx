import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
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
import { auditBrowserFingerprintSurface } from '../utils/securityTools';
import { HomeVpnBuilder } from './HomeVpnBuilder';
import { TunnelLoadSimulator } from './TunnelLoadSimulator';
import { VisualRing } from './VisualRing';
import { WifiIotTool } from './WifiIotTool';

type NetworkSubSection = 'leak' | 'stress' | 'wifi' | 'vpn' | 'fingerprint' | 'dns';

export function NetworkAuditTool() {
  const [sub, setSub] = useState<NetworkSubSection>('stress');
  const [showAdvancedNetwork, setShowAdvancedNetwork] = useState(false);

  // Real-Time DNS Leak & IP Anonymity Probe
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

      if (!serverRes.ok || !serverRes.data) {
        setLeakError(
          serverRes.error || 'Impossible de joindre la sonde d’anonymat réseau du serveur.'
        );
        return;
      }

      const evaluated = evaluateNetworkAnonymity(serverRes.data, webrtc, clientDoh);
      setLeakReport(evaluated);
    } catch (err) {
      setLeakError(
        err instanceof Error ? err.message : 'Erreur lors du test de fuite DNS et d’anonymat IP.'
      );
    } finally {
      setLeakTesting(false);
    }
  }, []);

  useEffect(() => {
    if (sub === 'leak' && !leakReport && !leakTesting) {
      void runLiveAnonymityTest();
    }
  }, [sub, leakReport, leakTesting, runLiveAnonymityTest]);

  // Live Browser Fingerprint Audit
  const fingerprint = useMemo(() => auditBrowserFingerprintSurface(), []);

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
    const clean = domainInput.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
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
      setDnsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Clean Underline Sub-Switcher: 2 primary tabs + optional advanced */}
      <div className="flex items-center justify-between gap-2 sm:gap-3 border-b border-[#26231F]">
        <div className="flex-1 min-w-0 flex items-center gap-3.5 sm:gap-6 overflow-x-auto">
          {(
            [
              { id: 'stress', label: 'Tunnel & Relais', shortLabel: 'Tunnel', icon: Activity },
              { id: 'leak', label: 'Fuite DNS & IP', shortLabel: 'Fuite DNS', icon: Radar },
              { id: 'wifi', label: 'Mon Wi-Fi', shortLabel: 'Wi-Fi', icon: Wifi },
              ...(showAdvancedNetwork
                ? ([
                    { id: 'vpn', label: 'VPN Maison', shortLabel: 'VPN', icon: Lock },
                    { id: 'fingerprint', label: 'Navigateur', shortLabel: 'Navigateur', icon: Fingerprint },
                    { id: 'dns', label: 'Domaine', shortLabel: 'Domaine', icon: Globe },
                  ] as const)
                : []),
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = sub === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSub(item.id)}
                className={`inline-flex items-center gap-1.5 sm:gap-2 pb-2.5 text-xs font-medium border-b-2 -mb-px whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  active
                    ? 'border-[#38C693] text-[#F2EFE9]'
                    : 'border-transparent text-[#8E877C] hover:text-[#CFC8BC]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="sm:hidden">{item.shortLabel}</span>
                <span className="hidden sm:inline">{item.label}</span>
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={() => setShowAdvancedNetwork((v) => !v)}
          className="pl-3 pb-2.5 border-l border-[#26231F] text-xs font-medium text-[#8E877C] hover:text-[#38C693] whitespace-nowrap shrink-0 cursor-pointer"
        >
          {showAdvancedNetwork ? 'Moins' : '+ Plus'}
        </button>
      </div>

      {/* 1. Real-Time DNS Leak, WebRTC & IP Anonymity Test */}
      {sub === 'leak' && (
        <section
          aria-label="Test de fuite DNS et anonymat IP en temps réel"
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
                <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
                  Fuite DNS, WebRTC &amp; IP
                </h2>
                <p className="text-xs text-[#8E877C]">
                  IP observée, candidats WebRTC, résolveurs DoH &amp; DNSSEC
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void runLiveAnonymityTest()}
              disabled={leakTesting}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] hover:bg-[#49D3A2] transition-colors cursor-pointer disabled:opacity-50 shrink-0"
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
            <div className="py-3 border-y border-[#E05A47]/35 flex items-center gap-2.5 text-xs text-[#E8B4AC]">
              <AlertTriangle className="w-4 h-4 text-[#E05A47] shrink-0" aria-hidden="true" />
              <span>{leakError}</span>
            </div>
          )}

          {leakTesting && !leakReport && (
            <div className="py-12 flex flex-col items-center justify-center gap-3 text-xs text-[#9B9488]">
              <Loader2 className="w-6 h-6 animate-spin text-[#38C693]" aria-hidden="true" />
              <span>Sonde IP, WebRTC et DNS-over-HTTPS en direct...</span>
            </div>
          )}

          {leakReport && (
            <div className="divide-y divide-[#221F1B]">
              {/* Primary Hairline-Divided Telemetry Strip */}
              <div className="py-5 border-t border-[#221F1B] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#221F1B]">
                <div className="py-2 sm:py-0 sm:pr-5 space-y-1">
                  <p className="text-[11px] text-[#8E877C]">IP observée</p>
                  <p className="text-sm font-mono font-semibold text-[#F2EFE9] break-all">
                    {leakReport.server.observedIp}
                  </p>
                  <p className="text-[11px] font-mono text-[#7B756B]">
                    {leakReport.server.ipVersion} ·{' '}
                    {leakReport.server.transportEncrypted ? 'TLS actif' : 'Local HTTP'}
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:px-5 space-y-1">
                  <p className="text-[11px] text-[#8E877C]">Fuite WebRTC</p>
                  <p
                    className={`text-sm font-semibold ${
                      leakReport.webrtcStatus === 'Masqué (mDNS)'
                        ? 'text-[#38C693]'
                        : leakReport.webrtcStatus === 'IP publique exposée'
                          ? 'text-[#E05A47]'
                          : 'text-[#E8A849]'
                    }`}
                  >
                    {leakReport.webrtcStatus}
                  </p>
                  <p className="text-[11px] font-mono text-[#7B756B]">
                    {leakReport.webrtc.candidateCount} candidat
                    {leakReport.webrtc.candidateCount > 1 ? 's' : ''} ICE
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:px-5 space-y-1">
                  <p className="text-[11px] text-[#8E877C]">Résolution DNS</p>
                  <p
                    className={`text-sm font-semibold ${
                      leakReport.dnsLeakStatus === 'Protégé (DoH + DNSSEC)'
                        ? 'text-[#38C693]'
                        : leakReport.dnsLeakStatus === 'DNSSEC partiel'
                          ? 'text-[#E8A849]'
                          : 'text-[#E05A47]'
                    }`}
                  >
                    {leakReport.dnsLeakStatus}
                  </p>
                  <p className="text-[11px] font-mono text-[#7B756B]">
                    CF {leakReport.clientDoh.cloudflareLatencyMs ?? leakReport.server.cloudflareLatencyMs ?? '—'} ms ·
                    Google {leakReport.clientDoh.googleLatencyMs ?? leakReport.server.googleLatencyMs ?? '—'} ms
                  </p>
                </div>

                <div className="py-2 sm:py-0 sm:pl-5 space-y-1">
                  <p className="text-[11px] text-[#8E877C]">Sortie DNS &amp; GPC</p>
                  <p className="text-sm font-mono font-semibold text-[#F2EFE9] truncate">
                    {leakReport.clientDoh.resolverIpHint || leakReport.clientDoh.timezone}
                  </p>
                  <p className="text-[11px] font-mono text-[#7B756B]">
                    GPC {leakReport.clientDoh.gpcEnabled ? 'Actif' : 'Inactif'} ·{' '}
                    {leakReport.clientDoh.timezone}
                  </p>
                </div>
              </div>

              {/* Prioritized Live Findings (Clean Hairline Rows) */}
              <div className="py-5 space-y-3">
                <p className="text-xs text-[#8E877C]">
                  Diagnostic temps réel · {leakReport.findings.length} points
                </p>
                <div className="divide-y divide-[#1C1A17]">
                  {leakReport.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="py-3 flex items-start gap-3 text-xs"
                    >
                      {finding.severity === 'safe' ? (
                        <ShieldCheck
                          className="w-4 h-4 text-[#38C693] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : finding.severity === 'high' ? (
                        <ShieldAlert
                          className="w-4 h-4 text-[#E05A47] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      ) : (
                        <AlertTriangle
                          className="w-4 h-4 text-[#E8A849] shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                      )}
                      <div className="space-y-0.5 min-w-0">
                        <p className="font-medium text-[#F2EFE9]">{finding.label}</p>
                        <p className="text-[#8E877C] leading-relaxed">{finding.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-4 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-[#8E877C]">
                  Tester la résistance du tunnel sous charge DNS :
                </span>
                <button
                  type="button"
                  onClick={() => setSub('stress')}
                  className="font-medium text-[#38C693] hover:underline cursor-pointer whitespace-nowrap"
                >
                  Ouvrir Tunnel &amp; Relais →
                </button>
              </div>
            </div>
          )}
        </section>
      )}

      {/* 1b. Real-Time E2E Tunnel Load & DNS Interception Simulator + Tutorial */}
      {sub === 'stress' && (
        <TunnelLoadSimulator
          onOpenVpnBuilder={() => setSub('vpn')}
          onOpenLeakTest={() => setSub('leak')}
        />
      )}

      {/* 2. Wi-Fi, Ports & IoT Audit */}
      {sub === 'wifi' && <WifiIotTool />}

      {/* 2b. Self-Hosted Home VPN (WireGuard) */}
      {sub === 'vpn' && <HomeVpnBuilder />}

      {/* 3. Live Browser Fingerprint Audit */}
      {sub === 'fingerprint' && (
        <section className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-4">
              <VisualRing value={fingerprint.privacyScore} size={82} strokeWidth={6} />
              <div className="space-y-1">
                <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
                  Exposition du navigateur
                </h2>
                <p className="text-xs text-[#8E877C]">
                  Mesure locale directe · {fingerprint.signals.length} signaux
                </p>
              </div>
            </div>
          </div>

          <div className="border-t border-[#221F1B] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 divide-y sm:divide-x divide-[#1E1C19]">
            {fingerprint.signals.map((sig) => (
              <div key={sig.label} className="p-4 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono text-[#8E877C]">
                    {sig.label}
                  </span>
                  <span
                    className={`w-2 h-2 rounded-full ${
                      sig.risk === 'high'
                        ? 'bg-[#E05A47]'
                        : sig.risk === 'medium'
                          ? 'bg-[#E8A849]'
                          : 'bg-[#38C693]'
                    }`}
                  />
                </div>
                <p className="text-sm font-medium text-[#F2EFE9] break-words">{sig.value}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* 4. Live Domain DNS Inspector (SPF / DMARC / MX / CAA) */}
      {sub === 'dns' && (
        <section className="space-y-5">
          <div className="space-y-1">
            <h2 className="font-display text-xl font-medium text-[#F2EFE9]">
              Inspecteur DNS (SPF, DMARC, MX, CAA)
            </h2>
            <p className="text-xs text-[#8E877C]">
              Protections anti-usurpation email et certificats TLS en direct via DoH
            </p>
          </div>

          <form
            onSubmit={(e) => void handleInspectDomain(e)}
            className="flex flex-col sm:flex-row gap-2"
          >
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-[#8E877C] absolute left-3.5 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="domaine.fr ou mon@domaine.fr"
                aria-label="Nom de domaine à inspecter"
                className="w-full pl-10 pr-4 py-2.5 text-xs font-mono rounded-full bg-[#141311] border border-[#2A2723] text-[#F2EFE9] focus:outline-none focus:border-[#38C693]"
              />
            </div>
            <button
              type="submit"
              disabled={dnsLoading || !domainInput.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold bg-[#38C693] text-[#0E0D0C] cursor-pointer disabled:opacity-50"
            >
              {dnsLoading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Globe className="w-3.5 h-3.5" />
              )}
              <span>Inspecter DNS</span>
            </button>
          </form>

          {dnsResult && (
            <div className="pt-5 border-t border-[#221F1B] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3.5">
                  <VisualRing
                    value={Math.max(0, 100 - dnsResult.riskScore)}
                    size={64}
                    strokeWidth={5}
                  />
                  <div>
                    <p className="text-base font-semibold text-[#F2EFE9]">{dnsResult.domain}</p>
                    <p className="text-[11px] font-mono text-[#8E877C]">
                      {dnsResult.dnsCheckedLive ? 'Résolu en direct via DoH' : 'Hors-ligne'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
                  <span className={dnsResult.hasSpf ? 'text-[#38C693]' : 'text-[#E05A47]'}>
                    SPF {dnsResult.hasSpf ? 'Actif' : 'Absent'}
                  </span>
                  <span
                    className={
                      dnsResult.dmarcPolicy === 'reject' || dnsResult.dmarcPolicy === 'quarantine'
                        ? 'text-[#38C693]'
                        : 'text-[#E8A849]'
                    }
                  >
                    DMARC {dnsResult.hasDmarc ? dnsResult.dmarcPolicy : 'Absent'}
                  </span>
                  {extraRecords && (
                    <>
                      <span
                        className={
                          extraRecords.dnssecValidated ? 'text-[#38C693]' : 'text-[#E8A849]'
                        }
                      >
                        DNSSEC {extraRecords.dnssecValidated ? 'Signé' : 'Absent'}
                      </span>
                      <span
                        className={extraRecords.hasMtaSts ? 'text-[#38C693]' : 'text-[#9B9488]'}
                      >
                        MTA-STS {extraRecords.hasMtaSts ? 'Actif' : 'Absent'}
                      </span>
                      <span className="text-[#CFC8BC]">MX ({extraRecords.mxCount})</span>
                      <span
                        className={
                          extraRecords.caaCount > 0 ? 'text-[#38C693]' : 'text-[#9B9488]'
                        }
                      >
                        CAA ({extraRecords.caaCount})
                      </span>
                    </>
                  )}
                </div>
              </div>

              {dnsResult.findings.length === 0 ? (
                <div className="flex items-center gap-2 text-xs text-[#38C693]">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Protections email anti-usurpation conformes.</span>
                </div>
              ) : (
                <ul className="divide-y divide-[#1C1A17]">
                  {dnsResult.findings.map((f) => (
                    <li key={f.title} className="py-2.5 flex items-start gap-2 text-xs text-[#CFC8BC]">
                      <ShieldAlert className="w-4 h-4 text-[#E05A47] shrink-0 mt-0.5" />
                      <div>
                        <p className="font-semibold text-[#F2EFE9]">{f.title}</p>
                        <p className="text-[#8E877C]">{f.why}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
