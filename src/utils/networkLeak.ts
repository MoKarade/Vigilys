/**
 * Real-Time DNS Leak, WebRTC ICE Candidate Leak & IP Anonymity Inspector.
 * Combines:
 * 1. Server-side ingress IP, proxy header, and DoH DNSSEC check (/api/network/anonymity-check)
 * 2. Client-side live WebRTC RTCPeerConnection STUN leak probe (detects private LAN IPv4 / public IP bypass vs mDNS)
 * 3. Client-side multi-resolver DNS-over-HTTPS probe (Cloudflare 1.1.1.1 + Google 8.8.8.8)
 */

export interface ServerAnonymityProbe {
  observedIp: string;
  ipVersion: 'IPv4' | 'IPv6' | 'Inconnue';
  isPrivateOrLoopback: boolean;
  proxyHeadersDetected: string[];
  multiHopDetected: boolean;
  transportEncrypted: boolean;
  acceptLanguage: string;
  userAgentReduced: boolean;
  dnssecCloudflareValid: boolean;
  dnssecGoogleValid: boolean;
  cloudflareLatencyMs: number | null;
  googleLatencyMs: number | null;
  checkedAtIso: string;
}

export interface WebRtcLeakProbe {
  supported: boolean;
  mdnsObfuscated: boolean;
  leakedPrivateIps: string[];
  leakedPublicIps: string[];
  candidateCount: number;
}

export interface ClientDohProbe {
  cloudflareOk: boolean;
  cloudflareAdFlag: boolean;
  cloudflareLatencyMs: number | null;
  googleOk: boolean;
  googleAdFlag: boolean;
  googleLatencyMs: number | null;
  resolverIpHint: string | null;
  timezone: string;
  dntEnabled: boolean;
  gpcEnabled: boolean;
}

export interface NetworkAnonymityFinding {
  id: string;
  label: string;
  detail: string;
  severity: 'safe' | 'medium' | 'high';
}

export interface NetworkAnonymityReport {
  score: number; // 0..100
  verdict: 'Protégé' | 'Vigilance' | 'Fuite détectée';
  dnsLeakStatus: 'Protégé (DoH + DNSSEC)' | 'DNSSEC partiel' | 'Fuite / Non vérifié';
  webrtcStatus: 'Masqué (mDNS)' | 'IP locale exposée' | 'IP publique exposée' | 'Non pris en charge';
  server: ServerAnonymityProbe;
  webrtc: WebRtcLeakProbe;
  clientDoh: ClientDohProbe;
  findings: NetworkAnonymityFinding[];
}

export function isPrivateIpv4(ip: string): boolean {
  const clean = ip.trim();
  if (/^10\./.test(clean)) return true;
  if (/^192\.168\./.test(clean)) return true;
  if (/^127\./.test(clean)) return true;
  if (/^169\.254\./.test(clean)) return true;
  const m100 = clean.match(/^100\.(\d{1,3})\./);
  if (m100) {
    const second = Number(m100[1]);
    if (second >= 64 && second <= 127) return true; // CGNAT 100.64.0.0/10
  }
  const m172 = clean.match(/^172\.(\d{1,3})\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function parseIpv6Hextets(raw: string): number[] | null {
  const clean = raw.trim().split('%')[0].toLowerCase();
  if (!clean.includes(':') || !/^[0-9a-f:]+$/.test(clean)) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!part || part.length > 4) return null;
      const val = parseInt(part, 16);
      if (Number.isNaN(val)) return null;
      out.push(val);
    }
    return out;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1]);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function classifyIpv6Candidate(rawIp: string): { mdns: boolean; privateIp?: string; publicIp?: string } {
  const clean = rawIp.trim().split('%')[0];
  const h = parseIpv6Hextets(clean);
  if (!h) return { mdns: false };

  const allZero = h.every((v) => v === 0);
  if (allZero) return { mdns: false }; // Unspecified ::

  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) return { mdns: false };

  // Global Unicast 2000::/3
  if ((h[0] & 0xe000) === 0x2000) {
    return { mdns: false, publicIp: clean };
  }

  // Loopback (::1), Link-local (fe80::/10), ULA (fc00::/7), or other non-global IPv6
  return { mdns: false, privateIp: clean };
}

export function extractIpsFromIceCandidate(candidateStr: string): {
  mdns: boolean;
  privateIp?: string;
  publicIp?: string;
} {
  if (/\.local\b/i.test(candidateStr)) {
    return { mdns: true };
  }

  // Standard SDP candidate format: candidate:<foundation> <comp> <proto> <prio> <addr> <port> typ <type>
  const tokens = candidateStr.trim().split(/\s+/);
  const candidateAddr = tokens[0]?.startsWith('candidate:') && tokens.length >= 6 ? tokens[4] : null;
  if (candidateAddr) {
    if (/^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(candidateAddr)) {
      if (candidateAddr === '0.0.0.0') return { mdns: false };
      return isPrivateIpv4(candidateAddr)
        ? { mdns: false, privateIp: candidateAddr }
        : { mdns: false, publicIp: candidateAddr };
    }
    if (candidateAddr.includes(':')) {
      return classifyIpv6Candidate(candidateAddr);
    }
  }

  const ipv4Match = candidateStr.match(
    /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/
  );
  if (ipv4Match) {
    const ip = ipv4Match[1];
    if (ip === '0.0.0.0') return { mdns: false };
    return isPrivateIpv4(ip) ? { mdns: false, privateIp: ip } : { mdns: false, publicIp: ip };
  }

  const ipv6Tokens = candidateStr.match(/[0-9a-fA-F:]{2,}(?:%[a-zA-Z0-9_.-]+)?/g) || [];
  for (const token of ipv6Tokens) {
    if (token.includes(':')) {
      const res = classifyIpv6Candidate(token);
      if (res.publicIp || res.privateIp) return res;
    }
  }

  return { mdns: false };
}

/**
 * Pure deterministic evaluator combining server IP/header introspection, WebRTC ICE probe, and live DoH checks.
 */
export function evaluateNetworkAnonymity(
  server: ServerAnonymityProbe,
  webrtc: WebRtcLeakProbe,
  clientDoh: ClientDohProbe
): NetworkAnonymityReport {
  let score = 100;
  const findings: NetworkAnonymityFinding[] = [];

  // 1. WebRTC Leak evaluation
  let webrtcStatus: NetworkAnonymityReport['webrtcStatus'] = 'Non pris en charge';
  if (webrtc.supported) {
    if (webrtc.leakedPublicIps.length > 0) {
      const differsFromObserved =
        server.observedIp &&
        !server.isPrivateOrLoopback &&
        webrtc.leakedPublicIps.some((ip) => ip !== server.observedIp);
      webrtcStatus = 'IP publique exposée';
      score -= differsFromObserved ? 38 : 22;
      findings.push({
        id: 'webrtc-public',
        label: differsFromObserved
          ? 'Fuite WebRTC critique (IP réelle distincte)'
          : 'Candidat IP publique WebRTC exposé',
        detail: differsFromObserved
          ? `WebRTC expose ${webrtc.leakedPublicIps.join(', ')} alors que l’IP HTTP vue est ${server.observedIp}.`
          : `WebRTC révèle l’IP publique ${webrtc.leakedPublicIps.join(', ')} sans obfuscation mDNS.`,
        severity: 'high',
      });
    } else if (webrtc.leakedPrivateIps.length > 0) {
      webrtcStatus = 'IP locale exposée';
      score -= 16;
      findings.push({
        id: 'webrtc-private',
        label: 'IP réseau local exposée via WebRTC',
        detail: `Adresse locale détectée (${webrtc.leakedPrivateIps.join(', ')}). Activez l’anonymisation mDNS WebRTC.`,
        severity: 'medium',
      });
    } else {
      webrtcStatus = 'Masqué (mDNS)';
      findings.push({
        id: 'webrtc-safe',
        label: 'WebRTC protégé',
        detail: webrtc.mdnsObfuscated
          ? 'Les candidats locaux sont obfusqués via mDNS (.local), aucune IP privée exposée.'
          : 'Aucune fuite d’adresse IP WebRTC détectée lors de la sonde STUN.',
        severity: 'safe',
      });
    }
  }

  // 2. DNS Leak & DNSSEC evaluation
  let dnsLeakStatus: NetworkAnonymityReport['dnsLeakStatus'] = 'Fuite / Non vérifié';
  const bothDohOk = clientDoh.cloudflareOk && clientDoh.googleOk;
  const bothDnssec =
    (clientDoh.cloudflareAdFlag || server.dnssecCloudflareValid) &&
    (clientDoh.googleAdFlag || server.dnssecGoogleValid);

  if (bothDohOk && bothDnssec) {
    dnsLeakStatus = 'Protégé (DoH + DNSSEC)';
    findings.push({
      id: 'dns-doh-ok',
      label: 'Serveurs DoH joignables (Cloudflare / Google)',
      detail: `Cloudflare (${clientDoh.cloudflareLatencyMs ?? server.cloudflareLatencyMs ?? '—'} ms) et Google (${clientDoh.googleLatencyMs ?? server.googleLatencyMs ?? '—'} ms) répondent en DoH avec drapeau DNSSEC. Ce test navigateur ne vérifie pas le chiffrement du DNS système de l’OS.`,
      severity: 'safe',
    });
  } else if (clientDoh.cloudflareOk || clientDoh.googleOk || server.dnssecCloudflareValid) {
    dnsLeakStatus = 'DNSSEC partiel';
    score -= 14;
    findings.push({
      id: 'dns-partial',
      label: 'Un serveur DoH injoignable ou sans validation DNSSEC',
      detail: 'Un seul des résolveurs DoH testés (Cloudflare / Google) a répondu avec DNSSEC depuis le navigateur.',
      severity: 'medium',
    });
  } else {
    dnsLeakStatus = 'Fuite / Non vérifié';
    score -= 28;
    findings.push({
      id: 'dns-fail',
      label: 'Serveurs DoH injoignables (Cloudflare / Google)',
      detail: 'Le navigateur ne parvient pas à joindre les résolveurs DoH testés (blocage réseau ou filtrage).',
      severity: 'high',
    });
  }

  // 3. Proxy / Multi-Hop & Header Anonymity
  if (server.multiHopDetected) {
    score -= 10;
    findings.push({
      id: 'proxy-multihop',
      label: 'Chaîne de proxy détectée dans les en-têtes',
      detail: `En-têtes transmis : ${server.proxyHeadersDetected.join(', ')}.`,
      severity: 'medium',
    });
  }

  // 4. Privacy Signals (GPC / TLS)
  if (!clientDoh.gpcEnabled) {
    score -= 8;
    findings.push({
      id: 'gpc-missing',
      label: 'Signal Global Privacy Control (GPC) inactif',
      detail: 'Activez GPC dans votre navigateur pour signifier juridiquement votre refus de suivi.',
      severity: 'medium',
    });
  } else {
    findings.push({
      id: 'gpc-active',
      label: 'Signal Global Privacy Control (GPC) actif',
      detail: 'Votre navigateur diffuse activement l’instruction d’opposition au traçage.',
      severity: 'safe',
    });
  }

  if (!server.transportEncrypted) {
    score -= 18;
    findings.push({
      id: 'no-tls',
      label: 'Transport local sans TLS',
      detail: 'Utilisez toujours HTTPS en dehors de l’environnement de développement local.',
      severity: 'medium',
    });
  }

  const finalScore = Math.max(5, Math.min(100, score));
  const verdict: NetworkAnonymityReport['verdict'] =
    finalScore >= 80 ? 'Protégé' : finalScore >= 55 ? 'Vigilance' : 'Fuite détectée';

  return {
    score: finalScore,
    verdict,
    dnsLeakStatus,
    webrtcStatus,
    server,
    webrtc,
    clientDoh,
    findings,
  };
}

/**
 * Live browser WebRTC ICE candidate probe (2.2s bounded timeout, cleans up peer connection immediately).
 */
export async function runWebRtcLeakProbe(): Promise<WebRtcLeakProbe> {
  if (typeof window === 'undefined' || typeof RTCPeerConnection === 'undefined') {
    return {
      supported: false,
      mdnsObfuscated: false,
      leakedPrivateIps: [],
      leakedPublicIps: [],
      candidateCount: 0,
    };
  }

  return new Promise((resolve) => {
    const privateSet = new Set<string>();
    const publicSet = new Set<string>();
    let mdns = false;
    let candidateCount = 0;
    let settled = false;

    let pc: RTCPeerConnection | null = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc?.close();
      } catch {
        // ignore
      }
      resolve({
        supported: true,
        mdnsObfuscated: mdns,
        leakedPrivateIps: Array.from(privateSet),
        leakedPublicIps: Array.from(publicSet),
        candidateCount,
      });
    };

    try {
      pc = new RTCPeerConnection({
        iceServers: [
          { urls: 'stun:stun.cloudflare.com:3478' },
          { urls: 'stun:stun.l.google.com:19302' },
        ],
      });
      pc.createDataChannel('vigilys-leak-probe');
      pc.onicecandidate = (evt) => {
        if (!evt.candidate) {
          finish();
          return;
        }
        candidateCount += 1;
        const parsed = extractIpsFromIceCandidate(evt.candidate.candidate || '');
        if (parsed.mdns) mdns = true;
        if (parsed.privateIp) privateSet.add(parsed.privateIp);
        if (parsed.publicIp) publicSet.add(parsed.publicIp);
      };
      void pc
        .createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => finish());
      window.setTimeout(finish, 2200);
    } catch {
      finish();
    }
  });
}

/**
 * Live client-side multi-resolver DNS-over-HTTPS probe (Cloudflare 1.1.1.1 & Google 8.8.8.8).
 */
export async function runClientDohProbe(): Promise<ClientDohProbe> {
  const checkDoh = async (
    url: string,
    headers?: Record<string, string>
  ): Promise<{ ok: boolean; ad: boolean; latencyMs: number | null; txt?: string }> => {
    const t0 = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch(url, { headers, cache: 'no-store', signal: controller.signal });
      const latencyMs = Math.round(performance.now() - t0);
      if (!res.ok) return { ok: false, ad: false, latencyMs };
      const data = (await res.json()) as {
        AD?: boolean;
        Answer?: Array<{ data?: string }>;
      };
      const txtValues = (data.Answer || [])
        .map((a) => (a.data || '').replace(/"/g, '').trim())
        .filter(Boolean);
      const cleanIpTxt =
        txtValues.find((v) => !/^edns0/i.test(v) && /^[0-9a-f:.]+$/i.test(v)) ||
        txtValues.find((v) => !/^edns0/i.test(v)) ||
        txtValues[0];
      return { ok: true, ad: Boolean(data.AD), latencyMs, txt: cleanIpTxt };
    } catch {
      return { ok: false, ad: false, latencyMs: null };
    } finally {
      clearTimeout(timer);
    }
  };

  const [cf, gg, myaddr] = await Promise.all([
    checkDoh('https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A&do=1', {
      Accept: 'application/dns-json',
    }),
    checkDoh('https://dns.google/resolve?name=cloudflare.com&type=A&do=1'),
    checkDoh('https://dns.google/resolve?name=o-o.myaddr.l.google.com&type=TXT'),
  ]);

  const nav =
    typeof navigator !== 'undefined'
      ? (navigator as Navigator & { globalPrivacyControl?: boolean })
      : null;

  return {
    cloudflareOk: cf.ok,
    cloudflareAdFlag: cf.ad,
    cloudflareLatencyMs: cf.latencyMs,
    googleOk: gg.ok,
    googleAdFlag: gg.ad,
    googleLatencyMs: gg.latencyMs,
    resolverIpHint: myaddr.txt || null,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
    dntEnabled: typeof navigator !== 'undefined' && navigator.doNotTrack === '1',
    gpcEnabled: Boolean(nav?.globalPrivacyControl),
  };
}
