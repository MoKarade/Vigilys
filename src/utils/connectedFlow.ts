import type { NavSection, SecuritySummary, ToolTab } from '../types/security';

export type CircuitNodeId = 'accounts' | 'vault' | 'network' | 'breaches';

export type CircuitNodeStatus = 'ready' | 'good' | 'watch' | 'alert';

export interface CircuitNodeState {
  id: CircuitNodeId;
  label: string;
  shortMetric: string;
  status: CircuitNodeStatus;
  score: number | null;
  targetSection: NavSection;
  targetTool?: ToolTab;
  testId?: string;
}

export interface CircuitFiberLink {
  id: string;
  from: CircuitNodeId;
  to: CircuitNodeId;
  label: string;
  status: CircuitNodeStatus;
}

export interface FlowSuggestion {
  label: string;
  detail: string;
  targetSection: NavSection;
  targetTool?: ToolTab;
}

export interface ConnectedCircuitInput {
  summary: SecuritySummary;
  vaultItemsCount: number;
  hardwareKeysCount: number;
  ipDnsRisk?: 'safe' | 'watch' | 'alert' | null;
  ipDnsChecked?: boolean;
  radioSilenceActive?: boolean;
}

function scoreToStatus(score: number | null): CircuitNodeStatus {
  if (score === null) return 'ready';
  if (score >= 75) return 'good';
  if (score >= 45) return 'watch';
  return 'alert';
}

function worstStatus(a: CircuitNodeStatus, b: CircuitNodeStatus): CircuitNodeStatus {
  const rank: Record<CircuitNodeStatus, number> = {
    alert: 3,
    watch: 2,
    good: 1,
    ready: 0,
  };
  return rank[a] >= rank[b] ? a : b;
}

export function buildConnectedCircuit(input: ConnectedCircuitInput): {
  nodes: CircuitNodeState[];
  links: CircuitFiberLink[];
} {
  const {
    summary,
    vaultItemsCount,
    hardwareKeysCount,
    ipDnsRisk = null,
    ipDnsChecked = false,
    radioSilenceActive = false,
  } = input;

  const accountsStatus: CircuitNodeStatus = radioSilenceActive
    ? 'alert'
    : summary.connectedSourcesCount === 0
      ? 'ready'
      : scoreToStatus(summary.pillars.google ?? summary.globalScore);

  const accountsMetric = radioSilenceActive
    ? 'Silence Radio'
    : summary.connectedSourcesCount === 0
      ? 'À relier'
      : `${summary.connectedSourcesCount} relié${summary.connectedSourcesCount > 1 ? 's' : ''}`;

  const vaultScore = summary.pillars.passwords;
  const vaultHasProtection = vaultItemsCount > 0 || hardwareKeysCount > 0;
  const vaultStatus: CircuitNodeStatus =
    vaultScore !== null
      ? scoreToStatus(vaultScore)
      : vaultHasProtection
        ? 'good'
        : 'ready';
  const vaultMetric =
    hardwareKeysCount > 0
      ? `${hardwareKeysCount} clé${hardwareKeysCount > 1 ? 's' : ''} FIDO2`
      : vaultItemsCount > 0
        ? `${vaultItemsCount} secret${vaultItemsCount > 1 ? 's' : ''}`
        : vaultScore !== null
          ? `${vaultScore}%`
          : 'AES-256 prêt';

  const networkStatus: CircuitNodeStatus = radioSilenceActive
    ? 'alert'
    : ipDnsRisk === 'alert'
      ? 'alert'
      : ipDnsRisk === 'watch'
        ? 'watch'
        : ipDnsChecked
          ? 'good'
          : 'ready';
  const networkMetric = radioSilenceActive
    ? 'Flux coupés'
    : ipDnsRisk === 'alert'
      ? 'Fuite détectée'
      : ipDnsRisk === 'watch'
        ? 'Variation IP'
        : ipDnsChecked
          ? 'DoH joignable'
          : 'Vérification locale';

  const breachesStatus: CircuitNodeStatus =
    summary.criticalAlerts > 0
      ? 'alert'
      : summary.activeAlerts > 0
        ? 'watch'
        : summary.pillars.breaches !== null
          ? scoreToStatus(summary.pillars.breaches)
          : 'ready';
  const breachesMetric =
    summary.activeAlerts > 0
      ? `${summary.activeAlerts} alerte${summary.activeAlerts > 1 ? 's' : ''}`
      : summary.pillars.breaches !== null
        ? 'Aucune fuite'
        : 'Veille prête';

  const nodes: CircuitNodeState[] = [
    {
      id: 'accounts',
      label: 'Comptes',
      shortMetric: accountsMetric,
      status: accountsStatus,
      score: summary.pillars.google,
      targetSection: 'connect',
      testId: 'circuit-node-accounts',
    },
    {
      id: 'vault',
      label: 'Clés & Coffre',
      shortMetric: vaultMetric,
      status: vaultStatus,
      score: vaultScore,
      targetSection: 'tools',
      targetTool: 'vault',
      testId: 'circuit-node-vault',
    },
    {
      id: 'network',
      label: 'Réseau & IP',
      shortMetric: networkMetric,
      status: networkStatus,
      score: ipDnsRisk === 'safe' ? 96 : ipDnsRisk === 'watch' ? 62 : ipDnsRisk === 'alert' ? 25 : null,
      targetSection: 'tools',
      targetTool: 'network',
      testId: 'home-relay-tunnel-link',
    },
    {
      id: 'breaches',
      label: 'Fuites',
      shortMetric: breachesMetric,
      status: breachesStatus,
      score: summary.pillars.breaches,
      targetSection: 'journal',
      testId: 'circuit-node-breaches',
    },
  ];

  const byId = Object.fromEntries(nodes.map((n) => [n.id, n])) as Record<
    CircuitNodeId,
    CircuitNodeState
  >;

  const links: CircuitFiberLink[] = [
    {
      id: 'accounts-vault',
      from: 'accounts',
      to: 'vault',
      label: 'Chiffrement 2FA',
      status: worstStatus(byId.accounts.status, byId.vault.status),
    },
    {
      id: 'vault-network',
      from: 'vault',
      to: 'network',
      label: 'Vérification locale',
      status: worstStatus(byId.vault.status, byId.network.status),
    },
    {
      id: 'network-breaches',
      from: 'network',
      to: 'breaches',
      label: 'Veille continue',
      status: worstStatus(byId.network.status, byId.breaches.status),
    },
    {
      id: 'accounts-breaches',
      from: 'accounts',
      to: 'breaches',
      label: 'Audit emails',
      status: worstStatus(byId.accounts.status, byId.breaches.status),
    },
  ];

  return { nodes, links };
}

export function getContextualFlowLinks(
  activeSection: NavSection,
  activeTool?: ToolTab
): { prev: FlowSuggestion; next: FlowSuggestion } {
  if (activeSection === 'connect') {
    return {
      prev: { label: 'Accueil', detail: 'Vue globale', targetSection: 'overview' },
      next: { label: 'Accès & Appareils', detail: 'Contrôler les autorisations', targetSection: 'control' },
    };
  }
  if (activeSection === 'control') {
    return {
      prev: { label: 'Mes comptes', detail: 'Services & profil', targetSection: 'connect' },
      next: { label: 'Fuites & Alertes', detail: 'Vérifier les expositions', targetSection: 'journal' },
    };
  }
  if (activeSection === 'journal') {
    return {
      prev: { label: 'Accès & Appareils', detail: 'Suivi manuel des accès', targetSection: 'control' },
      next: { label: 'Réseau & IP', detail: 'Fuite DNS, WebRTC & Wi-Fi', targetSection: 'tools', targetTool: 'network' },
    };
  }
  if (activeSection === 'tools') {
    if (activeTool === 'passwords') {
      return {
        prev: { label: 'Mes comptes', detail: 'Auditer vos services', targetSection: 'connect' },
        next: { label: 'Coffre-fort', detail: 'Chiffrement AES-256 & FIDO2', targetSection: 'tools', targetTool: 'vault' },
      };
    }
    if (activeTool === 'vault') {
      return {
        prev: { label: 'Mots de passe', detail: 'Robustesse & générateur', targetSection: 'tools', targetTool: 'passwords' },
        next: { label: 'Anti-Phishing', detail: 'Vérifier un lien ou SMS', targetSection: 'tools', targetTool: 'phishing' },
      };
    }
    if (activeTool === 'phishing') {
      return {
        prev: { label: 'Coffre-fort', detail: 'Clés & sauvegardes', targetSection: 'tools', targetTool: 'vault' },
        next: { label: 'Réseau & IP', detail: 'Fuite DNS, WebRTC & Wi-Fi', targetSection: 'tools', targetTool: 'network' },
      };
    }
    if (activeTool === 'network') {
      return {
        prev: { label: 'Anti-Phishing', detail: 'Vérifier un lien ou SMS', targetSection: 'tools', targetTool: 'phishing' },
        next: { label: 'Fichiers & EXIF', detail: 'Empreinte SHA-256 & métadonnées', targetSection: 'tools', targetTool: 'files' },
      };
    }
    if (activeTool === 'files') {
      return {
        prev: { label: 'Réseau & IP', detail: 'Fuite DNS, WebRTC & Wi-Fi', targetSection: 'tools', targetTool: 'network' },
        next: { label: 'Vie privée & RGPD', detail: 'Courtiers & réseaux sociaux', targetSection: 'tools', targetTool: 'privacy' },
      };
    }
    if (activeTool === 'privacy') {
      return {
        prev: { label: 'Fichiers & EXIF', detail: 'Empreinte SHA-256 & métadonnées', targetSection: 'tools', targetTool: 'files' },
        next: { label: 'Fuites & Alertes', detail: 'Veille & journal', targetSection: 'journal' },
      };
    }
    return {
      prev: { label: 'Accueil', detail: 'Circuit global', targetSection: 'overview' },
      next: { label: 'Réseau & IP', detail: 'Fuite DNS, WebRTC & Wi-Fi', targetSection: 'tools', targetTool: 'network' },
    };
  }
  return {
    prev: { label: 'Comptes', detail: 'Services & emails', targetSection: 'connect' },
    next: { label: 'Réseau & IP', detail: 'Fuite DNS & WebRTC', targetSection: 'tools', targetTool: 'network' },
  };
}
