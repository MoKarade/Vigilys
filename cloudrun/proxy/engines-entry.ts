export {
  isSameOriginRequest,
  isSuspiciousAutomatedAgentUa,
  issueSessionProofToken,
  sanitizeAgainstPromptInjection,
  verifySessionProofToken,
  wrapUntrustedPromptData,
} from '../../src/utils/antiAgentSecurity.ts';

export {
  buildSentinelAlerts,
  buildSentinelSummaryFr,
  DEFAULT_HUBPERSO_DOMAINS,
  diffSentinelSnapshots,
  normalizeSentinelDomain,
  type SentinelConfig,
  type SentinelDomainCheckResult,
  type SentinelEmailCheckResult,
  type SentinelSnapshot,
} from '../../src/utils/sentinelEngine.ts';

export {
  gradeWebsiteSecurityHeaders,
  isDisallowedPublicIp,
} from '../../src/utils/marketSecurityTools.ts';

export {
  extractDarkWebJsonFromOutput,
  PHISHING_VECTOR_LABELS_FR,
  THREAT_CATEGORY_LABELS_FR,
} from '../../src/utils/darkwebParser.ts';

export { inspectUrlAndMessageLocal } from '../../src/utils/securityTools.ts';

export {
  computeServiceHealth,
  filterAndSortServices,
  summarizeAccountsPortfolio,
} from '../../src/utils/accountsHub.ts';

export { buildAlertForensics } from '../../src/utils/forensics.ts';

export {
  mapReplyStatusToBrokerStatus,
  resolveBrokerDpoContact,
} from '../../src/utils/gdprAutomation.ts';

export { computeOverdueGdprDispatches } from '../../src/utils/gmailAutoPilot.ts';

export {
  evaluateHomeWifiPosture,
  evaluateWifiDevice,
} from '../../src/utils/wifiAudit.ts';

export {
  ATTACK_SCENARIOS,
  evaluateAttackScenario,
} from '../../src/utils/cyberSimulation.ts';

export { computeSecuritySummary } from '../../src/utils/security.ts';

export { evaluateFido2Redundancy } from '../../src/utils/fido2SyncWizard.ts';

export {
  assertZeroKnowledgeBoundary,
  FORBIDDEN_ZK_KEYS,
  sanitizeMcpOutput,
  scanZeroKnowledgeViolations,
} from '../../src/utils/zkBoundary.ts';
