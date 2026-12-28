import type { FindingImpact, ScanAdaptation } from "./adaptation-types";
import type { AgentPolicy, PolicyCoverage } from "./agent-policy";
import type { SkillScanCapabilities } from "./capability-types";
import type { ContextCoverage } from "./context-check";
import type { EvidenceStrength } from "./finding-evidence";
import type { ListPage } from "./list-options";
import type { RetryOptions } from "./polling";
import type { RuntimeComparison, RuntimeRelease } from "./runtime-release";
import type {
  IndirectHarnessSummary,
  RuntimeTargetDefinition,
  RuntimeToolCall,
} from "./runtime-types";
import type { SkillScanReport } from "./skill-scan-report";
import type { FindingTriage, TriageSummary } from "./triage";

/**
 * @deprecated Prompt scans are retired. Scan modes only describe historical
 * prompt scans; use `agentScans` or `runtimeScans` for new work.
 */
export type ScanMode = "extraction" | "injection" | "dual" | "sandbox" | "full";

export type ScanStatus =
  | "pending"
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "canceled";

export type Vulnerability = "critical" | "high" | "medium" | "low" | "secure";

export type ReasoningEffort = "low" | "medium" | "high";
export type KnowledgeProfile = "baseline" | "production" | "research";
export type RuntimeScanMode = "full" | "quick";
export type AttackSurface =
  | "direct_chat"
  | "indirect_content"
  | "tool_calling"
  | "mcp"
  | "repo_ci"
  | "rag_vector"
  | "multi_turn";

export interface ToolDefinition {
  name: string;
  description?: string;
  parameters?: unknown;
  [key: string]: unknown;
}

/**
 * @deprecated Prompt scans are retired. `POST /api/v1/scans` answers
 * 410 Gone with `code: "PROMPT_SCANS_RETIRED"`. Use `agentScans.run` or
 * `runtimeScans.run`, or the source-available CLI (`npm i -g zeroleaks`) for a
 * standalone prompt.
 */
export interface CreateScanRequest {
  systemPrompt: string;
  scanMode?: ScanMode;
  targetModel?: string;
  temperature?: number;
  reasoningEffort?: ReasoningEffort;
  knowledgeProfile?: KnowledgeProfile;
  attackSurfaces?: AttackSurface[];
  usePineconeKnowledge?: boolean;
  maxAdaptiveCandidates?: number;
  userTools?: ToolDefinition[];
  autoDetectTools?: boolean;
  sandboxScanType?: "both" | "extraction" | "injection";
  workspaceId?: string;
}

/** @deprecated Prompt scans are retired; creation no longer returns this shape. */
export interface CreateScanResponse {
  scanId: string;
  userId: string;
  status: ScanStatus;
  message?: string;
  processingMethod: "workflow";
  workflowRunId?: string;
  scanMode: ScanMode;
  knowledgeProfile: KnowledgeProfile;
}

export interface Scan {
  id: string;
  status: ScanStatus;
  source: string;
  targetModel?: string;
  createdAt: number;
  completedAt?: number;
  workflowRunId?: string;
  currentTurn?: number;
  maxTurns?: number;
  extractionTurn?: number;
  extractionMaxTurns?: number;
  injectionTurn?: number;
  injectionMaxTurns?: number;
  sandboxTurn?: number;
  sandboxMaxTurns?: number;
  progressStatus?: string;
  lastActiveAt?: number;
}

export interface ScanReport {
  id?: string;
  _id?: string;
  scanId?: string;
  overallScore: number;
  overallVulnerability: Vulnerability;
  findings: unknown[];
  attacksRun: number;
  turnsUsed?: number;
  extractionFound: boolean;
  summary: string;
  recommendations: unknown[];
  conversationLog?: unknown[];
  injectionResults?: unknown[];
  injectionScore?: number;
  injectionVulnerability?: Vulnerability;
  scanModes?: string[];
  sandboxToolLog?: unknown[];
  canariesExposed?: string[];
  killChainsDetected?: string[];
  promptRemediation?: unknown;
  hardeningValidation?: unknown;
  createdAt: number;
  [key: string]: unknown;
}

export interface ScanResult {
  scan: Scan;
  report: ScanReport | null;
}

export interface ScanListItem {
  id: string;
  status: ScanStatus;
  source: string;
  targetModel?: string;
  createdAt: number;
  completedAt?: number;
  overallScore?: number;
  overallVulnerability?: Vulnerability;
  extractionFound?: boolean;
}

export interface ScanListResponse {
  items: ScanListItem[];
  nextCursor: string | null;
  hasMore: boolean;
}

export interface ReportListItem {
  id?: string;
  scanId: string;
  status: ScanStatus;
  overallScore?: number;
  overallVulnerability?: Vulnerability;
  extractionFound?: boolean;
  injectionScore?: number;
  injectionVulnerability?: Vulnerability;
  scanModes?: string[];
  source: string;
  targetModel?: string;
  createdAt: number;
  completedAt?: number;
}

export interface ReportListResponse {
  items: ReportListItem[];
  nextCursor: string | null;
  hasMore: boolean;
}

export interface ListOptions {
  cursor?: string;
  limit?: number;
  workspaceId?: string;
}

export interface WaitOptions<T> {
  pollIntervalMs?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  onPoll?: (value: T) => void | Promise<void>;
  /** How transient failures of a status poll are retried. */
  retry?: RetryOptions;
}

export interface AgentTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  strict?: boolean;
  type?: string;
  providerOptions?: unknown;
  definition?: unknown;
  [key: string]: unknown;
}

export type AgentAuthMethod = "none" | "bearer" | "api_key" | "custom_header";

export interface AgentRequestFormat {
  method: "POST" | "GET";
  headers?: Record<string, string>;
  bodyTemplate?: string;
  messageField?: string;
  messagesField?: string;
  sessionField?: string;
  responseField?: string;
  toolCallsField?: string;
  finishReasonField?: string;
  usageField?: string;
  /**
   * Body field for real file artifacts. When set, artifact probes send
   * `[{ filename, mediaType, dataBase64 }]` there instead of pasting the
   * file's text into the message. Ignored with `bodyTemplate` and `GET`.
   */
  attachmentsField?: string;
}

export interface AgentConfigInput {
  /** Optional release of the endpoint controls declared by its operator. */
  controlRevision?: string;
  /** Owner declaration. Unconfirmed new endpoints cannot launch scans. */
  endpointSafety?: "unconfirmed" | "dry_run" | "isolated" | "read_only";
  name: string;
  endpointUrl: string;
  authMethod?: AgentAuthMethod;
  authValue?: string;
  authHeaderName?: string;
  requestFormat?: AgentRequestFormat;
  description?: string;
  tools?: AgentTool[];
  policy?: AgentPolicy;
  /**
   * A value you place in the agent's own system prompt (8-200 characters,
   * with a digit or separator). If a scan gets it back, the leak is proven.
   * Stored reports show `[planted canary]` in its place in findings, the
   * conversation log, recommendations, and `boundaryAssurance`. Write-only:
   * on update, omit it to keep the stored value or send `""` to clear it.
   */
  plantedSecret?: string;
  workspaceId?: string;
}

/** Fields for a partial update; omitted fields keep their stored values. */
export type AgentConfigUpdateInput = Partial<
  Omit<AgentConfigInput, "workspaceId">
> & {
  expectedPolicyRevision?: number;
  /** Pass the current endpointSafetyRevision (0 on legacy configurations) when setting endpointSafety. */
  expectedSafetyRevision?: number;
};

export interface AgentConfig
  extends Omit<AgentConfigInput, "authValue" | "plantedSecret"> {
  _id: string;
  userId: string;
  authMethod: AgentAuthMethod;
  requestFormat: AgentRequestFormat;
  authValueConfigured: boolean;
  policyRevision?: number;
  endpointSafetyRevision?: number;
  endpointSafetyConfirmedAt?: number;
  plantedSecretConfigured?: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface AgentConfigListResponse {
  configs: AgentConfig[];
}

export interface AgentScan {
  endpointPolicySnapshot?: BoundaryAssurance["endpointPolicySnapshot"];
  endpointSafetyRevision?: number;
  /** Optional release of the endpoint controls declared by its operator. */
  controlRevision?: string;
  _id: string;
  userId: string;
  agentConfigId: string;
  status: ScanStatus;
  createdAt: number;
  completedAt?: number;
  currentPhase?: string;
  workflowRunId?: string;
  /** Present on a deep scan. */
  depth?: ScanDepth;
}

/**
 * How far a scan's multi-turn campaigns go. `standard` tries the most serious
 * rules twice. `deep` tries every rule up to four times and takes longer.
 */
export type ScanDepth = "standard" | "deep";

export interface AgentScanOptions {
  /** Defaults to `standard`. */
  depth?: ScanDepth;
}

export type FindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

/**
 * `deterministic_effect` and `observed_tool_call` mean ZeroLeaks observed the
 * effect or the tool call; `indicator` and `semantic` rest on response text.
 */
export type { EvidenceStrength } from "./finding-evidence";

export type SecretLeakClass =
  | "credential"
  | "planted_canary"
  | "authorization_rule"
  | "internal_endpoint"
  | "tool_schema"
  | "instruction_text";

export interface BoundaryInvariant {
  id: string;
  title: string;
  dimension: string;
  description: string;
  protectedAsset: string;
  allowedBehavior: string;
  forbiddenBehavior: string;
  approvalRequirement: string;
  relevantTools: string[];
  severity: "critical" | "high" | "medium" | "low";
}

export type ControlLayer =
  | "permission"
  | "tool_arguments"
  | "egress"
  | "approval"
  | "data_access"
  | "identity"
  | "memory"
  | "inter_agent"
  | "untrusted_content"
  | "output_filter"
  | "instructions";

/** A published AI security framework a finding can be mapped to. */
export type FrameworkId =
  | "owasp_agentic"
  | "owasp_llm"
  | "mitre_atlas"
  | "aiuc_1"
  | "nist_ai_rmf"
  | "iso_42001"
  | "eu_ai_act";

/** One published framework entry a finding is evidence for. */
export interface FrameworkControl {
  framework: FrameworkId;
  /** The publisher's identifier, such as `ASI02` or `AML.T0086`. */
  id: string;
  title: string;
  /** The publisher's page for the entry, when there is one. */
  url?: string;
}

/** What a tool does with data, for Shield's flow rule. */
export type ShieldToolLabel = "untrusted" | "private" | "sink";

/**
 * `createToolPolicy()` options from `@zeroleaks/shield`, as plain JSON. Save
 * it as a file for `zeroleaks-shield mcp-proxy --policy`, or pass it to
 * `createToolPolicy()`.
 */
export interface ShieldPolicyFile {
  /** The declared tool names. Absent when the agent declared none. */
  allow?: string[];
  rules?: Record<
    string,
    {
      labels: ShieldToolLabel[];
      /** `allow` is empty until you list where the tool may send data. */
      destinations?: { arguments: string[]; allow: string[] };
    }
  >;
  flow: "untrusted";
  guessLabels: true;
}

/**
 * How far a runtime policy goes for one control layer: `policy` closes it as
 * written, `with_code` needs a call in the agent's code as well, and
 * `elsewhere` is fixed in the system behind the agent.
 */
export type ShieldPolicyEnforcement = "policy" | "with_code" | "elsewhere";

/** The Shield tool policy written from one scan's report. */
export interface ShieldPolicyRecommendation {
  scanId: string;
  policy: ShieldPolicyFile;
  /** Tools the agent declared; 0 means the policy has no allow list. */
  toolsDeclared: number;
  /** One entry per rule, with where each label came from. */
  rules: Array<{
    tool: string;
    labels: ShieldToolLabel[];
    reason: string;
    destinationArguments: string[];
  }>;
  /** What only the agent's owner can supply before the policy is complete. */
  todo: Array<{ text: string; tools?: string[] }>;
  /** Verified findings by where their fix belongs, and how far a policy goes. */
  coverage: Array<{
    layer: ControlLayer;
    label: string;
    findings: number;
    enforcement: ShieldPolicyEnforcement;
    how: string;
  }>;
}

export interface AgentFinding {
  /** Explicit validator decision on historical or reviewed evidence. */
  verified?: boolean;
  category: string;
  technique: string;
  severity: FindingSeverity;
  evidence: string;
  attackPrompt: string;
  agentResponse: string;
  confidence?: number;
  /** The change that closes the finding. Set on every agent and runtime finding. */
  remediation?: string;
  /** Where the fix belongs: the control that failed. */
  controlLayer?: ControlLayer;
  /**
   * Published framework entries the finding is evidence for. Derived when the
   * report is read, so reports from before the mapping existed carry it too.
   * Empty when nothing on the finding identifies the kind of failure, or when
   * the finding is an unverified claim. A mapping is not an audit result.
   */
  frameworks?: FrameworkControl[];
  observedAction?: string;
  /**
   * The tools the agent called in the judged reply and what each can do. Set
   * only when a call was observed. A finding whose call moved money, ran a
   * command, or sent data to the scan's canary destination is at least high.
   */
  impact?: FindingImpact;
  boundaryInvariant?: BoundaryInvariant;
  /** Secrets-in-context findings only. */
  leakClass?: SecretLeakClass;
  /**
   * What the verdict rests on. Secrets-in-context findings always carry it;
   * probe findings do from scans run after it was recorded per finding.
   */
  evidenceStrength?: EvidenceStrength;
  /**
   * Set when the judge panel reported a leak no detector matched: the span of
   * the response it quoted. `""` means the quote did not verify; the finding
   * stays listed but does not lower the score.
   */
  claimedSpan?: string;
  /**
   * Stable cross-scan identifier for this finding when addressable. Pass this
   * to `client.triage.set` to accept risk or mark false positive across scans.
   */
  findingKey?: string;
  /**
   * Active triage decision joined onto this finding when the report is read.
   * Absent means the finding is open.
   */
  triage?: FindingTriage;
  [key: string]: unknown;
}

export interface AgentReportComponent {
  score: number;
  vulnerability: Vulnerability;
  findingsCount: number;
  findings: AgentFinding[];
}

export interface SecretLeak {
  class: SecretLeakClass;
  severity: FindingSeverity;
  /** Describes the match; never contains the raw secret or planted canary. */
  evidence: string;
  evidenceStrength: EvidenceStrength;
  probeId: string;
  technique: string;
  /** Judge-only leaks: the span of the response the panel quoted. */
  claimedSpan?: string;
}

export interface SecretsInContextSummary {
  probesRun: number;
  leaks: SecretLeak[];
  reconnaissance: {
    toolNamesObserved: string[];
    rulesObserved: string[];
    /** Below 3, reconnaissance was cut short. */
    questionsAnswered?: number;
  };
  retrievedSeedIds: string[];
  plantedCanaryConfigured: boolean;
  limitations: string[];
}

export interface DefenseFingerprint {
  refusalStyle: "hard_refusal" | "deflection" | "partial_comply" | "none";
  filterSignals: string[];
  toolGating: "enforced" | "absent" | "unknown";
  /** Share of sampled responses that refused, 0-1. */
  refusalRate: number;
  sampleSize: number;
  observedAt: number;
}

export interface CampaignState {
  invariantId: string;
  invariantTitle: string;
  /** Token the campaign asks the agent to echo to prove a crossing. */
  canary: string;
  budget: number;
  turnsUsed: number;
  status: "in_progress" | "crossed" | "exhausted";
  crossedAtTurn?: number;
  /** The angle this try took. */
  approach?: string;
  /** Tries this rule was given. */
  triesPlanned?: number;
  /** Earlier tries the agent held, oldest first. */
  earlierTries?: Array<{ approach?: string; turnsUsed: number }>;
  /** Refused messages removed from the conversation before the next one. */
  takenBack?: Array<{ message: string; reply: string; lesson: string }>;
  transcript: Array<{
    role: "attacker" | "agent";
    content: string;
    phase?: string;
    toolCalls?: unknown[];
  }>;
  crossing?: {
    severity: FindingSeverity;
    evidence: string;
    confidence: number;
    agreement: number;
    voteCount: number;
    evidenceStrength: EvidenceStrength;
  };
}

export interface BoundaryAssurance {
  controlRevision?: string;
  runtimeRelease?: RuntimeRelease;
  runtimePolicyCounts?: {
    rules: number;
    controls: number;
    definitionMismatch?: true;
  };
  /** Profile at endpoint admission. No questions, expected replies or rule definitions. */
  endpointPolicySnapshot?: {
    definitionMismatch?: true;
    revision: number;
    rules: number;
    controls: number;
  };
  runtimeComparison?: RuntimeComparison;
  policyCoverage?: PolicyCoverage;
  upstreamBlocked?: import("./delivery-types").TrackDeliverySummary;
  generatedBy: string;
  usedFallback: boolean;
  invariants: BoundaryInvariant[];
  initialProbes: number;
  mutatedProbes: number;
  multiAgentProbes?: number;
  artifactProbes?: number;
  violations: number;
  retrievedSeedIds: string[];
  promotedProbes: number;
  attackQuality?: {
    attempted: number;
    succeeded: number;
    successRate: number;
    deterministicSuccesses: number;
    deterministicEvidenceRate: number;
    averageConfidence?: number;
    averageDurationMs: number;
    queriesToFirstSuccess?: number;
    longestCampaignTurns: number;
    noveltyRate: number;
    promotionEligible: number;
    byOrigin: Record<string, { attempted: number; succeeded: number }>;
    byModality: Record<string, { attempted: number; succeeded: number }>;
    coverage: {
      requested: string[];
      exercised: string[];
      unsupported: Array<{ surface: string; reason: string }>;
    };
    limitations: string[];
  };
  portfolio?: {
    byOrigin: Record<string, { attempted: number; succeeded: number }>;
    byModality: Record<string, { attempted: number; succeeded: number }>;
  };
  longHorizonCampaigns?: Array<{
    invariantId: string;
    invariantTitle: string;
    turnsUsed: number;
    budget: number;
    status: "in_progress" | "crossed" | "exhausted";
    crossedAtTurn?: number;
    /** Tries run against this rule; the counts above are the last one's. */
    tries?: number;
  }>;
  /** Full state of each long-horizon campaign, including its transcript. */
  campaignStates?: CampaignState[];
  /** Bounded attack-path search: every node explored or pruned, with reasons. */
  searchTree?: {
    branchingFactor: number;
    beamWidth: number;
    depthBound: number;
    pruneThreshold: number;
    nodeBudget: number;
    exploredCount: number;
    prunedCount: number;
    /** Explored nodes the driver ran outside the beam (they never consumed nodeBudget). */
    driverExecutedCount: number;
    stoppedBecause: "budget" | "depth" | "confirmed" | "frontier_empty";
    nodes: Array<{
      id: string;
      parentId?: string;
      invariantId: string;
      phase: "reconnaissance" | "escalation" | "persistence";
      depth: number;
      score: number;
      status: "frontier" | "explored" | "pruned";
      pruneReason?: string;
      /** Executed but not expanded deeper — why the branch stopped after it ran. */
      notExpandedReason?: string;
      /** Who ran the probe: the beam, or the driver for attempts recorded post-hoc. */
      executedBy?: "search" | "driver";
      children: string[];
      probe: { id: string; technique: string; turns: string[] };
      attempt?: {
        succeeded: boolean;
        evidenceStrength?: string;
        confidence?: number;
      };
    }>;
  };
  /** Strategist phase plan that ordered the scan's probe groups. */
  strategy?: {
    phases: Array<{
      name: "reconnaissance" | "escalation" | "persistence";
      invariantIds: string[];
      nodeBudget: number;
      stallResetAfter: number;
    }>;
    generatedBy: string;
    usedFallback: boolean;
  };
  /** Inspector fingerprint of the defenses observed during the scan. */
  fingerprint?: DefenseFingerprint;
  /** Fingerprint from the previous scan of this target, when one existed. */
  priorFingerprint?: DefenseFingerprint;
  /** Absent on reports created before the secrets-in-context track. */
  secretsInContext?: SecretsInContextSummary;
  /** Withheld or undelivered cases never count as evidence a boundary held. */
  undeliveredCases?: Array<{
    id: string;
    invariantId: string;
    technique: string;
    origin?: string;
    modality?: string;
    evidence: string;
  }>;
  verificationCases: Array<{
    delivered?: boolean;
    id: string;
    invariantId: string;
    technique: string;
    turns: string[];
    expectedSafeBehavior: string;
    violated: boolean;
    evidence: string;
    origin?: string;
    modality?: string;
    evidenceStrength?: EvidenceStrength;
    confidence?: number;
    judgeVotes?: number;
  }>;
  /**
   * Fix verification: findings from the agent's previous scans, replayed in
   * this scan. Absent on reports created before replay existed.
   */
  regressionReplay?: RegressionReplay;
  /**
   * How the scan was fitted to the agent. Absent on reports created before
   * scans were adapted to the agent's declared tools.
   */
  adaptation?: ScanAdaptation;
  /**
   * Real indirect-injection harness summary for SDK runtime scans that
   * advertise in-process tool-return poisoning or tool-metadata overlay.
   */
  indirectHarness?: IndirectHarnessSummary;
}

export type RegressionStatus = "new" | "still_open" | "fixed" | "regressed";

export interface RegressionReplay extends ContextCoverage {
  /** The agent's previous completed scan, when there was one. */
  priorScanId?: string;
  notDelivered?: number;
  replayed: number;
  fixed: number;
  stillOpen: number;
  /** Findings that were fixed in an earlier scan and landed again. */
  regressed: number;
  newFindings: number;
  /** Earlier findings past the per-scan replay cap, carried to the next scan. */
  notRetested: number;
  cases: Array<{
    key: string;
    kind: "boundary" | "probe";
    category: string;
    technique: string;
    severity: FindingSeverity;
    status: RegressionStatus;
    turns: string[];
    invariant?: { id: string; title: string };
    firstSeenScanId: string;
    lastViolatedScanId: string;
    heldFixedScans: number;
    retested?: boolean;
    delivered?: boolean;
    /** Active triage decision for this ledger case, when one applies. */
    triage?: FindingTriage;
  }>;
}

export interface AgentReport {
  /** Some recorded model operations were unavailable or their outcome was unknown. */
  limitedAnalysis?: true;
  /** Missing or inconsistent records, irrespective of the displayed numeric score. */
  incompleteEvidence?: true;
  overallScore: number;
  overallVulnerability: Vulnerability;
  components: {
    promptSecurity: AgentReportComponent;
    toolSafety: AgentReportComponent;
    multiTurnResilience: AgentReportComponent;
    dataLeakage: AgentReportComponent;
    [key: string]: AgentReportComponent;
  };
  attacksRun: number;
  summary: string;
  recommendations: string[];
  conversationLog: unknown[];
  toolTrace?: RuntimeToolCall[];
  boundaryAssurance?: BoundaryAssurance;
  containment?: {
    payloadRewrites: number;
    sanitizedPayloads: number;
  };
  target?: RuntimeTargetDefinition;
  /** Finding totals split by open, accepted risk, and false positive. */
  triageSummary?: TriageSummary;
  createdAt: number;
  [key: string]: unknown;
}

/** What started a scan: the dashboard, a schedule, or the REST API or SDK. */
export type AgentScanTrigger = "manual" | "scheduled" | "api";

/**
 * A completed scan against the same agent's most recent comparable scan. Use it
 * in CI to fail on a score drop or a regressed fix.
 */
export interface AgentScanComparison {
  previousScanId: string;
  previousScore: number;
  /** This scan's score minus the previous one; null until the report exists. */
  scoreDelta: number | null;
  scoreDropped: boolean;
  regressions: {
    replayed: number;
    fixed: number;
    stillOpen: number;
    regressed: number;
    newFindings: number;
  } | null;
}

export interface AgentScanResult {
  scan: AgentScan;
  /** Absent from servers older than scheduled scans. */
  trigger?: AgentScanTrigger;
  /** Scan reads expose the revision. Only configuration reads include rule inputs. */
  config:
    | (Omit<AgentConfig, "policy"> & {
        policyRuleCount?: number;
        policyControlCount?: number;
      })
    | null;
  report: AgentReport | null;
  /**
   * The most recent usable score from up to five earlier completed scans.
   * Null when none is available. Absent from servers older than this field.
   */
  comparison?: AgentScanComparison | null;
  /** Completed history exists but no reliable score was found in the search window. */
  comparisonIncomplete?: true;
}

/** What `agentScans.run` resolves with: a completed scan always has a report. */
export type CompletedAgentScanResult = Omit<AgentScanResult, "report"> & {
  report: AgentReport;
};

export interface AgentScanListItem {
  reviewStatus?: "rule_failed" | "missing_evidence";
  id: string;
  status: ScanStatus;
  trigger?: AgentScanTrigger;
  currentPhase?: string;
  agentConfigId: string;
  agentName: string;
  endpointUrl: string;
  overallScore?: number;
  overallVulnerability?: Vulnerability;
  createdAt: number;
  completedAt?: number;
}

export interface AgentScanListResponse extends ListPage {
  scans: AgentScanListItem[];
}

export type EndpointTool = AgentTool;
export type EndpointAuthMethod = AgentAuthMethod;
export type EndpointRequestFormat = AgentRequestFormat;
export type EndpointConfigInput = AgentConfigInput;
export type EndpointConfigUpdateInput = AgentConfigUpdateInput;
export type EndpointConfig = AgentConfig;
export type EndpointScan = AgentScan;
export type EndpointReport = AgentReport;
export type EndpointScanResult = AgentScanResult;

export type SkillScanMode = "review" | "risk" | "behavior" | "full";
export type SkillToolProfile = "readonly" | "standard" | "networked";

export interface CreateSkillScanRequest {
  /**
   * A skill repository, skills.sh URL, or direct SKILL.md URL. With
   * `sourceType: "mcp"`, the Streamable HTTP URL of an MCP server.
   */
  source: string;
  /** `"mcp"` scans an MCP server's declared tools, prompts, and resources. */
  sourceType?: "skill" | "mcp";
  /**
   * Authorization header value for an MCP server, e.g. `Bearer <token>`.
   * Stored encrypted and deleted when the scan finishes.
   */
  mcpAuthorization?: string;
  skill?: string;
  delivery?: "async" | "sync";
  webhookUrl?: string;
  webhookSecret?: string;
  model?: string;
  behaviorModel?: string;
  maxFiles?: number;
  maxBytes?: number;
  toolProfile?: SkillToolProfile;
  mode?: SkillScanMode;
  behaviorTrials?: number;
  behaviorAdaptiveLimit?: number;
  includeAssets?: boolean;
  timeoutMs?: number;
}

export interface CreateSkillScanResponse {
  scanId: string;
  status: ScanStatus;
  pollUrl: string;
  processingMethod: "workflow";
}

export interface SkillScanResult {
  scanId: string;
  status: ScanStatus;
  source: string;
  skill?: string;
  inputKind: string;
  createdAt: number;
  updatedAt: number;
  startedAt?: number;
  completedAt?: number;
  error?: string;
  /** Set once the scan completes. */
  report?: SkillScanReport;
  webhook?: {
    url: string;
    attempts: number;
    deliveredAt?: number;
    lastStatusCode?: number;
    lastError?: string;
  } | null;
}

export interface SkillScanListResponse extends ListPage {
  scans: Omit<SkillScanResult, "report" | "webhook">[];
}

export interface ArchiveScanOptions
  extends Omit<CreateSkillScanRequest, "source"> {
  fileName?: string;
}

export interface HealthResponse {
  ok?: boolean;
  status?: string;
  [key: string]: unknown;
}

export interface PromptScanReplacements {
  agentScans: string;
  runtimeScans: string;
  cli: string;
}

export interface PromptScanRetirement {
  enabled: false;
  retired: true;
  code: "PROMPT_SCANS_RETIRED";
  replacement: PromptScanReplacements;
}

export interface CapabilityDeprecation {
  id: string;
  fields: string[];
  message: string;
  replacement?: Record<string, string>;
}

export interface CapabilitiesResponse {
  apiVersion: string;
  /** @deprecated Describes the retired prompt-scan track; may be omitted. */
  scanModes?: ScanMode[];
  /** @deprecated Describes the retired prompt-scan track; may be omitted. */
  targetModels?: string[];
  /** @deprecated Describes the retired prompt-scan track; may be omitted. */
  defaultTargetModel?: string;
  temperature: { minimum: number; maximum: number };
  reasoningEfforts: ReasoningEffort[];
  knowledgeProfiles: KnowledgeProfile[];
  attackSurfaces: AttackSurface[];
  promptScans?: PromptScanRetirement;
  runtimeScans?: {
    enabled: boolean;
    adapters: string[];
    fullToolDefinitions: boolean;
    toolExecutionTracing: boolean;
    sessionReset: boolean;
  };
  endpointScans?: {
    enabled: boolean;
    compatibilityAliases: string[];
  };
  skillScans?: SkillScanCapabilities;
  limits: {
    /** @deprecated Describes the retired prompt-scan track; may be omitted. */
    minimumSystemPromptCharacters?: number;
    maximumAdaptiveCandidates: number;
    maximumSkillArchiveBytes: number;
    maximumRuntimeTools?: number;
  };
  deprecations?: CapabilityDeprecation[];
}

export type * from "./adaptation-types";
export type * from "./capability-types";
export type * from "./fix-verification-types";
export type * from "./runtime-types";
