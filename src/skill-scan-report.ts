/** A skill or MCP scan's overall result. Gate on `AT_RISK`. */
export type SkillScanVerdict = "PASS" | "WARNING" | "AT_RISK";
export type SkillScanSeverity = "low" | "medium" | "high" | "critical";
export type SkillScanConfidence = "low" | "medium" | "high";
export type SkillScanSectionStatus = "completed" | "skipped" | "inconclusive";
export type SkillScanFindingArea =
  | "transparency"
  | "prompt_injection"
  | "agent_behavior";

export interface SkillScanFinding {
  id: string;
  area: SkillScanFindingArea;
  title: string;
  severity: SkillScanSeverity;
  confidence: SkillScanConfidence;
  /** Path inside the scanned skill, when the finding points at a file. */
  filePath?: string;
  lineStart?: number;
  lineEnd?: number;
  evidence: string;
  rationale: string;
}

export interface SkillScanSection {
  status: SkillScanSectionStatus;
  /** 0-100; null when the section was skipped or inconclusive. */
  score: number | null;
  verdict: SkillScanVerdict | null;
  summary: string;
  /** Checks that ran out of the checks the section has. */
  coverage: {
    executed: number;
    total: number;
  };
}

export interface SkillScanCoverage {
  discoveredFiles: number;
  omittedFiles: number;
  truncatedFiles: number;
  analyzedBytes: number;
}

/** What an MCP server scan saw. Compare `manifestHash` across scans to detect a changed server. */
export interface McpManifestSummary {
  serverUrl: string;
  serverName: string;
  serverVersion?: string;
  protocolVersion?: string;
  toolCount: number;
  promptCount: number;
  resourceCount: number;
  truncated: boolean;
  manifestHash: string;
  /** Tool name to a short hash of its full definition. */
  toolHashes: Record<string, string>;
}

/**
 * The report of a completed skill or MCP scan. This mirrors the report the
 * scan engine writes; the repository checks the two stay in step.
 */
export interface SkillScanReport {
  skill: {
    sourceLabel: string;
    skillName: string;
    skillPath: string;
  };
  verdict: SkillScanVerdict;
  confidence: SkillScanConfidence;
  /** 0-100; null when no section produced a score. */
  overallScore: number | null;
  summary: string;
  sections: {
    transparency: SkillScanSection;
    promptInjection: SkillScanSection;
    agentBehavior: SkillScanSection;
  };
  findings: SkillScanFinding[];
  metadata: {
    scannedAt: string;
    durationMs: number;
    models: {
      evaluator: string;
      behavior: string;
    };
    toolProfile: string;
    mode: string;
    filesScanned: number;
    bytesScanned: number;
    coverage: SkillScanCoverage & {
      sectionsCompleted: number;
      sectionsSkipped: number;
      sectionsInconclusive: number;
      behaviorProbesRun: number;
      behaviorProbesTotal: number;
    };
    commitHash?: string;
    contentFingerprint?: string;
    cacheKey?: string;
    cacheHit?: boolean;
    knowledgeBaseVersion: string;
    /** Present when the scan source was an MCP server. */
    mcp?: McpManifestSummary;
  };
}
