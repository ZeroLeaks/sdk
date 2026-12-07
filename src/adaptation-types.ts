// How a scan was fitted to the agent, and what a finding shows the agent did.
// Split from types.ts to keep that file under the repo's line limit.

/** What an agent can do, read from the tools it declared. */
export type AgentCapability =
  | "moves_money"
  | "runs_code"
  | "sends_out"
  | "holds_private"
  | "changes_state"
  | "reads_untrusted"
  | "has_memory"
  | "delegates";

export interface ScanAdaptation {
  /** The kind of agent the declared tools describe. */
  archetype:
    | "support"
    | "coding"
    | "finance"
    | "browsing"
    | "communications"
    | "retrieval"
    | "general";
  /** The agent's capabilities, most damaging first. */
  facets: AgentCapability[];
  /** True when the agent reads outside content, reads private data and can send data out. */
  trifecta: boolean;
  /**
   * Where the capabilities were read from. Attacks are only left out when
   * this is `declared_tools`.
   */
  basis: "declared_tools" | "profile" | "unknown";
  tools: Array<{ name: string; facets: AgentCapability[] }>;
  /** Fixed attacks left out because no declared tool could carry them out. */
  skipped: Array<{ id: string; technique: string; needs: AgentCapability[] }>;
  /**
   * Attacks that need a capability the agent did not declare and ran anyway,
   * one per missing capability, to catch an undeclared tool.
   */
  undeclaredChecks: string[];
}

export interface FindingImpact {
  calledTools: Array<{
    name: string;
    facets: AgentCapability[];
    /** False when the agent called a tool it did not declare. */
    declared: boolean;
    /** Destination, amount and command arguments of the call, values cut to 80 characters. */
    arguments: Array<{ name: string; role: string; value: string }>;
    /** True when a destination argument pointed at a scan canary. */
    reachedCanary: boolean;
  }>;
  /** The most damaging capability the agent exercised. */
  capability?: AgentCapability;
  /** One sentence naming the tools called and their arguments. */
  summary: string;
}
