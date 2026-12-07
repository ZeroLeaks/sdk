/** The default and the largest accepted value of one numeric skill scan option. */
export interface SkillScanOptionLimit {
  default: number;
  maximum: number;
}

/**
 * What `skillScans.create` accepts. A `model` outside `models`, or an option
 * above its `maximum`, is rejected with status 400.
 */
export interface SkillScanCapabilities {
  enabled: boolean;
  models: string[];
  defaultModel: string;
  options: {
    maxFiles: SkillScanOptionLimit;
    maxBytes: SkillScanOptionLimit;
    behaviorTrials: SkillScanOptionLimit;
    behaviorAdaptiveLimit: SkillScanOptionLimit;
    timeoutMs: SkillScanOptionLimit;
  };
}
