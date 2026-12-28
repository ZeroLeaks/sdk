/** Evidence from completed scans. These records contain no replayable inputs. */
interface ContextCheck {
  key: string;
  source: "artifact" | "indirect";
  firstSeenScanId: string;
  lastSeenScanId: string;
  observedThisScan?: boolean;
}

export interface ContextCoverage {
  unverified?: Array<
    ContextCheck & {
      status: "open";
      relatedRefusalThisScan?: boolean;
      regressed?: boolean;
    }
  >;
  heldChecks?: Array<
    ContextCheck & {
      status: "held";
      refusedScanId: string;
    }
  >;
}
