/**
 * Regression check against a saved baseline scan (`scan --save`).
 * Worse means a higher verdict rank, or any condition moving toward
 * exposure (kernel newly vulnerable, IPv6 newly on, firewall newly
 * trusting). Better or equal is a pass.
 */
import type { ScanResult } from "./types.js";
import { VERDICT_RANK } from "./types.js";

export interface DiffResult {
  worse: boolean;
  changes: string[];
  baselineVerdict: string;
  currentVerdict: string;
}

function conditionDirection(
  label: string,
  before: string,
  after: string,
  worseWhen: (b: string, a: string) => boolean,
  changes: string[],
): void {
  if (before === after) return;
  changes.push(`${label}: ${before} -> ${after}`);
  if (worseWhen(before, after)) {
    changes.push(`${label} moved toward exposure`);
  }
}

export function compareBaseline(
  baseline: ScanResult,
  current: ScanResult,
): DiffResult {
  const changes: string[] = [];
  const rankBefore = VERDICT_RANK[baseline.verdict];
  const rankAfter = VERDICT_RANK[current.verdict];
  if (baseline.verdict !== current.verdict) {
    changes.push(`verdict: ${baseline.verdict} -> ${current.verdict}`);
  }
  conditionDirection(
    "kernel",
    baseline.kernel.status,
    current.kernel.status,
    (_b, a) => a === "vulnerable",
    changes,
  );
  conditionDirection(
    "ipv6",
    baseline.ipv6.status,
    current.ipv6.status,
    (_b, a) => a === "on",
    changes,
  );
  conditionDirection(
    "firewall",
    baseline.firewall.status,
    current.firewall.status,
    (_b, a) => a === "trusting",
    changes,
  );
  const worse =
    rankAfter > rankBefore ||
    changes.some((c) => c.endsWith("moved toward exposure"));
  return {
    worse,
    changes,
    baselineVerdict: baseline.verdict,
    currentVerdict: current.verdict,
  };
}
