/**
 * Combine the three live conditions into a verdict.
 *
 * EXPOSED: kernel vulnerable AND IPv6 on AND firewall trusts conntrack.
 * SAFE: any blocking condition holds (kernel fixed / not affected,
 *   IPv6 off or loopback-only, firewall does not trust conntrack).
 * AT-RISK: exactly one condition is unknown and the other two are
 *   exposure-positive (vulnerable + on + trusting).
 * UNKNOWN: anything else; there is not enough readable input.
 *
 * A blocking condition is checked first: a fixed kernel is safe even
 * if the other two conditions are live, because the bug is gone.
 */
import { assessFirewall } from "./firewall.js";
import { assessIpv6 } from "./ipv6.js";
import { assessKernel } from "./kernel.js";
import type {
  HostInput,
  Ipv6Assessment,
  FirewallAssessment,
  KernelAssessment,
  ScanResult,
  Verdict,
} from "./types.js";
import { CVE_ID, VERSION } from "./types.js";

export function computeVerdict(
  kernel: KernelAssessment,
  ipv6: Ipv6Assessment,
  firewall: FirewallAssessment,
): { verdict: Verdict; reasons: string[] } {
  const reasons: string[] = [];
  const kPositive = kernel.status === "vulnerable";
  const v6Positive = ipv6.status === "on";
  const fwPositive = firewall.status === "trusting";

  if (kernel.status === "fixed" || kernel.status === "not-affected") {
    reasons.push(`kernel: ${kernel.reason}`);
    if (v6Positive || fwPositive) {
      reasons.push(
        "other conditions are live, but the kernel fix removes the bug, so the bypass cannot fire",
      );
    }
    return { verdict: "SAFE", reasons };
  }
  if (ipv6.status === "off" || ipv6.status === "limited") {
    reasons.push(`ipv6: ${ipv6.reason}`);
    if (kPositive || fwPositive) {
      reasons.push(
        "the kernel and firewall conditions are live, but no remote IPv6 traffic can reach this host",
      );
    }
    return { verdict: "SAFE", reasons };
  }
  if (firewall.status === "not-trusting") {
    reasons.push(`firewall: ${firewall.reason}`);
    if (kPositive || v6Positive) {
      reasons.push(
        "the kernel and IPv6 conditions are live, but no firewall rule trusts conntrack state",
      );
    }
    return { verdict: "SAFE", reasons };
  }
  if (kPositive && v6Positive && fwPositive) {
    reasons.push(
      "kernel is vulnerable, IPv6 is on and in use, and the firewall trusts conntrack state: all three conditions for the bypass are live",
    );
    return { verdict: "EXPOSED", reasons };
  }
  const positives = [kPositive, v6Positive, fwPositive].filter(Boolean).length;
  const unknowns = [
    kernel.status === "unknown",
    ipv6.status === "unknown",
    firewall.status === "unknown",
  ].filter(Boolean).length;
  if (positives === 2 && unknowns === 1) {
    if (kernel.status === "unknown") {
      reasons.push("kernel: version could not be determined");
    }
    if (ipv6.status === "unknown") {
      reasons.push("ipv6: could not be determined");
    }
    if (firewall.status === "unknown") {
      reasons.push("firewall: ruleset could not be read");
    }
    reasons.push(
      "two of the three bypass conditions are live and the third could not be read; treat the host as exposed until it is checked",
    );
    return { verdict: "AT-RISK", reasons };
  }
  reasons.push(
    "not enough readable input to decide; check each condition below",
  );
  return { verdict: "UNKNOWN", reasons };
}

export function buildScan(input: HostInput): ScanResult {
  const kernel = assessKernel(
    input.kernelRelease,
    input.osRelease,
    input.packageVersion,
  );
  const ipv6 = assessIpv6(
    input.sysctlText,
    input.ip6Text,
    input.conntrackInUse,
  );
  const firewall = assessFirewall(input.nftText, input.iptablesText);
  const { verdict, reasons } = computeVerdict(kernel, ipv6, firewall);
  return {
    tool: "fraggate",
    version: VERSION,
    cve: CVE_ID,
    scannedAt: new Date().toISOString().slice(0, 10),
    target: input.target,
    kernel,
    ipv6,
    firewall,
    verdict,
    reasons,
  };
}

export function exitCodeForVerdict(v: Verdict): number {
  if (v === "SAFE") return 0;
  if (v === "EXPOSED" || v === "AT-RISK") return 1;
  return 2;
}

export function renderScanText(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(
    `fraggate ${result.version} - ${result.cve} - target: ${result.target}`,
  );
  lines.push("");
  lines.push("Conditions (all three must be live for the bypass):");
  lines.push(
    `  C1 kernel    ${result.kernel.status.toUpperCase().padEnd(12)} ${result.kernel.release || "(unknown)"} - ${result.kernel.reason}`,
  );
  lines.push(
    `  C2 ipv6      ${result.ipv6.status.toUpperCase().padEnd(12)} ${result.ipv6.reason}`,
  );
  lines.push(
    `  C3 firewall  ${result.firewall.status.toUpperCase().padEnd(12)} ${result.firewall.reason}`,
  );
  if (result.firewall.evidence.length > 0) {
    for (const e of result.firewall.evidence.slice(0, 5)) {
      lines.push(`               evidence: ${e}`);
    }
  }
  lines.push("");
  lines.push(`Verdict: ${result.verdict}`);
  for (const r of result.reasons) {
    lines.push(`  - ${r}`);
  }
  lines.push("");
  lines.push(
    `No confirmed exploitation in public sources as of ${result.scannedAt}.`,
  );
  lines.push("Run `fraggate playbook` for first-hour stopgap steps.");
  return lines.join("\n");
}
