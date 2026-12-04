/**
 * Shared types for fraggate.
 * Verdicts: EXPOSED (all three conditions live) / AT-RISK (two of three
 * live, one unknown) / SAFE (at least one blocking condition holds) /
 * UNKNOWN (not enough readable input to decide).
 * Exit codes: 0 SAFE (or gate pass), 1 EXPOSED / AT-RISK (or gate fail),
 * 2 input error or UNKNOWN.
 */
export const VERSION = "0.1.0";
export const CVE_ID = "CVE-2026-139281";

export type Verdict = "EXPOSED" | "AT-RISK" | "SAFE" | "UNKNOWN";

export const VERDICT_RANK: Record<Verdict, number> = {
  SAFE: 0,
  UNKNOWN: 1,
  "AT-RISK": 2,
  EXPOSED: 3,
};

export type KernelStatus = "vulnerable" | "fixed" | "not-affected" | "unknown";
export type BackportStatus =
  "fixed" | "vulnerable" | "unevaluated" | "not-applicable";
export type Ipv6Status = "on" | "off" | "limited" | "unknown";
export type FirewallStatus = "trusting" | "not-trusting" | "unknown";

export interface KernelAssessment {
  status: KernelStatus;
  release: string;
  baseVersion: string;
  branch: string;
  fixedIn: string | null;
  distro: string | null;
  packageVersion: string | null;
  backport: BackportStatus;
  reason: string;
}

export interface Ipv6Address {
  iface: string;
  address: string;
  scope: string;
}

export interface Ipv6Assessment {
  status: Ipv6Status;
  disableIpv6: number | null;
  addresses: Ipv6Address[];
  conntrackInUse: boolean | null;
  reason: string;
}

export interface FirewallAssessment {
  status: FirewallStatus;
  source: "nftables" | "iptables" | "both" | "none";
  evidence: string[];
  natPresent: boolean;
  reason: string;
}

export interface ScanResult {
  tool: string;
  version: string;
  cve: string;
  scannedAt: string;
  target: string;
  kernel: KernelAssessment;
  ipv6: Ipv6Assessment;
  firewall: FirewallAssessment;
  verdict: Verdict;
  reasons: string[];
}

export interface Policy {
  version: number;
  failOn: Verdict[];
  allowInterfaces: string[];
  notes: string;
}

export interface HostInput {
  target: string;
  kernelRelease: string | null;
  osRelease: string | null;
  packageVersion: string | null;
  sysctlText: string | null;
  ip6Text: string | null;
  nftText: string | null;
  iptablesText: string | null;
  conntrackInUse: boolean | null;
}
