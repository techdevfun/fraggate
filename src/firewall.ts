/**
 * Condition C3: do the host firewall rules trust conntrack state?
 *
 * Trusting evidence, nftables: a rule of the form
 *   ct state established,related accept
 * (any accept rule whose ct state set includes ESTABLISHED or RELATED).
 * Trusting evidence, iptables: a rule with
 *   -m conntrack --ctstate ...ESTABLISHED... -j ACCEPT
 * or the legacy -m state --state ...ESTABLISHED... -j ACCEPT.
 *
 * A rule that only matches NEW does not trust the conntrack record for
 * established flows, so it is not trusting evidence. NAT rules
 * (masquerade / snat / dnat) imply conntrack is in the path; they are
 * recorded as supporting evidence, not as a verdict input.
 *
 * If neither nftables nor iptables output is readable, the condition is
 * UNKNOWN. An empty but readable ruleset is NOT-TRUSTING: no rule on
 * the host trusts conntrack.
 */
import type { FirewallAssessment } from "./types.js";

const NFT_CT_RE = /ct\s+state\s+([a-z,\s]+?)\s+accept/i;
const IPT_CT_RE =
  /-m\s+(?:conntrack\s+--ctstate|state\s+--state)\s+([A-Z,]+)[^\n]*-j\s+ACCEPT/i;

export function nftTrustEvidence(nftText: string): string[] {
  const evidence: string[] = [];
  for (const raw of nftText.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const m = NFT_CT_RE.exec(line);
    if (!m) continue;
    const states = (m[1] as string)
      .split(",")
      .map((s) => s.trim().toLowerCase());
    if (states.includes("established") || states.includes("related")) {
      evidence.push(line);
    }
  }
  return evidence;
}

export function iptablesTrustEvidence(iptablesText: string): string[] {
  const evidence: string[] = [];
  for (const raw of iptablesText.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const m = IPT_CT_RE.exec(line);
    if (!m) continue;
    const states = (m[1] as string)
      .split(",")
      .map((s) => s.trim().toUpperCase());
    if (states.includes("ESTABLISHED") || states.includes("RELATED")) {
      evidence.push(line);
    }
  }
  return evidence;
}

export function natPresent(
  nftText: string | null,
  iptablesText: string | null,
): boolean {
  const hay = `${nftText ?? ""}\n${iptablesText ?? ""}`.toLowerCase();
  return (
    hay.includes("masquerade") ||
    hay.includes(" snat") ||
    hay.includes(" dnat") ||
    hay.includes("nat ")
  );
}

export function assessFirewall(
  nftText: string | null,
  iptablesText: string | null,
): FirewallAssessment {
  const nftEvidence = nftText === null ? [] : nftTrustEvidence(nftText);
  const iptEvidence =
    iptablesText === null ? [] : iptablesTrustEvidence(iptablesText);
  const evidence = [...nftEvidence, ...iptEvidence];
  const sources: string[] = [];
  if (nftText !== null) sources.push("nftables");
  if (iptablesText !== null) sources.push("iptables");
  const source =
    sources.length === 2
      ? "both"
      : sources.length === 1
        ? (sources[0] as "nftables" | "iptables")
        : "none";
  const nat = natPresent(nftText, iptablesText);

  if (sources.length === 0) {
    return {
      status: "unknown",
      source,
      evidence: [],
      natPresent: nat,
      reason:
        "cannot read nftables or iptables rules (no ruleset output available)",
    };
  }
  if (evidence.length > 0) {
    return {
      status: "trusting",
      source,
      evidence,
      natPresent: nat,
      reason: `${evidence.length} rule(s) accept traffic on conntrack state (established/related)`,
    };
  }
  return {
    status: "not-trusting",
    source,
    evidence: [],
    natPresent: nat,
    reason: `no accept rule trusts conntrack state in the readable ${sources.join(" + ")} ruleset`,
  };
}
