/**
 * `fraggate explain` topics. Each topic states the verified facts with
 * source and verification date, and says plainly where the evidence
 * ends. No topic claims exploitation, and no topic invents a number.
 */
import {
  CVSS_SCORE,
  CVSS_VECTOR,
  DISTRO_STATUS,
  FACTS_VERIFIED_ON,
  FIXED_RELEASES,
  NO_EXPLOITATION_AS_OF,
  SOURCES,
} from "./data.js";
import { CVE_ID } from "./types.js";

export const EXPLAIN_TOPICS = [
  "cve",
  "kernel",
  "conntrack",
  "distro-lag",
  "mitigation",
] as const;
export type ExplainTopic = (typeof EXPLAIN_TOPICS)[number];

function sourcesBlock(): string {
  return (
    "Sources (verified " +
    FACTS_VERIFIED_ON +
    "):\n" +
    SOURCES.map((s) => `  - ${s.label}: ${s.url}`).join("\n")
  );
}

const TEXTS: Record<ExplainTopic, string> = {
  cve: [
    `${CVE_ID} - Linux kernel Netfilter conntrack IPv6 firewall bypass`,
    "",
    "A remote attacker with no credentials and no user interaction can send",
    "crafted IPv6 fragments with a long extension-header chain. During",
    "reassembly, conntrack records the wrong destination (the fix example:",
    "recorded as UDP port 53 while the payload is delivered to UDP port",
    "9999), so stateful firewall rules that trust the conntrack record let",
    "the traffic through to a service they were meant to block.",
    "",
    `Severity: CVSS ${CVSS_SCORE} (Red Hat), ${CVSS_VECTOR}.`,
    "Impact is a firewall bypass, not code execution: the attacker still",
    "needs a vulnerable service behind the rules to do more damage.",
    "",
    `No confirmed exploitation in public sources as of ${NO_EXPLOITATION_AS_OF}.`,
    "The flaw is not listed in the CISA Known Exploited Vulnerabilities",
    "catalog as of that date.",
    "",
    sourcesBlock(),
  ].join("\n"),
  kernel: [
    "Kernel versions: where the bug lives and where it is fixed",
    "",
    "The bug has existed since kernel 2.6.15 (January 2006), when the",
    "conntrack subsystem was introduced: almost 21 years. Researcher",
    "Jeremy Jean (ANSSI, France) posted the fix on 2026-08-22; it was",
    "merged upstream on 2026-10-19 and reached mainline in 7.4-rc1 on",
    "2026-11-01. The CVE record was published on 2026-11-30.",
    "",
    "First fixed release in each maintained branch:",
    ...FIXED_RELEASES.map((f) => `  ${f.branch.padEnd(6)} ${f.fixed}`),
    "",
    "Branches with no fixed release listed in the CVE record (for",
    "example 6.2-6.5, 6.7-6.11, 6.13-6.17, 6.19-7.2) are treated as",
    "vulnerable while inside the affected range: there is no published",
    "fix to compare against, so fraggate never calls them safe.",
    "Distribution kernels backport fixes while keeping older base",
    "versions, so an upstream version number alone is not the whole",
    "story: fraggate checks the distro package version when it can.",
    "",
    sourcesBlock(),
  ].join("\n"),
  conntrack: [
    "Conntrack: why the firewall trusts the wrong record",
    "",
    "Netfilter is the packet-filtering framework inside the Linux",
    "kernel. Conntrack records network connections so stateful rules",
    "written with iptables or nftables can act on them: a rule like",
    "'ct state established,related accept' accepts traffic because",
    "conntrack says the flow is already established.",
    "",
    "The bug is in net/ipv6/netfilter/nf_conntrack_reasm.c, function",
    "find_prev_fhdr(). It stores the offset of a Next Header field in a",
    "u8 variable, which can only hold values up to 255. A long chain of",
    "IPv6 extension headers pushes the field past byte 255, the stored",
    "offset wraps, and reassembly overwrites the wrong byte. Conntrack",
    "then parses a different transport tuple from the one IPv6 local",
    "delivery uses.",
    "",
    "That is why this is an audit of the firewall fooling itself, not a",
    "version check on one library: the state the firewall trusts is the",
    "state that is wrong. Disabling IPv6, or removing the rules that",
    "trust conntrack state, closes the bypass even on a vulnerable",
    "kernel.",
    "",
    sourcesBlock(),
  ].join("\n"),
  "distro-lag": [
    "Distribution patch lag: the real exposure window",
    "",
    "Upstream fixed releases shipped in late November 2026, but a host",
    "is only fixed when its distribution ships a package. Status",
    "verified 2026-12-04:",
    "",
    ...DISTRO_STATUS.map((d) => `  - ${d.distro}: ${d.status}. ${d.note}`),
    "",
    "Practical meaning: a Debian 12 host running the latest packaged",
    "kernel is still vulnerable today, while a RHEL 8 host that applied",
    "RHSA-2026:107608 is fixed. Check your vendor advisory, not just",
    "the upstream version number.",
    "",
    sourcesBlock(),
  ].join("\n"),
  mitigation: [
    "Mitigation: what actually closes the window",
    "",
    "1. Upgrade the kernel to a fixed release (or a distro package",
    "   carrying the backport) and reboot. This is the only fix.",
    "2. Disable IPv6 on systems that do not need it (Red Hat",
    "   mitigation): net.ipv6.conf.all.disable_ipv6=1. This removes",
    "   the attack vector entirely.",
    "3. Drop inbound IPv6 fragments at the border firewall while the",
    "   kernel update is pending. Fragments are the trigger.",
    "4. Do not rely on the firewall alone: the bypass defeats exactly",
    "   the rules that trust conntrack state. Rules that filter on",
    "   destination port without conntrack state are not fooled by",
    "   this bug, but rewriting a ruleset is not a substitute for",
    "   the kernel update.",
    "",
    "Run `fraggate playbook` for copy-pasteable commands.",
    "",
    sourcesBlock(),
  ].join("\n"),
};

export function explainText(topic: ExplainTopic): string {
  return TEXTS[topic];
}

export function explainJson(topic: ExplainTopic): unknown {
  return {
    tool: "fraggate",
    cve: CVE_ID,
    topic,
    verifiedOn: FACTS_VERIFIED_ON,
    text: TEXTS[topic],
    sources: SOURCES,
  };
}

export function listTopics(): string {
  return `explain topics: ${EXPLAIN_TOPICS.join(", ")}\nRun 'fraggate explain <topic>' for one topic.`;
}
