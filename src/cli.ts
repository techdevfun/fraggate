#!/usr/bin/env node
/**
 * fraggate CLI: answer "is this host actually exposed to
 * CVE-2026-139281?" from three live conditions, in one command.
 * Commands: init / scan / check / config-scan / playbook / explain / diff.
 * Exit codes: 0 SAFE (or gate pass), 1 EXPOSED / AT-RISK (or gate fail),
 * 2 input error or UNKNOWN. --json on every command.
 * 100% local, read-only: never sends packets, never probes the network,
 * never runs exploit code. Only the live smoke tests touch the network.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { readFixtureDir, readLiveHost } from "./host.js";
import { loadPolicy, scaffoldInit } from "./policy.js";
import {
  buildScan,
  computeVerdict,
  exitCodeForVerdict,
  renderScanText,
} from "./scan.js";
import { assessFirewall } from "./firewall.js";
import { assessIpv6 } from "./ipv6.js";
import { assessKernel } from "./kernel.js";
import { playbookJson, playbookText } from "./playbook.js";
import {
  EXPLAIN_TOPICS,
  explainJson,
  explainText,
  listTopics,
} from "./explain.js";
import type { ExplainTopic } from "./explain.js";
import { compareBaseline } from "./diff.js";
import type { HostInput, ScanResult, Verdict } from "./types.js";
import { CVE_ID, VERSION } from "./types.js";

const USAGE = `fraggate ${VERSION} - is this host actually exposed to ${CVE_ID}?

Usage:
  fraggate init [dir]                          scaffold fraggate.json + fraggate.config.json
  fraggate scan [live|<dir>] [--from <dir>] [--json] [--save <file>]
  fraggate check [--from <dir>] [--policy <file>] [--json]
  fraggate config-scan <file> [--kernel <release>] [--ipv6 on|off] [--json]
  fraggate playbook [--distro debian|ubuntu|rhel] [--json]
  fraggate explain [cve|kernel|conntrack|distro-lag|mitigation] [--json]
  fraggate diff --baseline <scan.json> [--from <dir>] [--json]

Exit codes: 0 SAFE (or gate pass), 1 EXPOSED / AT-RISK (or gate fail), 2 input error or UNKNOWN.
The tool is 100% local and read-only: it never sends packets and never probes the network.`;

const COMMAND_HELP: Record<string, string> = {
  init: `fraggate init [dir]

Scaffold fraggate.json (gate policy: fail on EXPOSED / AT-RISK) and
fraggate.config.json (distro backport table, verified 2026-12-04) in
[dir] (default: current directory). Refuses to overwrite existing files.`,
  scan: `fraggate scan [live|<dir>] [--from <dir>] [--json] [--save <file>]

Scan the live host (default) or a recorded host directory (--from, or a
directory path as the target). A recorded host holds uname.txt,
sysctl.txt, ip6.txt, nft.txt, iptables.txt, os-release.txt, dpkg.txt.
Prints the three conditions, the verdict, and the reasons. --save
writes the JSON result for 'fraggate diff --baseline'.`,
  check: `fraggate check [--from <dir>] [--policy <file>] [--json]

CI gate: one line with the verdict. Exit 0 when the verdict is not in
the policy failOn list, 1 when it is, 2 on UNKNOWN or input error.
Policy defaults to ./fraggate.json, else fail on EXPOSED / AT-RISK.`,
  "config-scan": `fraggate config-scan <file> [--kernel <release>] [--ipv6 on|off] [--json]

Audit a recorded nftables or iptables ruleset dump offline (no root
needed). Reports whether any rule trusts conntrack state. With
--kernel and --ipv6, also prints the full three-condition verdict;
without them, only the firewall condition is assessed.`,
  playbook: `fraggate playbook [--distro debian|ubuntu|rhel] [--json]

First-hour stopgap steps: disable IPv6, drop inbound fragments at the
edge, upgrade path per distro, verify with fraggate. Review every
command before applying it to a host you own.`,
  explain: `fraggate explain [cve|kernel|conntrack|distro-lag|mitigation] [--json]

One topic per call, with sources and verification dates. No topic
lists all five.`,
  diff: `fraggate diff --baseline <scan.json> [--from <dir>] [--json]

Regression check against a saved baseline scan: a worse verdict, or
any condition moving toward exposure, exits 1. Same or better exits 0.`,
};

function fail(message: string): never {
  console.error(`error: ${message}`);
  process.exit(2);
}

function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}

function parseFlags(args: string[]): {
  flags: Map<string, string>;
  positional: string[];
} {
  const flags = new Map<string, string>();
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--json") flags.set("json", "true");
    else if (a === "--help" || a === "-h") flags.set("help", "true");
    else if (
      a.startsWith("--") &&
      i + 1 < args.length &&
      !(args[i + 1] as string).startsWith("--")
    ) {
      flags.set(a.slice(2), args[i + 1] as string);
      i++;
    } else if (a.startsWith("--")) {
      flags.set(a.slice(2), "true");
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}

function loadInput(
  flags: Map<string, string>,
  positional: string[],
): HostInput {
  const from = flags.get("from");
  const target = positional[0];
  if (from) return readFixtureDir(from);
  if (target && target !== "live") {
    if (!existsSync(target)) fail(`no such directory: ${target}`);
    return readFixtureDir(target);
  }
  return readLiveHost();
}

function cmdInit(positional: string[]): void {
  const dir = positional[0] ?? ".";
  let created: string[];
  try {
    created = scaffoldInit(dir);
  } catch (e) {
    fail(e instanceof Error ? e.message : String(e));
  }
  console.log("fraggate init: created");
  for (const p of created as string[]) console.log(`  ${p}`);
  console.log(
    "Edit fraggate.json to set your gate policy, then run: fraggate scan",
  );
}

function cmdScan(flags: Map<string, string>, positional: string[]): void {
  const input = loadInput(flags, positional);
  const result = buildScan(input);
  const save = flags.get("save");
  if (save) writeFileSync(save, JSON.stringify(result, null, 2) + "\n");
  if (flags.get("json")) {
    printJson(result);
  } else {
    console.log(renderScanText(result));
  }
  process.exit(exitCodeForVerdict(result.verdict));
}

function cmdCheck(flags: Map<string, string>, positional: string[]): void {
  const input = loadInput(flags, positional);
  const result = buildScan(input);
  const policy = loadPolicy(flags.get("policy") ?? null);
  const failOn = policy.failOn as Verdict[];
  const failed = failOn.includes(result.verdict);
  if (flags.get("json")) {
    printJson({
      tool: "fraggate",
      version: VERSION,
      cve: CVE_ID,
      verdict: result.verdict,
      gate: result.verdict === "UNKNOWN" ? "ERROR" : failed ? "FAIL" : "PASS",
      failOn: policy.failOn,
      reasons: result.reasons,
    });
  } else {
    console.log(
      `fraggate ${VERSION} - ${result.cve} - verdict: ${result.verdict}`,
    );
    for (const r of result.reasons) console.log(`  - ${r}`);
    if (result.verdict === "UNKNOWN") {
      console.log(
        "GATE ERROR: verdict is UNKNOWN; check the unreadable inputs",
      );
    } else if (failed) {
      console.log(
        `GATE FAIL: verdict ${result.verdict} is in failOn [${policy.failOn.join(", ")}]`,
      );
    } else {
      console.log("GATE PASS");
    }
  }
  if (result.verdict === "UNKNOWN") process.exit(2);
  process.exit(failed ? 1 : 0);
}

function cmdConfigScan(flags: Map<string, string>, positional: string[]): void {
  const file = positional[0];
  if (!file) fail("config-scan needs a ruleset file");
  if (!existsSync(file)) fail(`no such file: ${file}`);
  const text = readFileSync(file, "utf8");
  const looksNft = /table\s+inet|ct\s+state/.test(text);
  const nftText = looksNft ? text : null;
  const iptText = looksNft ? null : text;
  const fw = assessFirewall(nftText, iptText);
  const kernelRelease = flags.get("kernel") ?? null;
  const ipv6Flag = flags.get("ipv6") ?? null;
  if (flags.get("json")) {
    const out: Record<string, unknown> = {
      tool: "fraggate",
      version: VERSION,
      cve: CVE_ID,
      file,
      firewall: fw,
    };
    if (kernelRelease && ipv6Flag) {
      const kernel = assessKernel(kernelRelease, null, null);
      const ipv6 = assessIpv6(
        ipv6Flag === "off"
          ? "net.ipv6.conf.all.disable_ipv6 = 1\n"
          : "net.ipv6.conf.all.disable_ipv6 = 0\n",
        ipv6Flag === "off"
          ? ""
          : "1: lo: <LOOPBACK>\n    inet6 ::1/128 scope host\n2: eth0: <UP>\n    inet6 2001:db8::1/64 scope global\n",
        null,
      );
      const { verdict, reasons } = awaitVerdict(kernel, ipv6, fw);
      out.kernel = kernel;
      out.ipv6 = ipv6;
      out.verdict = verdict;
      out.reasons = reasons;
    }
    printJson(out);
  } else {
    console.log(`fraggate config-scan - ${file}`);
    console.log(`  firewall: ${fw.status} - ${fw.reason}`);
    for (const e of fw.evidence) console.log(`  evidence: ${e}`);
    if (kernelRelease && ipv6Flag) {
      const kernel = assessKernel(kernelRelease, null, null);
      const ipv6 = assessIpv6(
        ipv6Flag === "off"
          ? "net.ipv6.conf.all.disable_ipv6 = 1\n"
          : "net.ipv6.conf.all.disable_ipv6 = 0\n",
        ipv6Flag === "off"
          ? ""
          : "2: eth0: <UP>\n    inet6 2001:db8::1/64 scope global\n",
        null,
      );
      const { verdict, reasons } = awaitVerdict(kernel, ipv6, fw);
      console.log(`  kernel: ${kernel.status} - ${kernel.reason}`);
      console.log(`  ipv6: ${ipv6.status} - ${ipv6.reason}`);
      console.log(`Verdict: ${verdict}`);
      for (const r of reasons) console.log(`  - ${r}`);
      process.exit(exitCodeForVerdict(verdict));
    }
    console.log(
      "  (kernel and IPv6 not assessed: pass --kernel and --ipv6 for a full verdict)",
    );
  }
  process.exit(fw.status === "trusting" ? 1 : fw.status === "unknown" ? 2 : 0);
}

function awaitVerdict(
  kernel: ReturnType<typeof assessKernel>,
  ipv6: ReturnType<typeof assessIpv6>,
  fw: ReturnType<typeof assessFirewall>,
): { verdict: Verdict; reasons: string[] } {
  // Thin wrapper so config-scan shares the scan verdict logic.
  return computeVerdict(kernel, ipv6, fw);
}

function cmdPlaybook(flags: Map<string, string>): void {
  const distro = flags.get("distro") ?? null;
  if (flags.get("json")) printJson(playbookJson(distro));
  else console.log(playbookText(distro));
}

function cmdExplain(flags: Map<string, string>, positional: string[]): void {
  const topic = positional[0];
  if (!topic) {
    console.log(listTopics());
    return;
  }
  if (!(EXPLAIN_TOPICS as readonly string[]).includes(topic)) {
    fail(`unknown topic '${topic}'. ${listTopics()}`);
  }
  const t = topic as ExplainTopic;
  if (flags.get("json")) printJson(explainJson(t));
  else console.log(explainText(t));
}

function cmdDiff(flags: Map<string, string>, positional: string[]): void {
  const baselineFile = flags.get("baseline");
  if (!baselineFile) fail("diff needs --baseline <scan.json>");
  if (!existsSync(baselineFile)) fail(`no such file: ${baselineFile}`);
  let baseline: ScanResult;
  try {
    baseline = JSON.parse(readFileSync(baselineFile, "utf8")) as ScanResult;
  } catch {
    fail(`cannot parse baseline JSON: ${baselineFile}`);
  }
  if (!baseline || typeof baseline.verdict !== "string") {
    fail(`not a fraggate scan result: ${baselineFile}`);
  }
  const input = loadInput(flags, positional);
  const current = buildScan(input);
  const diff = compareBaseline(baseline, current);
  if (flags.get("json")) {
    printJson({
      tool: "fraggate",
      version: VERSION,
      cve: CVE_ID,
      baseline: baselineFile,
      baselineVerdict: diff.baselineVerdict,
      currentVerdict: diff.currentVerdict,
      worse: diff.worse,
      changes: diff.changes,
    });
  } else {
    console.log(
      `fraggate diff - baseline ${baseline.verdict} -> current ${current.verdict}`,
    );
    if (diff.changes.length === 0) {
      console.log("  no changes");
    } else {
      for (const c of diff.changes) console.log(`  - ${c}`);
    }
    console.log(
      diff.worse ? "REGRESSION: exposure got worse" : "OK: no regression",
    );
  }
  process.exit(diff.worse ? 1 : 0);
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
    console.log(USAGE);
    return;
  }
  if (args[0] === "--version" || args[0] === "-v") {
    console.log(`fraggate ${VERSION}`);
    return;
  }
  const [cmd, ...rest] = args as [string, ...string[]];
  const { flags, positional } = parseFlags(rest);
  if (flags.get("help")) {
    console.log(COMMAND_HELP[cmd] ?? USAGE);
    return;
  }
  switch (cmd) {
    case "init":
      cmdInit(positional);
      break;
    case "scan":
      cmdScan(flags, positional);
      break;
    case "check":
      cmdCheck(flags, positional);
      break;
    case "config-scan":
      cmdConfigScan(flags, positional);
      break;
    case "playbook":
      cmdPlaybook(flags);
      break;
    case "explain":
      cmdExplain(flags, positional);
      break;
    case "diff":
      cmdDiff(flags, positional);
      break;
    default:
      fail(`unknown command '${cmd}'.\n${USAGE}`);
  }
}

main();
