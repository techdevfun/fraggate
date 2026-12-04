/**
 * End-to-end tests: run the real CLI against the bundled fixtures.
 * Every verdict asserted here matches the fixture meta.json.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "dist", "cli.js");
const EXAMPLES = join(ROOT, "examples");

function run(args, cwd = ROOT) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    cwd,
  });
}

function runJson(args, cwd = ROOT) {
  const r = run([...args, "--json"], cwd);
  return { res: r, json: JSON.parse(r.stdout) };
}

test("e2e: vulnerable fixture scans EXPOSED, exit 1", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "vulnerable-host")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: EXPOSED/);
  assert.match(r.stdout, /C1 kernel\s+VULNERABLE/);
  assert.match(r.stdout, /C2 ipv6\s+ON/);
  assert.match(r.stdout, /C3 firewall\s+TRUSTING/);
});

test("e2e: fixed fixture scans SAFE, exit 0", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "fixed-host")]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Verdict: SAFE/);
  assert.match(r.stdout, /6\.12\.119/);
});

test("e2e: ipv6-off fixture scans SAFE, exit 0", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "ipv6-off-host")]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Verdict: SAFE/);
  assert.match(r.stdout, /IPv6 is disabled/);
});

test("e2e: debian12 fixture scans EXPOSED (known vulnerable package)", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "debian12-host")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: EXPOSED/);
  assert.match(r.stdout, /6\.1\.192-3/);
});

test("e2e: real-host fixture scans AT-RISK (firewall unreadable)", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "real-host")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: AT-RISK/);
  assert.match(r.stdout, /7\.0\.0-44-generic/);
});

test("e2e: scan --json returns the full result object", () => {
  const { res, json } = runJson([
    "scan",
    "--from",
    join(EXAMPLES, "vulnerable-host"),
  ]);
  assert.equal(res.status, 1);
  assert.equal(json.tool, "fraggate");
  assert.equal(json.cve, "CVE-2026-139281");
  assert.equal(json.verdict, "EXPOSED");
  assert.equal(json.kernel.status, "vulnerable");
  assert.equal(json.ipv6.status, "on");
  assert.equal(json.firewall.status, "trusting");
  assert.ok(Array.isArray(json.reasons) && json.reasons.length > 0);
});

test("e2e: check gates EXPOSED with exit 1, SAFE with exit 0", () => {
  const bad = run(["check", "--from", join(EXAMPLES, "vulnerable-host")]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /GATE FAIL/);
  const good = run(["check", "--from", join(EXAMPLES, "fixed-host")]);
  assert.equal(good.status, 0);
  assert.match(good.stdout, /GATE PASS/);
});

test("e2e: check with a policy that only fails on EXPOSED passes AT-RISK", () => {
  const dir = mkdtempSync(join(tmpdir(), "fraggate-policy-"));
  writeFileSync(
    join(dir, "fraggate.json"),
    JSON.stringify({
      version: 1,
      failOn: ["EXPOSED"],
      allowInterfaces: [],
      notes: "",
    }),
  );
  const r = run(
    [
      "check",
      "--from",
      join(EXAMPLES, "real-host"),
      "--policy",
      join(dir, "fraggate.json"),
    ],
    dir,
  );
  assert.equal(r.status, 0);
  assert.match(r.stdout, /GATE PASS/);
});

test("e2e: config-scan finds trusting rules in the nft dump", () => {
  const r = run(["config-scan", join(EXAMPLES, "vulnerable-host", "nft.txt")]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /firewall: trusting/);
  assert.match(r.stdout, /ct state established,related accept/);
});

test("e2e: config-scan with --kernel and --ipv6 gives the full verdict", () => {
  const r = run([
    "config-scan",
    join(EXAMPLES, "vulnerable-host", "nft.txt"),
    "--kernel",
    "6.6.100",
    "--ipv6",
    "on",
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: EXPOSED/);
});

test("e2e: config-scan on a ruleset without trust returns 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "fraggate-rules-"));
  const file = join(dir, "rules.txt");
  writeFileSync(
    file,
    'table inet filter {\n chain input {\n type filter hook input priority filter; policy drop;\n iif "lo" accept\n tcp dport 22 accept\n }\n}\n',
  );
  const r = run(["config-scan", file]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /firewall: not-trusting/);
});

test("e2e: playbook prints the stopgap steps", () => {
  const r = run(["playbook"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /disable IPv6/);
  assert.match(r.stdout, /RHSA-2026:107608/);
  assert.match(r.stdout, /fraggate scan/);
  assert.match(r.stdout, /No confirmed exploitation/);
});

test("e2e: explain prints each topic with sources", () => {
  for (const topic of [
    "cve",
    "kernel",
    "conntrack",
    "distro-lag",
    "mitigation",
  ]) {
    const r = run(["explain", topic]);
    assert.equal(r.status, 0, topic);
    assert.match(r.stdout, /Sources \(verified 2026-12-04\)/, topic);
  }
  const r = run(["explain"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /explain topics/);
});

test("e2e: init scaffolds both files and refuses to overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "fraggate-init-"));
  const r = run(["init", dir]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /fraggate.json/);
  assert.match(readFileSync(join(dir, "fraggate.json"), "utf8"), /"failOn"/);
  assert.match(
    readFileSync(join(dir, "fraggate.config.json"), "utf8"),
    /RHSA-2026:107608/,
  );
  const r2 = run(["init", dir]);
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /refusing to overwrite/);
});

test("e2e: diff detects a regression and passes an improvement", () => {
  const dir = mkdtempSync(join(tmpdir(), "fraggate-diff-"));
  const baseline = join(dir, "baseline.json");
  const good = run([
    "scan",
    "--from",
    join(EXAMPLES, "fixed-host"),
    "--save",
    baseline,
  ]);
  assert.equal(good.status, 0);
  const worse = run([
    "diff",
    "--baseline",
    baseline,
    "--from",
    join(EXAMPLES, "vulnerable-host"),
  ]);
  assert.equal(worse.status, 1);
  assert.match(worse.stdout, /REGRESSION/);
  const better = run([
    "diff",
    "--baseline",
    join(dir, "baseline2.json"),
    "--from",
    join(EXAMPLES, "fixed-host"),
  ]);
  assert.equal(better.status, 2); // missing baseline file is an input error
  const base2 = join(dir, "baseline2.json");
  const bad = run([
    "scan",
    "--from",
    join(EXAMPLES, "vulnerable-host"),
    "--save",
    base2,
  ]);
  assert.equal(bad.status, 1);
  const ok = run([
    "diff",
    "--baseline",
    base2,
    "--from",
    join(EXAMPLES, "fixed-host"),
  ]);
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /OK: no regression/);
});

test("e2e: scan on a missing directory is an input error (exit 2)", () => {
  const r = run(["scan", "--from", join(EXAMPLES, "no-such-host")]);
  assert.equal(r.status, 2);
});

test("e2e: unknown command and unknown explain topic exit 2", () => {
  assert.equal(run(["bogus"]).status, 2);
  assert.equal(run(["explain", "bogus"]).status, 2);
});

test("e2e: --version prints the version", () => {
  const r = run(["--version"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /fraggate 0\.1\.0/);
});
