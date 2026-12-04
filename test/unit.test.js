/**
 * Unit tests for fraggate: kernel comparison, backport detection,
 * IPv6 parsing, firewall parsing, and the verdict matrix.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  parseVersion,
  compareVersions,
  detectDistro,
  parseRhelRelease,
  assessBackport,
  assessKernel,
} from "../dist/kernel.js";
import {
  parseSysctlDisableIpv6,
  parseIp6Addresses,
  assessIpv6,
} from "../dist/ipv6.js";
import {
  nftTrustEvidence,
  iptablesTrustEvidence,
  assessFirewall,
} from "../dist/firewall.js";
import { computeVerdict } from "../dist/scan.js";
import { compareBaseline } from "../dist/diff.js";
import { defaultPolicy, loadPolicy } from "../dist/policy.js";
import { FIXED_RELEASES } from "../dist/data.js";

// --- kernel version parsing ---

test("parseVersion handles plain releases", () => {
  assert.deepEqual(
    { ...parseVersion("6.12.119"), raw: "6.12.119" },
    { major: 6, minor: 12, patch: 119, rc: null, raw: "6.12.119" },
  );
  assert.equal(parseVersion("6.6.100")?.patch, 100);
  assert.equal(parseVersion("5.10.275")?.minor, 10);
});

test("parseVersion handles distro suffixes and release candidates", () => {
  assert.equal(parseVersion("7.0.0-44-generic")?.major, 7);
  assert.equal(parseVersion("6.1.0-30-amd64")?.patch, 0);
  assert.equal(parseVersion("4.18.0-553.193.1.el8_10")?.minor, 18);
  assert.equal(parseVersion("7.4-rc1")?.rc, 1);
  assert.equal(parseVersion("7.4-rc0")?.rc, 0);
});

test("parseVersion rejects garbage (never guess)", () => {
  assert.equal(parseVersion(""), null);
  assert.equal(parseVersion("not-a-kernel"), null);
  assert.equal(parseVersion("abc.def.ghi"), null);
});

test("compareVersions orders releases and release candidates", () => {
  const v = (s) => parseVersion(s);
  assert.equal(compareVersions(v("6.12.118"), v("6.12.119")), -1);
  assert.equal(compareVersions(v("6.12.119"), v("6.12.119")), 0);
  assert.equal(compareVersions(v("6.12.120"), v("6.12.119")), 1);
  assert.equal(compareVersions(v("7.4-rc0"), v("7.4-rc1")), -1);
  assert.equal(compareVersions(v("7.4-rc1"), v("7.4.0")), -1);
  assert.equal(compareVersions(v("7.4.0"), v("7.3.6")), 1);
  assert.equal(compareVersions(v("5.10.275"), v("5.15.226")), -1);
});

test("every fixed release in the table parses and is above its branch base", () => {
  for (const f of FIXED_RELEASES) {
    const fixed = parseVersion(f.fixed);
    assert.ok(fixed, `${f.fixed} must parse`);
    assert.equal(`${fixed.major}.${fixed.minor}`, f.branch);
  }
});

// --- kernel assessment ---

test("fixed kernel is fixed (6.12.119)", () => {
  const k = assessKernel("6.12.119", null, null);
  assert.equal(k.status, "fixed");
  assert.equal(k.fixedIn, "6.12.119");
});

test("vulnerable kernel is vulnerable (6.6.100 below 6.6.163)", () => {
  const k = assessKernel("6.6.100", null, null);
  assert.equal(k.status, "vulnerable");
  assert.equal(k.fixedIn, "6.6.163");
});

test("branch with no fixed release is vulnerable, not safe (7.0.0)", () => {
  const k = assessKernel("7.0.0-44-generic", null, null);
  assert.equal(k.status, "vulnerable");
  assert.equal(k.fixedIn, null);
  assert.match(k.reason, /no published fixed release/);
});

test("kernel before 2.6.15 is not affected", () => {
  assert.equal(assessKernel("2.6.14", null, null).status, "not-affected");
  assert.equal(assessKernel("2.4.37", null, null).status, "not-affected");
});

test("7.4-rc1 and later are fixed; 7.4-rc0 is vulnerable", () => {
  assert.equal(assessKernel("7.4-rc1", null, null).status, "fixed");
  assert.equal(assessKernel("7.4.0", null, null).status, "fixed");
  assert.equal(assessKernel("7.4-rc0", null, null).status, "vulnerable");
});

test("unparseable kernel release is unknown, never safe", () => {
  const k = assessKernel("garbage-release", null, null);
  assert.equal(k.status, "unknown");
  assert.match(k.reason, /not parseable/);
  const k2 = assessKernel(null, null, null);
  assert.equal(k2.status, "unknown");
});

test("detectDistro reads ID from os-release", () => {
  assert.equal(detectDistro('ID=debian\nVERSION_ID="12"\n'), "debian");
  assert.equal(detectDistro('ID="ubuntu"\n'), "ubuntu");
  assert.equal(detectDistro(null), null);
});

test("RHEL release suffix parses", () => {
  assert.deepEqual(parseRhelRelease("4.18.0-553.193.1.el8_10"), {
    el: 8,
    tuple: [553, 193, 1],
  });
  assert.equal(parseRhelRelease("6.12.119"), null);
});

// --- backport detection ---

test("Debian known-vulnerable package stays vulnerable", () => {
  const bp = assessBackport("debian", "6.1.192-3", "6.1.0-30-amd64");
  assert.equal(bp.backport, "vulnerable");
  assert.equal(bp.fixedByBackport, false);
  const bp2 = assessBackport("debian", "6.12.118-1", "6.12.0-1-amd64");
  assert.equal(bp2.backport, "vulnerable");
});

test("Debian sid fixed package is fixed by backport", () => {
  const bp = assessBackport("debian", "7.3.6-1", "7.3.6-1-amd64");
  assert.equal(bp.backport, "fixed");
  assert.equal(bp.fixedByBackport, true);
  const k = assessKernel("7.3.6-1-amd64", "ID=debian\n", "7.3.6-1");
  assert.equal(k.status, "fixed");
});

test("Debian unknown package is unevaluated, upstream decides", () => {
  const bp = assessBackport("debian", "6.1.0-30", "6.1.0-30-amd64");
  assert.equal(bp.backport, "unevaluated");
  assert.equal(bp.fixedByBackport, false);
  const k = assessKernel("6.1.0-30-amd64", "ID=debian\n", "6.1.0-30");
  assert.equal(k.status, "vulnerable");
});

test("RHEL 8 fixed errata kernel is fixed; older RHEL 8 is vulnerable", () => {
  const k = assessKernel("4.18.0-553.193.1.el8_10", 'ID="rhel"\n', null);
  assert.equal(k.status, "fixed");
  assert.match(k.reason, /RHSA-2026:107608/);
  const k2 = assessKernel("4.18.0-553.190.1.el8_10", 'ID="rhel"\n', null);
  assert.equal(k2.status, "vulnerable");
});

test("RHEL 9 with no errata is vulnerable, not unknown", () => {
  const k = assessKernel("5.14.0-570.el9", 'ID="rhel"\n', null);
  assert.equal(k.status, "vulnerable");
});

test("Ubuntu is always unevaluated (tracker needs evaluation)", () => {
  const bp = assessBackport("ubuntu", "6.8.0-71-generic", "6.8.0-71-generic");
  assert.equal(bp.backport, "unevaluated");
  const k = assessKernel("6.8.0-71-generic", "ID=ubuntu\n", null);
  assert.equal(k.status, "vulnerable");
});

// --- IPv6 ---

test("parseSysctlDisableIpv6 reads the all value", () => {
  assert.equal(
    parseSysctlDisableIpv6(
      "net.ipv6.conf.all.disable_ipv6 = 0\nnet.ipv6.conf.default.disable_ipv6 = 0\n",
    ),
    0,
  );
  assert.equal(
    parseSysctlDisableIpv6("net.ipv6.conf.all.disable_ipv6 = 1\n"),
    1,
  );
  assert.equal(parseSysctlDisableIpv6(""), null);
  assert.equal(parseSysctlDisableIpv6(null), null);
});

test("parseIp6Addresses finds global and link-local addresses", () => {
  const text = [
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN",
    "    inet6 ::1/128 scope host",
    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
    "    inet6 2001:db8::1/64 scope global",
    "    inet6 fe80::1/64 scope link",
  ].join("\n");
  const addrs = parseIp6Addresses(text);
  assert.equal(addrs.length, 3);
  assert.equal(addrs[1]?.scope, "global");
  assert.equal(addrs[1]?.iface, "eth0");
});

test("IPv6 disabled is off (the mitigation)", () => {
  const v = assessIpv6(
    "net.ipv6.conf.all.disable_ipv6 = 1\n",
    "1: lo: <LOOPBACK>\n    inet6 ::1/128 scope host\n",
    null,
  );
  assert.equal(v.status, "off");
});

test("IPv6 on with a global address is on", () => {
  const v = assessIpv6(
    "net.ipv6.conf.all.disable_ipv6 = 0\n",
    "2: eth0: <UP>\n    inet6 2001:db8::1/64 scope global\n",
    null,
  );
  assert.equal(v.status, "on");
});

test("IPv6 enabled but loopback-only is limited", () => {
  const v = assessIpv6(
    "net.ipv6.conf.all.disable_ipv6 = 0\n",
    "1: lo: <LOOPBACK>\n    inet6 ::1/128 scope host\n",
    null,
  );
  assert.equal(v.status, "limited");
});

test("no sysctl and no addresses is unknown", () => {
  assert.equal(assessIpv6(null, null, null).status, "unknown");
});

// --- firewall ---

test("nft ct state established,related accept is trusting", () => {
  const ev = nftTrustEvidence(
    "table inet filter {\n chain input {\n ct state established,related accept\n }\n}\n",
  );
  assert.equal(ev.length, 1);
  assert.match(ev[0] ?? "", /ct state established,related accept/);
});

test("nft ct state new accept alone is not trusting", () => {
  assert.equal(nftTrustEvidence("ct state new accept\n").length, 0);
  assert.equal(nftTrustEvidence("ct state invalid drop\n").length, 0);
});

test("iptables conntrack ESTABLISHED accept is trusting", () => {
  const ev = iptablesTrustEvidence(
    "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
  );
  assert.equal(ev.length, 1);
});

test("iptables legacy state module counts too", () => {
  const ev = iptablesTrustEvidence(
    "-A INPUT -m state --state ESTABLISHED -j ACCEPT\n",
  );
  assert.equal(ev.length, 1);
});

test("iptables NEW-only rule is not trusting", () => {
  assert.equal(
    iptablesTrustEvidence("-A INPUT -m conntrack --ctstate NEW -j ACCEPT\n")
      .length,
    0,
  );
});

test("unreadable ruleset is unknown; empty ruleset is not-trusting", () => {
  assert.equal(assessFirewall(null, null).status, "unknown");
  assert.equal(assessFirewall("", "").status, "not-trusting");
  const fw = assessFirewall("ct state established,related accept\n", null);
  assert.equal(fw.status, "trusting");
  assert.equal(fw.source, "nftables");
});

// --- verdict matrix ---

function parts(k, v6, fw) {
  return {
    kernel: {
      status: k,
      release: "6.6.100",
      baseVersion: "6.6.100",
      branch: "6.6",
      fixedIn: "6.6.163",
      distro: null,
      packageVersion: null,
      backport: "not-applicable",
      reason: "test",
    },
    ipv6: {
      status: v6,
      disableIpv6: 0,
      addresses: [],
      conntrackInUse: null,
      reason: "test",
    },
    firewall: {
      status: fw,
      source: "nftables",
      evidence: [],
      natPresent: false,
      reason: "test",
    },
  };
}

test("verdict matrix: all three live is EXPOSED", () => {
  const p = parts("vulnerable", "on", "trusting");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "EXPOSED");
});

test("verdict matrix: fixed kernel is SAFE even with the rest live", () => {
  const p = parts("fixed", "on", "trusting");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "SAFE");
});

test("verdict matrix: IPv6 off is SAFE even with the rest live", () => {
  const p = parts("vulnerable", "off", "trusting");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "SAFE");
});

test("verdict matrix: loopback-only IPv6 is SAFE (blocking condition)", () => {
  const p = parts("vulnerable", "limited", "trusting");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "SAFE");
});

test("verdict matrix: firewall not trusting is SAFE", () => {
  const p = parts("vulnerable", "on", "not-trusting");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "SAFE");
});

test("verdict matrix: two live + one unknown is AT-RISK", () => {
  assert.equal(
    computeVerdict(
      parts("vulnerable", "on", "unknown").kernel,
      parts("vulnerable", "on", "unknown").ipv6,
      parts("vulnerable", "on", "unknown").firewall,
    ).verdict,
    "AT-RISK",
  );
  assert.equal(
    computeVerdict(
      parts("unknown", "on", "trusting").kernel,
      parts("unknown", "on", "trusting").ipv6,
      parts("unknown", "on", "trusting").firewall,
    ).verdict,
    "AT-RISK",
  );
  assert.equal(
    computeVerdict(
      parts("vulnerable", "unknown", "trusting").kernel,
      parts("vulnerable", "unknown", "trusting").ipv6,
      parts("vulnerable", "unknown", "trusting").firewall,
    ).verdict,
    "AT-RISK",
  );
});

test("verdict matrix: one live + two unknown is UNKNOWN", () => {
  const p = parts("vulnerable", "unknown", "unknown");
  assert.equal(computeVerdict(p.kernel, p.ipv6, p.firewall).verdict, "UNKNOWN");
  const p2 = parts("unknown", "unknown", "unknown");
  assert.equal(
    computeVerdict(p2.kernel, p2.ipv6, p2.firewall).verdict,
    "UNKNOWN",
  );
});

// --- diff + policy ---

test("diff flags a worse verdict and a condition moving toward exposure", () => {
  const base = {
    verdict: "SAFE",
    kernel: { status: "fixed" },
    ipv6: { status: "on" },
    firewall: { status: "trusting" },
  };
  const cur = {
    verdict: "EXPOSED",
    kernel: { status: "vulnerable" },
    ipv6: { status: "on" },
    firewall: { status: "trusting" },
  };
  const d = compareBaseline(base, cur);
  assert.equal(d.worse, true);
  assert.ok(d.changes.some((c) => c.includes("kernel")));
});

test("diff passes when the verdict improves", () => {
  const base = {
    verdict: "EXPOSED",
    kernel: { status: "vulnerable" },
    ipv6: { status: "on" },
    firewall: { status: "trusting" },
  };
  const cur = {
    verdict: "SAFE",
    kernel: { status: "fixed" },
    ipv6: { status: "on" },
    firewall: { status: "trusting" },
  };
  assert.equal(compareBaseline(base, cur).worse, false);
});

test("default policy fails on EXPOSED and AT-RISK", () => {
  const p = defaultPolicy();
  assert.deepEqual(p.failOn, ["EXPOSED", "AT-RISK"]);
});

test("loadPolicy falls back to the default when no file exists", () => {
  const p = loadPolicy("/tmp/fraggate-no-such-policy.json");
  assert.deepEqual(p.failOn, ["EXPOSED", "AT-RISK"]);
});
