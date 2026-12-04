# fraggate

**Is this host actually exposed to CVE-2026-139281?** One command answers from three live conditions: kernel version, IPv6 state, and whether the firewall trusts conntrack. Zero dependencies, 100% local, read-only.

![fraggate demo](demo/fraggate-demo.gif)

## The problem

CVE-2026-139281 is a 21-year-old Linux kernel flaw (CVSS 9.1, Red Hat) in Netfilter conntrack: when reassembling fragmented IPv6 packets, conntrack can record the wrong destination - the fix example records UDP port 53 while the payload is delivered to UDP port 9999 - so stateful firewall rules that trust the conntrack record let crafted traffic through to services they were meant to block.

Knowing your kernel version is vulnerable is not the same as being exposed. The bypass only fires when three conditions are live at once:

1. **C1 - kernel**: a vulnerable kernel (2.6.15 through 7.3.5, except fixed releases) with no distro backport.
2. **C2 - IPv6**: IPv6 enabled and in use on a non-loopback interface.
3. **C3 - firewall**: rules that accept traffic on conntrack state (`ct state established,related accept`).

A version scanner can only see C1. If your kernel is vulnerable but IPv6 is off, you are safe today. If your kernel is fixed, you are safe no matter what the rules say. fraggate reads all three conditions on the host and gives one verdict.

## Install (from source)

```bash
git clone https://github.com/techdevfun/fraggate.git
cd fraggate
npm install && npm run build
```

Node 20 or later, no other dependencies. The npm package is not published yet; install from source until it is.

## Usage

```bash
# Scan this host (read-only local inputs: uname, sysctl, ip, nft/iptables)
fraggate scan

# Scan a recorded host directory (offline audit)
fraggate scan --from examples/vulnerable-host

# CI gate: one line, exit 0 on pass, 1 on EXPOSED/AT-RISK, 2 on UNKNOWN
fraggate check

# Audit a ruleset dump offline, no root needed
fraggate config-scan rules.nft --kernel 6.6.100 --ipv6 on

# First-hour stopgap steps (disable IPv6, drop fragments, upgrade path)
fraggate playbook --distro debian

# Background on the CVE, the kernel fix, conntrack, distro lag, mitigation
fraggate explain distro-lag

# Regression check against a saved baseline scan
fraggate scan --save baseline.json
fraggate diff --baseline baseline.json
```

Every command accepts `--json`. Verdicts and exit codes:

| Verdict | Meaning | Exit |
|---|---|---|
| EXPOSED | kernel vulnerable + IPv6 on + firewall trusts conntrack | 1 |
| AT-RISK | two conditions live, the third unreadable | 1 |
| SAFE | a blocking condition holds (kernel fixed, IPv6 off, no conntrack-trusting rule) | 0 |
| UNKNOWN | not enough readable input to decide | 2 |

## Runnable example

```
$ fraggate scan --from examples/vulnerable-host
fraggate 0.1.0 - CVE-2026-139281 - target: examples/vulnerable-host

Conditions (all three must be live for the bypass):
  C1 kernel    VULNERABLE   6.6.100 - kernel 6.6.100 is below the fixed 6.6.163 for branch 6.6
  C2 ipv6      ON           IPv6 enabled with 1 non-loopback address(es), including 1 global-scope address(es)
  C3 firewall  TRUSTING     2 rule(s) accept traffic on conntrack state (established/related)

Verdict: EXPOSED
  - kernel is vulnerable, IPv6 is on and in use, and the firewall trusts conntrack state

$ fraggate scan --from examples/fixed-host
Verdict: SAFE
  - kernel: kernel 6.12.119 is at or above the fixed 6.12.119 for branch 6.12
```

The `examples/` directory holds five host shapes (synthetic, reconstructed, and one recorded from the build host on 2026-12-04) with provenance in each `meta.json`.

## How the kernel check works (and where it refuses to guess)

- Upstream fixed releases: 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.119, 6.18.65, 7.3.6, 7.4-rc1 (verified 2026-12-04).
- Branches with no published fixed release (for example 6.2-6.5, 6.7-6.11, 6.13-6.17, 6.19-7.2) are treated as vulnerable inside the affected range: there is no published fix to compare against.
- Distro backports: a known fixed package version (Debian sid 7.3.6-1, RHEL 8 4.18.0-553.193.1.el8_10 under RHSA-2026:107608) marks the kernel fixed; a known vulnerable package (Debian bookworm 6.1.192-3, trixie 6.12.118-1) marks it vulnerable. Anything else is unevaluated and the upstream comparison decides.
- An unparseable version string, or a backport status that cannot be confirmed, yields UNKNOWN, never SAFE.

## Where rivals beat us

- **Trivy / Grype** cover the whole CVE database; fraggate covers one CVE. Their kernel check is version matching only: they cannot see whether IPv6 is on or whether your rules trust conntrack, which is the wedge for this tool.
- **Nuclei** probes hosts from the network and has thousands of templates. As of 2026-12-04 there is no dedicated Nuclei template for CVE-2026-139281 (checked: the template path in projectdiscovery/nuclei-templates returns 404; independent trackers also report none indexed). If one appears, it will still be a remote probe; fraggate is a local host audit.
- **Suricata / Snort** detect suspicious traffic on the wire. No signature tuned to this specific offset threshold exists in the major rulesets yet (noisgate write-up, 2026-12-03). Detection on the wire and a host verdict are different layers.
- **Red Hat KB / vendor advisories / kernel docs** are the authoritative text, but they are guidance, not a CLI verdict with an exit code you can gate CI on.
- **Manual checks** (`uname -r`, sysctl, `nft list ruleset`) are the same inputs fraggate reads. The tool only combines them into one verdict and one exit code.

## Honest limits

- fraggate audits exposure conditions; it never sends packets, never crafts fragments, and never proves the bypass fires on your host. It contains no exploit code.
- A verdict of SAFE means the bypass cannot fire on the conditions read. It does not mean the host is secure in general.
- Distro backport detection covers Debian, RHEL/AlmaLinux/Rocky, and Ubuntu status as verified on 2026-12-04. Other distributions fall back to the upstream version comparison, and Ubuntu is explicitly unevaluated (its tracker lists the CVE as needing evaluation).
- The tool reads the live ruleset only when `nft` or `iptables` can list it. In a restricted sandbox both may fail; the condition is then UNKNOWN and the verdict caps at AT-RISK.
- No confirmed exploitation in public sources as of 2026-12-04. The flaw is not in the CISA Known Exploited Vulnerabilities catalog as of that date. If that changes, the tool's facts need re-verification.
- This tool is not a substitute for the kernel update. Disabling IPv6 or dropping fragments is a stopgap, not a fix.

## Roadmap

- More distro backport tables (SUSE, Arch, Alpine) once their advisories are verified.
- `--watch` mode: re-scan on a schedule and alert on verdict change.
- SARIF output for code scanning integration.
- Publish the `fraggate` package to npm (pending an owner decision on the token).

## License

MIT. See [LICENSE](LICENSE).
