/**
 * Host input readers. Everything is read-only: `uname`, `sysctl`,
 * `ip -6 addr`, `nft list ruleset`, `iptables -S`, plus /etc/os-release
 * and /proc/net/nf_conntrack. A command that fails (missing binary,
 * no permission) yields null for that input, never a crash: an
 * unreadable input is UNKNOWN, not SAFE.
 *
 * Fixture dirs (used by `scan --from <dir>` and the tests) contain the
 * same files by name: uname.txt, sysctl.txt, ip6.txt, nft.txt,
 * iptables.txt, os-release.txt, dpkg.txt, conntrack.txt.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { HostInput } from "./types.js";

function run(cmd: string, args: string[]): string | null {
  try {
    const out = execFileSync(cmd, args, {
      encoding: "utf8",
      timeout: 10000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out;
  } catch {
    return null;
  }
}

function readFileOrNull(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

export function readLiveHost(): HostInput {
  const uname = run("uname", ["-r"]);
  const sysctl = run("sysctl", [
    "net.ipv6.conf.all.disable_ipv6",
    "net.ipv6.conf.default.disable_ipv6",
  ]);
  const ip6 = run("ip", ["-6", "addr"]);
  const nft = run("nft", ["list", "ruleset"]);
  const iptables = run("iptables", ["-S"]);
  const osRelease = readFileOrNull("/etc/os-release");
  const conntrack = existsSync("/proc/net/nf_conntrack");
  const dpkg = run("dpkg-query", [
    "-W",
    "-f=${Version}",
    "linux-image-generic",
  ]);
  const rpm = run("rpm", ["-q", "kernel"]);
  return {
    target: "live host",
    kernelRelease: uname ? uname.trim() : null,
    osRelease,
    packageVersion: dpkg ? dpkg.trim() : rpm ? rpm.trim() : null,
    sysctlText: sysctl,
    ip6Text: ip6,
    nftText: nft,
    iptablesText: iptables,
    conntrackInUse: conntrack,
  };
}

export function readFixtureDir(dir: string): HostInput {
  const read = (name: string): string | null => {
    const p = join(dir, name);
    if (!existsSync(p)) return null;
    return readFileSync(p, "utf8");
  };
  const uname = read("uname.txt");
  const dpkg = read("dpkg.txt");
  const conntrack = read("conntrack.txt");
  return {
    target: dir,
    kernelRelease: uname ? uname.trim() : null,
    osRelease: read("os-release.txt"),
    packageVersion: dpkg ? dpkg.trim() : null,
    sysctlText: read("sysctl.txt"),
    ip6Text: read("ip6.txt"),
    nftText: read("nft.txt"),
    iptablesText: read("iptables.txt"),
    conntrackInUse: conntrack === null ? null : conntrack.trim() === "present",
  };
}
