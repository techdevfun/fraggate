/**
 * Condition C2: is IPv6 enabled and in use on this host?
 *
 * "on" means sysctl disable_ipv6 is 0 AND at least one non-loopback
 * interface carries an IPv6 address. "off" means IPv6 is disabled via
 * sysctl (the Red Hat mitigation). "limited" means IPv6 is enabled but
 * only the loopback interface has an address, so no remote IPv6 traffic
 * can reach the host: the remote vector cannot fire, and this counts as
 * a blocking condition. Anything unreadable is UNKNOWN.
 *
 * conntrack-in-use is supporting evidence only (whether the reassembly
 * path can even run); it never changes the verdict by itself.
 */
import type { Ipv6Address, Ipv6Assessment } from "./types.js";

export function parseSysctlDisableIpv6(
  sysctlText: string | null,
): number | null {
  if (!sysctlText) return null;
  const m = /net\.ipv6\.conf\.all\.disable_ipv6\s*=\s*(\d+)/.exec(sysctlText);
  if (!m) return null;
  return Number(m[1]);
}

const IFACE_RE = /^\d+:\s+([^:\s@]+)(?:@[^:]*)?:/;
const INET6_RE = /^\s*inet6\s+([0-9a-fA-F:]+)\/\d+\s+scope\s+(\w+)/;

export function parseIp6Addresses(ipText: string | null): Ipv6Address[] {
  if (!ipText) return [];
  const out: Ipv6Address[] = [];
  let current = "";
  for (const line of ipText.split("\n")) {
    const iface = IFACE_RE.exec(line);
    if (iface) {
      current = iface[1] as string;
      continue;
    }
    const addr = INET6_RE.exec(line);
    if (addr && current) {
      out.push({
        iface: current,
        address: addr[1] as string,
        scope: addr[2] as string,
      });
    }
  }
  return out;
}

export function assessIpv6(
  sysctlText: string | null,
  ipText: string | null,
  conntrackInUse: boolean | null,
): Ipv6Assessment {
  const disable = parseSysctlDisableIpv6(sysctlText);
  const addresses = parseIp6Addresses(ipText);
  const nonLoopback = addresses.filter((a) => a.iface !== "lo");
  const base: Ipv6Assessment = {
    status: "unknown",
    disableIpv6: disable,
    addresses,
    conntrackInUse,
    reason: "",
  };
  if (disable === 1) {
    base.status = "off";
    base.reason =
      "IPv6 is disabled (net.ipv6.conf.all.disable_ipv6 = 1); the Red Hat mitigation is in effect";
    return base;
  }
  if (sysctlText === null && ipText === null) {
    base.reason = "cannot read sysctl or interface addresses";
    return base;
  }
  if (nonLoopback.length > 0) {
    base.status = "on";
    const global = nonLoopback.filter((a) => a.scope === "global");
    base.reason =
      `IPv6 enabled with ${nonLoopback.length} non-loopback address(es)` +
      (global.length > 0
        ? `, including ${global.length} global-scope address(es) reachable from the network`
        : " (link-local scope only; reachable on-link, not globally routable)");
    return base;
  }
  if (disable === 0 || ipText !== null) {
    base.status = "limited";
    base.reason =
      "IPv6 is enabled but only the loopback interface has an address; no remote IPv6 traffic can reach this host";
    return base;
  }
  base.reason = "cannot determine whether IPv6 is enabled or in use";
  return base;
}
