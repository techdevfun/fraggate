/**
 * First-hour stopgap playbook for CVE-2026-139281.
 *
 * Every step is either a standard sysctl command, a command quoted
 * from a published write-up, or a vendor advisory reference verified
 * on 2026-12-04. Nothing here sends packets or tests the bug: the
 * playbook only closes the exposure window until the kernel update
 * lands. Review each command before applying it to a host you own.
 */
import { DISTRO_STATUS, FIXED_RELEASES } from "./data.js";
import { CVE_ID } from "./types.js";

export const PLAYBOOK_STEPS: {
  title: string;
  detail: string;
  commands: string[];
}[] = [
  {
    title: "1. Stop the remote vector now: disable IPv6 if you do not need it",
    detail:
      "Red Hat mitigation (access.redhat.com/security/cve/cve-2026-139281): disabling IPv6 removes the attack vector. Only apply this on systems that do not require IPv6.",
    commands: [
      "sysctl -w net.ipv6.conf.all.disable_ipv6=1",
      "sysctl -w net.ipv6.conf.default.disable_ipv6=1",
      "printf 'net.ipv6.conf.all.disable_ipv6=1\\nnet.ipv6.conf.default.disable_ipv6=1\\n' | sudo tee /etc/sysctl.d/99-disable-ipv6.conf",
      "sysctl -p /etc/sysctl.d/99-disable-ipv6.conf",
    ],
  },
  {
    title: "2. If IPv6 must stay on: drop inbound IPv6 fragments at the edge",
    detail:
      "Fragments are the trigger: the bug only fires on reassembled IPv6 fragments with long extension-header chains. Dropping inbound fragments at a border firewall closes the window for hosts behind it. Example from the public noisgate write-up (2026-12-03); adapt the chain name to your ruleset and review before applying.",
    commands: ["ip6tables -A INPUT -m frag --fragfirst -j DROP"],
  },
  {
    title: "3. Upgrade the kernel to a fixed release, then reboot",
    detail:
      "Use your distribution package, not a hand-built kernel. A reboot is required for the fix to take effect (Red Hat advisory).",
    commands: [
      "Debian 12/13: no fixed package published as of 2026-12-04; watch the Debian Security Tracker and install the DSA when it lands (sid/forky already fixed at 7.3.6-1).",
      "Ubuntu: tracker lists packages as needing evaluation (Medium priority, 2026-12-03); monitor ubuntu.com/security/CVE-2026-139281 and install the USN when it lands.",
      "RHEL 8: install the RHSA-2026:107608 kernel (4.18.0-553.193.1.el8_10) and reboot.",
      "Upstream fixed releases: " +
        FIXED_RELEASES.map((f) => f.fixed).join(", ") +
        ".",
    ],
  },
  {
    title: "4. Verify the fix with fraggate",
    detail:
      "Re-run the scan after the reboot. The verdict must move to SAFE with reason 'kernel is at or above the fixed release'.",
    commands: ["fraggate scan", "fraggate check"],
  },
];

export function playbookText(distro: string | null): string {
  const lines: string[] = [];
  lines.push(`fraggate playbook - ${CVE_ID} - first-hour stopgap`);
  lines.push("");
  lines.push("No confirmed exploitation in public sources as of 2026-12-04.");
  if (distro) {
    const match = DISTRO_STATUS.find((d) =>
      d.distro.toLowerCase().includes(distro.toLowerCase()),
    );
    if (match) {
      lines.push(
        `Distro status (${match.distro}): ${match.status}. ${match.note}`,
      );
      lines.push("");
    }
  }
  for (const step of PLAYBOOK_STEPS) {
    lines.push(step.title);
    lines.push(`  ${step.detail}`);
    for (const c of step.commands) {
      lines.push(`  $ ${c}`);
    }
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

export function playbookJson(distro: string | null): unknown {
  return {
    tool: "fraggate",
    cve: CVE_ID,
    distro: distro ?? null,
    distroStatus: distro
      ? DISTRO_STATUS.filter((d) =>
          d.distro.toLowerCase().includes(distro.toLowerCase()),
        )
      : DISTRO_STATUS,
    fixedReleases: FIXED_RELEASES,
    noExploitationAsOf: "2026-12-04",
    steps: PLAYBOOK_STEPS,
  };
}
