/**
 * Verified facts about CVE-2026-139281.
 *
 * Every fact below was re-verified live on 2026-12-04 during the build
 * (see the build note for sources). Nothing here is a guess: a number
 * that could not be verified was left out. The fixed-release table is
 * the only fact that feeds a verdict; everything else is context for
 * `fraggate explain` and the playbook.
 *
 * Exploitation status, honest wording: no confirmed exploitation in
 * public sources as of 2026-12-04. The flaw is not listed in the CISA
 * Known Exploited Vulnerabilities catalog as of that date.
 */
import type { BackportStatus } from "./types.js";

export const CVE_ID = "CVE-2026-139281";
export const CVSS_SCORE = "9.1";
export const CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
export const FACTS_VERIFIED_ON = "2026-12-04";
export const NO_EXPLOITATION_AS_OF = "2026-12-04";

export const SOURCES: { label: string; url: string; checked: string }[] = [
  {
    label: "Red Hat CVE page (CVSS 9.1, mitigation, RHEL 8 errata)",
    url: "https://access.redhat.com/security/cve/cve-2026-139281",
    checked: "2026-12-04",
  },
  {
    label: "The Hacker News, 2026-12-03 (fixed table, distro status)",
    url: "http://thehackernews.com/2026/12/critical-21-year-old-linux-kernel-flaw.html",
    checked: "2026-12-04",
  },
  {
    label: "Debian Security Tracker (bookworm 6.1.192-3, trixie 6.12.118-1)",
    url: "https://security-tracker.debian.org/tracker/CVE-2026-139281",
    checked: "2026-12-04",
  },
  {
    label: "Ubuntu CVE tracker (packages need evaluation, Medium priority)",
    url: "https://ubuntu.com/security/CVE-2026-139281",
    checked: "2026-12-04",
  },
  {
    label: "Upstream fix commit 48d522b65fb0 (kernel.org stable)",
    url: "https://git.kernel.org/stable/c/48d522b65fb0ce2bd54f8f5838d77b48afcf1f3e",
    checked: "2026-12-04",
  },
];

/** First upstream release in each branch that contains the fix. */
export interface FixedRelease {
  branch: string;
  fixed: string;
}

export const FIXED_RELEASES: FixedRelease[] = [
  { branch: "5.10", fixed: "5.10.275" },
  { branch: "5.15", fixed: "5.15.226" },
  { branch: "6.1", fixed: "6.1.193" },
  { branch: "6.6", fixed: "6.6.163" },
  { branch: "6.12", fixed: "6.12.119" },
  { branch: "6.18", fixed: "6.18.65" },
  { branch: "7.3", fixed: "7.3.6" },
  { branch: "7.4", fixed: "7.4-rc1" },
];

/** The bug has existed since this release (January 2006). */
export const FIRST_AFFECTED = "2.6.15";

/**
 * Distro package status as verified on 2026-12-04. The backport check
 * may only move a kernel from VULNERABLE to FIXED when a known fixed
 * package version matches; anything else stays unevaluated and the
 * upstream version comparison decides. Never infer SAFE from an
 * ambiguous package version.
 */
export interface DistroStatus {
  distro: string;
  status: string;
  fixedPackage: string | null;
  vulnerablePackage: string | null;
  note: string;
}

export const DISTRO_STATUS: DistroStatus[] = [
  {
    distro: "debian bookworm (12)",
    status: "vulnerable, no fixed package published",
    fixedPackage: null,
    vulnerablePackage: "6.1.192-3",
    note: "Debian Security Tracker lists bookworm vulnerable as of 2026-12-03.",
  },
  {
    distro: "debian trixie (13)",
    status: "vulnerable, no fixed package published",
    fixedPackage: null,
    vulnerablePackage: "6.12.118-1",
    note: "Debian Security Tracker lists trixie vulnerable as of 2026-12-03.",
  },
  {
    distro: "debian sid / forky",
    status: "fixed",
    fixedPackage: "7.3.6-1",
    vulnerablePackage: null,
    note: "Fixed version in unstable as of 2026-12-03.",
  },
  {
    distro: "ubuntu (all supported releases)",
    status: "needs evaluation",
    fixedPackage: null,
    vulnerablePackage: null,
    note: "Ubuntu tracker marks standard kernel packages as needing evaluation; Medium priority, as of 2026-12-03.",
  },
  {
    distro: "rhel 8 (standard kernel)",
    status: "fixed",
    fixedPackage: "4.18.0-553.193.1.el8_10",
    vulnerablePackage: null,
    note: "RHSA-2026:107608, published 2026-12-03; reboot required.",
  },
  {
    distro: "rhel 9 / rhel 10 (standard kernel)",
    status: "affected, no errata published",
    fixedPackage: null,
    vulnerablePackage: null,
    note: "Red Hat advisory lists RHEL 9 and 10 kernels as Affected with no errata as of 2026-12-03.",
  },
  {
    distro: "almalinux",
    status: "fixed update published",
    fixedPackage: null,
    vulnerablePackage: null,
    note: "AlmaLinux published the matching update on 2026-12-03.",
  },
];

/** Debian source package versions verified vulnerable on 2026-12-03. */
export const KNOWN_VULNERABLE_DEBIAN_PACKAGES: string[] = [
  "6.1.192-3",
  "6.12.118-1",
];

/** RHEL 8 fixed kernel release tuple (major.minor.patch of the -release). */
export const RHEL8_FIXED_RELEASE: [number, number, number] = [553, 193, 1];

export function backportLabel(status: BackportStatus): string {
  switch (status) {
    case "fixed":
      return "distro package carries the backported fix";
    case "vulnerable":
      return "distro package is a known vulnerable version";
    case "unevaluated":
      return "distro has not confirmed this package (unevaluated)";
    case "not-applicable":
      return "no distro backport data for this kernel";
  }
}
