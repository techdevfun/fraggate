/**
 * Kernel version parsing, fixed-release comparison, and distro
 * backport detection for CVE-2026-139281.
 *
 * Conservative by design:
 * - A version string that cannot be parsed yields UNKNOWN, never SAFE.
 * - A distro backport can only move VULNERABLE to FIXED when a known
 *   fixed package version matches exactly. Anything else leaves the
 *   upstream comparison in charge and records the backport status as
 *   unevaluated.
 * - Branches with no published fixed release (for example 6.2-6.5,
 *   6.7-6.11, 6.13-6.17, 6.19-7.2) are VULNERABLE when inside the
 *   affected range 2.6.15 through 7.3.5: the CVE record lists no fix
 *   for them, so there is no basis to call them fixed.
 */
import {
  FIRST_AFFECTED,
  FIXED_RELEASES,
  KNOWN_VULNERABLE_DEBIAN_PACKAGES,
  RHEL8_FIXED_RELEASE,
} from "./data.js";
import type { BackportStatus, KernelAssessment } from "./types.js";

export interface ParsedVersion {
  major: number;
  minor: number;
  patch: number;
  /** Release candidate number, or null for a final release. */
  rc: number | null;
  raw: string;
}

const RELEASE_RE = /^(\d+)\.(\d+)(?:\.(\d+))?(?:-rc(\d+))?/;

export function parseVersion(release: string): ParsedVersion | null {
  const m = RELEASE_RE.exec(release.trim());
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = m[3] === undefined ? 0 : Number(m[3]);
  const rc = m[4] === undefined ? null : Number(m[4]);
  if (!Number.isFinite(major) || !Number.isFinite(minor)) return null;
  return { major, minor, patch, rc, raw: release.trim() };
}

/** Compare two parsed versions. A release candidate sorts below its release. */
export function compareVersions(a: ParsedVersion, b: ParsedVersion): number {
  for (const [x, y] of [
    [a.major, b.major],
    [a.minor, b.minor],
    [a.patch, b.patch],
  ] as const) {
    if (x !== y) return x < y ? -1 : 1;
  }
  if (a.rc === b.rc) return 0;
  if (a.rc === null) return 1;
  if (b.rc === null) return -1;
  return a.rc < b.rc ? -1 : 1;
}

function versionString(v: ParsedVersion): string {
  const base = `${v.major}.${v.minor}.${v.patch}`;
  return v.rc === null ? base : `${base}-rc${v.rc}`;
}

function branchOf(v: ParsedVersion): string {
  return `${v.major}.${v.minor}`;
}

/** Detect the distro id from /etc/os-release text. */
export function detectDistro(osRelease: string | null): string | null {
  if (!osRelease) return null;
  const m = /^ID="?([a-z0-9]+)"?$/m.exec(osRelease);
  if (m) return m[1] as string;
  return null;
}

/** Parse a RHEL kernel release suffix, e.g. 553.193.1 from 4.18.0-553.193.1.el8_10. */
export function parseRhelRelease(release: string): {
  el: number;
  tuple: [number, number, number];
} | null {
  const m = /-(\d+)\.(\d+)\.(\d+)\.el(\d+)/.exec(release);
  if (!m) return null;
  return {
    el: Number(m[4]),
    tuple: [Number(m[1]), Number(m[2]), Number(m[3])],
  };
}

function compareTuples(
  a: [number, number, number],
  b: [number, number, number],
): number {
  for (let i = 0; i < 3; i++) {
    const x = a[i] as number;
    const y = b[i] as number;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * Distro backport check. Returns the backport status and, when a known
 * fixed package matches, a reason. Never returns "fixed" on a guess.
 */
export function assessBackport(
  distro: string | null,
  packageVersion: string | null,
  release: string,
): { backport: BackportStatus; fixedByBackport: boolean; note: string } {
  if (!distro) {
    return {
      backport: "not-applicable",
      fixedByBackport: false,
      note: "no distro identity available; upstream version comparison decides",
    };
  }
  if (distro === "debian") {
    if (!packageVersion) {
      return {
        backport: "unevaluated",
        fixedByBackport: false,
        note: "Debian kernel but no package version supplied; cannot confirm a backport",
      };
    }
    if (KNOWN_VULNERABLE_DEBIAN_PACKAGES.includes(packageVersion.trim())) {
      return {
        backport: "vulnerable",
        fixedByBackport: false,
        note: `Debian source package ${packageVersion} is listed vulnerable (Debian tracker, 2026-12-03)`,
      };
    }
    // Debian sid/forky fixed source package is 7.3.6-1.
    const m = /^(\d+)\.(\d+)\.(\d+)-(\d+)$/.exec(packageVersion.trim());
    if (m) {
      const v: ParsedVersion = {
        major: Number(m[1]),
        minor: Number(m[2]),
        patch: Number(m[3]),
        rc: null,
        raw: packageVersion.trim(),
      };
      const fixed: ParsedVersion = {
        major: 7,
        minor: 3,
        patch: 6,
        rc: null,
        raw: "7.3.6",
      };
      if (compareVersions(v, fixed) >= 0) {
        return {
          backport: "fixed",
          fixedByBackport: true,
          note: `Debian source package ${packageVersion} is at or above the fixed 7.3.6-1`,
        };
      }
    }
    return {
      backport: "unevaluated",
      fixedByBackport: false,
      note: `Debian package ${packageVersion} is not a known fixed or vulnerable version; upstream comparison decides`,
    };
  }
  if (distro === "rhel" || distro === "almalinux" || distro === "rocky") {
    const rhel = parseRhelRelease(release);
    if (!rhel) {
      return {
        backport: "unevaluated",
        fixedByBackport: false,
        note: `${distro} kernel but the release suffix is not parseable; cannot confirm a backport`,
      };
    }
    if (rhel.el === 8) {
      if (compareTuples(rhel.tuple, RHEL8_FIXED_RELEASE) >= 0) {
        return {
          backport: "fixed",
          fixedByBackport: true,
          note: "RHEL 8 kernel at or above 4.18.0-553.193.1.el8_10 (RHSA-2026:107608, 2026-12-03)",
        };
      }
      return {
        backport: "vulnerable",
        fixedByBackport: false,
        note: "RHEL 8 kernel below 4.18.0-553.193.1.el8_10 (RHSA-2026:107608)",
      };
    }
    if (rhel.el === 9 || rhel.el === 10) {
      return {
        backport: "vulnerable",
        fixedByBackport: false,
        note: `RHEL ${rhel.el} kernel listed Affected with no errata published as of 2026-12-03`,
      };
    }
    return {
      backport: "unevaluated",
      fixedByBackport: false,
      note: `RHEL ${rhel.el} has no verified fixed package for this CVE`,
    };
  }
  if (distro === "ubuntu") {
    return {
      backport: "unevaluated",
      fixedByBackport: false,
      note: "Ubuntu tracker lists this CVE as needing evaluation (Medium priority, 2026-12-03); upstream comparison decides",
    };
  }
  return {
    backport: "not-applicable",
    fixedByBackport: false,
    note: `no backport data for distro '${distro}'; upstream version comparison decides`,
  };
}

export function assessKernel(
  release: string | null,
  osRelease: string | null,
  packageVersion: string | null,
): KernelAssessment {
  const distro = detectDistro(osRelease);
  const base: KernelAssessment = {
    status: "unknown",
    release: release ?? "",
    baseVersion: "",
    branch: "",
    fixedIn: null,
    distro,
    packageVersion: packageVersion ?? null,
    backport: "not-applicable",
    reason: "",
  };
  if (!release || !release.trim()) {
    base.reason = "no kernel release string available";
    return base;
  }
  const v = parseVersion(release);
  if (!v) {
    base.reason = `kernel release '${release}' is not parseable; refusing to infer safety`;
    return base;
  }
  base.baseVersion = versionString(v);
  base.branch = branchOf(v);
  const firstAffected = parseVersion(FIRST_AFFECTED) as ParsedVersion;

  // A known fixed backport overrides the upstream comparison.
  const bp = assessBackport(distro, packageVersion, release);
  base.backport = bp.backport;
  if (bp.fixedByBackport) {
    base.status = "fixed";
    base.reason = bp.note;
    return base;
  }

  if (compareVersions(v, firstAffected) < 0) {
    base.status = "not-affected";
    base.reason = `kernel ${base.baseVersion} predates ${FIRST_AFFECTED}, when the vulnerable code was introduced`;
    return base;
  }

  // Mainline 7.4: fixed from 7.4-rc1 onward.
  if (v.major > 7 || (v.major === 7 && v.minor >= 4)) {
    const rc1: ParsedVersion = {
      major: 7,
      minor: 4,
      patch: 0,
      rc: 1,
      raw: "7.4-rc1",
    };
    base.fixedIn = "7.4-rc1";
    if (compareVersions(v, rc1) >= 0) {
      base.status = "fixed";
      base.reason = `kernel ${base.baseVersion} is at or above the fixed mainline 7.4-rc1`;
    } else {
      base.status = "vulnerable";
      base.reason = `kernel ${base.baseVersion} is below the fixed mainline 7.4-rc1`;
    }
    if (bp.backport === "vulnerable") base.reason += `; ${bp.note}`;
    return base;
  }

  const entry = FIXED_RELEASES.find((f) => f.branch === base.branch);
  if (entry) {
    base.fixedIn = entry.fixed;
    const fixed = parseVersion(entry.fixed) as ParsedVersion;
    if (compareVersions(v, fixed) >= 0) {
      base.status = "fixed";
      base.reason = `kernel ${base.baseVersion} is at or above the fixed ${entry.fixed} for branch ${base.branch}`;
    } else {
      base.status = "vulnerable";
      base.reason = `kernel ${base.baseVersion} is below the fixed ${entry.fixed} for branch ${base.branch}`;
      if (bp.backport === "vulnerable") base.reason += `; ${bp.note}`;
      else if (bp.backport === "unevaluated") base.reason += `; ${bp.note}`;
    }
    return base;
  }

  // Branch with no published fixed release, inside the affected range.
  base.status = "vulnerable";
  base.fixedIn = null;
  base.reason =
    `kernel ${base.baseVersion} is inside the affected range ${FIRST_AFFECTED} through 7.3.5 ` +
    `and branch ${base.branch} has no published fixed release; check the vendor advisory`;
  if (bp.backport === "vulnerable") base.reason += `; ${bp.note}`;
  return base;
}
