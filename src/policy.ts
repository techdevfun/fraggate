/**
 * Policy file (fraggate.json) for `fraggate check`.
 * Default policy fails the gate on EXPOSED and AT-RISK. A policy can
 * narrow failOn to EXPOSED only; it can never make an UNKNOWN verdict
 * pass the gate silently (UNKNOWN still exits 2).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Policy } from "./types.js";

export function defaultPolicy(): Policy {
  return {
    version: 1,
    failOn: ["EXPOSED", "AT-RISK"],
    allowInterfaces: [],
    notes:
      "Gate policy for fraggate check. failOn lists the verdicts that fail CI. UNKNOWN always exits 2.",
  };
}

const POLICY_FILE = `{
  "version": 1,
  "failOn": ["EXPOSED", "AT-RISK"],
  "allowInterfaces": [],
  "notes": "Gate policy for fraggate check. failOn lists the verdicts that fail CI. UNKNOWN always exits 2."
}
`;

const CONFIG_FILE = `{
  "version": 1,
  "distroBackports": {
    "debian": {
      "bookworm": { "status": "vulnerable, no fixed package published", "vulnerablePackage": "6.1.192-3" },
      "trixie": { "status": "vulnerable, no fixed package published", "vulnerablePackage": "6.12.118-1" },
      "sid": { "status": "fixed", "fixedPackage": "7.3.6-1" }
    },
    "ubuntu": { "status": "needs evaluation (Medium priority, 2026-12-03)" },
    "rhel8": { "status": "fixed", "fixedPackage": "4.18.0-553.193.1.el8_10", "advisory": "RHSA-2026:107608" }
  },
  "notes": "Distro backport table, verified 2026-12-04. Re-verify against the vendor tracker before relying on it."
}
`;

export function scaffoldInit(dir: string): string[] {
  mkdirSync(dir, { recursive: true });
  const created: string[] = [];
  for (const [name, content] of [
    ["fraggate.json", POLICY_FILE],
    ["fraggate.config.json", CONFIG_FILE],
  ] as const) {
    const path = join(dir, name);
    if (existsSync(path)) {
      throw new Error(`refusing to overwrite existing ${path}`);
    }
    writeFileSync(path, content);
    created.push(path);
  }
  return created;
}

export function loadPolicy(path: string | null): Policy {
  const def = defaultPolicy();
  const file = path ?? "fraggate.json";
  if (!existsSync(file)) return def;
  try {
    const raw = JSON.parse(readFileSync(file, "utf8")) as Partial<Policy>;
    if (!Array.isArray(raw.failOn)) return def;
    const failOn = raw.failOn.filter(
      (v): v is Policy["failOn"][number] =>
        v === "EXPOSED" || v === "AT-RISK" || v === "SAFE" || v === "UNKNOWN",
    );
    return {
      version: 1,
      failOn: failOn.length > 0 ? failOn : def.failOn,
      allowInterfaces: Array.isArray(raw.allowInterfaces)
        ? raw.allowInterfaces
        : [],
      notes: typeof raw.notes === "string" ? raw.notes : def.notes,
    };
  } catch {
    return def;
  }
}
