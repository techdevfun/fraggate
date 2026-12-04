/**
 * Live smoke tests: real network, soft-skip on 403/429 or any
 * transport failure, so CI stays green when a provider blocks
 * the runner. npm `fraggate` is asserted 404 (strict) and the
 * org repo 404-or-200, so both stay green after the flip.
 * The Debian tracker check proves the distro fact the tool ships
 * is still live; it only asserts the page answers.
 */
import test from "node:test";
import assert from "node:assert/strict";

async function get(url, t) {
  let res;
  try {
    res = await fetch(url, {
      headers: { "User-Agent": "fraggate/0.1.0" },
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    t.skip("network unavailable");
    return null;
  }
  if (res.status === 403 || res.status === 429) {
    t.skip(`provider returned HTTP ${res.status}`);
    return null;
  }
  return res;
}

test("live: npm package fraggate is 404 (name free)", async (t) => {
  const res = await get("https://registry.npmjs.org/fraggate", t);
  if (!res) return;
  assert.equal(res.status, 404);
});

test("live: org repo fraggate is 404 or 200", async (t) => {
  const res = await get("https://api.github.com/repos/techdevfun/fraggate", t);
  if (!res) return;
  assert.ok(
    res.status === 404 || res.status === 200,
    `unexpected status ${res.status}`,
  );
});

test("live: Red Hat CVE page for CVE-2026-139281 still answers", async (t) => {
  const res = await get(
    "https://access.redhat.com/security/cve/cve-2026-139281",
    t,
  );
  if (!res) return;
  assert.ok(
    res.status === 200 || res.status === 301 || res.status === 302,
    `unexpected status ${res.status}`,
  );
});

test("live: Debian security tracker page for CVE-2026-139281 still answers", async (t) => {
  const res = await get(
    "https://security-tracker.debian.org/tracker/CVE-2026-139281",
    t,
  );
  if (!res) return;
  assert.equal(res.status, 200);
});
