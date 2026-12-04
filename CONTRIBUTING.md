# Contributing to fraggate

Bug reports and small fixes are welcome. Please keep the scope tight:

- Do not add dependencies. The CLI is zero-dependency on purpose.
- Do not add network calls to `scan`, `check`, `config-scan`, `playbook`,
  or `diff`. Only the live smoke tests in `test/live.test.js` touch
  the network. The tool never sends packets and never probes the network.
- Do not add exploit code, packet crafting, or payloads. This tool
  audits a host from local, read-only inputs only.
- Do not add a verdict rule without a unit test in the verdict matrix.
- Do not record a claim the source does not state. Every CVE fact in
  `src/data.ts` carries source + verification date, and facts are never
  verdict inputs beyond the fixed-release table.
- A kernel version string that cannot be parsed, or a distro backport
  status that cannot be confirmed, must yield UNKNOWN, never SAFE.
- Run `npm test`, `npm run lint`, and `node scripts/preflight.js`
  before opening a pull request.
