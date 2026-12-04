# Examples

Five recorded host shapes for `fraggate scan --from <dir>`:

- `vulnerable-host/` - SYNTHETIC. Upstream kernel 6.6.100, IPv6 on,
  nftables rules trusting conntrack state. Expected verdict **EXPOSED**.
- `fixed-host/` - SYNTHETIC. Same shape, kernel 6.12.119 (first fixed
  release of branch 6.12). Expected verdict **SAFE**.
- `ipv6-off-host/` - SYNTHETIC. Vulnerable kernel 6.6.100, trusting
  firewall, but IPv6 disabled (the Red Hat mitigation). Expected
  verdict **SAFE**.
- `debian12-host/` - RECONSTRUCTED. Debian 12 (bookworm), kernel
  6.1.0-30-amd64 with source package 6.1.192-3, which the Debian
  Security Tracker lists as vulnerable as of 2026-12-03. IPv6 on,
  iptables rules trusting conntrack state. Expected verdict **EXPOSED**.
- `real-host/` - RECORDED 2026-12-04 from the fraggate build VM
  (Ubuntu 24.04.5 LTS, kernel 7.0.0-44-generic, IPv6 on). The
  nftables/iptables rulesets were not readable in the sandbox, so no
  ruleset files are shipped and C3 is honestly UNKNOWN. Expected
  verdict **AT-RISK**.

Run the demo flow from the repo root (after `npm run build`):

```
node dist/cli.js scan --from examples/vulnerable-host
node dist/cli.js scan --from examples/fixed-host
node dist/cli.js scan --from examples/ipv6-off-host
node dist/cli.js scan --from examples/debian12-host
node dist/cli.js scan --from examples/real-host
node dist/cli.js config-scan examples/vulnerable-host/nft.txt --kernel 6.6.100 --ipv6 on
node dist/cli.js playbook --distro debian
node dist/cli.js explain distro-lag
```

Labels: SYNTHETIC means constructed in the documented formats;
RECONSTRUCTED means the shape follows verified public facts but the
host texts are realistic reconstructions; RECORDED means captured from
a real host on the stated date. See each directory's `meta.json`.
