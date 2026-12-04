#!/usr/bin/env bash
# Capture the demo transcript from the REAL CLI (no hand-edited output).
# Runs from inside a scratch dir with relative paths, so the transcript
# never contains the builder's absolute paths. The scanned hosts are
# the bundled fixtures (synthetic/reconstructed/recorded) plus the live
# build host itself (read-only local inputs only).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH=/tmp/fraggate-demo
BIN="$SCRATCH/bin"
rm -rf "$SCRATCH"
mkdir -p "$BIN" "$ROOT/demo"
ln -sf "$ROOT/dist/cli.js" "$BIN/fraggate"
chmod +x "$ROOT/dist/cli.js"
cp -r "$ROOT/examples" "$SCRATCH/examples"

export PATH="$BIN:$PATH"

OUT="$ROOT/demo/transcript.txt"
cd "$SCRATCH"
{
  echo "# fraggate demo - real CLI output"
  echo "# (init -> scan vulnerable fixture -> scan real host -> config-scan -> playbook -> check)"
  echo ""
  echo "$ fraggate init demo-gate"
  fraggate init demo-gate
  echo ""
  echo "$ cd demo-gate"
  cd demo-gate
  echo ""
  echo "$ fraggate scan --from ../examples/vulnerable-host"
  fraggate scan --from ../examples/vulnerable-host || echo "exit: $?"
  echo ""
  echo "$ fraggate scan"
  fraggate scan || echo "exit: $?"
  echo ""
  echo "$ fraggate config-scan ../examples/vulnerable-host/nft.txt --kernel 6.6.100 --ipv6 on"
  fraggate config-scan ../examples/vulnerable-host/nft.txt --kernel 6.6.100 --ipv6 on || echo "exit: $?"
  echo ""
  echo "$ fraggate playbook --distro debian"
  fraggate playbook --distro debian
  echo ""
  echo "$ fraggate check --from ../examples/vulnerable-host"
  fraggate check --from ../examples/vulnerable-host || echo "exit: $?"
} > "$OUT" 2>&1

echo "transcript written: $OUT ($(wc -l < "$OUT") lines)"
