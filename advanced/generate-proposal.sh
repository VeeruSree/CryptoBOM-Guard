#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 cryptobom/guard.py cryptobom/demo --out "$tmp/legacy"
printf '[]\n' > "$tmp/empty.json"
python3 advanced/integration.py --legacy "$tmp/legacy/findings.json" --ast "$tmp/empty.json" --binary "$tmp/empty.json" --tls "$tmp/empty.json" --out "$tmp/proposal"
mkdir -p advanced/proposals
cp "$tmp/proposal/proposals.json" advanced/proposals/review.json
