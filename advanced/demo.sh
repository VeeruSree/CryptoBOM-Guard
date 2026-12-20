#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --manifest-path advanced/ast/Cargo.toml
python3 advanced/accuracy.py advanced/ast/target/debug/cryptobom-ast > accuracy.json
advanced/ast/target/debug/cryptobom-ast cryptobom/demo/payment.py > ast.json
python3 cryptobom/guard.py cryptobom/demo --out fixtures/legacy
python3 advanced/fixtures.py
python3 advanced/discovery/discover.py elf fixtures/demo > elf.json
python3 advanced/discovery/discover.py docker fixtures/image.tar > docker.json
python3 -c 'import json; print(json.dumps(json.load(open("elf.json"))+json.load(open("docker.json"))))' > binary.json
(root="$PWD"; cd advanced/passive-tls && PCAP_FIXTURE="$root/fixtures/demo.pcap" go test -mod=readonly -count=1 ./... && go run -mod=readonly . "$root/fixtures/demo.pcap") > tls-mixed.txt
tail -n 1 tls-mixed.txt > tls.json
python3 advanced/integration.py --legacy fixtures/legacy/findings.json --ast ast.json --binary binary.json --tls tls.json --out integrated --risk-context advanced/risk-context.demo.json --baseline advanced/baseline.json
python3 -c 'import json; r=json.load(open("integrated/unified.json")); assert r["tls_evidence"] and any(x["layer"]=="binary" for x in r["findings"])'

python3 cryptobom/validate_cbom.py integrated/cbom.json
python3 advanced/asset_inventory.py --report integrated/unified.json --inventory advanced/asset-inventory.demo.json --out integrated/asset-inventory.json
python3 advanced/supplementary.py --report integrated/unified.json --out integrated --source-root cryptobom/demo --binary fixtures/demo
go run advanced/hybrid-handshake/main.go > integrated/hybrid-handshake.json
mkdir -p advanced/dashboard/public
python3 advanced/hybrid_pqc.py --out integrated/hybrid-plan.json
cp integrated/unified.json integrated/cbom.json integrated/hybrid-plan.json advanced/dashboard/public/
(cd advanced/dashboard && npm ci && npm audit --audit-level=high && npm run build)
bash advanced/generate-proposal.sh
