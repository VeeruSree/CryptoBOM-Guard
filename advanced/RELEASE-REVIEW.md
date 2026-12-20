# Release review — 20 December 2026
Basis: Infotact Frontier Cybersecurity Engineering Vol IV, Project 2, pp. 3–4.
Verified commit 351c34ac7d1b8f2ecdbaf4d2c043cf98e3758e40: [Advanced CI push](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50604296557), [PR CI](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50604300162), [Security CI](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50604300166), [PQC dry-run](https://github.com/veerusreelata-arch/CryptoBOM-Guard/actions/runs/50604296591).
| Requirement | Evidence and remaining gap |
|---|---|
| Rust Tree-sitter Python/Java/Go/C++ | Direct weak-hash call detection tested; comprehensive imports, key sizes and alias resolution missing |
| ELF/Docker | Controlled compiled symbol and archive fixtures; full constants/OID coverage not demonstrated |
| Go/libpcap | Offline TLS record/hello indicators; live capture, TCP reassembly, negotiated cipher/key/certificate extraction incomplete |
| CycloneDX | 1.6 schema passes; TLS evidence only count in CBOM, ownership and dependency relationships incomplete |
| Detection target | Ten labelled AST cases; no 100% cross-layer recall proof |
| Quantum risk | Heuristic risk; retention/sensitivity not integrated; unknown binary risk zero is not safe |
| Remediation | Read-only proposal generation passed; actual draft publishing skipped; no tested hybrid TLS config patch |
| CI policy | Fixture baseline checks pass; arbitrary repository enforcement and basename collision handling incomplete |
| React/D3 | Chart/table and browser smoke pass; dependency graph, Tier-0 mapping and remediation tracking missing |
| Reproducibility | npm ci, Cargo locked, Go readonly and unchanged locks passed; bit-identical builds and pinned Python/toolchain not established |
Release candidate is an educational prototype, not full assignment compliance. Obtain mentor acceptance of gaps or implement them before final submission. No merge or live deployment authorized.

## Subsequent increments
Active TLS verified local handshake tests, contextual quantum scoring and fail-closed hybrid planner passed CI at their respective commits. File-to-crypto CBOM edges and enterprise dashboard added; latest CI must verify. Actual hybrid negotiation, passive live capture, complete transitive dependencies, production accuracy and automated PR publishing remain outstanding. Dashboard review state is session-only. No main merge or live deployment.
