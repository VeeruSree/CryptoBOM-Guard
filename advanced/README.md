# Integration increment
Run integration.py with four JSON inputs (legacy findings, AST findings, ELF/Docker findings, TLS evidence) and --out. Optional --baseline compares counts of high-risk indicators per asset/algorithm. Basename normalization is suitable only for the demo and may collide across directories. TLS record metadata is retained separately, not mislabeled as an algorithm. Binary symbols are indicators; unknown risk is represented as 0, not proof of safety.
Dashboard: copy unified.json to dashboard/public/unified.json, npm ci, npm run build. Preview dist using a local HTTP server. No live Pages changes.
Accuracy script measures ten synthetic cases only. Migration proposals are review-only; no automatic crypto substitutions. The manual workflow creates a proposal PR against the feature branch, never main. Repository settings must permit Actions PR creation.

## Security and verification
On Linux install Python 3, Rust/Cargo, Go 1.24, Node 22, C compiler, binutils and libpcap-dev. The advanced CI workflow is the reference for end-to-end execution. Dashboard dependencies use compatible semver ranges; npm audit --audit-level=high blocks high/critical findings. Committed npm/Cargo/Go locks and locked CI passed at 351c34a. Run bash advanced/generate-proposal.sh from the repository to generate review-only JSON without pushing or opening a PR. CI exercises this same script with read-only permissions. Manual publishing requires Actions PR permission and default-branch workflow availability; it has not been verified. Do not merge without owner review.

See [Kali demonstration](FINAL-TESTING.md) and [assignment review](RELEASE-REVIEW.md).

## Active TLS increment
Run `go run advanced/live-tls/main.go --host YOUR_AUTHORIZED_HOST` for one verified connection, negotiated cipher, protocol and peer certificate public-key metadata. Local trusted TLS and hostname rejection tests run in CI. This complements offline PCAP evidence; it does not implement passive live capture or establish PQC negotiation.

## Contextual quantum prioritization
Use `--risk-context advanced/risk-context.demo.json` with integration.py. Demo context is synthetic, not measured. Public-key exposure receives a heuristic base 70 plus up to 20 for retention and 10 for sensitivity. Unknown context or zero legacy risk requires review, not a low-risk claim. Classical risk remains separate. This is not a complete cryptographic strength or quantum readiness model.

## Hybrid TLS migration planning
Run `python3 advanced/hybrid_pqc.py --out integrated/hybrid-plan.json`. The OpenSSL group listing is a conservative local capability check; unsupported CLI versions are treated as blocked. Peer support is not inferred from cipher names. The CLI deliberately blocks until peer compatibility is established; candidate generation is unit-tested with simulated capability inputs. No configuration is applied. A real negotiated hybrid staging handshake remains required.

## CBOM relationships
CycloneDX file components link to observed cryptographic algorithm findings using deterministic bom-ref values and dependsOn edges. These represent observed file-to-crypto usage, not a verified transitive software dependency graph. Existing basename normalization can conflate files; TLS evidence is not linked to source without attribution. CI validates schema and tests reference integrity, grouping and deterministic output. The dashboard build receives cbom.json for future graph rendering.

## Enterprise demo dashboard
Run bash advanced/demo.sh and serve advanced/dashboard/dist. Includes classical risk counts, quantum review counts, D3 file-to-algorithm graph, filters, JSON/CBOM/CSV exports, session-only review tracking, theme toggle, offline TLS and blocked hybrid plan. No measured readiness percentage or actual remediation claim. CI browser checks cover search, theme, graph, review and CSV. Live active TLS remains a separate CLI; real hybrid negotiation, full dependency attribution and comprehensive detection accuracy remain unverified.

## Asset ownership inventory
The demo generates integrated/asset-inventory.json using explicit synthetic owner and tier mappings. Unmapped assets remain unassigned/unknown. Production ownership requires authoritative inventory input; basename matching retains the existing collision limitation.

## Bounded passive capture
Build in advanced/passive-tls with `go build -mod=readonly -o passivetls .`. On an authorized test interface only, `sudo ./passivetls --live lo 15` observes TCP port 443 for a bounded interval, non-promiscuously, emitting only TLS hello indicators. Contiguous TCP segments and overlapping retransmissions are handled; gaps discard state, out-of-order buffering and cross-record handshake reconstruction are not implemented. Live capture requires local permissions and has not been verified by CI. No packet payload is written to disk.

## Supplementary evidence and remediation
The demo emits supplementary.json, remediation.sqlite and migration.patch. OID bytes and literal key sizes are indicators, not proof of runtime use. Dependency closure uses an explicit synthetic graph; no package resolver is claimed. SQLite retains finding identities across runs; the patch is restricted to an annotated synthetic integrity example and never applied automatically. Hybrid handshake, out-of-order TCP and real repository migration validation remain open.

## Hybrid handshake and bounded reordering
Go 1.24+ loopback TLS test restricts both peers to X25519MLKEM768 and verifies a temporary certificate. Run `go run advanced/hybrid-handshake/main.go`. The test does not prove external peer compatibility. TCP capture now queues bounded out-of-order segments after an observed start; missing initial segments, conflicting overlaps and cross-record handshakes remain limitations. CI evidence is required before claiming a pass.

Supplementary scanning accepts --source-root and repeated --binary paths, reports scan errors separately, and distinguishes real input evidence from synthetic examples. The migration test checks and applies the generated patch in a temporary directory and executes the resulting synthetic digest. It does not authorize changes to production code.
