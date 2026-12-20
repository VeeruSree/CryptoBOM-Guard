# Release review (feature branch)
- CI #11/#12 and Security #26 passed before this increment.
- Generate npm, Cargo and Go dependency locks in CI; review and commit the generated files before switching to npm ci, cargo --locked and Go readonly mode. This increment does not claim reproducibility.
- Dashboard uses relative Vite asset paths for a project Pages subdirectory. Build artifact only; no deployment or main changes.
- PQC publishing is opt-in and draft-only against the feature branch. CI exercises proposal generation, not GitHub write permissions. Manual dispatch requires workflow availability on default branch.
- Review findings: AST basename collisions, fixed heuristic risk scores, unknown binary risk represented as zero, baseline only covers controlled fixtures, TLS lacks TCP reassembly and negotiated cipher identification, synthetic accuracy is limited. These are limitations, not production security guarantees.
- Before release: verify locks, audit, browser smoke test, review findings, run Kali tests, obtain owner approval. Never deploy real sensitive scanner reports to public Pages.
