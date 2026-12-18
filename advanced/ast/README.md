# Rust AST discovery (increment 1)
Run from repository root: `cargo run --manifest-path advanced/ast/Cargo.toml -- cryptobom/demo/payment.py`.
Tests: `cargo test --manifest-path advanced/ast/Cargo.toml`.
Outputs JSON evidence for direct Python hashlib.md5 and hashlib.sha1 calls. Comments and strings are ignored. Syntax errors fail explicitly. This is a narrow AST prototype: alias resolution, other languages, CBOM integration and measured accuracy remain pending. It does not replace the existing Python scanner.
