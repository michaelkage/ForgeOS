# ForgeOS Rust migration

This workspace is an additive migration surface. Existing Go and TypeScript services remain the compatibility baseline until each Rust component passes protocol, persistence, lifecycle and security parity tests.

- `forgeos-core`: typed identifiers, SHA-256 and source snapshot domain types.
- `forgeos-protocol`: versioned host/guest contracts and strict resource validation.
- `forgeos-manifest`: bounded Android repo-manifest include loading, path allowlists, unsupported-directive rejection, immutable revision resolution and bounded `git ls-remote` lookup.

## Validation and benchmarks

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo bench -p forgeos-core
```

Criterion currently measures SHA-256 throughput over a 1 MiB buffer and validation cost for a 200-source build snapshot. Add benchmarks only for hot paths with stable, representative fixtures. Compare against the existing Go/TypeScript baseline using the same hardware and inputs; record throughput, p50/p95/p99 latency, peak RSS, allocations and binary size before choosing optimizations.

Android build execution is deliberately not part of this initial workspace.
