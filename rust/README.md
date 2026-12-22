# ForgeOS Rust migration

This workspace is an additive migration surface. Existing Go and TypeScript services remain the compatibility baseline until each Rust component passes protocol, persistence, lifecycle and security parity tests.

- `forgeos-core`: typed identifiers, SHA-256 and source snapshot domain types.
- `forgeos-protocol`: versioned host/guest contracts and strict resource validation.
- `forgeos-manifest`: bounded Android repo-manifest include loading, path allowlists, unsupported-directive rejection and immutable revision resolution.

Run `cargo fmt --all -- --check`, `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
