# ForgeOS Rust migration

This workspace is an additive migration surface. Existing Go and TypeScript services remain the compatibility baseline until each Rust component passes protocol, persistence, lifecycle and security parity tests.

## Initial crates

- `forgeos-core`: runtime-independent identifiers, digests and immutable source snapshot domain types.
- `forgeos-protocol`: versioned host/guest request and response contracts with strict resource validation.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Android build execution is deliberately not part of this initial workspace.
