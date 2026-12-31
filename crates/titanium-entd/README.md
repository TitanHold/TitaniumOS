# `titanium-entd`

Pure-Rust sovereign enterprise policy daemon, hybrid post-quantum (`Ed25519 + NIST FIPS 204 ML-DSA-87`) envelope verifier, immutable browser/OS hardening floor enforcer, and pinned TLS 1.3 static `Tier A` fetcher for **TitaniumOS**.

## Hardening & Supply-Chain Posture

- **Zero `unsafe` Code:** Enforces `#![forbid(unsafe_code)]` at crate root and `[lints.rust] unsafe_code = "forbid"` in `Cargo.toml`, alongside `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }`, and Clippy pointer/truncation lints (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`, `ptr_as_ptr`, `borrow_as_ptr`, `cast_possible_truncation`).
- **Supply-Chain Governance (`cargo-deny` + `cargo-vet`):**
  - `deny.toml` enforces `cargo deny --locked check advisories bans licenses sources` after GitHub Advisory prechecks.
  - `supply-chain/{config.toml,audits.toml,imports.lock}` enforces `cargo vet check --locked` importing audits from `google/rust-crate-audits`, Mozilla `supply-chain`, and Bytecode Alliance `wasmtime`.
- **Multi-Tier Verification Pyramid:**
  - `cargo-nextest` (`.config/nextest.toml`) for deterministic test execution.
  - `cargo-mutants` (`.config/mutants.toml`) targeting `envelope.rs`, `hardening.rs`, `policy.rs`, `usbguard.rs`, and `actions.rs` in Linux CI.
  - Miri (`-Zmiri-tree-borrows`) over pure-memory cryptographic and policy unit tests (`#[cfg_attr(miri, ignore)]` on filesystem/TCP tests).
  - Kani (`#[cfg(kani)]` `proof_epoch_and_seq_anti_rollback` in `src/envelope.rs`) verifying anti-rollback and anti-replay invariants.
- **Cross-Ecosystem Alignment:** Aligns with the TitanHold Rust hardening standards (`google/zerocopy` for binary parsers in sibling suites, `google/anneal` Lean 4 MIR verification for zero-dependency security kernels, and pure-Rust software-rendered `iced` (`tiny-skia`) UIs replacing Win32 `winsafe` surfaces).

See [`../../docs/HARDENING.md`](../../docs/HARDENING.md) for the full TitaniumOS hardening matrix.

## Local Verification

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo deny --locked check advisories bans licenses sources
cargo vet check --locked
```
