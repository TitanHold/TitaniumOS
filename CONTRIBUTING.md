# Contributing to TitaniumOS

Thank you for helping strengthen TitaniumOS!

## Contribution Guidelines

1. **Maintain Zero-Telemetry Invariants**: Never introduce Google Omaha URLs, UMA metrics upload hooks, RLZ identifiers, or third-party tracking endpoints.
2. **Verify Changes Locally**: Run `bash scripts/run-tests.sh --strict --fuzz-seconds 0` before opening a pull request, verify any modified shell scripts with `bash -n`, and bump the corresponding overlay `-rN` ebuild revision (`-rN` -> `-r(N+1)`) whenever editing files inside an overlay package.
3. **Deterministic Build Configuration (release tags pin exact manifest revisions)**: All overlay ebuilds (`EAPI=7`), Kconfig fragments, GN args, and scripts must remain deterministic and compatible with `amd64-generic` -> `amd64-titanium` (while Alpha `manifests/local_manifest.xml` tracks `revision="main"` and release tags pin exact manifest revisions via `repo manifest -r`).
4. **Document Security Trade-offs**: Updates to kernel flags, seccomp policies, or browser policies should reference the corresponding section in `docs/HARDENING.md` and `docs/THREAT_MODEL.md`.

## Multi-Language & Verification Standards

All code and build artifacts in TitaniumOS must satisfy the language-specific quality, safety, and supply-chain gates enforced in `.github/workflows/ci.yml`:

- **Rust (`crates/titanium-entd`)**: Enforce `#![forbid(unsafe_code)]`, `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo nextest run --profile ci --locked`, `Miri` (`-Zmiri-tree-borrows`), `Kani` bounded model checking, scheduled/dispatch `cargo-mutants`, `cargo deny --locked check advisories bans licenses sources`, and `cargo vet check --locked`. Every dependency bump (including Dependabot updates) must include audited delta entries in `crates/titanium-entd/supply-chain/audits.toml`.
- **C / C++ (`tests/fuzz/`, kernel and overlay stubs)**: Maintain `libFuzzer` + AddressSanitizer/UBSan harnesses exercised by `bash scripts/run-tests.sh --strict`, enforce strict bounds checking, and preserve zero undefined behavior across parser and IPC boundaries.
- **Python (`scripts/`, `tests/unit/`, `tests/fuzz/`)**: Cover invariants with `pytest` and `Hypothesis` property-based tests, keep `scripts/verify-repo.py` green, and maintain BOM-free UTF-8 with LF (`\n`) line endings.
- **Shell, Gentoo Ebuilds (`EAPI=7`), PowerShell & GitHub Actions**: Validate shell scripts with `bash -n` and `ShellCheck`, maintain a single ebuild per overlay package with `-rN` revision bumps and approved licenses, keep `.ps1` scripts Windows PowerShell 5.1 AST-compatible and BOM-free UTF-8, and pin all GitHub Actions by full 40-character commit SHA audited with `zizmor`.
