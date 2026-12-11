# Contributing to TitaniumOS

Thank you for helping strengthen TitaniumOS!

## Contribution Guidelines

1. **Maintain Zero-Telemetry Invariants**: Never introduce Google Omaha URLs, UMA metrics upload hooks, RLZ identifiers, or third-party tracking endpoints.
2. **Verify Changes Locally**: Run `bash scripts/run-tests.sh --strict --fuzz-seconds 0` before opening a pull request, verify any modified shell scripts with `bash -n`, and bump the corresponding overlay `-rN` ebuild revision (`-rN` -> `-r(N+1)`) whenever editing files inside an overlay package.
3. **Deterministic Build Configuration (release tags pin exact manifest revisions)**: All overlay ebuilds (`EAPI=7`), Kconfig fragments, GN args, and scripts must remain deterministic and compatible with `amd64-generic` -> `amd64-titanium` (while Alpha `manifests/local_manifest.xml` tracks `revision="main"` and release tags pin exact manifest revisions via `repo manifest -r`).
4. **Document Security Trade-offs**: Updates to kernel flags, seccomp policies, or browser policies should reference the corresponding section in `docs/HARDENING.md` and `docs/THREAT_MODEL.md`.
