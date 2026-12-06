# Contributing to TitaniumOS

Thank you for helping strengthen TitaniumOS!

## Contribution Guidelines

1. **Maintain Zero-Telemetry Invariants**: Never introduce Google Omaha URLs, UMA metrics upload hooks, RLZ identifiers, or third-party tracking endpoints.
2. **Verify Changes Locally**: Run `python3 scripts/verify-repo.py` before opening a pull request and verify any modified shell scripts with `bash -n`.
3. **Preserve Reproducibility**: All overlay ebuilds (`EAPI=7`), Kconfig fragments, GN args, and scripts must remain deterministic and compatible with `amd64-generic` -> `amd64-titanium`.
4. **Document Security Trade-offs**: Updates to kernel flags, seccomp policies, or browser policies should reference the corresponding section in `docs/HARDENING.md` and `docs/THREAT_MODEL.md`.
