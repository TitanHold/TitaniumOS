# Security Policy — TitaniumOS

## Design Principles

TitaniumOS prioritizes preventative memory-safety mitigations, verified immutability, strict sandbox boundaries, and elimination of ambient third-party network trust:

- **No disabling dm-verity**: `build-image.sh` explicitly rejects `--noenable_rootfs_verification`.
- **Custom UEFI & vboot keys**: Production builds are signed with owner-controlled UEFI Secure Boot `PK`/`KEK`/`db` keys, ChromiumOS vboot keys, and offline Offutt hybrid Ed25519 + FIPS 204 ML-DSA-87 + RSA-4096 keys.
- **Fail-closed updates**: `update_engine` communicates solely with `https://offutt.ca/service/update2` (`{717A4105-A3D6-46E2-9E41-717A41050001}`) over PQC-hardened TLS (`PostQuantumKeyAgreementEnabled` / `EncryptedClientHello` in Chromium) and pins `update-payload-key.pub.pem`, `offutt-ed25519.pub`, and `offutt-mldsa87.pub` (`REQUIRE_PQC_HYBRID_SIG=true`) alongside streaming SHA-512 / SHA-256 verification.
- **Patching & CVE Monitoring**: Upstream ChromiumOS Stable rebases, Kconfig-filtered kernel CVE triage (`vulns.git`), Gentoo GLSAs, Chromium Dash/Chrome Releases feeds, RustSec audits, and Offutt severity SLAs are documented in [docs/UPDATES_AND_PATCHING.md](docs/UPDATES_AND_PATCHING.md).

## Vulnerability Reporting

Please disclose security vulnerabilities privately via GitHub Security Advisories on `adpaolucci/TitaniumOS` (or `adpaolucci/Offutt` for update protocol/server issues). Include reproduction steps, affected board/version, and impact on the [Threat Model](docs/THREAT_MODEL.md).
