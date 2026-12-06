# Security Policy — TitaniumOS

## Design Principles

TitaniumOS prioritizes preventative memory-safety mitigations, verified immutability, strict sandbox boundaries, and elimination of ambient third-party network trust:

- **No disabling dm-verity**: `build-image.sh` explicitly rejects `--noenable_rootfs_verification`.
- **Custom UEFI & vboot keys**: Production builds are signed with owner-controlled UEFI Secure Boot `PK`/`KEK`/`db` keys, ChromiumOS vboot keys, and offline Offutt Ed25519 + RSA-4096 keys.
- **Fail-closed updates**: `update_engine` communicates solely with `https://offutt.titaniumos.org/service/update2` (`{717A4105-A3D6-46E2-9E41-717A41050001}`) and verifies payload metadata RSA-4096 signatures and SHA-256 digests against read-only verity-protected keys.

## Vulnerability Reporting

Please disclose security vulnerabilities privately via GitHub Security Advisories on `adpaolucci/TitaniumOS` (or `adpaolucci/Offutt` for update protocol/server issues). Include reproduction steps, affected board/version, and impact on the [Threat Model](docs/THREAT_MODEL.md).
