# Security Policy — TitaniumOS

## Design Principles

TitaniumOS prioritizes preventative memory-safety mitigations, verified immutability, strict sandbox boundaries, and elimination of ambient third-party network trust:

- **No disabling dm-verity**: `build-image.sh` explicitly rejects `--noenable_rootfs_verification`.
- **Custom UEFI & vboot keys**: Production builds are signed with owner-controlled UEFI Secure Boot `PK`/`KEK`/`db` keys, ChromiumOS vboot keys, and offline Offutt hybrid Ed25519 + FIPS 204 ML-DSA-87 + RSA-4096 keys.
- **Fail-closed updates**: `update_engine` communicates solely with `https://offutt.ca/service/update2` (`{717A4105-A3D6-46E2-9E41-717A41050001}`) over PQC-hardened TLS (`PostQuantumKeyAgreementEnabled` / `EncryptedClientHello` in Chromium) and pins `update-payload-key.pub.pem`, `offutt-ed25519.pub`, and `offutt-mldsa87.pub` (`REQUIRE_PQC_HYBRID_SIG=true`) alongside streaming SHA-512 / SHA-256 verification.
- **Patching & CVE Monitoring**: Upstream ChromiumOS Stable rebases, Kconfig-filtered kernel CVE triage (`vulns.git`), Gentoo GLSAs, Chromium Dash/Chrome Releases feeds, RustSec audits, and Offutt severity SLAs are documented in [docs/UPDATES_AND_PATCHING.md](docs/UPDATES_AND_PATCHING.md).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

1. **Primary Channel — GitHub Private Vulnerability Reporting:**  
   Open the **Security** tab on [`TitanHold/TitaniumOS`](https://github.com/TitanHold/TitaniumOS/security/advisories/new) (or [`TitanHold/Offutt`](https://github.com/TitanHold/Offutt/security/advisories/new) for update protocol/server issues) and select **Report a vulnerability** to submit a private advisory directly to maintainers.
2. **Secondary Channel — Email:**  
   If Private Vulnerability Reporting is unavailable, email **security@titanhold.ca** with:
   - Affected repository name, commit SHA (64-character SHA-256) or release tag
   - Clear description of the issue and potential impact
   - Minimal steps or proof-of-concept to reproduce
   - Any suggested remediation or patches
3. **Direct Messaging:**  
   Message **+1 (437) 332-1211** via **Telegram ([TitanHoldCA](https://t.me/TitanHoldCA))** or **Signal**.

## Scope & Response Expectations

- We aim to acknowledge vulnerability reports within **72 hours** and provide an initial assessment once reproduced.
- Please allow reasonable time for investigation and remediation before public disclosure.
- Security fixes are shipped alongside automated verification checks and SHA-256 provenance metadata.
