# TitaniumOS Architecture

TitaniumOS (`amd64-titanium`) builds directly on upstream ChromiumOS (`amd64-generic`) through a self-contained Portage board overlay, kernel hardening fragment, Chromium GN profile, and minimal upstream patch series.

## Boot & Integrity Chain

1. **UEFI Secure Boot (Owner-Enrolled `PK` / `KEK` / `db`)**
   Firmware verifies the EFI stub/bootloader signature against the owner-enrolled `db` certificate (`scripts/generate-keys.sh`) before executing kernel code.
2. **ChromiumOS Verified Boot (`vboot`) & Kernel Lockdown**
   The Linux 6.6 LTS kernel boots with `lockdown=confidentiality`, `CONFIG_MODULE_SIG_FORCE=y`, `CONFIG_CFI_CLANG=y` (non-permissive), `CONFIG_DM_VERITY=y`, and `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y`.
3. **Immutable `dm-verity` Root Filesystem (`vroot`)**
   The entire root filesystem—including `/etc/chromium/policies/managed/titaniumos-hardening.json`, `/etc/sysctl.d/99-titaniumos-kspp.conf`, `/etc/nftables/titaniumos-firewall.nft`, and `/usr/share/update_engine/{update-payload-key.pub.pem,offutt-ed25519.pub,offutt-mldsa87.pub}`—is read-only and block-verified on every read via `dm-verity`.
4. **Encrypted User State (`cryptohome` + TPM 2.0)**
   User data resides on stateful storage encrypted via `cryptohome` with TPM 2.0 PCR-bound local AuthFactors. No Google Gaia OAuth tokens or cloud escrow keys are created.
5. **A/B Slot Atomic Updates via Offutt**
   `update_engine` polls `https://offutt.ca/service/update2` (`{717A4105-A3D6-46E2-9E41-717A41050001}`), enforces in-process OpenSSL 3.5.9 hybrid Ed25519 + FIPS 204 ML-DSA-87 catalog signatures alongside RSA-4096 metadata signatures and SHA-512 / SHA-256 payload digests, writes to the inactive root/kernel slot, and atomically switches boot priority on reboot.

## Userspace Allocator Strategy

Chromium's renderer and browser processes already use **PartitionAlloc** with **BackupRefPtr (MiraclePtr)** enabled at build time (`gn/chromium-titanium.args`). Applying `LD_PRELOAD=libhardened_malloc.so` globally across `/etc/ld.so.preload` would conflict with PartitionAlloc. Instead, TitaniumOS installs GrapheneOS `hardened_malloc` v13 (`CONFIG_SEAL_METADATA=false` so systems lacking Intel/AMD PKU/MPK remain supported, while retaining guard slabs, zero-on-free, and slot quarantine) and provides `/usr/bin/with-hardened-malloc` plus a daemon target list (`/etc/titaniumos/hardened-malloc-daemons.list`) for security-sensitive system daemons (`update_engine`, `shill`, `cryptohomed`, `chapsd`, `crosvm`, `trunksd`, `attestationd`).

## Profiles & Reduced Attack Surface

- **Default Production Profile (`profiles/base`)**: Enforces hardware TPM 2.0 `cryptohome` AuthFactors (`AllowScreenLock: true`, `ChromeOsLockOnIdleSuspend: true`, no autologin or `tpm_insecure_fallback`), drops all Tier 1 telemetry, cloud, enterprise AD/SMB, Chromebook MCU, 32-bit syscall compat, and PDFium V8/XFA code, plus Tier 2 hardened defaults (`-bluetooth -cups -scanner -camera -thunderbolt`, persistent USBGuard peripheral allowlisting, NTS-authenticated `chrony`, `nftables` default-drop egress/guest isolation, and `vm_tools/concierge` enforcement of `/etc/titaniumos/vm-hardening.json`).
- **Browser-Appliance Profile (`profiles/appliance`)**: Inherits `profiles/base` and strips `kvm_host`, `crosvm`, `vm_host_tools`, `containers`, and GPU VM interfaces while retaining host `nftables` firewall and MAC randomization (`titaniumos-net-vm-isolation`).
- **Headless Dev/VM Testing Profile (`profiles/dev-autologin`)**: Inherits `profiles/base` and enables `titaniumos_autologin` + `tpm_insecure_fallback` exclusively for automated headless KVM/Hyper-V CI verification. Never use for production hardware releases.
- See [EXCLUSIONS.md](EXCLUSIONS.md) for the complete exclusion list and preserved sandboxing invariants (`CONFIG_USER_NS`, `CONFIG_SECCOMP_FILTER`, `minijail`, TPM2 `cryptohomed`).
