# TitaniumOS

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `TitaniumOS` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

**TitaniumOS** (`amd64-titanium`) is a security-hardened, de-Googled fork of the ChromiumOS project targeting `amd64-generic` x86_64 hardware, built to serve as the ChromiumOS equivalent of **GrapheneOS** to Android. Updates are signed offline and distributed through **[Offutt](https://github.com/TitanHold/Offutt)**, and project documentation lives at **[titaniumos.org](https://titaniumos.org)**.

## Core Security Pillars

1. **De-Googled Identity & Zero Telemetry**: Local TPM2-sealed offline accounts during OOBE without Gaia OAuth; masked `missive`, `featured`, `private_computing`, `drivefs`, `crash-reporter`, `rlz`, and `feedback`; disabled Google captive-portal & `tlsdate` probes (replaced by NTS-authenticated `chrony`); updates pinned exclusively to `https://offutt.ca/service/update2` with hybrid **Ed25519 + FIPS 204 ML-DSA-87** signature verification (on-device `update_engine` verifies streamed payload bytes against the signed SHA-256 hash `hash_sha256`, while `Offutt`'s offline-signed ML-DSA-87 v2 payload signature cryptographically binds both SHA-256 and **SHA-512** digests).
2. **Verified Boot, Kernel, & Userspace Hardening**: Custom UEFI Secure Boot (`PK`/`KEK`/`db`) + ChromiumOS vboot (`RSA-8192` + `SHA-512`) + mandatory `dm-verity` (`error_behavior=eio`) rootfs verification; Linux 6.6 KSPP/GrapheneOS Kconfig (`CFI_CLANG` non-permissive, `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, `INIT_ON_ALLOC`/`FREE`, `SLAB_FREELIST_HARDENED`, IOMMU DMA enforcement, 256-bit/`SHA-512`/`SHA-3` crypto hygiene with legacy weak ciphers disabled, disabled `IA32_EMULATION`/`COMPAT`, `DEBUG_FS`/`KPROBES`/`FTRACE`, `io_uring`/`userfaultfd`/`kexec`/`/dev/mem`, `NTFS3`/`CIFS`/`BT`/`USB4`); GrapheneOS `hardened_malloc` v13 (`CONFIG_SEAL_METADATA=false` for portable `x86_64-v2` systems without PKU/MPK) for critical system daemons; persistent USBGuard peripheral allowlisting.
3. **Hardened Browser (Vanadium-Aligned)**: Managed Chromium enterprise policies & GN flags enforcing V8 JIT off by default, PDFium V8/XFA stripped (`pdf_enable_v8 = false`, `pdf_enable_xfa = false`), extensions blocked by default (`ExtensionInstallBlocklist: ["*"]`), strict `SitePerProcess` isolation, `HttpsOnlyMode`, **`PostQuantumKeyAgreementEnabled`** (`X25519MLKEM768` TLS 1.3), **`EncryptedClientHello`**, Quad9 DoH, WebGL/WebGPU/WebUSB/Bluetooth/printing/capture disabled by default, and PartitionAlloc MiraclePtr.
4. **Network & VM / Container Isolation**: Default-deny `nftables` firewall blocking guest `crosvm`/`vmtap` workloads from host loopback, RFC1918, CGNAT, and link-local networks; per-interface & scan-time Wi-Fi MAC randomization via `shill`; hardened `crosvm` defaults (virgl 3D, USB passthrough, and clipboard sharing disabled by default) with strict seccomp-bpf deny rules; plus an optional Browser-Appliance profile (`profiles/appliance`) omitting KVM/`crosvm` completely.

## Repository Layout

- `manifests/local_manifest.xml` — `repo` local manifest layering TitaniumOS (`revision="main"` during Alpha) and `hardened_malloc` (`refs/tags/13`) onto ChromiumOS under a **deterministic build configuration (release tags pin exact manifest revisions)**.
- `overlay-amd64-titanium/` — Portage board overlay inheriting `amd64-generic` (`profiles/base`, `profiles/appliance`, `profiles/dev-autologin`, `titaniumos-hardening`, `titaniumos-offutt-config`, `titaniumos-browser-policy`, `titaniumos-net-vm-isolation`, `hardened_malloc`).
- `kernel/` — Linux 6.6 LTS Kconfig hardening fragment and kernel command-line parameters.
- `gn/chromium-titanium.args` — Vanadium-aligned hardened Chromium GN build args.
- `patches/chromiumos/` — Ordered patch series (`SERIES`, `0001`–`0012`) for local OOBE accounts, Offutt OpenSSL 3.5.9 PQC pinning, telemetry removal, Chromium hardening, captive-portal/time de-Googling, Hyper-V/mesa fixes, `cros-disks` / `login_manager` hardening, `vm_tools/concierge` VM policy enforcement, and UEFI TPM 2.0 fixes for `vboot` NV reads (`0011`) and the `libhwsec` current-user PCR (`0012`).
- `scripts/` — Air-gapped key generator (`generate-keys.sh`), at-rest key encryptor (`encrypt-keys.sh`), patch applicator (`apply-patches.sh`), deterministic verified build pipeline (`build-image.sh`), and automated compliance verifier (`verify-repo.py`).
- `docs/` — [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), [Hardening Matrix](docs/HARDENING.md), [Post-Quantum Cryptography](docs/PQC.md), [Dropped Features & Profiles](docs/EXCLUSIONS.md), [Updates, Patching, & CVE Monitoring](docs/UPDATES_AND_PATCHING.md), and [Building Guide](docs/BUILDING.md).

## Related Repositories

- **Update Server & Release CLI**: [`TitanHold/Offutt`](https://github.com/TitanHold/Offutt)
- **Website & Documentation**: [`TitanHold/TitaniumOS.org`](https://github.com/TitanHold/TitaniumOS.org)

## License

MIT License — see [LICENSE](LICENSE).