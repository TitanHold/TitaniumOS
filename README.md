# TitaniumOS

> [!WARNING]
> **Status: Alpha — Experimental No-Login Test/Development Build Published (`dev-autologin`), Not Ready for Production Use.** An initial v1 Alpha pre-release ([`2026.12.15.4-alpha.1`](https://github.com/TitanHold/TitaniumOS/releases/tag/2026.12.15.4-alpha.1)) is available for VM and hardware evaluation (`img.zst` raw GPT/USB, `.qcow2.zst`, `.vhdx.zst`). It enters the desktop automatically without login/OOBE (`tpm_insecure_fallback`), uses experimental Alpha dev keys, and live `https://offutt.ca/` OTA updates remain closed until Beta (planned Q1 2027).

**TitaniumOS** (`amd64-titanium`) is a security-hardened, de-Googled fork of the ChromiumOS project targeting `amd64-generic` x86_64 hardware, built to serve as the ChromiumOS equivalent of **GrapheneOS** to Android. Updates are signed offline and distributed through **[Offutt](https://github.com/TitanHold/Offutt)**, and project documentation lives at **[titaniumos.org](https://titaniumos.org)**.

## Experimental v1 Alpha Pre-Release & Screenshots (`2026.12.15.4-alpha.1`)

- **Download Pre-Release**: [`TitaniumOS v1 Alpha (2026.12.15.4-alpha.1)`](https://github.com/TitanHold/TitaniumOS/releases/tag/2026.12.15.4-alpha.1) *(raw GPT/USB `.img.zst`, QEMU/KVM `.qcow2.zst`, Hyper-V `.vhdx.zst`, `SHA512SUMS.txt`, and public verification keys)*.
- **Important**: Experimental **no-login (`dev-autologin`) test/development build** only; not for production use. Because TitaniumOS boots via `noinitrd` + `dm-verity` `PARTUUID` + writable `STATE` GPT partitions, flash the decompressed `.img` directly to USB rather than burning a read-only optical ISO 9660 image.

| Desktop & Offline Start Page | App Launcher & Session (`dev-autologin`) |
| :---: | :---: |
| ![TitaniumOS 2026.12.15.4 start page](docs/screenshots/desktop-start.png) | ![TitaniumOS 2026.12.15.4 launcher](docs/screenshots/desktop-launcher.png) |

## Core Security Pillars

1. **De-Googled Identity & Zero Telemetry**: Local TPM2-sealed offline accounts during OOBE without Gaia OAuth; masked `missive`, `featured`, `private_computing`, `drivefs`, `crash-reporter`, `rlz`, and `feedback`; disabled Google captive-portal & `tlsdate` probes (replaced by NTS-authenticated `chrony`); updates pinned exclusively to `https://offutt.ca/service/update2` with FIPS 204 **ML-DSA-87** signature verification across three `SigningProfile` modes (`hybrid_p384_mldsa87`, strict `pure_mldsa87`, and legacy `hybrid_ed25519_mldsa87`) — on-device `update_engine` hashes the streamed payload bytes with both SHA-256 and **SHA-512** and requires them to match `hash_sha256` and the `OffuttSha512` digest that `Offutt`'s offline ML-DSA-87 v2 payload signature binds.
2. **Verified Boot, Kernel, & Userspace Hardening**: Custom UEFI Secure Boot (`PK`/`KEK`/`db`) + ChromiumOS vboot (`RSA-8192` + `SHA-512`) + mandatory `dm-verity` (`error_behavior=eio`) rootfs verification; Linux 6.6 KSPP/GrapheneOS Kconfig (`CFI_CLANG` non-permissive, `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, `INIT_ON_ALLOC`/`FREE`, `SLAB_FREELIST_HARDENED`, IOMMU DMA enforcement, early RNG distrust, nested-VM/L1TF/RSB KVM isolation, 256-bit/`SHA-512`/`SHA-3` crypto hygiene with legacy weak ciphers disabled, disabled `IA32_EMULATION`/`COMPAT`, `DEBUG_FS`/`KPROBES`/`FTRACE`, `io_uring`/`userfaultfd`/`kexec`/`/dev/mem`, `NTFS3`/`CIFS`/`BT`/`USB4`); GrapheneOS `hardened_malloc` (`caa826e2`, `CONFIG_SEAL_METADATA=false` for portable `x86_64-v2` systems without PKU/MPK) for critical system daemons; persistent USBGuard peripheral allowlisting.
3. **Hardened Browser (Vanadium-Aligned)**: Managed Chromium enterprise policies & GN flags enforcing V8 JIT off by default, PDFium V8/XFA stripped (`pdf_enable_v8 = false`, `pdf_enable_xfa = false`), extensions blocked by default (`ExtensionInstallBlocklist: ["*"]`), strict `SitePerProcess` isolation, `HttpsOnlyMode`, **`PostQuantumKeyAgreementEnabled`** (`X25519MLKEM768` TLS 1.3), **`EncryptedClientHello`**, Quad9 DoH, WebGL/WebGPU/WebUSB/Bluetooth/printing/capture disabled by default, and PartitionAlloc MiraclePtr.
4. **Network & VM / Container Isolation**: Default-deny `nftables` firewall blocking guest `crosvm`/`vmtap` workloads from host loopback, RFC1918, CGNAT, and link-local networks; per-interface & scan-time Wi-Fi MAC randomization via `shill`; hardened `crosvm` defaults (virgl 3D, USB passthrough, and clipboard sharing disabled by default) with strict seccomp-bpf deny rules; plus an optional Browser-Appliance profile (`profiles/appliance`) omitting KVM/`crosvm` completely.

## Repository Layout

- `manifests/local_manifest.xml` — `repo` local manifest layering TitaniumOS (`revision="main"` during Alpha) and `hardened_malloc` (commit-pinned to `caa826e2fa07c731d599dc47ed1814b5c08cdd97`) onto ChromiumOS under a **deterministic build configuration (release tags pin exact manifest revisions)**.
- `overlay-amd64-titanium/` — Portage board overlay inheriting `amd64-generic` (`profiles/base`, `profiles/appliance`, `profiles/dev-autologin`, `titaniumos-hardening`, `titaniumos-offutt-config`, `titaniumos-browser-policy`, `titaniumos-net-vm-isolation`, `hardened_malloc`).
- `kernel/` — Linux 6.6 LTS Kconfig hardening fragment and kernel command-line parameters.
- `gn/chromium-titanium.args` — Vanadium-aligned hardened Chromium GN build args.
- `patches/chromiumos/` — Ordered patch series (`SERIES`, `0001`–`0013`) for local OOBE accounts, Offutt OpenSSL 3.5.9 PQC pinning, telemetry removal, Chromium hardening, captive-portal/time de-Googling, Hyper-V/mesa fixes, `cros-disks` / `login_manager` hardening (including runtime isolation of dev autologin in `0008`), `vm_tools/concierge` VM policy enforcement, UEFI TPM 2.0 fixes (`0011`, `0012`), and interactive offline local OOBE identity + TPM 2.0 PIN unlock (`0013`).
- `scripts/` — Air-gapped key generator (`generate-keys.sh`), at-rest key encryptor (`encrypt-keys.sh`), patch applicator (`apply-patches.sh`), deterministic verified build pipeline (`build-image.sh`), and automated compliance verifier (`verify-repo.py`).
- `docs/` — [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), [Hardening Matrix](docs/HARDENING.md), [Post-Quantum Cryptography](docs/PQC.md), [Dropped Features & Profiles](docs/EXCLUSIONS.md), [Updates, Patching, & CVE Monitoring](docs/UPDATES_AND_PATCHING.md), [Building Guide](docs/BUILDING.md), and [Enterprise & Local Identity Architecture (Planned)](docs/ENTERPRISE_ARCHITECTURE.md).

## Related Repositories

- **Update Server & Release CLI**: [`TitanHold/Offutt`](https://github.com/TitanHold/Offutt)
- **Website & Documentation**: [`TitanHold/TitaniumOS.org`](https://github.com/TitanHold/TitaniumOS.org)

## License

Apache-2.0 — see [LICENSE](LICENSE).
