# TitaniumOS

**TitaniumOS** (`amd64-titanium`) is a security-hardened, de-Googled fork of the ChromiumOS project targeting `amd64-generic` x86_64 hardware, built to serve as the ChromiumOS equivalent of **GrapheneOS** to Android. Updates are signed offline and distributed through **[Offutt](https://github.com/adpaolucci/Offutt)**, and project documentation lives at **[titaniumos.org](https://titaniumos.org)**.

## Core Security Pillars

1. **De-Googled Identity & Zero Telemetry**: Local TPM2-sealed offline accounts during OOBE without Gaia OAuth; stripped `metrics_daemon` UMA uploads, RLZ brand tracking, crash-reporter external uploaders, and Google Omaha endpoints; updates redirected exclusively to `https://offutt.titaniumos.org/service/update2`.
2. **Verified Boot, Kernel, & Userspace Hardening**: Custom UEFI Secure Boot (`PK`/`KEK`/`db`) + ChromiumOS vboot + mandatory `dm-verity` rootfs verification; Linux 6.6 KSPP/GrapheneOS Kconfig (`CFI_CLANG` non-permissive, `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, `INIT_ON_ALLOC`/`INIT_ON_FREE`, `SLAB_FREELIST_HARDENED`, IOMMU DMA enforcement, disabled `io_uring`/`userfaultfd`/`kexec`/`/dev/mem`); GrapheneOS `hardened_malloc` (`CONFIG_SEAL_METADATA=true`) for critical system daemons.
3. **Hardened Browser (Vanadium-Aligned)**: Managed Chromium enterprise policies & GN hardening flags enforcing V8 JIT disabled by default (per-site opt-in), strict `SitePerProcess` isolation, `HttpsOnlyMode`, Quad9 DNS-over-HTTPS, WebGL/WebGPU/WebBluetooth/WebUSB/Serial/Sensors disabled by default, non-proxied WebRTC IP suppression, and PartitionAlloc MiraclePtr.
4. **Network & VM / Container Isolation**: Default-deny `nftables` firewall blocking guest `crosvm`/`vmtap` workloads from host loopback, RFC1918, CGNAT, and link-local networks; per-interface & scan-time Wi-Fi MAC randomization via `shill`; hardened `crosvm` defaults (virgl 3D, USB passthrough, and clipboard sharing disabled by default) with strict seccomp-bpf deny rules.

## Repository Layout

- `manifests/local_manifest.xml` — `repo` local manifest layering TitaniumOS and `hardened_malloc` onto ChromiumOS.
- `overlay-amd64-titanium/` — Portage board overlay inheriting `amd64-generic` (`make.defaults`, `package.use`, `package.mask`, `titaniumos-hardening`, `titaniumos-offutt-config`, `titaniumos-browser-policy`, `titaniumos-net-vm-isolation`, `hardened_malloc`).
- `kernel/` — Linux 6.6 LTS Kconfig hardening fragment and kernel command-line parameters.
- `gn/chromium-titanium.args` — Vanadium-aligned hardened Chromium GN build args.
- `patches/chromiumos/` — Ordered patch series (`SERIES`) for local OOBE accounts, Offutt pinning, telemetry removal, and Chromium hardening.
- `scripts/` — Air-gapped key generator (`generate-keys.sh`), patch applicator (`apply-patches.sh`), verified build pipeline (`build-image.sh`), and automated compliance verifier (`verify-repo.py`).
- `docs/` — [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), [Hardening Matrix](docs/HARDENING.md), and [Building Guide](docs/BUILDING.md).

## Related Repositories

- **Update Server & Release CLI**: [`adpaolucci/Offutt`](https://github.com/adpaolucci/Offutt)
- **Website & Documentation**: [`adpaolucci/TitaniumOS.org`](https://github.com/adpaolucci/TitaniumOS.org)

## License

MIT License — see [LICENSE](LICENSE).