# GrapheneOS <-> TitaniumOS Hardening Matrix

| Security Layer | GrapheneOS (Android / Pixel) | TitaniumOS (`amd64-titanium` / ChromiumOS) | Implementation Location |
| :--- | :--- | :--- | :--- |
| **Account & Identity** | No Google Play Services by default; local offline profiles | Local TPM2-sealed `cryptohome` AuthFactors; Gaia OAuth stripped | `patches/chromiumos/0001-oobe-local-offline-accounts.patch` |
| **Telemetry & Metrics** | Zero Google telemetry / crash upload | `crash-reporter`, `rlz`, `metrics_uploader` stripped/masked | `package.mask`, `0003-disable-telemetry-metrics-rlz.patch` |
| **Update Delivery** | Signed OTA server with anti-rollback & verified keys | **Offutt** (`offutt.titaniumos.org`) Ed25519 catalog + RSA-4096 payload + anti-freeze TTL | `titaniumos-offutt-config`, `adpaolucci/Offutt` |
| **Verified Boot** | AVB 2.0 with custom user-enrolled hardware key | UEFI Secure Boot (`PK`/`KEK`/`db`) + `vboot` + strict `dm-verity` + FEC | `scripts/generate-keys.sh`, `scripts/build-image.sh` |
| **Kernel Hardening** | KSPP + Clang CFI + slab/page allocator zeroing | Linux 6.6 `CFI_CLANG`, `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, `INIT_ON_ALLOC`/`FREE`, `SHUFFLE_PAGE_ALLOCATOR`, `KFENCE`, IOMMU DMA isolation | `kernel/configs/titaniumos-amd64-hardening.config`, `99-titaniumos-kspp.conf` |
| **Attack Surface Reduction** | Disabled `io_uring`, `ptrace`, `kexec`, unused protocols | Disabled `io_uring`, `userfaultfd`, `kexec`, `/dev/mem`, `vsyscall=none`; blacklisted `dccp`/`sctp`/`firewire`/legacy FS | `99-titaniumos-kspp.conf`, `titaniumos-blacklist.conf` |
| **Userspace Memory Safety** | `hardened_malloc` across apps & system services | `hardened_malloc` (`CONFIG_SEAL_METADATA=true`) for system daemons + PartitionAlloc MiraclePtr for Chromium | `sys-libs/hardened_malloc`, `gn/chromium-titanium.args` |
| **Browser Hardening** | **Vanadium** (JIT off by default, strict site isolation, WebGL/sensors off) | Hardened Chromium policy & GN args (JIT off by default, `SitePerProcess`, `HttpsOnlyMode`, Quad9 DoH, WebGL/WebGPU/WebUSB/Bluetooth off) | `titaniumos-hardening.json`, `chrome_dev.conf`, `0004-chromium-vanadium-hardening.patch` |
| **Network Privacy** | Per-connection Wi-Fi MAC randomization + firewall | `shill` random scan/connection MAC + `nftables` default-drop inbound | `titaniumos-firewall.nft`, `randomize-mac.sh` |
| **Sandbox / VM Isolation** | Hardened app sandbox & secondary user profiles | Hardened `crosvm` (`enable_gpu_virgl=false`, USB passthrough off, strict seccomp, guest RFC1918/link-local egress blocked) | `vm-hardening.json`, `crosvm-seccomp-strict.policy`, `titaniumos-firewall.nft` |
