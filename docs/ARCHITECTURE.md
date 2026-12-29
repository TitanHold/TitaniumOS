# TitaniumOS Architecture

TitaniumOS (`amd64-titanium`) builds directly on upstream ChromiumOS (`amd64-generic`, R161) through a self-contained Portage board overlay (`overlay-amd64-titanium/`), kernel hardening and bare-metal hardware fragments, a hardened Chromium GN profile, and an ordered 13-patch upstream series (`patches/chromiumos/SERIES`, `0001`–`0013`).

## Boot & Integrity Chain

1. **UEFI Secure Boot (Owner-Enrolled `PK` / `KEK` / `db`)**
   Firmware verifies the EFI stub/bootloader (`bootx64.efi`) signature against the owner-enrolled `db` certificate (`scripts/generate-keys.sh`, emitting `.key`, `.crt`, `.der`, plus `.esl` and signed `.auth` enrollment payloads when `efitools` is present) before executing kernel code.
2. **ChromiumOS Verified Boot (`vboot`), Kernel Lockdown, & Signed Modules**
   The Linux 6.6 LTS kernel (`sys-kernel/chromeos-kernel-6_6`) boots with `lockdown=confidentiality`, `CONFIG_CFI_CLANG=y` (non-permissive `kCFI`), `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_FORCE=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y` (every loadable `.ko.gz` module signed with ephemeral build-time SHA-512 PKCS#7 keys), `CONFIG_DM_VERITY=y`, `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y`, and `dm_verity.error_behavior=eio`.
3. **Immutable `dm-verity` Root Filesystem (`vroot`)**
   The entire root filesystem—including `/etc/chromium/policies/managed/{titaniumos-hardening.json,titaniumos-branding.json}`, `/etc/chrome_dev.conf`, `/etc/sysctl.d/99-titaniumos-kspp.conf`, `/etc/nftables/titaniumos-firewall.nft`, and `/usr/share/update_engine/{update-payload-key.pub.pem,offutt-ed25519.pub,offutt-mldsa87.pub}`—is read-only and block-verified on every read via `dm-verity`.
4. **Encrypted User State (`cryptohome` + Pure TPM 2.0)**
   User data resides on stateful storage encrypted via `cryptohome` with pure TPM 2.0 PCR-bound local AuthFactors (`USE="-tpm tpm2 -tpm_dynamic"` across `profiles/base/make.defaults`, `package.use`, `vboot_reference`, `libhwsec-foundation`, `tpm2-simulator`, `ecryptfs-utils`, and `crosvm`). `patches/chromiumos/0011-vboot-tpm2-uefi-nvread-authread.patch` updates `TlclRead()` in `vboot_reference` to retry `TPM2_NV_Read` with index-self authorization (`TPMA_NV_AUTHREAD` for spaces such as `0x800005` `encstateful`) when UEFI / Hyper-V / OVMF firmware leaves `phEnable=1` while randomizing `platformAuth`, paired with `patches/chromiumos/0012-libhwsec-tpm2-uefi-current-user-pcr11.patch` for UEFI TPM 2.0 PCR 11 user-session sealing. No Google Gaia OAuth tokens or cloud escrow keys are created.
5. **A/B Slot Atomic Updates via Offutt**
   `update_engine` polls `https://offutt.ca/service/update2` (`{717A4105-A3D6-46E2-9E41-717A41050001}`), enforces in-process OpenSSL 3.5.9 hybrid Ed25519 + FIPS 204 ML-DSA-87 catalog signatures alongside RSA-4096 metadata signatures, checks the downloaded payload against both its SHA-256 (`hash_sha256`) and the ML-DSA-87-signed SHA-512 (`OffuttSha512`, persisted across resumed downloads), writes to the inactive root/kernel slot, and atomically switches boot priority on reboot.

## Bare-Metal Hardware, Microcode, Graphics, & Firmware Parity

- **Hardware Enablement Kconfig (`kernel/configs/titaniumos-amd64-hardware.config`)**: Applied after `titaniumos-amd64-hardening.config` (and before optional `titaniumos-hyperv.config`), enabling 125 verified 6.6 LTS symbols across NVMe/SATA/VMD/SDHCI/UFS storage, Intel/AMD LPSS/pinctrl/PMC, wired Ethernet NICs/PHYs, Wi-Fi 802.11 (`iwlwifi`, `rtw88`, `rtw89`, `mt76`/`mt7921e`/`mt7925e`, `ath10k`/`ath11k`/`ath12k`, `brcmfmac`), I2C HID/ELAN/RMI4 precision touchpads, Intel/AMD HDA & SOF audio, DRM KMS (`i915`, `amdgpu`, `radeon`, `nouveau`, `virtio_gpu`), and hardware TPM 2.0 interfaces (`TCG_INFINEON`, `TCG_TIS_I2C_*`), while keeping Tier 1 & Tier 2 exclusions (`CONFIG_BT`, `CONFIG_USB4`, `CONFIG_USB_VIDEO_CLASS`, `CONFIG_STAGING`, `CONFIG_DEBUG_FS`) disabled.
- **Early CPU Microcode (No Initramfs Required)**: `profiles/base/make.defaults` enables `builtin_fw_x86_intel_ucode` and `builtin_fw_x86_amd_ucode` alongside `CONFIG_MICROCODE=y` (`# CONFIG_MICROCODE_LATE_LOADING is not set`) and `CONFIG_EXTRA_FIRMWARE`, embedding `sys-firmware/intel-ucode-firmware` (151 Intel microcode files) and `amd_ucode` (5 AMD microcode files) directly into `vmlinuz`.
- **Curated `LINUX_FIRMWARE` Subset**: `profiles/base/make.defaults` installs a curated redistributable `linux-firmware` subset (695 firmware files covering `amd_ucode`, Wi-Fi, wired/USB NICs, Intel/AMD GPUs, and Intel/SST audio DSPs) while excluding Bluetooth (`ibt_*`, `rtl_bt-*`) and UVC/IPU camera firmware per Tier 2 defaults.
- **Graphics & Audio Userspace (`mesa-reven` & `alsa-ucm-conf`)**:
  - `media-libs/mesa-reven` (Mesa 24.0.9 from `chromiumos/third_party/mesa` `chromeos-reven`) provides Linux 6.6 `dma-buf` `mmap` compatibility across `VIDEO_CARDS="amdgpu intel iris llvmpipe nouveau radeon radeonsi virgl vmware"` with Intel and Radeon Vulkan ICDs.
  - `media-libs/alsa-ucm-conf` (`1.2.8-r2` with `upstream-ucm2`, BSD-3-Clause) provides upstream ALSA UCM2 suites while preserving `media-sound/adhd`-owned `conf.d/{HDA-Intel,sof-hda-dsp}`.
- **Hyper-V Gen 2 Virtualization Support (`--hyperv`)**: Appends `kernel/configs/titaniumos-hyperv.config`, installs `50-hyperv-mouse.conf` (`"Mouse CPI" "266"` for 1:1 `hid-hyperv` + `gesturedb` pointer calibration), and guards `/etc/init/vkms.conf` in `harden_rootfs_inits.sh` so `vkms` is never loaded when any DRM KMS connector reports `connected`.

## Userspace Allocator Strategy

Chromium's renderer and browser processes already use **PartitionAlloc** with **BackupRefPtr (MiraclePtr)** enabled at build time (`gn/chromium-titanium.args`). Applying `LD_PRELOAD=libhardened_malloc.so` globally across `/etc/ld.so.preload` would conflict with PartitionAlloc. Instead, TitaniumOS installs GrapheneOS `hardened_malloc` (`caa826e2fa07c731d599dc47ed1814b5c08cdd97`, `CONFIG_SEAL_METADATA=false` so systems lacking Intel/AMD PKU/MPK remain supported, while retaining guard slabs, zero-on-free, `MADV_DONTNEED_LOCKED` support, `MAP_FIXED` OOM fixes, and out-of-line cacheline-aligned slot quarantines) and provides `/usr/bin/with-hardened-malloc` plus `/etc/init/<job>.override` drop-ins driven by `/etc/titaniumos/hardened-malloc-daemons.list` for the 10 security-sensitive system daemons:

`update-engine`, `shill`, `cryptohomed`, `chapsd`, `trunksd`, `attestationd`, `cros-disks`, `chronyd`, `usbguard`, and `cras`.

(`cras.override` and `usbguard.override` are merged in `chromeos-base/titaniumos-hardening` to avoid Portage collision-protect failures; `crosvm` is launched dynamically by `vm_concierge` under `0010-vm-tools-concierge-hardening.patch` and strict seccomp isolation rather than preloaded via `hardened-malloc-daemons.list`.)

## Upstream Patch Queue (`patches/chromiumos/SERIES`)

TitaniumOS keeps upstream source diffs confined to 13 ordered patches (`0001`–`0013`):

- `src/platform2`: `0001-oobe-local-offline-accounts.patch`, `0002-update-engine-offutt-pinning.patch`, `0003-disable-telemetry-metrics-rlz.patch`, `0005-degoogle-captive-portal-and-time.patch`, `0008-titaniumos-autologin-session.patch`, `0009-cros-disks-optional-smbfs-helper.patch`, `0010-vm-tools-concierge-hardening.patch`, `0012-libhwsec-tpm2-uefi-current-user-pcr11.patch`
- `src/third_party/chromium/src`: `0004-chromium-vanadium-hardening.patch`, `0013-chromium-local-oobe-identity.patch`
- `src/platform/minigbm`: `0006-minigbm-hyperv-simpledrm.patch`
- `src/third_party/mesa-reven`: `0007-mesa-reven-dmabuf-mmap.patch`
- `src/platform/vboot_reference`: `0011-vboot-tpm2-uefi-nvread-authread.patch`

## Profiles & Reduced Attack Surface

- **Default Production Profile (`profiles/base`)**: Enforces pure TPM 2.0 (`-tpm tpm2 -tpm_dynamic`) `cryptohome` AuthFactors (`AllowScreenLock: true`, `ChromeOsLockOnIdleSuspend: true`, no autologin or `tpm_insecure_fallback`), early Intel/AMD microcode, curated `LINUX_FIRMWARE`, `mesa-reven`, `alsa-ucm-conf`, drops all Tier 1 telemetry, cloud, enterprise AD/SMB, Chromebook MCU, 32-bit syscall compat, and PDFium V8/XFA code, and enforces Tier 2 hardened defaults (`-bluetooth -cups -scanner -camera -thunderbolt`, persistent USBGuard peripheral allowlisting, NTS-authenticated `chrony`, `nftables` default-drop egress/guest isolation, and `vm_tools/concierge` enforcement of `/etc/titaniumos/vm-hardening.json`).
- **Browser-Appliance Profile (`profiles/appliance`)**: Inherits `profiles/base` (`../base`) and strips `kvm_host`, `crosvm`, `vm_host`, `crosvm_strict_isolation`, `containers`, `crosvm-gpu`, and `virtio_gpu` (with `profiles/appliance/package.mask` masking `crosvm`, `vm_host_tools`, `chunnel`, `seneschal`, and `termina-dlc`) while retaining host `nftables` firewall and MAC randomization (`titaniumos-net-vm-isolation`).
- **Headless Dev/VM Testing Profile (`profiles/dev-autologin`)**: Inherits `profiles/base` (`../base`) and sets `USE="titaniumos_autologin tpm_insecure_fallback"` exclusively for automated headless KVM/Hyper-V CI verification. Never use for production hardware releases.
- **Planned Local Identity & Sovereign Enterprise Design**: See [ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md) for the planned interactive local user account flow (`profiles/base`) and opt-in **Cloudflare Zero Trust** / **Synology DSM 7.2+** / **Windows Server (2022/2025) + AD DS** (SSO/AD FS OIDC, pure-Rust `LDAPS 636`, AD CS/NPS, Log Center/SIEM TLS `6514`, Web Station/IIS+DFSR Offutt mirror, optional `offutt-fleet` container or Windows Service) enterprise management architecture.
- See [EXCLUSIONS.md](EXCLUSIONS.md) for the complete exclusion list and preserved sandboxing invariants (`CONFIG_USER_NS`, `CONFIG_SECCOMP_FILTER`, `minijail`, TPM 2.0 `cryptohomed`).
