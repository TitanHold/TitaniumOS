# Dropped ChromiumOS Subsystems & Profiles (Tier 1 & Tier 2)

TitaniumOS aggressively reduces ChromiumOS (`amd64-generic`) attack surface by dropping Google-coupled services, legacy compatibility layers, and unneeded peripheral stacks.

## Tier 1: Unconditional Exclusions

### 1. Google Telemetry, Experimentation, & Cloud Daemons
- **Masked in `profiles/base/package.mask`**:
  - `crash-reporter`, `google-breakpad`, `rlz`, `feedback`
  - `missive` (encrypted telemetry reporting queue), `featured` (Google Finch A/B flags), `private_computing` (PSM active-device pings), `drivefs` (Google Drive FUSE), `ml`, `odml`, `federated-service`
  - `authpolicyd`, `smbprovider`, `smbfs`, `kerberos`, `mit-krb5`, `samba` (Active Directory / Kerberos / SMB/CIFS attack surface)
  - `userfeedback` (in addition to `feedback`)
  - `oobe_config`, `rmad` (enterprise forced re-enrollment & Chromebook RMA shims)
  - `diagnostics`, `hiberman` (unused since `CONFIG_HIBERNATION` is off)
  - `p2p`, `net-dns/avahi` (LAN broadcast discovery & P2P update listeners)
  - `hammerd`, `hps`, `rgbkbd`, `biod` (Chromebook-only EC peripherals)
  - `modemmanager`, `hermes` (WWAN cellular daemons)
  - `rar2fs`, `fuse-zip`, `avfs` (automatic archive FUSE parsing on untrusted media)
- **Network & Time De-Googling (`0005-degoogle-captive-portal-and-time.patch` + `chrony-nts.conf`)**:
  - Disables `shill` captive portal probes and Google `tlsdate` probing, replacing time sync with NTS-only `chrony` (`time.cloudflare.com`, `nts.netnod.se`, `ptbtime1.ptb.de`, `ntppool1.time.nl`, `time.dfm.dk`, `minsources 3`, `authselectmode require`, `noclientlog`, `rtconutc`).

### 2. High-CVE Chromium & Ash Subsystems (`gn/chromium-titanium.args`)
- `pdf_enable_v8 = false` & `pdf_enable_xfa = false` — removes PDFium JavaScript/XFA parsing while retaining static PDF viewing.
- `enable_nacl = false`, `enable_plugins = false`, `enable_ppapi = false`
- `enable_assistant = false`, `enable_cros_libassistant = false`, `enable_soda = false`, `enable_speech_service = false`, `enable_web_speech = false`
- `enable_nearby_sharing = false`, `enable_phonehub = false`, `enable_fast_pair = false`, `enable_smart_lock = false`
- `enable_service_discovery = false`, `enable_dial_discovery = false`, `enable_cast_receiver = false`
- `enable_vr = false`, `enable_openxr = false`, `enable_background_mode = false`, `enable_background_contents = false`, `enable_supervised_users = false`, `use_kerberos = false`, `enable_captive_portal_detection = false`

### 3. Linux 6.6 Kernel Exclusions (`kernel/configs/titaniumos-amd64-hardening.config`)
- **32-bit syscall / compat removal**: `CONFIG_IA32_EMULATION`, `CONFIG_X86_X32_ABI`, `CONFIG_COMPAT` disabled.
- **Tracing & firmware bypass removal**: `CONFIG_STAGING`, `CONFIG_DEBUG_FS`, `CONFIG_KPROBES`, `CONFIG_FTRACE`, `CONFIG_FUNCTION_TRACER`, `CONFIG_KGDB`, `CONFIG_MAGIC_SYSRQ`, `CONFIG_ACPI_CUSTOM_METHOD`, `CONFIG_EFI_TEST`, `CONFIG_X86_MSR` disabled.
- **Complex / legacy FS & buses**: `NFS_FS`, `CIFS`, `NTFS3_FS`, `BTRFS_FS`, `XFS_FS`, `REISERFS_FS`, `CEPH_FS`, `PARPORT`, `PCMCIA`, `ISDN`, `INFINIBAND`, `NFC`, `HAMRADIO`, `FIREWIRE`, `BLK_DEV_FD` disabled.

## Tier 2: Hardened Defaults & Optional Profiles

1. **Bluetooth, Printing, Scanning, & Camera Off by Default**:
   - Masked `bluez`, `floss`, `cups`, `cups_proxy`, `lorgnette`, `sane-backends`, `cros-camera`; kernel `CONFIG_BT`, `CONFIG_USB4`, `CONFIG_USB_VIDEO_CLASS` disabled; `PrintingEnabled: false`, `VideoCaptureAllowed: false`, `AudioCaptureAllowed: false` in `titaniumos-hardening.json`.
2. **No Browser Extensions & Blocked Popups / External Storage Policy**:
   - `ExtensionInstallBlocklist: ["*"]`, `ExternalStorageDisabled: true`, `DefaultPopupsSetting: 2` in managed browser policy.
3. **USBGuard & Thunderbolt/USB4 Blocking**:
   - `thunderbolt` / `thunderbolt_net` blacklisted; `/etc/usbguard/rules.conf` permits root hubs and boot HID keyboards/mice while rejecting untrusted USB mass storage and network dongles by default.
4. **Browser-Appliance Sub-Profile (`overlay-amd64-titanium/profiles/appliance/`)**:
   - Inherits `profiles/base`, adds `-kvm_host -crosvm -vm_host -crosvm_strict_isolation`, and masks `crosvm`, `vm_host_tools`, `chunnel`, `seneschal`, and `termina-dlc` for deployments that do not need Linux VMs.

## Preserved Security Invariants ("Do NOT Drop")

- `CONFIG_USER_NS=y`, `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`, and `minijail` (required by Chromium & daemon sandboxes)
- TPM 2.0 core stack (`trunksd`, `tpm_managerd`, `cryptohomed`, `chapsd`) for hardware-sealed local accounts
- `update_engine` + `vboot_reference` + `dm-verity` for verified A/B Offutt updates
- Chromium's native `PartitionAlloc` + `BackupRefPtr` (`MiraclePtr`)
