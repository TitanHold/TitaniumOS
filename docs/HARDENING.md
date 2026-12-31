# GrapheneOS <-> TitaniumOS Hardening Matrix

| Security Layer | GrapheneOS (Android / Pixel) | TitaniumOS (`amd64-titanium` / ChromiumOS) | Implementation Location |
| :--- | :--- | :--- | :--- |
| **Account & Identity** | No Google Play Services by default; local offline profiles | Pure TPM 2.0 (`-tpm tpm2 -tpm_dynamic`) local `cryptohome` AuthFactors (`0011` UEFI `TPMA_NV_AUTHREAD` + `0012` PCR 11 fixes); interactive offline local OOBE + optional PIN (`0013`); dev autologin runtime-gated (`0008`); Gaia OAuth stripped | `patches/chromiumos/0001-oobe-local-offline-accounts.patch`, `0008-titaniumos-autologin-session.patch`, `0011`, `0012`, `0013-chromium-local-oobe-identity.patch` |
| **Telemetry, Probes, & Time** | Zero Google telemetry; GrapheneOS NTS time & non-Google checks | `missive`, `featured`, `private_computing`, `crash-reporter`, `rlz` masked; captive portal & `tlsdate` stripped; NTS `chrony` | `package.mask`, `chrony-nts.conf`, `0003` & `0005` patches |
| **Update Delivery** | Signed OTA server with anti-rollback & verified keys | **Offutt** (`offutt.ca`) hybrid **Ed25519 + ML-DSA-87** + **SHA-512** enforced natively in `update_engine` via OpenSSL 3.5.9 + RSA-4096 payload + anti-freeze TTL | `0002-update-engine-offutt-pinning.patch`, `titaniumos-offutt-config`, `TitanHold/Offutt` |
| **Verified Boot & Peripherals** | AVB 2.0 + USB-C port control | UEFI Secure Boot (`PK`/`KEK`/`db`) + `vboot` + strict `dm-verity` (`error_behavior=eio`) + USBGuard peripheral policy (`rules.conf`) | `scripts/generate-keys.sh`, `usbguard-rules.conf` |
| **Kernel Hardening & Signed Modules** | KSPP + Clang CFI + slab/page allocator zeroing + signed modules | Linux 6.6 `CFI_CLANG` (non-permissive), `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, `MODULE_SIG_FORCE=y` (SHA-512 PKCS#7), `INIT_ON_ALLOC`/`FREE`, `SHUFFLE_PAGE_ALLOCATOR`, `KFENCE`, IOMMU, early ucode | `kernel/configs/titaniumos-amd64-hardening.config`, `99-titaniumos-kspp.conf` |
| **Attack Surface Reduction** | Disabled `io_uring`, `ptrace`, `kexec`, unused interfaces | Disabled `IA32_EMULATION`/`COMPAT`, `DEBUG_FS`/`KPROBES`/`FTRACE`/`STAGING`, `io_uring`, `userfaultfd`, `kexec`, `NTFS3`/`CIFS`/`BT`/`USB4`/`UVC`, legacy `MD4`/`DES`/`ARC4`/`Blowfish`/`CAST` | `titaniumos-amd64-hardening.config`, `titaniumos-blacklist.conf` |
| **Userspace Memory Safety** | `hardened_malloc` across apps & system services | `hardened_malloc` (`caa826e2`, `CONFIG_SEAL_METADATA=false` for non-PKU x86_64 portability) across 10 core system daemons + PartitionAlloc MiraclePtr for Chromium | `sys-libs/hardened_malloc`, `hardened-malloc-daemons.list`, `gn/chromium-titanium.args` |
| **Browser Hardening** | **Vanadium** (JIT off, PDFium hardened, no extensions by default) | JIT off by default, PDFium V8/XFA & NaCl stripped, `ExtensionInstallBlocklist: ["*"]`, `SitePerProcess`, `HttpsOnlyMode`, `PostQuantumKeyAgreementEnabled` (`X25519MLKEM768`), `EncryptedClientHello`, Quad9 DoH, WebGL/printing/capture/GenAI off | `titaniumos-browser-policy` (`titaniumos-hardening.json`, `chrome_dev.conf`), `titaniumos-branding.json`, `chromium-titanium.args` |
| **Post-Quantum Resistance** | TLS 1.3 PQC key agreement + 256-bit storage crypto | Browser `X25519MLKEM768` + ECH, Offutt hybrid Ed25519 + FIPS 204 **ML-DSA-87** + **SHA-512** OTA signatures, kernel 256-bit/`SHA-512`/`SHA-3` hygiene | `docs/PQC.md`, `titaniumos-hardening.json`, `update_engine.conf` |
| **Network Privacy** | Per-connection Wi-Fi MAC randomization + firewall | `shill` random scan/connection MAC + `nftables` default-drop inbound | `titaniumos-firewall.nft`, `randomize-mac.sh` |
| **Sandbox / VM Isolation** | Hardened app sandbox & secondary user profiles | Hardened `crosvm` (`vm_tools/concierge` enforces `vm-hardening.json` via `0010`: `enable_gpu_virgl=false`, USB/shared-dir off, guest RFC1918 blocked) + optional `profiles/appliance` without KVM | `0010-vm-tools-concierge-hardening.patch`, `vm-hardening.json`, `profiles/appliance/` |

---

## Per-Daemon `hardened_malloc` Scope (10 Daemons)

`overlay-amd64-titanium/sys-libs/hardened_malloc/files/hardened-malloc-daemons.list` configures `LD_PRELOAD=/usr/lib64/libhardened_malloc.so` via `/etc/init/<job>.override` for exactly **10** security-sensitive system daemons:

1. `update-engine`
2. `shill` (with `limit as unlimited unlimited`)
3. `cryptohomed`
4. `chapsd`
5. `trunksd`
6. `attestationd`
7. `cros-disks` (with `limit as unlimited unlimited`)
8. `chronyd` (with `limit as unlimited unlimited`)
9. `usbguard` (`usbguard.override` merged in `titaniumos-hardening` to avoid Portage collision-protect)
10. `cras` (`cras.override` merged in `titaniumos-hardening` to avoid Portage collision-protect)

`crosvm` is intentionally excluded from `hardened-malloc-daemons.list`; it is launched dynamically by `vm_concierge` under `0010-vm-tools-concierge-hardening.patch` and strict seccomp isolation. `99-titaniumos-kspp.conf` sets `vm.max_map_count = 1048576` so `hardened_malloc` guard pages never exhaust VMA limits.

## Browser Hardening Policies & `chrome_dev.conf`

Managed browser policies under `/etc/chromium/policies/managed/` are partitioned with **zero overlapping keys** across two packages:

- **`titaniumos-branding/files/titaniumos-branding.json`**: Sets local start/new-tab/home URLs (`file:///usr/share/chromeos-assets/titaniumos/start/index.html`) and DuckDuckGo as the default search provider.
- **`titaniumos-browser-policy/files/titaniumos-hardening.json`**: Disables `BrowserSignin`, `SyncDisabled`, metrics/crash/SafeBrowsing/feedback/cloud reporting, `Autofill*`, `PasswordManagerEnabled`, `NetworkPredictionOptions`, `Disable3DAPIs`, `EnableMediaRouter`, `ExtensionInstallBlocklist: ["*"]`, `PrintingEnabled`, `VideoCaptureAllowed`, `AudioCaptureAllowed`, `ExternalStorageDisabled`, `DriveDisabled`, `ArcEnabled`, `NearbyShareAllowed`, `PhoneHubAllowed`, `GoogleSearchSidePanelEnabled`, `LensOverlaySettings: 1`, `GenAiDefaultSettings: 2`, and `HelpMeWriteSettings: 2`. Enforces `SitePerProcess: true`, `DefaultJavaScriptJitSetting: 2`, `HttpsOnlyMode: "force_enabled"`, Quad9 `DnsOverHttpsMode: "secure"`, `SSLVersionMin: "tls1.2"`, `PostQuantumKeyAgreementEnabled: true` (`X25519MLKEM768`), and `AllowScreenLock: true` / `ChromeOsLockOnIdleSuspend: true` (rewritten to `false` only when `USE=titaniumos_autologin` is active in `profiles/dev-autologin`).
- **`titaniumos-browser-policy/files/chrome_dev.conf`** (staged in `/etc/titaniumos/chrome_dev.conf` and installed to `/etc/chrome_dev.conf` in `pkg_postinst` to avoid collision-protect with `chromeos-login`): Enforces `--site-per-process`, `--disable-gaia-services`, `--disable-sync`, `--oobe-skip-postlogin`, `--disable-webgl`, `--disable-webgl2`, `--disable-print-preview`, `--disable-speech-api`, `--enforce-webrtc-ip-permission-check`, `--enable-strict-mixed-content-checking`, `--enable-strict-powerful-feature-restrictions`, `--enable-features=EncryptedClientHello`, and `--disable-features=AutofillServerCommunication,...,PdfXfaForms,CastMediaRouteProvider,DialMediaRouteProvider`.

## Pure TPM 2.0, UEFI `TPMA_NV_AUTHREAD` (`0011`), Current-User PCR 11 (`0012`), & Signed Kernel Modules

- **Pure TPM 2.0 Stack**: `profiles/base/make.defaults` and `profiles/base/package.use` enforce `-tpm tpm2 -tpm_dynamic` across the board, `vboot_reference`, `libhwsec-foundation`, `tpm2-simulator`, `ecryptfs-utils`, and `crosvm`.
- **UEFI `TPMA_NV_AUTHREAD` Fix (`patches/chromiumos/0011-vboot-tpm2-uefi-nvread-authread.patch`)**: UEFI PC / Hyper-V / OVMF firmware leaves `phEnable=1` while randomizing `platformAuth` per the TCG PC Client Platform Firmware Profile specification, causing empty-password `TPM_RH_PLATFORM` `TPM2_NV_Read` calls on OS `TPMA_NV_AUTHREAD` NVRAM spaces (such as `0x800005` `encstateful`) to fail with `TPM_RC_BAD_AUTH` / `TPM_RC_NV_AUTHORIZATION`. Patch `0011` updates `TlclRead()` in `firmware/lib/tpm2_lite/tlcl.c` to retry with index-self authorization when `TPM2_NV_Read` fails with platform auth enabled.
- **UEFI Current-User PCR Fix (`patches/chromiumos/0012-libhwsec-tpm2-uefi-current-user-pcr11.patch`)**: Upstream `libhwsec` binds the current-user PCR to PCR 4 when `tpm_dynamic` is off, but UEFI firmware extends PCR 4 with the boot manager measurement before Linux starts. Patch `0012` pins `kCurrentUserPcr` to PCR 11 in `libhwsec/backend/tpm2/config.cc` so pure TPM 2.0 (`-tpm_dynamic`) UEFI builds keep user-vault PCR binding stable across boots.
- **Interactive Local OOBE & TPM 2.0 PIN Unlock (`patches/chromiumos/0013-chromium-local-oobe-identity.patch` & `0008-titaniumos-autologin-session.patch`)**: Replaces the suppressed Gaia webview on `profiles/base` with an interactive offline local account creation flow (`[a-z0-9._-]{1,32}@titaniumos.local`, `>= 12`-char password floor, optional TPM 2.0 `le_credentials` PIN via `AddPinFactor`, Device Owner key minting for the first user, multi-user "Add Person"). Optional `AUTH_FACTOR_TYPE_PIN` (`le_credentials`) uses Cr50/Ti50 PinWeaver when hardware supports it and cleanly falls back to the `>= 12`-char TPM 2.0 PCR 11-sealed local password on generic TPM 2.0 / Hyper-V / `swtpm` (never weakening to unthrottled software PIN storage). Patch `0008` gates `session_manager`'s `StartAutologinSession()` on `/usr/libexec/titaniumos/autologin-prepare` so `profiles/base` can never activate dev autologin.
- **Enforced PKCS#7 Kernel Module Signing**: `kernel/configs/titaniumos-amd64-hardening.config` enforces `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_FORCE=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_MODULE_SIG_SHA512=y`, and `CONFIG_MODULE_SIG_HASH="sha512"` with ephemeral build-time signing keys (`CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"`), paired with `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y` and `LoadPin` (`446/446` `*.ko.gz` modules signed; `0` unsigned).

## Runtime Boot Audit & KVM Verification (`verify-kvm.py`)

At `boot-complete`, `titaniumos-hardening-audit.conf` logs runtime posture to syslog and `scripts/gcp/verify-kvm.py` verifies every gate across a 3-boot UEFI/OVMF KVM lifecycle (Boot 1 initial setup, Boot 2 persistent `encstateful` with `#RESET` `swtpm` cycling, Boot 3 orphan-vault recovery):

- **Kernel & Serial Gates**: Confirms `Kernel is locked down`, `Using kCFI`, `LoadPin: load pinning engaged`, `enforcing=1`, `dm-verity-chromeos registered`, `Initialized simpledrm`, zero `Unknown kernel command line parameters`, and (under `--swtpm`) `tpm_version_major=2` + serial TPM 2.0 initialization trace.
- **Userspace & Allocator Gates**: Confirms `vm.max_map_count=1048576`, `hardened_malloc=ACTIVE` across all 10 daemons in `hardened-malloc-daemons.list`, `nft_table_titaniumos_fw=ACTIVE`, `nft_policy_drop=ACTIVE`, `chronyd`/`usbguard`/`cros-disks`/`cras` running, `vm_concierge` state matching the active profile (`RUNNING` in `dev-autologin`, `NOT_RUNNING` pre-login in `base`/`appliance`), `tlsdated` absent, `usbguard_rules=PRESENT`, `chrome_flag_ech=PRESENT`, `vkms_loaded=NO`, `sysctl_kptr_restrict=2`, `sysctl_ptrace_scope=2`, `sysctl_perf_event_paranoid=3`, `sysctl_tcp_timestamps=0`, `sysctl_mmap_min_addr=65536`, `sysctl_randomize_va_space=2`, `findmnt --target` effective mount options (`mount_opts_tmp=OK`, `mount_opts_run=OK`), and zero unexpected SELinux AVC denials, seccomp `SIGSYS` kills, or daemon crash-loops.
- **Disk, Signing, & Tamper Gates (`inspect_disk_boot` + `--test-verity-tamper`)**: Verifies `uefi_sbsign=VERIFIED`, `vboot_kern_a=VERIFIED`, `dm_verity.error_behavior=eio`, `kernel_modules_unsigned=0` across all `*.ko*` files in `ROOT-A`, `titaniumos-branding.json`/`titaniumos-hardening.json`, zero residual upstream Chrome strings in `.pak` resources, Offutt keys/config, `rootfs_vm_host_tools_count` (`0` for `appliance`, `>0` for `base`/`dev-autologin`), and 1-bit `ROOT-A` `dm-verity` tamper rejection.

---

## Pure-Rust `titanium-entd` Hardening & Verification Standards

`crates/titanium-entd` implements sovereign enterprise enrollment, hybrid PQC (`Ed25519 + NIST FIPS 204 ML-DSA-87`) envelope verification, immutable hardening floor enforcement, USBGuard rule validation, and pinned TLS 1.3 fetching under the TitanHold Rust hardening baseline:

1. **Strict `unsafe` Containment & Compiler Lints:** Enforces both `#![forbid(unsafe_code)]` and `[lints.rust] unsafe_code = "forbid"`, alongside `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }`, and Clippy `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`, `ptr_as_ptr = "deny"`, `borrow_as_ptr = "deny"`, and `cast_possible_truncation = "warn"`. Across sibling TitanHold/GUAP crates, pure-logic modules forbid `unsafe`, FFI is isolated to dedicated OS leaf crates, and binary decoders adopt `google/zerocopy` layout-checked casts.
2. **Supply-Chain Governance:** `crates/titanium-entd/deny.toml` enforces `cargo deny --locked check advisories bans licenses sources`, and `crates/titanium-entd/supply-chain/{config.toml,audits.toml,imports.lock}` enforces `cargo vet check --locked` importing audits from `google/rust-crate-audits`, Mozilla `supply-chain`, and Bytecode Alliance `wasmtime`. New or updated crate pins require GitHub Advisory prechecks (`gh api advisories`).
3. **Multi-Tier Verification Pyramid:**
   - **Deterministic Execution (`cargo-nextest`):** `.config/nextest.toml` governs CI test execution (`entd-rust` job).
   - **Mutation Testing (`cargo-mutants`):** `.config/mutants.toml` targets `envelope.rs`, `hardening.rs`, `policy.rs`, `usbguard.rs`, and `actions.rs` in scheduled/manual Linux CI runs (`entd-mutants`).
   - **Miri (`-Zmiri-tree-borrows`):** `entd-miri` runs `cargo +nightly miri test --lib --locked` over pure-memory cryptographic/policy logic (filesystem and loopback TCP tests are marked `#[cfg_attr(miri, ignore)]`).
   - **Kani Bounded Model Checking (`#[cfg(kani)]`):** `src/envelope.rs` defines `#[kani::proof] fn proof_epoch_and_seq_anti_rollback` verifying epoch regression and action-sequence replay fail-closed invariants (`entd-kani`).
   - **Formal MIR Verification (`google/anneal`):** Zero-dependency TitanHold security kernels (`Tartarus`) apply `google/anneal` Lean 4 MIR verification with Receipt Schema v3 inspection.
4. **UI Security Posture (Ecosystem):** TitanHold desktop applications standardize on pure-Rust software-rendered `iced` (`tiny-skia`) and retire `winsafe`/Win32 GUI crates to eliminate Win32 COM/HWND/GDI `unsafe` attack surface.

See [`crates/titanium-entd/README.md`](../crates/titanium-entd/README.md) for local verification commands.
