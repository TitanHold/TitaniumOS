# Building TitaniumOS (`amd64-titanium`)

## Prerequisites

- Build host running Ubuntu 22.04/24.04 x86_64 with >= 32 GB RAM and >= 200 GB free NVMe space
- ChromiumOS `depot_tools` (`repo`, `cros_sdk`) installed on `PATH`
- OpenSSL 3.x, OpenSSH (`ssh-keygen`), `sbsign`/`sbverify` (`sbsigntool`), `efitools` (`cert-to-efi-sig-list`, `sign-efi-sig-list` for `.esl`/`.auth` UEFI Secure Boot payloads), and `offutt-ctl` (from `TitanHold/Offutt`) for release key generation and catalog publishing
- For remote GCP builds and local Hyper-V testing on Windows: PowerShell 5.1+, Google Cloud CLI (`gcloud.cmd`), Git for Windows (`libzstd.dll`), and Hyper-V Generation 2 support

## 1. Sync ChromiumOS + TitaniumOS Manifest

```bash
mkdir -p chromiumos && cd chromiumos
repo init -u https://chromium.googlesource.com/chromiumos/manifest -b stable
mkdir -p .repo/local_manifests
curl -fsSL https://raw.githubusercontent.com/TitanHold/TitaniumOS/main/manifests/local_manifest.xml \
  -o .repo/local_manifests/titaniumos.xml
repo sync -j"$(nproc)"
```

> **Note — Deterministic build configuration (release tags pin exact manifest revisions):** During Alpha development, `manifests/local_manifest.xml` tracks `revision="main"` for `TitaniumOS` (and commit SHA `caa826e2fa07c731d599dc47ed1814b5c08cdd97` for `hardened_malloc`) on top of ChromiumOS `stable`. Tagged releases snapshot commit-pinned `repo manifest -r` revisions across every checkout (see [docs/UPDATES_AND_PATCHING.md](UPDATES_AND_PATCHING.md) §3.1).

## 2. Generate & Encrypt Offline Signing Keys

Generate UEFI Secure Boot (`PK`/`KEK`/`db` RSA-4096 keys, X.509 PEMs, DER certificates, plus `.esl` signature lists and signed `.auth` enrollment payloads when `cert-to-efi-sig-list` and `sign-efi-sig-list` are installed), `vboot` (`root_key`/`recovery_key` RSA-8192 + `kernel_data_key` RSA-4096 with SHA-512), OpenSSH `ECDSA P-521` release keys (`id_ecdsa` + `allowed_signers`), and Offutt hybrid `Ed25519 + ML-DSA-87 + RSA-4096` keys on an offline host (pass `--offutt-ctl /path/to/offutt-ctl` when using OpenSSL `< 3.5` so FIPS 204 `offutt-mldsa87.{key,pub}` are generated):

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/generate-keys.sh \
  --out-dir ./titaniumos-keys \
  --bits 4096 \
  --vboot-root-bits 8192 \
  --offutt-ctl /path/to/offutt-ctl

# Protect private keys at rest using PKCS#8 scrypt + AES-256 (in /dev/shm tmpfs) and OpenSSH bcrypt
# (fails closed if /dev/shm is unavailable unless TITANIUMOS_ALLOW_DISK_TMP=true is explicitly set)
./src/overlays/overlay-amd64-titanium-repo/scripts/encrypt-keys.sh ./titaniumos-keys
```

## 3. Build Verified Image & Sign Update Payload

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/build-image.sh \
  --cros-root "$(pwd)" \
  --keys-dir ./titaniumos-keys \
  --profile base \
  --jobs 8 \
  --version 2026.12.08.1 \
  --channel stable
```

- **Profile selection (`--profile <base|appliance|dev-autologin>`):** Defaults to `base` (production pure TPM 2.0 local accounts with screen locking enabled). Use `--profile appliance` to strip KVM/`crosvm` guest support (`vm_host_tools`) while retaining host `nftables` and MAC randomization. Use `--profile dev-autologin` (or `--dev-autologin`) **only** for automated headless KVM/Hyper-V testing (enables zero-OOBE autologin and `tpm_insecure_fallback`; never use on production hardware).
- **Parallel jobs (`--jobs <N>`):** Passes `--jobs=<N>` and `MAKEOPTS=-j<N>` to `cros build-packages`, standalone `emerge-amd64-titanium` rebuilds, and `cros build-image`.
- **Hyper-V VM target (`--hyperv`):** Merges `kernel/configs/titaniumos-hyperv.config` (`CONFIG_HYPERV=y`, `CONFIG_HID_HYPERV_MOUSE=y`, `hyperv_drm`), replaces `iommu=force` with `console=ttyS0,115200n8`, and passes `--enable-serial="tty0"` to `cros build-image`.
- **Debug symbols & re-signing (`--withdebug` / `--reuse-existing-image`):** `build-image.sh` defaults to `--no-withdebug` (pass `--withdebug` when debugging symbols are needed). Pass `--reuse-existing-image` to skip `[4/6]` and re-sign an existing `chromiumos_base_image.bin`.
- **Passphrase-protected signing keys (`TITANIUMOS_KEY_PASSPHRASE_FD` / `TITANIUMOS_KEY_PASSPHRASE_FILE`):** When signing with keys encrypted by `encrypt-keys.sh`, supply the passphrase via **one** of `TITANIUMOS_KEY_PASSPHRASE_FD=<fd>` or `TITANIUMOS_KEY_PASSPHRASE_FILE=<path>`. `build-image.sh` decrypts keys transiently into `/dev/shm` (`0700`/`0600`) for `openssl`, `sbsign`, `vboot` packing, and `SSH_ASKPASS` (`ssh-keygen -Y sign`), and wipes the tmpfs directory on `EXIT`.
- **Prebuilt vs source Chromium & dirty-tree rebuilds:** Fast developer builds without `src/third_party/chromium/src` reuse upstream `chromeos-chrome` binpkgs while enforcing runtime Vanadium flags via `0008-titaniumos-autologin-session.patch` and `titaniumos-browser-policy` (`chrome_dev.conf` + `titaniumos-hardening.json`). `build-image.sh` keeps `media-libs/minigbm` out of `cros-workon` during `cros build-packages` so `chromeos-chrome` binpkgs are not invalidated, then emerges dirty `minigbm`, `vboot_reference`, `mesa-reven`, and patched `platform2` packages standalone (`--nodeps`).

`build-image.sh` enforces `--enable-rootfs-verification` (with `dm_verity.error_behavior=eio` replacing `=3`), signs UEFI `bootx64.efi` (`sbsign`/`sbverify`) and `vboot` `KERN-A`/`KERN-B` (`RSA-8192` + `SHA-512`), embeds only **public** verification keys inside the image, signs the full image and OTA payload with `ECDSA P-521` (`.sig`) plus detached Offutt hybrid PQC metadata (`ML-DSA-87 + Ed25519 + RSA-4096 + SHA-512`), and publishes numeric-versioned payloads directly into an Offutt `catalog.json` when `--catalog` and `--storage-dir` are supplied.

To verify downloaded artifacts offline:

```bash
ssh-keygen -Y verify -f ./titaniumos-keys/release/allowed_signers \
  -I release@titaniumos.org -n titaniumos-images \
  -s titaniumos-2026.12.08.1-amd64-titanium.bin.sig < titaniumos-2026.12.08.1-amd64-titanium.bin
```

## 4. Remote GCP Builder & KVM 3-Boot Verification (`scripts/gcp/`)

From a Windows workstation, `scripts/gcp/titaniumos-gcp.ps1` orchestrates a dedicated GCP builder VM (`<BUILDER_INSTANCE>`, `<GCP_PROJECT_ID>` / `<GCP_ZONE>`) over IAP (`gcloud.cmd --quiet --tunnel-through-iap`):

```powershell
# Sync local repo, build with -Jobs 8 and -Hyperv, verify in KVM, pull + extract VHDX, and shut down
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 sync
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 build -Version 2026.12.08.1 -Profile base -NoDebug -Hyperv -Jobs 8
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 verify -Version 2026.12.08.1 -VerifyProfile base -Swtpm -TestVerityTamper
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 pull-vhdx -Version 2026.12.08.1 -Extract -KeepVersions 2
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 archive -Version 2026.12.08.1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 down
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 status
# After archiving artifacts to Drive/off-cloud storage, delete VM + all persistent disks ($0/mo idle):
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\gcp\titaniumos-gcp.ps1 destroy -ConfirmDestroy
```

- **Ephemeral builder lifecycle & disk billing:** Stopping (`down` / `TERMINATED`) halts vCPU/RAM charges only; persistent disks (`pd-ssd`, `hyperdisk-balanced`) continue billing 24/7 (for example, a 400 GB `pd-ssd` burns `~$75/mo` in `northamerica-northeast1-b` even while powered off). Treat builder VMs as ephemeral per build sprint: provision with `--max-run-duration` + `--instance-termination-action=STOP` and auto-delete disks, run `archive`, then execute `destroy -ConfirmDestroy` so zero persistent disks, snapshots, or custom images sit idle.
- **GCP actions:** `up`, `down`, `status` (also reports persistent disks and estimated monthly cost, including when the VM is absent), `ssh`, `sync`, `build` (defaults `-Jobs 8`, `-Hyperv`, `-Profile dev-autologin`; pass `-NoDebug` for release builds), `verify`, `pull-vhdx` (`-Extract` decompresses `.vhdx.zst` via `libzstd.dll` and validates the `vhdxfile` magic header into `../vm/`), `archive` (stages `builds/`, `logs/`, `verification/` + `SHA512SUMS.txt` into Google Drive), and `destroy -ConfirmDestroy` (deletes the VM with `--delete-disks=all` plus optional comma- or array-supplied `-ExtraDiskNames`, then confirms remaining persistent disk billing; snapshots and custom images are not deleted by `destroy` and must be checked separately). Always run `down` between runs inside a sprint and `destroy -ConfirmDestroy` when ending a sprint (note: `scripts/bootstrap-gcp.sh` installs a 30-minute idle poweroff watchdog by default via `--idle-shutdown-minutes <N>`).
- **`scripts/gcp/verify-kvm.py`:** Runs headless OVMF/QEMU 3-boot verification:
  - `--profile <base|appliance|dev-autologin>`: Selects profile-specific `encstateful` and `rootfs_vm_host_tools_count` expectations (`0` for `appliance`, `>0` for `base`/`dev-autologin`; automatically attaches `swtpm` for `base` and `appliance`).
  - `--swtpm`: Attaches a persistent `swtpm` TPM 2.0 emulator across Boot 1, a full power-cycle `#RESET` into Boot 2 (clearing volatile `TPMA_NV_READLOCKED` while preserving `0x800005` NVRAM), and Boot 3 orphan-vault recovery.
  - `--test-verity-tamper`: Flips 1 bit inside `ROOT-A` on a throwaway image copy and asserts `dm-verity` rejects boot.
  - Supports `--boot1-only` and `--skip-corners` for targeted diagnostics; appends `KVM_ALL_GATES_PASS` (or `KVM_LOCAL_OOBE_ALL_GATES_PASS`) to `encstateful-audit.txt` when all gates pass.
- **Dev catalog refresh:** Offutt catalogs expire (`expires_at`). Before the builder's dev catalog lapses, run `scripts/gcp/refresh-dev-catalog.sh --catalog /opt/titaniumos-build/offutt-out/catalog.json --keys-dir <keys> [--ttl-hours 168]` on the builder. It keeps `<catalog>.bak-<UTC>`, runs `offutt-ctl refresh-catalog` (epoch + 1), checks the result with `offutt-ctl verify-catalog`, and restores the backup if verification fails. An encrypted `offutt-ed25519.key` is decrypted into tmpfs using `TITANIUMOS_KEY_PASSPHRASE_FD` or `TITANIUMOS_KEY_PASSPHRASE_FILE`, as in `build-image.sh`.

## 5. Local Hyper-V Gen 2 Testing (`vm/`)

After `pull-vhdx -Extract` places `vm/titaniumos-<version>-amd64-titanium.vhdx` in a workspace sibling `vm/` directory, create and boot a Generation 2 UEFI Hyper-V VM from an **elevated (Administrator)** Windows PowerShell 5.1+ prompt using standard Hyper-V cmdlets (`New-VM -Generation 2`, `Set-VMFirmware -EnableSecureBoot On`, `Enable-VMTPM`, and `Set-VMComPort`).

The tracked helper scripts in `scripts/hyperv/` (`Setup-TitaniumOS-HyperV.ps1` and `Capture-HyperV-Serial.ps1`) are optional wrappers around those documented `New-VM` / Generation 2 UEFI steps. They read images from and write logs to the workspace sibling `vm/` directory by default (override with `-VmDir`). The commands below run from the workspace root that holds both `TitaniumOS/` and `vm/`:

```powershell
# Standard Hyper-V Generation 2 UEFI + TPM 2.0 setup (no wrapper required):
New-VM -Name "TitaniumOS-2026.12.08.1" -Generation 2 -MemoryStartupBytes 8GB `
  -VHDPath .\vm\titaniumos-2026.12.08.1-amd64-titanium.vhdx -SwitchName "Default Switch"
Set-VMProcessor -VMName "TitaniumOS-2026.12.08.1" -Count 4
Set-VMFirmware -VMName "TitaniumOS-2026.12.08.1" -EnableSecureBoot On -SecureBootTemplate "MicrosoftUEFICertificateAuthority"
Set-VMKeyProtector -VMName "TitaniumOS-2026.12.08.1" -NewLocalKeyProtector
Enable-VMTPM -VMName "TitaniumOS-2026.12.08.1"
Set-VMComPort -VMName "TitaniumOS-2026.12.08.1" -Number 1 -Path "\\.\pipe\titaniumos-com1"

# Or, with the tracked wrapper script:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\hyperv\Setup-TitaniumOS-HyperV.ps1 `
  -VmName "TitaniumOS-2026.12.08.1" `
  -VhdxPath .\vm\titaniumos-2026.12.08.1-amd64-titanium.vhdx `
  -EnableTpm `
  -EnableSecureBoot `
  -UefiPkAuthPath .\keys\uefi\PK.auth `
  -UefiKekAuthPath .\keys\uefi\KEK.auth `
  -UefiDbAuthPath .\keys\uefi\db.auth `
  -ForceRecreate

# Capture live COM1 serial boot/kernel logs to vm/hyperv-com1.log:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\TitaniumOS\scripts\hyperv\Capture-HyperV-Serial.ps1 `
  -VmName "TitaniumOS-2026.12.08.1" `
  -CaptureSeconds 90 `
  -NoVmConnect
```

`Setup-TitaniumOS-HyperV.ps1` also accepts `-VhdxZstPath` to stream-decompress `.vhdx.zst` directly via `libzstd.dll` with `vhdxfile` magic verification.

## 6. Repository Compliance, Unit Tests, & Fuzz Harnesses

Before committing or syncing changes to the overlay, kernel configs, scripts, or policies, run the unified Tier 1 + Tier 2 gate inside Linux/WSL:

```bash
# Static policy/Kconfig/script compliance check only
python3 scripts/verify-repo.py

# Full Tier 1 (verify-repo.py + tests/unit) + Tier 2 (Hypothesis + ASan/UBSan C/C++ harnesses)
bash scripts/run-tests.sh --strict --fuzz-seconds 0

# Include native libFuzzer runs (15s per target by default when clang/clang++ are installed)
bash scripts/run-tests.sh --strict
```

`--strict` fails immediately if required CI tools (`pytest`, `hypothesis`, `PIL`, `shellcheck`, `nft`, `clang`/`clang++`, `gcc`/`g++`, `jq`, `zstd`, `rsvg-convert`, `openssl`, `ssh-keygen`, or OpenSSL development headers) are missing. On libFuzzer failure, crash/leak/timeout/oom artifacts are copied into `${TITANIUMOS_FUZZ_ARTIFACT_DIR:-tests/fuzz}` before temporary build cleanup.
