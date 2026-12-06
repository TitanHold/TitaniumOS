# Building TitaniumOS (`amd64-titanium`)

## Prerequisites

- Build host running Ubuntu 22.04/24.04 x86_64 with >= 32 GB RAM and >= 200 GB free NVMe space
- ChromiumOS `depot_tools` (`repo`, `cros_sdk`) installed on `PATH`
- OpenSSL 3.x, OpenSSH (`ssh-keygen`), and `offutt-ctl` (from `adpaolucci/Offutt`) for release key generation and catalog publishing

## 1. Sync ChromiumOS + TitaniumOS Manifest

```bash
mkdir -p chromiumos && cd chromiumos
repo init -u https://chromium.googlesource.com/chromiumos/manifest -b stable
mkdir -p .repo/local_manifests
curl -fsSL https://raw.githubusercontent.com/adpaolucci/TitaniumOS/main/manifests/local_manifest.xml \
  -o .repo/local_manifests/titaniumos.xml
repo sync -j"$(nproc)"
```

## 2. Generate & Encrypt Offline Signing Keys

Generate UEFI Secure Boot (`PK`/`KEK`/`db` RSA-4096), `vboot` (`root_key`/`recovery_key` RSA-8192 + `kernel_data_key` RSA-4096 with SHA-512), OpenSSH `ECDSA P-521` release keys (`id_ecdsa` + `allowed_signers`), and Offutt hybrid `Ed25519 + ML-DSA-87 + RSA-4096` keys on an offline host (pass `--offutt-ctl /path/to/offutt-ctl` when using OpenSSL `< 3.5` so FIPS 204 `offutt-mldsa87.{key,pub}` are generated):

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/generate-keys.sh \
  --out-dir ./titaniumos-keys \
  --bits 4096 \
  --vboot-root-bits 8192 \
  --offutt-ctl /path/to/offutt-ctl

# Protect private keys at rest using PKCS#8 scrypt + AES-256 (in /dev/shm tmpfs) and OpenSSH bcrypt
./src/overlays/overlay-amd64-titanium-repo/scripts/encrypt-keys.sh ./titaniumos-keys
```

## 3. Build Verified Image & Sign Update Payload

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/build-image.sh \
  --cros-root "$(pwd)" \
  --keys-dir ./titaniumos-keys \
  --version 2026.12.06.0 \
  --channel stable
```

`build-image.sh` enforces `--enable-rootfs-verification` (never disabling `dm-verity`), embeds only **public** verification keys inside the image, signs the full image and OTA payload with `ECDSA P-521` (`.sig`) plus detached Offutt hybrid PQC metadata (`ML-DSA-87 + Ed25519 + RSA-4096 + SHA-512`), and optionally publishes the signed full payload directly into an Offutt `catalog.json` when `--catalog` and `--storage-dir` are supplied.

To verify downloaded artifacts offline:

```bash
ssh-keygen -Y verify -f ./titaniumos-keys/release/allowed_signers \
  -I release@titaniumos.org -n titaniumos-images \
  -s titaniumos-2026.12.06.0-amd64-titanium.bin.sig < titaniumos-2026.12.06.0-amd64-titanium.bin
```

## 4. Verify Repository Compliance

Before committing changes to the overlay, Kconfig, or policies:

```bash
python3 scripts/verify-repo.py
```
