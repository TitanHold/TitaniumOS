# Building TitaniumOS (`amd64-titanium`)

## Prerequisites

- Build host running Ubuntu 22.04/24.04 x86_64 with >= 32 GB RAM and >= 200 GB free NVMe space
- ChromiumOS `depot_tools` (`repo`, `cros_sdk`) installed on `PATH`
- OpenSSL 3.x and `offutt-ctl` (from `adpaolucci/Offutt`) for release key generation and catalog publishing

## 1. Sync ChromiumOS + TitaniumOS Manifest

```bash
mkdir -p chromiumos && cd chromiumos
repo init -u https://chromium.googlesource.com/chromiumos/manifest -b stable
mkdir -p .repo/local_manifests
curl -fsSL https://raw.githubusercontent.com/adpaolucci/TitaniumOS/main/manifests/local_manifest.xml \
  -o .repo/local_manifests/titaniumos.xml
repo sync -j"$(nproc)"
```

## 2. Generate Offline Signing Keys

Generate UEFI Secure Boot (`PK`/`KEK`/`db`), `vboot`, and Offutt hybrid `Ed25519 + ML-DSA-87` + `RSA-4096` keys on an offline host (pass `--offutt-ctl /path/to/offutt-ctl` when using OpenSSL `< 3.5` so FIPS 204 `offutt-mldsa87.{key,pub}` are generated):

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/generate-keys.sh \
  --out-dir ./titaniumos-keys \
  --bits 4096 \
  --offutt-ctl /path/to/offutt-ctl
```

## 3. Build Verified Image & Sign Update Payload

```bash
./src/overlays/overlay-amd64-titanium-repo/scripts/build-image.sh \
  --cros-root "$(pwd)" \
  --keys-dir ./titaniumos-keys \
  --version 2026.12.05.0 \
  --channel stable
```

`build-image.sh` enforces `--enable_rootfs_verification` (never disabling `dm-verity`), embeds only the **public** Offutt keys inside the image, and optionally publishes the signed full payload directly into an Offutt `catalog.json` when `--catalog` and `--storage-dir` are supplied.

## 4. Verify Repository Compliance

Before committing changes to the overlay, Kconfig, or policies:

```bash
python3 scripts/verify-repo.py
```
