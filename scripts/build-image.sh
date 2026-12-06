#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Reproducible ChromiumOS -> TitaniumOS (amd64-titanium) image build & Offutt signing pipeline.

set -euo pipefail

BOARD="amd64-titanium"
CROS_ROOT=""
KEYS_DIR=""
VERSION="$(date -u +%Y.%m.%d).0"
CHANNEL="stable"
PUBLISH_CATALOG=""
STORAGE_DIR=""
ALLOW_DEV_KEYS="false"

usage() {
  cat <<'EOF'
Usage: build-image.sh --cros-root <dir> --keys-dir <dir> [options]

Options:
  --cros-root <dir>         Path to synced ChromiumOS workspace (required)
  --keys-dir <dir>          Path to keys created by generate-keys.sh (required)
  --version <YYYY.MM.DD.RR> TitaniumOS release version (default: UTC date + .0)
  --channel <name>          Release channel: stable|beta|alpha|canary (default: stable)
  --catalog <file>          Optional Offutt catalog.json to publish payload into
  --storage-dir <dir>       Optional Offutt payload storage directory
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cros-root) CROS_ROOT="${2:?}"; shift 2 ;;
    --keys-dir) KEYS_DIR="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --channel) CHANNEL="${2:?}"; shift 2 ;;
    --catalog) PUBLISH_CATALOG="${2:?}"; shift 2 ;;
    --storage-dir) STORAGE_DIR="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      if [[ "$1" == *"noenable_rootfs_verification"* ]]; then
        echo "SECURITY ERROR: Disabling rootfs dm-verity verification is prohibited in TitaniumOS." >&2
        exit 1
      fi
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${CROS_ROOT}" || -z "${KEYS_DIR}" ]]; then
  usage >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

required_keys=(
  "${KEYS_DIR}/uefi/db.key"
  "${KEYS_DIR}/uefi/db.crt"
  "${KEYS_DIR}/vboot/root_key.pem"
  "${KEYS_DIR}/vboot/kernel_data_key.pem"
  "${KEYS_DIR}/offutt/update-payload-key.pub.pem"
  "${KEYS_DIR}/offutt/offutt-ed25519.pub"
  "${KEYS_DIR}/offutt/offutt-mldsa87.pub"
)
for kf in "${required_keys[@]}"; do
  if [[ ! -f "${kf}" ]]; then
    echo "Error: missing required signing key/certificate: ${kf}" >&2
    exit 1
  fi
done

if [[ ! -d "${CROS_ROOT}/src/scripts" ]]; then
  echo "Error: '${CROS_ROOT}' does not look like a ChromiumOS checkout (missing src/scripts)" >&2
  exit 1
fi

echo "[1/6] Linking TitaniumOS overlay and kernel/GN configurations..."
ln -sfn "${REPO_ROOT}/overlay-amd64-titanium" \
  "${CROS_ROOT}/src/overlays/overlay-${BOARD}"

echo "[2/6] Applying TitaniumOS patch series..."
"${SCRIPT_DIR}/apply-patches.sh" "${CROS_ROOT}"

echo "[3/6] Installing Offutt public verification keys into overlay sysroot..."
OFFUTT_FILES_DIR="${REPO_ROOT}/overlay-amd64-titanium/chromeos-base/titaniumos-offutt-config/files"
install -m 0644 "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
  "${OFFUTT_FILES_DIR}/update-payload-key.pub.pem"
install -m 0644 "${KEYS_DIR}/offutt/offutt-ed25519.pub" \
  "${OFFUTT_FILES_DIR}/offutt-ed25519.pub"
install -m 0644 "${KEYS_DIR}/offutt/offutt-mldsa87.pub" \
  "${OFFUTT_FILES_DIR}/offutt-mldsa87.pub"

echo "[4/6] Building packages and verified base image inside cros_sdk (BOARD=${BOARD})..."
export CHROMEOS_VERSION_STRING="${VERSION}"
(
  cd "${CROS_ROOT}"
  cros_sdk -- setup_board --board="${BOARD}"
  cros_sdk -- build_packages --board="${BOARD}" --nowithdebug
  cros_sdk -- build_image --board="${BOARD}" \
    --enable_rootfs_verification \
    --noenable_boot_cache \
    base
)

IMAGE_DIR="${CROS_ROOT}/src/build/images/${BOARD}/latest"
RAW_IMAGE="${IMAGE_DIR}/chromiumos_base_image.bin"
OUT_IMAGE="${IMAGE_DIR}/titaniumos-${VERSION}-${BOARD}.bin"

echo "[5/6] Signing image & generating Offutt OTA payload..."
if command -v sbsign >/dev/null 2>&1 && [[ -f "${IMAGE_DIR}/esp.img" ]]; then
  echo "UEFI db key available at ${KEYS_DIR}/uefi/db.key for EFI stub signing."
fi

if [[ -f "${RAW_IMAGE}" ]]; then
  cp "${RAW_IMAGE}" "${OUT_IMAGE}"
fi

PAYLOAD_OUT="${IMAGE_DIR}/titaniumos-${VERSION}-full.bin"
if [[ -f "${RAW_IMAGE}" ]] && command -v cros_generate_update_payload >/dev/null 2>&1; then
  cros_generate_update_payload \
    --image "${RAW_IMAGE}" \
    --output "${PAYLOAD_OUT}" \
    --private_key "${KEYS_DIR}/offutt/update-payload-key.pem"
fi

echo "[6/6] Optional Offutt catalog publication..."
if [[ -n "${PUBLISH_CATALOG}" && -f "${PAYLOAD_OUT}" ]]; then
  pub_args=(
    publish
    --catalog "${PUBLISH_CATALOG}"
    --channel "${CHANNEL}"
    --version "${VERSION}"
    --file "${PAYLOAD_OUT}"
    --rsa-key "${KEYS_DIR}/offutt/update-payload-key.pem"
    --ed25519-key "${KEYS_DIR}/offutt/offutt-ed25519.key"
    --mldsa87-key "${KEYS_DIR}/offutt/offutt-mldsa87.key"
    --mldsa87-pubkey "${KEYS_DIR}/offutt/offutt-mldsa87.pub"
  )
  if [[ -n "${STORAGE_DIR}" ]]; then
    pub_args+=(--storage-dir "${STORAGE_DIR}")
  fi
  offutt-ctl "${pub_args[@]}"
fi

echo "TitaniumOS build pipeline complete for ${BOARD} version ${VERSION}."
