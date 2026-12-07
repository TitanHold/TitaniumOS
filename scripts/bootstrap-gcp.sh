#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Idempotent GCP build VM bootstrap for TitaniumOS (amd64-titanium).
# Resolves upstream git-repo limitations with SHA-256 TitaniumOS git objects
# and tag-pinned dependencies (GrapheneOS/hardened_malloc).

set -euo pipefail

WORK_DIR="/opt/titaniumos-build"
CROS_BRANCH="stable"
TITANIUMOS_URL="https://github.com/adpaolucci/TitaniumOS.git"
TITANIUMOS_BRANCH="main"
HARDENED_MALLOC_URL="https://github.com/GrapheneOS/hardened_malloc.git"
HARDENED_MALLOC_REF="refs/tags/13"
OFFUTT_URL="https://github.com/adpaolucci/Offutt.git"
JOBS="$(nproc)"

usage() {
  cat <<'EOF'
Usage: bootstrap-gcp.sh [options]

Options:
  --work-dir <dir>         Root build directory (default: /opt/titaniumos-build)
  --branch <cros-branch>   Upstream ChromiumOS manifest branch (default: stable)
  --titaniumos-url <url>   TitaniumOS Git URL (default: https://github.com/adpaolucci/TitaniumOS.git)
  --titaniumos-branch <r>  TitaniumOS branch/ref (default: main)
  --jobs <N>               Parallel repo sync jobs (default: nproc)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --work-dir) WORK_DIR="${2:?}"; shift 2 ;;
    --branch) CROS_BRANCH="${2:?}"; shift 2 ;;
    --titaniumos-url) TITANIUMOS_URL="${2:?}"; shift 2 ;;
    --titaniumos-branch) TITANIUMOS_BRANCH="${2:?}"; shift 2 ;;
    --jobs) JOBS="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "${WORK_DIR}" "${WORK_DIR}/chromiumos" "${WORK_DIR}/offutt-out/payloads"

# Ensure local hostname resolves to avoid repeated chromite DNS lookup warnings.
HOST_NAME="$(hostname)"
if ! grep -qE "[[:space:]]${HOST_NAME}([[:space:]]|\$)" /etc/hosts 2>/dev/null; then
  if command -v sudo >/dev/null 2>&1; then
    printf '127.0.1.1 %s\n' "${HOST_NAME}" | sudo tee -a /etc/hosts >/dev/null || true
  fi
fi

if [[ ! -d "${WORK_DIR}/depot_tools/.git" ]]; then
  git clone --depth=1 https://chromium.googlesource.com/chromium/tools/depot_tools.git "${WORK_DIR}/depot_tools"
fi
export PATH="${WORK_DIR}/depot_tools:${HOME}/.cargo/bin:${PATH}"

if [[ ! -x "${WORK_DIR}/offutt/target/release/offutt-ctl" ]]; then
  if [[ ! -d "${WORK_DIR}/offutt/.git" ]]; then
    git clone "${OFFUTT_URL}" "${WORK_DIR}/offutt"
  fi
  cargo build --release --manifest-path "${WORK_DIR}/offutt/Cargo.toml"
fi

if [[ ! -f "${WORK_DIR}/keys-dev/offutt/offutt-mldsa87.pub" ]]; then
  mkdir -p "${WORK_DIR}/keys-dev"
  chmod 700 "${WORK_DIR}/keys-dev"
fi

cd "${WORK_DIR}/chromiumos"
if [[ ! -d ".repo/manifests" ]]; then
  repo init \
    -u https://chromium.googlesource.com/chromiumos/manifest.git \
    --repo-url https://chromium.googlesource.com/external/repo.git \
    -b "${CROS_BRANCH}" \
    --depth=1
fi

# Keep local_manifests free of SHA-256 and refs/tags/* projects so repo sync succeeds cleanly.
rm -f .repo/local_manifests/titaniumos.xml
repo sync -c --no-tags -j"${JOBS}"

OVERLAY_DIR="${WORK_DIR}/chromiumos/src/overlays/overlay-amd64-titanium-repo"
if [[ ! -d "${OVERLAY_DIR}/.git" ]]; then
  rm -rf "${OVERLAY_DIR}"
  git clone --branch "${TITANIUMOS_BRANCH}" "${TITANIUMOS_URL}" "${OVERLAY_DIR}"
fi

HM_DIR="${WORK_DIR}/chromiumos/src/third_party/hardened_malloc"
if [[ ! -d "${HM_DIR}/.git" ]]; then
  rm -rf "${HM_DIR}"
  git clone --depth=1 --branch 13 "${HARDENED_MALLOC_URL}" "${HM_DIR}" 2>/dev/null || {
    git clone "${HARDENED_MALLOC_URL}" "${HM_DIR}"
    git -C "${HM_DIR}" checkout "${HARDENED_MALLOC_REF}"
  }
fi

if [[ ! -f "${WORK_DIR}/keys-dev/offutt/offutt-mldsa87.pub" ]]; then
  bash "${OVERLAY_DIR}/scripts/generate-keys.sh" \
    --out-dir "${WORK_DIR}/keys-dev" \
    --offutt-ctl "${WORK_DIR}/offutt/target/release/offutt-ctl"
fi

if [[ ! -d "${WORK_DIR}/chromiumos/chroot/etc" ]]; then
  cros_sdk --create
fi

echo "TitaniumOS GCP bootstrap complete at ${WORK_DIR}."
