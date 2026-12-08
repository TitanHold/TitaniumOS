#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Packages compressed build logs, manifests, Offutt metadata, verification outputs,
# optional zstd-compressed VHDX, and SHA512SUMS.txt on a GCP TitaniumOS builder VM.

set -euo pipefail

VERSION=""
BUILD_LOG=""
VERIFY_DIR=""
WITH_VHDX="false"
CROS_ROOT="/opt/titaniumos-build/chromiumos"
OFFUTT_OUT="/opt/titaniumos-build/offutt-out"
KEYS_DIR="${KEYS_DIR:-/opt/titaniumos-build/keys-dev}"
OFFUTT_CTL="${OFFUTT_CTL:-}"
OFFUTT_CTL_EXPLICIT=0
OUT_DIR=""

usage() {
  cat <<'EOF'
Usage: package-build-archive.sh --version <YYYY.MM.DD.RR> [options]

Options:
  --version <ver>      Release version string (required)
  --log <path>         Build log file to compress as build.log.zst
  --verify-dir <dir>   Directory from verify-kvm.py containing PNGs/serial/audit logs
  --with-vhdx          Export dynamic VHDX via qemu-img convert, verify, and zstd-compress it
  --cros-root <dir>    ChromiumOS workspace (default: /opt/titaniumos-build/chromiumos)
  --offutt-out <dir>   Offutt catalog dir (default: /opt/titaniumos-build/offutt-out)
  --keys-dir <dir>     Keys directory for catalog verification (default: /opt/titaniumos-build/keys-dev)
  --offutt-ctl <path>  Optional path to offutt-ctl binary
  --out-dir <dir>      Output staging directory (default: /tmp/titaniumos-archive-<ver>)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:?}"; shift 2 ;;
    --log) BUILD_LOG="${2:?}"; shift 2 ;;
    --verify-dir) VERIFY_DIR="${2:?}"; shift 2 ;;
    --with-vhdx) WITH_VHDX="true"; shift ;;
    --cros-root) CROS_ROOT="${2:?}"; shift 2 ;;
    --offutt-out) OFFUTT_OUT="${2:?}"; shift 2 ;;
    --keys-dir) KEYS_DIR="${2:?}"; shift 2 ;;
    --offutt-ctl) OFFUTT_CTL="${2:?}"; OFFUTT_CTL_EXPLICIT=1; shift 2 ;;
    --out-dir) OUT_DIR="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  usage >&2
  exit 2
fi

if [[ ! "${VERSION}" =~ ^[A-Za-z0-9._-]+$ || "${VERSION}" == "." || "${VERSION}" == *".."* ]]; then
  echo "Error: invalid --version '${VERSION}' (allowed: [A-Za-z0-9._-]+ without '..')" >&2
  exit 2
fi

if [[ -z "${OUT_DIR}" ]]; then
  OUT_DIR="/tmp/titaniumos-archive-${VERSION}"
fi

out_norm="${OUT_DIR}"
while [[ "${out_norm}" == */ && "${out_norm}" != "/" ]]; do
  out_norm="${out_norm%/}"
done
home_norm="${HOME:-}"
while [[ "${home_norm}" == */ && "${home_norm}" != "/" ]]; do
  home_norm="${home_norm%/}"
done
if [[ "${OUT_DIR}" =~ ^/+$ ]] \
   || [[ "${out_norm}" == "/" || "${out_norm}" == "." || "${out_norm}" == ".." ]] \
   || [[ "${OUT_DIR}" =~ (^|/)\.\.(/|$) ]] \
   || [[ -n "${home_norm}" && "${out_norm}" == "${home_norm}" ]]; then
  echo "Error: refusing dangerous --out-dir '${OUT_DIR}'" >&2
  exit 2
fi

VHDX_TMP=""
cleanup_tmp() {
  if [[ -n "${VHDX_TMP:-}" ]]; then
    rm -f "${VHDX_TMP}"
  fi
}
trap cleanup_tmp EXIT

IMG_DIR="${CROS_ROOT}/src/build/images/amd64-titanium/latest"
RAW_BIN="${IMG_DIR}/titaniumos-${VERSION}-amd64-titanium.bin"
if [[ ! -f "${RAW_BIN}" ]]; then
  echo "Error: signed disk image not found at ${RAW_BIN}" >&2
  exit 1
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/builds" "${OUT_DIR}/logs" "${OUT_DIR}/verification"

for artifact in \
  "${RAW_BIN}.sig" \
  "${RAW_BIN}.offutt.sig.json" \
  "${IMG_DIR}/titaniumos-${VERSION}-full.bin" \
  "${IMG_DIR}/titaniumos-${VERSION}-full.bin.sig" \
  "${IMG_DIR}/titaniumos-${VERSION}-full.bin.offutt.sig.json"; do
  [[ -f "${artifact}" ]] && cp -f "${artifact}" "${OUT_DIR}/builds/"
done

OVERLAY_REPO="${CROS_ROOT}/src/overlays/overlay-amd64-titanium-repo"
for hb in \
  "${VERIFY_DIR:+${VERIFY_DIR}/hardware-baseline.json}" \
  "${IMG_DIR}/hardware-baseline.json" \
  "${OVERLAY_REPO}/scripts/hardware-baseline.json"; do
  if [[ -n "${hb}" && -f "${hb}" ]]; then
    cp -f "${hb}" "${OUT_DIR}/builds/hardware-baseline.json"
    break
  fi
done

if [[ -z "${OFFUTT_CTL}" ]]; then
  if command -v offutt-ctl >/dev/null 2>&1; then
    OFFUTT_CTL="offutt-ctl"
  elif [[ -x "/opt/titaniumos-build/offutt/target/release/offutt-ctl" ]]; then
    OFFUTT_CTL="/opt/titaniumos-build/offutt/target/release/offutt-ctl"
  fi
fi

if [[ -f "${OFFUTT_OUT}/catalog.json" ]]; then
  cp -f "${OFFUTT_OUT}/catalog.json" "${OUT_DIR}/builds/"
  ed_pub="${KEYS_DIR}/offutt/offutt-ed25519.pub"
  ml_pub="${KEYS_DIR}/offutt/offutt-mldsa87.pub"
  if [[ -n "${OFFUTT_CTL}" ]] && (command -v "${OFFUTT_CTL}" >/dev/null 2>&1 || [[ -x "${OFFUTT_CTL}" ]]) \
     && [[ -f "${ed_pub}" && -f "${ml_pub}" ]]; then
    "${OFFUTT_CTL}" verify-catalog \
      --catalog "${OUT_DIR}/builds/catalog.json" \
      --pubkey "${ed_pub}" \
      --mldsa87-pubkey "${ml_pub}"
  elif [[ "${OFFUTT_CTL_EXPLICIT}" -eq 1 ]]; then
    echo "Error: --offutt-ctl specified but offutt-ctl or Offutt pubkeys missing for catalog verification." >&2
    exit 1
  else
    echo "Notice: skipping offutt-ctl verify-catalog (offutt-ctl or Offutt pubkeys missing)." >&2
  fi
fi

if [[ -n "${BUILD_LOG}" && -f "${BUILD_LOG}" ]]; then
  zstd -T0 -3 -q -f "${BUILD_LOG}" -o "${OUT_DIR}/logs/build.log.zst"
fi

if [[ -n "${VERIFY_DIR}" && -d "${VERIFY_DIR}" ]]; then
  for logf in "${VERIFY_DIR}"/*.log "${VERIFY_DIR}/encstateful-audit.txt"; do
    [[ -f "${logf}" ]] && cp -f "${logf}" "${OUT_DIR}/logs/"
  done
  for pngf in "${VERIFY_DIR}"/*.png; do
    [[ -f "${pngf}" ]] && cp -f "${pngf}" "${OUT_DIR}/verification/"
  done
fi

if [[ "${WITH_VHDX}" == "true" ]]; then
  VHDX_TMP="${OUT_DIR}/builds/titaniumos-${VERSION}-amd64-titanium.vhdx"
  qemu-img convert -f raw -O vhdx -o subformat=dynamic "${RAW_BIN}" "${VHDX_TMP}"
  qemu-img check "${VHDX_TMP}"
  zstd -T0 -3 -q -f "${VHDX_TMP}" -o "${VHDX_TMP}.zst"
  rm -f "${VHDX_TMP}"
  VHDX_TMP=""
fi

GIT_SHA=""
if [[ -f "${OVERLAY_REPO}/.titaniumos-git-head" ]]; then
  GIT_SHA="$(tr -d '[:space:]' < "${OVERLAY_REPO}/.titaniumos-git-head")"
fi
if [[ -z "${GIT_SHA}" ]]; then
  GIT_SHA="$(git -C "${OVERLAY_REPO}" rev-parse HEAD 2>/dev/null || echo unknown)"
fi
python3 - "${VERSION}" "${GIT_SHA}" "${OUT_DIR}" <<'PY'
import json, pathlib, sys
ver, sha, out = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
files = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
manifest = {
    "version": ver,
    "tag": f"{ver}-gcp-hyperv",
    "git_commit": sha,
    "files": files,
}
(out / "builds" / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY

(
  cd "${OUT_DIR}"
  find . -type f ! -name "SHA512SUMS.txt" -print0 | LC_ALL=C sort -z | xargs -0 sha512sum | sed 's|  \./|  |' > "${OUT_DIR}/SHA512SUMS.txt"
)

echo "Packaged archive bundle at ${OUT_DIR}:"
du -sh "${OUT_DIR}"/*
