#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Deterministic build configuration (release tags pin exact manifest revisions)
# for ChromiumOS -> TitaniumOS (amd64-titanium) image builds & Offutt signing.

set -euo pipefail

BOARD="amd64-titanium"
CROS_ROOT=""
CHROME_ROOT="${CHROME_ROOT:-}"
KEYS_DIR=""
VERSION="$(date -u +%Y.%m.%d).0"
CHANNEL="stable"
PUBLISH_CATALOG=""
STORAGE_DIR=""
OFFUTT_CTL="${OFFUTT_CTL:-}"
JOBS=""
WITH_DEBUG="false"
REUSE_EXISTING_IMAGE="false"
RELEASE_IDENTITY="release@titaniumos.org"
ENABLE_HYPERV="false"
PROFILE="base"
OTA_TEST_CA=""
NO_DEBUG_EXPLICIT="false"

usage() {
  cat <<'EOF'
Usage: build-image.sh --cros-root <dir> --keys-dir <dir> [options]

Options:
  --cros-root <dir>         Path to synced ChromiumOS workspace (required)
  --chrome-root <dir>       Optional local Chromium source root (must contain src/)
  --keys-dir <dir>          Path to keys created by generate-keys.sh (required)
  --version <YYYY.MM.DD.RR> TitaniumOS release version (default: UTC date + .0)
  --channel <name>          Release channel: stable|beta|alpha|canary (default: stable)
  --catalog <file>          Optional Offutt catalog.json to publish payload into
  --storage-dir <dir>       Optional Offutt payload storage directory
  --offutt-ctl <path>       Optional path to offutt-ctl binary
  --jobs <N>                Optional parallel build jobs (--jobs / MAKEOPTS=-jN)
  --withdebug               Build with debug binpkgs enabled (default: --no-withdebug)
  --reuse-existing-image    Skip [4/6] and sign existing chromiumos_base_image.bin
  --release-identity <mail> OpenSSH allowed_signers principal (default: release@titaniumos.org)
  --profile <name>          Portage board profile: base|appliance|dev-autologin (default: base)
  --dev-autologin           Shortcut for --profile dev-autologin (headless VM/CI testing only)
  --hyperv                  Enable Hyper-V guest drivers + SimpleDRM/serial console for VM testing
  --ota-test-ca <pem>       Dev-only KVM OTA test CA PEM (requires --profile dev-autologin and --withdebug)

Environment:
  TITANIUMOS_KEY_PASSPHRASE_FD    File descriptor supplying passphrase for encrypted signing keys
  TITANIUMOS_KEY_PASSPHRASE_FILE  File path supplying passphrase for encrypted signing keys
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cros-root) CROS_ROOT="${2:?}"; shift 2 ;;
    --chrome-root) CHROME_ROOT="${2:?}"; shift 2 ;;
    --keys-dir) KEYS_DIR="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --channel) CHANNEL="${2:?}"; shift 2 ;;
    --catalog) PUBLISH_CATALOG="${2:?}"; shift 2 ;;
    --storage-dir) STORAGE_DIR="${2:?}"; shift 2 ;;
    --offutt-ctl) OFFUTT_CTL="${2:?}"; shift 2 ;;
    --jobs) JOBS="${2:?}"; shift 2 ;;
    --withdebug) WITH_DEBUG="true"; shift ;;
    --no-debug|--no-withdebug) WITH_DEBUG="false"; NO_DEBUG_EXPLICIT="true"; shift ;;
    --reuse-existing-image) REUSE_EXISTING_IMAGE="true"; shift ;;
    --release-identity) RELEASE_IDENTITY="${2:?}"; shift 2 ;;
    --profile) PROFILE="${2:?}"; shift 2 ;;
    --dev-autologin) PROFILE="dev-autologin"; shift ;;
    --hyperv) ENABLE_HYPERV="true"; shift ;;
    --ota-test-ca) OTA_TEST_CA="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      if [[ "$1" == *"noenable_rootfs_verification"* || "$1" == *"no-enable-rootfs-verification"* ]]; then
        echo "SECURITY ERROR: Disabling rootfs dm-verity verification is prohibited in TitaniumOS." >&2
        exit 1
      fi
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -n "${OTA_TEST_CA}" ]]; then
  if [[ "${PROFILE}" != "dev-autologin" || "${WITH_DEBUG}" != "true" || "${NO_DEBUG_EXPLICIT}" == "true" ]]; then
    echo "SECURITY ERROR: --ota-test-ca is strictly restricted to '--profile dev-autologin --withdebug' (never base, appliance, or non-debug builds)." >&2
    exit 1
  fi
  if [[ ! -f "${OTA_TEST_CA}" ]]; then
    echo "Error: --ota-test-ca file does not exist: ${OTA_TEST_CA}" >&2
    exit 1
  fi
fi

if [[ -z "${CROS_ROOT}" || -z "${KEYS_DIR}" ]]; then
  usage >&2
  exit 2
fi

if [[ -n "${JOBS}" && ! "${JOBS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --jobs must be a positive integer (got '${JOBS}')" >&2
  exit 2
fi
if [[ ! "${VERSION}" =~ ^[A-Za-z0-9._-]+$ || "${VERSION}" == *".."* ]]; then
  echo "Error: --version contains invalid characters (got '${VERSION}')" >&2
  exit 2
fi
case "${CHANNEL}" in
  stable|beta|alpha|canary) ;;
  *)
    echo "Error: --channel must be stable|beta|alpha|canary (got '${CHANNEL}')" >&2
    exit 2
    ;;
esac
case "${PROFILE}" in
  base|appliance|dev-autologin) ;;
  *)
    echo "Error: --profile must be base|appliance|dev-autologin (got '${PROFILE}')" >&2
    exit 2
    ;;
esac

if [[ ! -d "${CROS_ROOT}" ]]; then
  echo "Error: --cros-root directory does not exist: ${CROS_ROOT}" >&2
  exit 1
fi
if [[ ! -d "${KEYS_DIR}" ]]; then
  echo "Error: --keys-dir directory does not exist: ${KEYS_DIR}" >&2
  exit 1
fi

CROS_ROOT="$(cd "${CROS_ROOT}" && pwd)"
if [[ -n "${CHROME_ROOT}" ]]; then
  if [[ ! -d "${CHROME_ROOT}/src" ]]; then
    echo "Error: --chrome-root directory does not contain src/: ${CHROME_ROOT}" >&2
    exit 1
  fi
  CHROME_ROOT="$(cd "${CHROME_ROOT}" && pwd)"
elif [[ -d "/opt/titaniumos-build/chrome_root/src" ]]; then
  CHROME_ROOT="/opt/titaniumos-build/chrome_root"
elif [[ -d "${CROS_ROOT}/../chrome_root/src" ]]; then
  CHROME_ROOT="$(cd "${CROS_ROOT}/../chrome_root" && pwd)"
fi
KEYS_DIR="$(cd "${KEYS_DIR}" && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

required_keys=(
  "${KEYS_DIR}/uefi/db.key"
  "${KEYS_DIR}/uefi/db.crt"
  "${KEYS_DIR}/vboot/root_key.pem"
  "${KEYS_DIR}/vboot/kernel_data_key.pem"
  "${KEYS_DIR}/release/id_ecdsa"
  "${KEYS_DIR}/release/allowed_signers"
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

if [[ -z "${OFFUTT_CTL}" ]] && command -v offutt-ctl >/dev/null 2>&1; then
  OFFUTT_CTL="offutt-ctl"
fi

if [[ -n "${PUBLISH_CATALOG}" ]]; then
  if [[ -z "${OFFUTT_CTL}" ]] || { ! command -v "${OFFUTT_CTL}" >/dev/null 2>&1 && [[ ! -x "${OFFUTT_CTL}" ]]; }; then
    echo "Error: --catalog requires offutt-ctl (pass --offutt-ctl <path> or install on PATH)." >&2
    exit 1
  fi
  for cat_kf in \
    "${KEYS_DIR}/offutt/update-payload-key.pem" \
    "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
    "${KEYS_DIR}/offutt/offutt-ed25519.key" \
    "${KEYS_DIR}/offutt/offutt-mldsa87.key" \
    "${KEYS_DIR}/offutt/offutt-mldsa87.pub"; do
    if [[ ! -f "${cat_kf}" ]]; then
      echo "Error: --catalog requires Offutt key file: ${cat_kf}" >&2
      exit 1
    fi
  done
fi

SIGNING_STAGE_DIR="${CROS_ROOT}/.cache/titaniumos-signing"
OTA_TEST_CA_STAGE="${CROS_ROOT}/.cache/titaniumos-ota-test-ca.pem"
PASS_TMPDIR=""
HAS_KEY_PASSPHRASE="false"
OPENSSL_PASSIN_ARGS=()

cleanup_staging() {
  rm -rf "${SIGNING_STAGE_DIR}" "${OTA_TEST_CA_STAGE}"
  if [[ -n "${PASS_TMPDIR:-}" && -d "${PASS_TMPDIR}" ]]; then
    local f
    while IFS= read -r -d '' f; do
      if command -v shred >/dev/null 2>&1; then
        shred -u "${f}" 2>/dev/null || rm -f "${f}"
      else
        rm -f "${f}"
      fi
    done < <(find "${PASS_TMPDIR}" -type f -print0 2>/dev/null || true)
    rm -rf "${PASS_TMPDIR}"
  fi
}
trap cleanup_staging EXIT

rm -f "${OTA_TEST_CA_STAGE}"
OTA_CHROOT_ENV_VAL=""
if [[ -n "${OTA_TEST_CA}" ]]; then
  mkdir -p "${CROS_ROOT}/.cache"
  install -m 0644 "${OTA_TEST_CA}" "${OTA_TEST_CA_STAGE}"
  OTA_CHROOT_ENV_VAL="/mnt/host/source/.cache/titaniumos-ota-test-ca.pem"
fi

init_key_passphrase() {
  local fd_val="${TITANIUMOS_KEY_PASSPHRASE_FD:-}"
  local file_val="${TITANIUMOS_KEY_PASSPHRASE_FILE:-}"
  if [[ -n "${fd_val}" && -n "${file_val}" ]]; then
    echo "Error: set only one of TITANIUMOS_KEY_PASSPHRASE_FD or TITANIUMOS_KEY_PASSPHRASE_FILE." >&2
    exit 2
  fi
  local key_pass=""
  if [[ -n "${fd_val}" ]]; then
    if [[ ! "${fd_val}" =~ ^[0-9]+$ ]]; then
      echo "Error: TITANIUMOS_KEY_PASSPHRASE_FD must be a numeric file descriptor (got '${fd_val}')." >&2
      exit 2
    fi
    IFS= read -r -u "${fd_val}" key_pass || [[ -n "${key_pass}" ]]
    HAS_KEY_PASSPHRASE="true"
  elif [[ -n "${file_val}" ]]; then
    if [[ ! -f "${file_val}" || ! -r "${file_val}" ]]; then
      echo "Error: TITANIUMOS_KEY_PASSPHRASE_FILE is missing or unreadable: ${file_val}" >&2
      exit 1
    fi
    IFS= read -r key_pass < "${file_val}" || [[ -n "${key_pass}" ]]
    key_pass="${key_pass%$'\r'}"
    HAS_KEY_PASSPHRASE="true"
  fi

  if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]]; then
    local shm_dir="${TITANIUMOS_SHM_DIR:-/dev/shm}"
    if [[ -d "${shm_dir}" && -w "${shm_dir}" ]]; then
      PASS_TMPDIR="$(mktemp -d "${shm_dir%/}/titaniumos-pass.XXXXXXXXXX")"
    elif [[ "${TITANIUMOS_ALLOW_DISK_TMP:-false}" == "true" ]]; then
      PASS_TMPDIR="$(mktemp -d)"
      echo "Warning: ${shm_dir} unavailable; using disk-backed temp dir ${PASS_TMPDIR} (TITANIUMOS_ALLOW_DISK_TMP=true)." >&2
    else
      echo "Error: ${shm_dir} is not writable; refusing to stage plaintext signing keys/passphrase on disk (set TITANIUMOS_ALLOW_DISK_TMP=true to override)." >&2
      exit 1
    fi
    chmod 0700 "${PASS_TMPDIR}"
    (
      umask 077
      printf '%s\n' "${key_pass}" > "${PASS_TMPDIR}/passphrase"
    )
    chmod 0600 "${PASS_TMPDIR}/passphrase"
    unset key_pass
    local quoted_pw
    quoted_pw="$(printf '%q' "${PASS_TMPDIR}/passphrase")"
    cat > "${PASS_TMPDIR}/askpass.sh" <<EOF
#!/usr/bin/env bash
exec head -n 1 ${quoted_pw}
EOF
    chmod 0700 "${PASS_TMPDIR}/askpass.sh"
    OPENSSL_PASSIN_ARGS=(-passin "file:${PASS_TMPDIR}/passphrase")
  fi
}

init_key_passphrase

# Resolve the Offutt Ed25519 signing key for offutt-ctl. encrypt-keys.sh wraps
# OpenSSL-generated PKCS#8 Ed25519 keys as "BEGIN ENCRYPTED PRIVATE KEY", which
# offutt-ctl cannot parse, so decrypt it transiently into PASS_TMPDIR (tmpfs,
# 0600, wiped on EXIT) exactly like update-payload-key.pem.
resolve_offutt_ed25519_key() {
  OFFUTT_ED_KEY="${KEYS_DIR}/offutt/offutt-ed25519.key"
  if [[ -f "${OFFUTT_ED_KEY}" ]] && grep -q "BEGIN ENCRYPTED PRIVATE KEY" "${OFFUTT_ED_KEY}"; then
    if [[ "${HAS_KEY_PASSPHRASE}" != "true" ]]; then
      echo "Error: ${OFFUTT_ED_KEY} is encrypted; set TITANIUMOS_KEY_PASSPHRASE_FD or TITANIUMOS_KEY_PASSPHRASE_FILE." >&2
      exit 1
    fi
    local dec="${PASS_TMPDIR}/offutt-ed25519.key"
    if [[ ! -f "${dec}" ]]; then
      (umask 077 && openssl pkey -in "${KEYS_DIR}/offutt/offutt-ed25519.key" "${OPENSSL_PASSIN_ARGS[@]}" -out "${dec}")
    fi
    OFFUTT_ED_KEY="${dec}"
  fi
}

echo "[1/6] Linking TitaniumOS overlay (relative symlink for cros_sdk)..."
OVERLAY_SRC="${REPO_ROOT}/overlay-amd64-titanium"
if [[ ! -d "${OVERLAY_SRC}/profiles/${PROFILE}" ]]; then
  echo "Error: unknown board profile '${PROFILE}' (expected ${OVERLAY_SRC}/profiles/${PROFILE})" >&2
  exit 1
fi
OVERLAY_LINK="${CROS_ROOT}/src/overlays/overlay-${BOARD}"
if command -v realpath >/dev/null 2>&1; then
  OVERLAY_REL="$(realpath --relative-to="${CROS_ROOT}/src/overlays" "${OVERLAY_SRC}")"
else
  OVERLAY_REL="$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "${OVERLAY_SRC}" "${CROS_ROOT}/src/overlays")"
fi
ln -sfn "${OVERLAY_REL}" "${OVERLAY_LINK}"

echo "[2/6] Applying TitaniumOS patch series..."
"${SCRIPT_DIR}/apply-patches.sh" "${CROS_ROOT}"
CHROME_PATCHES=()
SERIES_FILE="${REPO_ROOT}/patches/chromiumos/SERIES"
if [[ -f "${SERIES_FILE}" ]]; then
  while read -r p_target p_file; do
    [[ -z "${p_target}" || "${p_target}" == \#* ]] && continue
    if [[ "${p_target}" == "src/third_party/chromium/src" && -f "${REPO_ROOT}/patches/chromiumos/${p_file}" ]]; then
      CHROME_PATCHES+=("${REPO_ROOT}/patches/chromiumos/${p_file}")
    fi
  done < "${SERIES_FILE}"
fi
if [[ -n "${CHROME_ROOT}" && -d "${CHROME_ROOT}/src" && "${#CHROME_PATCHES[@]}" -gt 0 ]]; then
  echo "Applying Chromium local-source patch series (${#CHROME_PATCHES[@]} patch(es) to ${CHROME_ROOT}/src)..."
  all_applied=true
  for cp in "${CHROME_PATCHES[@]}"; do
    if ! git -C "${CHROME_ROOT}/src" apply --reverse --check "${cp}" >/dev/null 2>&1; then
      all_applied=false
      break
    fi
  done
  if [[ "${all_applied}" == "true" ]]; then
    echo "  (all Chromium patches already applied; skipping)"
  else
    git -C "${CHROME_ROOT}/src" reset --hard HEAD
    for cp in "${CHROME_PATCHES[@]}"; do
      echo "  - $(basename "${cp}")"
      git -C "${CHROME_ROOT}/src" apply --check "${cp}"
      git -C "${CHROME_ROOT}/src" apply "${cp}"
    done
  fi
fi

echo "[3/6] Staging Offutt public verification keys & board hardening configs..."
OFFUTT_STAGE_DIR="${CROS_ROOT}/.cache/titaniumos-offutt-keys"
mkdir -p "${OFFUTT_STAGE_DIR}"
install -m 0644 "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
  "${OFFUTT_STAGE_DIR}/update-payload-key.pub.pem"
install -m 0644 "${KEYS_DIR}/offutt/offutt-ed25519.pub" \
  "${OFFUTT_STAGE_DIR}/offutt-ed25519.pub"
install -m 0644 "${KEYS_DIR}/offutt/offutt-mldsa87.pub" \
  "${OFFUTT_STAGE_DIR}/offutt-mldsa87.pub"

KCONFIG_SRC="${REPO_ROOT}/kernel/configs/titaniumos-amd64-hardening.config"
KCONFIG_HW_SRC="${REPO_ROOT}/kernel/configs/titaniumos-amd64-hardware.config"
KCONFIG_HYPERV_SRC="${REPO_ROOT}/kernel/configs/titaniumos-hyperv.config"
KCONFIG_STAGE="${CROS_ROOT}/.cache/titaniumos-kernel-hardening.config"
if [[ -f "${KCONFIG_SRC}" ]]; then
  install -m 0644 "${KCONFIG_SRC}" "${KCONFIG_STAGE}"
  if [[ -f "${KCONFIG_HW_SRC}" ]]; then
    printf '\n' >> "${KCONFIG_STAGE}"
    cat "${KCONFIG_HW_SRC}" >> "${KCONFIG_STAGE}"
  fi
  if [[ "${ENABLE_HYPERV}" == "true" && -f "${KCONFIG_HYPERV_SRC}" ]]; then
    printf '\n' >> "${KCONFIG_STAGE}"
    cat "${KCONFIG_HYPERV_SRC}" >> "${KCONFIG_STAGE}"
  fi
fi

KPATCH_SRC_DIR="${REPO_ROOT}/kernel/patches"
KPATCH_STAGE_DIR="${CROS_ROOT}/.cache/titaniumos-kernel-patches"
rm -rf "${KPATCH_STAGE_DIR}"
if [[ -d "${KPATCH_SRC_DIR}" ]]; then
  mkdir -p "${KPATCH_STAGE_DIR}"
  for kp in "${KPATCH_SRC_DIR}"/*.patch; do
    [[ -f "${kp}" ]] || continue
    install -m 0644 "${kp}" "${KPATCH_STAGE_DIR}/$(basename "${kp}")"
  done
fi

GN_ARGS_FILE="${REPO_ROOT}/gn/chromium-titanium.args"
EXTRA_GN_ARGS_VAL=""
if [[ -f "${GN_ARGS_FILE}" ]]; then
  EXTRA_GN_ARGS_VAL="$(sed -e 's/#.*//' -e 's/[[:space:]]*=[[:space:]]*/=/g' "${GN_ARGS_FILE}" | awk 'NF {printf "%s ", $0}')"
  EXTRA_GN_ARGS_VAL="${EXTRA_GN_ARGS_VAL% }"
fi

CMDLINE_FILE="${REPO_ROOT}/kernel/cmdline-hardening.txt"
HARDENED_BOOT_ARGS=""
if [[ -f "${CMDLINE_FILE}" ]]; then
  if [[ "${ENABLE_HYPERV}" == "true" ]]; then
    HARDENED_BOOT_ARGS="$(sed -e 's/#.*//' "${CMDLINE_FILE}" | awk 'NF && $0 != "iommu=force" {printf "%s ", $0}')"
    HARDENED_BOOT_ARGS="${HARDENED_BOOT_ARGS}console=ttyS0,115200n8"
  else
    HARDENED_BOOT_ARGS="$(sed -e 's/#.*//' "${CMDLINE_FILE}" | awk 'NF {printf "%s ", $0}')"
    HARDENED_BOOT_ARGS="${HARDENED_BOOT_ARGS% }"
  fi
fi

if [[ "${REUSE_EXISTING_IMAGE}" == "true" ]]; then
  EXISTING_RAW_IMAGE="${CROS_ROOT}/src/build/images/${BOARD}/latest/chromiumos_base_image.bin"
  if [[ ! -f "${EXISTING_RAW_IMAGE}" ]]; then
    echo "Error: --reuse-existing-image set but image not found: ${EXISTING_RAW_IMAGE}" >&2
    exit 1
  fi
  echo "[4/6] Reusing existing base image at ${EXISTING_RAW_IMAGE} (skipping build)..."
else
  echo "[4/6] Configuring board, Portage hooks, packages, and verified base image inside cros_sdk (BOARD=${BOARD})..."
  (
    cd "${CROS_ROOT}"
    echo "Configuring board ${BOARD} with Portage profile '${PROFILE}'..."
    cros_sdk -- env CHROMEOS_VERSION_STRING="${VERSION}" \
      setup_board --board="${BOARD}" --profile="${PROFILE}" --regen-configs

    # Enable cros-workon for patched platform2 packages so Portage compiles the
    # patched working tree rather than upstream CROS_WORKON_COMMIT snapshots.
    workon_pkgs=(
      chromeos-base/cryptohome
      chromeos-base/chromeos-login
      chromeos-base/libhwsec
      chromeos-base/update_engine
      chromeos-base/metrics
      chromeos-base/shill
      chromeos-base/cros-disks
    )
    if [[ -d "${CROS_ROOT}/src/platform/vboot_reference" ]]; then
      workon_pkgs+=(chromeos-base/vboot_reference)
    fi
    if [[ "${PROFILE}" != "appliance" ]] && ! grep -qx 'chromeos-base/vm_host_tools' "${OVERLAY_SRC}/profiles/base/package.mask" 2>/dev/null; then
      workon_pkgs+=(chromeos-base/vm_host_tools)
    else
      cros_sdk -- cros workon --board="${BOARD}" stop chromeos-base/vm_host_tools >/dev/null 2>&1 || true
      cros_sdk -- "emerge-${BOARD}" --unmerge --quiet \
        chromeos-base/vm_host_tools chromeos-base/crosvm chromeos-base/chunnel \
        chromeos-base/seneschal chromeos-base/termina-dlc >/dev/null 2>&1 || true
    fi
    cros_sdk -- cros workon --board="${BOARD}" start "${workon_pkgs[@]}"

    if [[ -d "${CROS_ROOT}/src/third_party/mesa-reven" ]]; then
      cros_sdk -- cros workon --board="${BOARD}" start media-libs/mesa-reven
    fi

    # Keep media-libs/minigbm out of cros-workon during cros build-packages so Portage
    # reuses cached chromeos-chrome binpkgs instead of rebuilding Chromium from source.
    cros_sdk -- cros workon --board="${BOARD}" stop media-libs/minigbm >/dev/null 2>&1 || true

    # Wire Offutt public key staging dir and Chromium GN hardening args via Portage
    # /build/${BOARD}/etc/portage/package.env/ + env/ without mutating tracked repo files.
    cros_sdk -- sudo mkdir -p \
      "/build/${BOARD}/etc/portage/env" \
      "/build/${BOARD}/etc/portage/package.env"
    if [[ "${WITH_DEBUG}" == "true" ]]; then
      cros_sdk -- sudo rm -f "/build/${BOARD}/etc/portage/package.use/titaniumos-debug.conf"
    else
      cros_sdk -- sudo mkdir -p "/build/${BOARD}/etc/portage/package.use"
      printf '*/* -cros-debug\n' | \
        cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/package.use/titaniumos-debug.conf" >/dev/null
    fi
    if [[ -n "${CHROME_ROOT}" && -d "${CHROME_ROOT}/src" ]]; then
      cros_sdk -- sudo mkdir -p "/build/${BOARD}/etc/portage/package.use"
      printf 'chromeos-base/chromeos-chrome -build_tests\n' | \
        cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/package.use/titaniumos-chrome.conf" >/dev/null
    else
      cros_sdk -- sudo rm -f "/build/${BOARD}/etc/portage/package.use/titaniumos-chrome.conf"
    fi

    printf 'TITANIUMOS_OFFUTT_KEYS_DIR="/mnt/host/source/.cache/titaniumos-offutt-keys"\n' | \
      cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/env/titaniumos-offutt-config.conf" >/dev/null

    package_env_content="chromeos-base/titaniumos-offutt-config titaniumos-offutt-config.conf"
    printf 'CROS_WORKON_OUTOFTREE_BUILD="0"\n' | \
      cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/env/titaniumos-kernel.conf" >/dev/null
    package_env_content+=$'\n'"sys-kernel/chromeos-kernel-6_6 titaniumos-kernel.conf"
    if [[ -n "${EXTRA_GN_ARGS_VAL}" ]]; then
      escaped_gn_args="${EXTRA_GN_ARGS_VAL//\\/\\\\}"
      escaped_gn_args="${escaped_gn_args//\"/\\\"}"
      escaped_gn_args="${escaped_gn_args//\$/\\\$}"
      printf 'EXTRA_GN_ARGS="%s"\n' "${escaped_gn_args}" | \
        cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/env/chromeos-chrome.conf" >/dev/null
      package_env_content+=$'\n'"chromeos-base/chromeos-chrome chromeos-chrome.conf"
    fi
    printf '%s\n' "${package_env_content}" | \
      cros_sdk -- sudo tee "/build/${BOARD}/etc/portage/package.env/titaniumos.conf" >/dev/null

    if [[ -f "${KCONFIG_STAGE}" || -d "${KPATCH_STAGE_DIR}" ]]; then
      cros_sdk -- sudo python3 - "${BOARD}" <<'PY'
import pathlib, re, sys
board = sys.argv[1]
p = pathlib.Path(f"/build/{board}/etc/portage/bashrc")
text = p.read_text(encoding="utf-8") if p.exists() else ""
text = re.sub(r"\n?# TITANIUMOS_KERNEL_HARDENING_HOOK_BEGIN\b.*?# TITANIUMOS_KERNEL_HARDENING_HOOK_END\n?", "\n", text, flags=re.S)
text = re.sub(r"\n?# TITANIUMOS_KERNEL_HARDENING_HOOK\b.*?\n\}\n?", "\n", text, flags=re.S)
hook = """# TITANIUMOS_KERNEL_HARDENING_HOOK_BEGIN
pre_src_unpack() {
  if [[ "${CATEGORY:-}" == "sys-kernel" && "${PN:-}" == chromeos-kernel-* ]]; then
    CROS_WORKON_OUTOFTREE_BUILD=0
  fi
}

post_src_prepare() {
  if [[ "${CATEGORY:-}" == "sys-kernel" && "${PN:-}" == chromeos-kernel-* ]]; then
    local pdir="/mnt/host/source/.cache/titaniumos-kernel-patches"
    if [[ -d "${pdir}" ]]; then
      local p
      for p in "${pdir}"/*.patch; do
        [[ -f "${p}" ]] || continue
        einfo "Applying TitaniumOS kernel patch: ${p}"
        patch -d "${S}" -p1 -N --batch < "${p}" || die "Failed to apply kernel patch ${p}"
      done
    fi
  fi
}

post_src_configure() {
  if [[ "${CATEGORY:-}" == "sys-kernel" && "${PN:-}" == chromeos-kernel-* ]]; then
    local frag="/mnt/host/source/.cache/titaniumos-kernel-hardening.config"
    local build_cfg
    build_cfg="$(cros-workon_get_build_dir)/.config"
    if [[ -f "${frag}" && -f "${build_cfg}" ]]; then
      einfo "Applying TitaniumOS kernel hardening fragment: ${frag}"
      cat "${frag}" >> "${build_cfg}" || die
      kmake olddefconfig || die
    fi
  fi
}
# TITANIUMOS_KERNEL_HARDENING_HOOK_END
"""
new_text = (text.rstrip("\n") + "\n\n" + hook) if text.strip() else hook
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(new_text, encoding="utf-8")
PY
    fi

    build_pkg_env=(
      CHROMEOS_VERSION_STRING="${VERSION}"
    )
    build_pkg_args=(
      --board="${BOARD}"
      --skip-setup-board
      --no-withdev
      --no-withtest
      --no-withautotest
      --no-withfactory
    )
    if [[ "${WITH_DEBUG}" == "true" ]]; then
      build_pkg_args+=(--withdebug)
    else
      build_pkg_args+=(--no-withdebug)
    fi
    if [[ -n "${JOBS}" ]]; then
      build_pkg_env+=(MAKEOPTS="-j${JOBS}")
      build_pkg_args+=(--jobs="${JOBS}")
    fi

    cros_sdk -- env "${build_pkg_env[@]}" \
      cros build-packages "${build_pkg_args[@]}"

    rebuild_dirty_tree_pkg() {
      local pkg_atom="$1"
      local tbz_rel="$2"
      local stamp_name="$3"
      local repo_dir="$4"
      local subpath="$5"
      local cur_hash
      if [[ -n "${subpath}" ]]; then
        cur_hash="$({ git -C "${repo_dir}" diff HEAD -- "${subpath}"; git -C "${repo_dir}" status --porcelain -- "${subpath}"; } | sha256sum | awk '{print $1}')"
      else
        cur_hash="$({ git -C "${repo_dir}" diff HEAD; git -C "${repo_dir}" status --porcelain; } | sha256sum | awk '{print $1}')"
      fi
      local stamp_file="/build/${BOARD}/etc/portage/${stamp_name}"
      local prev_hash
      prev_hash="$(cros_sdk -- bash -c "cat '${stamp_file}' 2>/dev/null || true" | tr -d '[:space:]')"
      local has_9999
      has_9999="$(cros_sdk -- bash -c "test -f '/build/${BOARD}/packages/${tbz_rel}' && echo yes || echo no" | tr -d '[:space:]')"
      if [[ "${cur_hash}" != "${prev_hash}" || "${has_9999}" != "yes" ]]; then
        echo "Building patched ${pkg_atom}-9999 standalone (--nodeps)..."
        cros_sdk -- env "${build_pkg_env[@]}" \
          "emerge-${BOARD}" --buildpkg --usepkg=n --oneshot --nodeps "${pkg_atom}"
        printf '%s\n' "${cur_hash}" | cros_sdk -- sudo tee "${stamp_file}" >/dev/null
      fi
    }

    if [[ -d "${CROS_ROOT}/src/platform/minigbm" ]]; then
      cros_sdk -- cros workon --board="${BOARD}" start media-libs/minigbm
      MINIGBM_HASH="$({ sha256sum "${CROS_ROOT}/src/platform/minigbm/drv.c" "${CROS_ROOT}/src/platform/minigbm/dumb_driver.c"; git -C "${CROS_ROOT}/src/platform/minigbm" diff HEAD 2>/dev/null || true; git -C "${CROS_ROOT}/src/platform/minigbm" status --porcelain 2>/dev/null || true; } | sha256sum | awk '{print $1}')"
      MINIGBM_STAMP="/build/${BOARD}/etc/portage/.titaniumos-minigbm.sha256"
      PREV_MINIGBM_HASH="$(cros_sdk -- bash -c "cat '${MINIGBM_STAMP}' 2>/dev/null || true" | tr -d '[:space:]')"
      HAS_MINIGBM_9999="$(cros_sdk -- bash -c "test -f '/build/${BOARD}/packages/media-libs/minigbm-9999.tbz2' && echo yes || echo no" | tr -d '[:space:]')"
      if [[ "${MINIGBM_HASH}" != "${PREV_MINIGBM_HASH}" || "${HAS_MINIGBM_9999}" != "yes" ]]; then
        echo "Building patched media-libs/minigbm-9999 standalone (--nodeps)..."
        cros_sdk -- env "${build_pkg_env[@]}" \
          "emerge-${BOARD}" --buildpkg --usepkg=n --oneshot --nodeps media-libs/minigbm
        printf '%s\n' "${MINIGBM_HASH}" | cros_sdk -- sudo tee "${MINIGBM_STAMP}" >/dev/null
      fi
    fi

    if [[ -d "${CROS_ROOT}/src/platform/vboot_reference" ]]; then
      rebuild_dirty_tree_pkg \
        "chromeos-base/vboot_reference" \
        "chromeos-base/vboot_reference-9999.tbz2" \
        ".titaniumos-vboot-reference.sha256" \
        "${CROS_ROOT}/src/platform/vboot_reference" \
        ""
    fi

    if [[ -d "${CROS_ROOT}/src/third_party/mesa-reven" ]]; then
      rebuild_dirty_tree_pkg \
        "media-libs/mesa-reven" \
        "media-libs/mesa-reven-9999.tbz2" \
        ".titaniumos-mesa-reven.sha256" \
        "${CROS_ROOT}/src/third_party/mesa-reven" \
        ""
    fi

    platform2_dirty_pkgs=(
      "libhwsec:chromeos-base/libhwsec:chromeos-base/libhwsec-9999.tbz2:.titaniumos-libhwsec.sha256"
      "login_manager:chromeos-base/chromeos-login:chromeos-base/chromeos-login-9999.tbz2:.titaniumos-chromeos-login.sha256"
      "cros-disks:chromeos-base/cros-disks:chromeos-base/cros-disks-9999.tbz2:.titaniumos-cros-disks.sha256"
      "update_engine:chromeos-base/update_engine:chromeos-base/update_engine-9999.tbz2:.titaniumos-update-engine.sha256"
      "cryptohome:chromeos-base/cryptohome:chromeos-base/cryptohome-9999.tbz2:.titaniumos-cryptohome.sha256"
      "metrics:chromeos-base/metrics:chromeos-base/metrics-9999.tbz2:.titaniumos-metrics.sha256"
      "shill:chromeos-base/shill:chromeos-base/shill-9999.tbz2:.titaniumos-shill.sha256"
    )
    if [[ "${PROFILE}" != "appliance" ]] && ! grep -qx 'chromeos-base/vm_host_tools' "${OVERLAY_SRC}/profiles/base/package.mask" 2>/dev/null; then
      platform2_dirty_pkgs+=(
        "vm_tools:chromeos-base/vm_host_tools:chromeos-base/vm_host_tools-9999.tbz2:.titaniumos-vm-host-tools.sha256"
      )
    fi
    for p2_entry in "${platform2_dirty_pkgs[@]}"; do
      IFS=: read -r p2_sub p2_atom p2_tbz p2_stamp <<<"${p2_entry}"
      if [[ -d "${CROS_ROOT}/src/platform2/${p2_sub}" ]]; then
        rebuild_dirty_tree_pkg "${p2_atom}" "${p2_tbz}" "${p2_stamp}" "${CROS_ROOT}/src/platform2" "${p2_sub}"
      fi
    done

    OFFUTT_PKG_DIR="${OVERLAY_SRC}/chromeos-base/titaniumos-offutt-config"
    if [[ -d "${OFFUTT_PKG_DIR}" ]]; then
      # Include the staged public keys so a key rotation (new --keys-dir) rebuilds
      # the binpkg instead of reusing one that embeds stale verification keys.
      OFFUTT_HASH="$(find "${OFFUTT_PKG_DIR}" "${OFFUTT_STAGE_DIR}" -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | awk '{print $1}')"
      OFFUTT_STAMP="/build/${BOARD}/etc/portage/.titaniumos-offutt-config.sha256"
      PREV_OFFUTT_HASH="$(cros_sdk -- bash -c "cat '${OFFUTT_STAMP}' 2>/dev/null || true" | tr -d '[:space:]')"
      if [[ "${OFFUTT_HASH}" != "${PREV_OFFUTT_HASH}" ]]; then
        echo "Rebuilding chromeos-base/titaniumos-offutt-config (--nodeps)..."
        cros_sdk -- env "${build_pkg_env[@]}" \
          "emerge-${BOARD}" --buildpkg --usepkg=n --oneshot --nodeps chromeos-base/titaniumos-offutt-config
        printf '%s\n' "${OFFUTT_HASH}" | cros_sdk -- sudo tee "${OFFUTT_STAMP}" >/dev/null
      fi
    fi

    if [[ -f "${KCONFIG_STAGE}" ]]; then
      khash_inputs=("${KCONFIG_STAGE}")
      if [[ -d "${KPATCH_STAGE_DIR}" ]]; then
        for kp in "${KPATCH_STAGE_DIR}"/*.patch; do
          [[ -f "${kp}" ]] && khash_inputs+=("${kp}")
        done
      fi
      KCONFIG_HASH="$(sha256sum "${khash_inputs[@]}" | sha256sum | awk '{print $1}')"
      STAMP_FILE="/build/${BOARD}/etc/portage/.titaniumos-kconfig.sha256"
      PREV_KCONFIG_HASH="$(cros_sdk -- bash -c "cat '${STAMP_FILE}' 2>/dev/null || true" | tr -d '[:space:]')"
      if [[ "${KCONFIG_HASH}" != "${PREV_KCONFIG_HASH}" ]]; then
        echo "Kernel config/patch hash changed; rebuilding sys-kernel/chromeos-kernel-6_6..."
        cros_sdk -- env "${build_pkg_env[@]}" \
          "emerge-${BOARD}" --buildpkg --usepkg=n --oneshot sys-kernel/chromeos-kernel-6_6
        printf '%s\n' "${KCONFIG_HASH}" | cros_sdk -- sudo tee "${STAMP_FILE}" >/dev/null
      fi
    fi

    if [[ -n "${CHROME_ROOT}" && -d "${CHROME_ROOT}/src" ]]; then
      chrome_hash_inputs=("${CHROME_PATCHES[@]}")
      if [[ -f "${GN_ARGS_FILE}" ]]; then
        chrome_hash_inputs+=("${GN_ARGS_FILE}")
      fi
      if [[ "${#chrome_hash_inputs[@]}" -gt 0 ]]; then
        CHROME_HASH="$(sha256sum "${chrome_hash_inputs[@]}" | sha256sum | awk '{print $1}')"
      else
        CHROME_HASH="local-source"
      fi
      CHROME_STAMP="/build/${BOARD}/etc/portage/.titaniumos-chrome.sha256"
      PREV_CHROME_HASH="$(cros_sdk -- bash -c "cat '${CHROME_STAMP}' 2>/dev/null || true" | tr -d '[:space:]')"
      HAS_CHROME_TBZ2="$(cros_sdk -- bash -c "compgen -G '/build/${BOARD}/packages/chromeos-base/chromeos-chrome-*.tbz2' >/dev/null && echo yes || echo no" | tr -d '[:space:]')"
      if [[ "${CHROME_HASH}" != "${PREV_CHROME_HASH}" || "${HAS_CHROME_TBZ2}" != "yes" ]]; then
        echo "Building hardened chromeos-base/chromeos-chrome from local source (${CHROME_ROOT})..."
        cros_sdk --chrome_root="${CHROME_ROOT}" -- env "${build_pkg_env[@]}" CHROME_ORIGIN=LOCAL_SOURCE \
          "emerge-${BOARD}" --buildpkg --usepkg=n --oneshot --nodeps chromeos-base/chromeos-chrome
        printf '%s\n' "${CHROME_HASH}" | cros_sdk -- sudo tee "${CHROME_STAMP}" >/dev/null
      else
        echo "Reusing cached local chromeos-base/chromeos-chrome binpkg (stamp ${CHROME_HASH:0:12})."
      fi
    fi

    build_image_args=(
      --board="${BOARD}"
      # ChromiumOS defaults `cros build-image base` to the "usb" layout (2 MiB ROOT-B);
      # direct-boot .bin/.vhdx images require a full 2 GiB ROOT-B for A/B OTAs.
      --disk-layout=base
      --enable-rootfs-verification
      --version="${VERSION}"
      --replace
    )
    if [[ "${ENABLE_HYPERV}" == "true" ]]; then
      build_image_args+=(--enable-serial="tty0")
    fi
    if [[ -n "${HARDENED_BOOT_ARGS}" ]]; then
      build_image_args+=(--boot-args="noinitrd ${HARDENED_BOOT_ARGS}")
    fi
    if [[ -n "${JOBS}" ]]; then
      build_image_args+=(--jobs="${JOBS}")
    fi

    cros_sdk -- env \
      CHROMEOS_VERSION_STRING="${VERSION}" \
      CHROMEOS_VERSION_AUSERVER="https://offutt.ca/service/update2" \
      CHROMEOS_VERSION_DEVSERVER="" \
      CHROMEOS_VERSION_TRACK="${CHANNEL}-channel" \
      TITANIUMOS_RELEASE_VERSION="${VERSION}" \
      TITANIUMOS_OTA_TEST_CA_IN_CHROOT="${OTA_CHROOT_ENV_VAL}" \
      cros build-image "${build_image_args[@]}" base
  )
fi

IMAGE_DIR="${CROS_ROOT}/src/build/images/${BOARD}/latest"
RAW_IMAGE="${IMAGE_DIR}/chromiumos_base_image.bin"
OUT_IMAGE="${IMAGE_DIR}/titaniumos-${VERSION}-${BOARD}.bin"

# Fail-closed OTA override check (docs/OTA-E2E-TEST-DESIGN.md section 2.2): verify ROOT-A carries
# zero OTA test overrides on every normal build (and carries them only when --ota-test-ca was requested).
if [[ -f "${RAW_IMAGE}" ]]; then
  (
    CHK_WORK="$(mktemp -d)"
    CHK_LOOP="$(sudo losetup --show -f -P -r "${RAW_IMAGE}")"
    cleanup_ota_chk() {
      sudo umount "${CHK_WORK}" 2>/dev/null || true
      if [[ -n "${CHK_LOOP:-}" ]]; then sudo losetup -d "${CHK_LOOP}" 2>/dev/null || true; fi
      rm -rf "${CHK_WORK}"
    }
    trap cleanup_ota_chk EXIT
    sudo mount -o ro "${CHK_LOOP}p3" "${CHK_WORK}"
    if [[ -z "${OTA_TEST_CA}" ]]; then
      python3 "${SCRIPT_DIR}/check-ota-test-ca.py" --rootfs "${CHK_WORK}"
    else
      if python3 "${SCRIPT_DIR}/check-ota-test-ca.py" --rootfs "${CHK_WORK}" >/dev/null 2>&1; then
        echo "Error: --ota-test-ca was requested, but check-ota-test-ca.py found no test CA in ROOT-A." >&2
        exit 1
      fi
      echo "[OK] Dev-only OTA test overrides staged in ROOT-A (will fail release check-ota-test-ca.py gate as designed)."
    fi
  )
fi

echo "[5/6] Signing UEFI bootloader, vboot kernels, image, and generating Offutt OTA payload..."
if [[ -f "${RAW_IMAGE}" ]]; then
  if ! command -v sbsign >/dev/null 2>&1 || ! command -v sbverify >/dev/null 2>&1; then
    echo "SECURITY ERROR: sbsign and sbverify are required to sign bootx64.efi." >&2
    exit 1
  fi

  (
    SIGN_WORK=""
    SIGN_SHM_WORK=""
    SIGN_LOOP=""
    VBOOT_STAGE=""
    VBOOT_TMPFS_MOUNTED="false"
    shred_file_best_effort() {
      local f="$1"
      if [[ -f "${f}" ]]; then
        if command -v shred >/dev/null 2>&1; then
          shred -u -f "${f}" 2>/dev/null || rm -f "${f}"
        else
          rm -f "${f}"
        fi
      fi
    }
    cleanup_img_mounts() {
      if [[ -n "${VBOOT_STAGE:-}" && -d "${VBOOT_STAGE}" ]]; then
        for kf in \
          "${VBOOT_STAGE}/root_key.pem" \
          "${VBOOT_STAGE}/kernel_data_key.pem" \
          "${VBOOT_STAGE}/root_key.vbprivk" \
          "${VBOOT_STAGE}/kernel_data_key.vbprivk"; do
          shred_file_best_effort "${kf}"
        done
      fi
      if [[ -n "${SIGN_SHM_WORK:-}" && -d "${SIGN_SHM_WORK}" ]]; then
        shred_file_best_effort "${SIGN_SHM_WORK}/db.key"
        rm -rf "${SIGN_SHM_WORK}"
      fi
      if [[ "${VBOOT_TMPFS_MOUNTED:-false}" == "true" && -n "${VBOOT_STAGE:-}" ]]; then
        sudo umount "${VBOOT_STAGE}" 2>/dev/null || true
      fi
      if [[ -n "${VBOOT_STAGE:-}" ]]; then
        rm -rf "${VBOOT_STAGE}"
      fi
      if [[ -n "${SIGN_WORK:-}" ]]; then
        sudo umount "${SIGN_WORK}/esp" 2>/dev/null || true
        sudo umount "${SIGN_WORK}/esp_img" 2>/dev/null || true
      fi
      if [[ -n "${SIGN_LOOP:-}" ]]; then
        sudo losetup -d "${SIGN_LOOP}" 2>/dev/null || true
      fi
      if [[ -n "${SIGN_WORK:-}" ]]; then
        rm -rf "${SIGN_WORK}"
      fi
    }
    trap cleanup_img_mounts EXIT

    SIGN_WORK="$(mktemp -d)"
    SIGN_LOOP="$(sudo losetup --show -f -P "${RAW_IMAGE}")"

    UEFI_DB_KEY="${KEYS_DIR}/uefi/db.key"
    if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]]; then
      if [[ -n "${PASS_TMPDIR:-}" && -d "${PASS_TMPDIR}" ]]; then
        SIGN_SHM_WORK="$(mktemp -d "${PASS_TMPDIR%/}/uefi.XXXXXXXXXX")"
      else
        local_shm_dir="${TITANIUMOS_SHM_DIR:-/dev/shm}"
        if [[ -d "${local_shm_dir}" && -w "${local_shm_dir}" ]]; then
          SIGN_SHM_WORK="$(mktemp -d "${local_shm_dir%/}/titaniumos-uefi.XXXXXXXXXX")"
        elif [[ "${TITANIUMOS_ALLOW_DISK_TMP:-false}" == "true" ]]; then
          SIGN_SHM_WORK="$(mktemp -d)"
          echo "Warning: ${local_shm_dir} unavailable; using disk-backed temp dir ${SIGN_SHM_WORK} for db.key (TITANIUMOS_ALLOW_DISK_TMP=true)." >&2
        else
          echo "Error: ${local_shm_dir} is not writable; refusing to stage decrypted db.key on disk (set TITANIUMOS_ALLOW_DISK_TMP=true to override)." >&2
          exit 1
        fi
      fi
      chmod 0700 "${SIGN_SHM_WORK}"
      UEFI_DB_KEY="${SIGN_SHM_WORK}/db.key"
      (umask 077 && openssl pkey -in "${KEYS_DIR}/uefi/db.key" "${OPENSSL_PASSIN_ARGS[@]}" -out "${UEFI_DB_KEY}")
      chmod 0600 "${UEFI_DB_KEY}"
    fi

    # 1. UEFI Authenticode signing of EFI-SYSTEM/efi/boot/bootx64.efi
    mkdir -p "${SIGN_WORK}/esp"
    sudo mount "${SIGN_LOOP}p12" "${SIGN_WORK}/esp"
    EFI_TARGET=""
    for cand in "${SIGN_WORK}/esp/efi/boot/bootx64.efi" "${SIGN_WORK}/esp/EFI/BOOT/bootx64.efi"; do
      if [[ -f "${cand}" ]]; then
        EFI_TARGET="${cand}"
        break
      fi
    done
    if [[ -z "${EFI_TARGET}" ]]; then
      echo "SECURITY ERROR: bootx64.efi not found inside ${RAW_IMAGE} p12." >&2
      exit 1
    fi
    sudo sbsign --key "${UEFI_DB_KEY}" --cert "${KEYS_DIR}/uefi/db.crt" \
      --output "${EFI_TARGET}.signed" "${EFI_TARGET}"
    sudo mv -f "${EFI_TARGET}.signed" "${EFI_TARGET}"
    sbverify --cert "${KEYS_DIR}/uefi/db.crt" "${EFI_TARGET}"
    sync
    sudo umount "${SIGN_WORK}/esp"

    if [[ -f "${IMAGE_DIR}/esp.img" ]]; then
      mkdir -p "${SIGN_WORK}/esp_img"
      sudo mount -o loop "${IMAGE_DIR}/esp.img" "${SIGN_WORK}/esp_img"
      for cand in "${SIGN_WORK}/esp_img/efi/boot/bootx64.efi" "${SIGN_WORK}/esp_img/EFI/BOOT/bootx64.efi"; do
        if [[ -f "${cand}" ]]; then
          sudo sbsign --key "${UEFI_DB_KEY}" --cert "${KEYS_DIR}/uefi/db.crt" \
            --output "${cand}.signed" "${cand}"
          sudo mv -f "${cand}.signed" "${cand}"
          sbverify --cert "${KEYS_DIR}/uefi/db.crt" "${cand}"
          break
        fi
      done
      sync
      sudo umount "${SIGN_WORK}/esp_img"
    fi

    # 2. vboot KERN-A / KERN-B re-signing + dm_verity.error_behavior=eio enforcement
    # Stage decrypted vboot private keys exclusively in a memory-backed tmpfs mount (0700 dir, 0600 keys).
    VBOOT_STAGE="${SIGNING_STAGE_DIR}/vboot"
    CHROOT_VBOOT_STAGE="/mnt/host/source/.cache/titaniumos-signing/vboot"
    rm -rf "${VBOOT_STAGE}"
    mkdir -p "${VBOOT_STAGE}"
    chmod 0700 "${VBOOT_STAGE}"
    if sudo mount -t tmpfs -o "mode=0700,uid=$(id -u),gid=$(id -g),nosuid,nodev,size=256m" tmpfs "${VBOOT_STAGE}"; then
      VBOOT_TMPFS_MOUNTED="true"
      chmod 0700 "${VBOOT_STAGE}"
    elif [[ "${TITANIUMOS_ALLOW_DISK_TMP:-false}" == "true" ]]; then
      echo "Warning: tmpfs mount unavailable; using disk-backed ${VBOOT_STAGE} with shred cleanup (TITANIUMOS_ALLOW_DISK_TMP=true)." >&2
    else
      echo "Error: failed to mount tmpfs at ${VBOOT_STAGE}; refusing to stage plaintext vboot private keys on disk (set TITANIUMOS_ALLOW_DISK_TMP=true to override)." >&2
      exit 1
    fi
    if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]]; then
      (
        umask 077
        openssl pkey -in "${KEYS_DIR}/vboot/root_key.pem" "${OPENSSL_PASSIN_ARGS[@]}" -out "${VBOOT_STAGE}/root_key.pem"
        openssl pkey -in "${KEYS_DIR}/vboot/kernel_data_key.pem" "${OPENSSL_PASSIN_ARGS[@]}" -out "${VBOOT_STAGE}/kernel_data_key.pem"
      )
      chmod 0600 "${VBOOT_STAGE}/root_key.pem" "${VBOOT_STAGE}/kernel_data_key.pem"
    else
      install -m 0600 "${KEYS_DIR}/vboot/root_key.pem" "${VBOOT_STAGE}/root_key.pem"
      install -m 0600 "${KEYS_DIR}/vboot/kernel_data_key.pem" "${VBOOT_STAGE}/kernel_data_key.pem"
    fi

    cat > "${VBOOT_STAGE}/pack-vboot-keys.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CHROOT_DIR="$1"
for name in root_key kernel_data_key; do
  bits="$(openssl pkey -in "${CHROOT_DIR}/${name}.pem" -text -noout | awk '/Private-Key:/ { if (match($0, /[0-9]+/)) b=substr($0, RSTART, RLENGTH) } END { print b }')"
  case "${bits}" in
    4096) alg=8 ;;
    8192) alg=11 ;;
    *)
      echo "SECURITY ERROR: Unsupported vboot RSA key size '${bits}' for ${name}.pem (expected 4096 or 8192)." >&2
      exit 1
      ;;
  esac
  openssl req -batch -new -x509 -key "${CHROOT_DIR}/${name}.pem" \
    -out "${CHROOT_DIR}/${name}.crt" -subj "/CN=TitaniumOS ${name}"
  dumpRSAPublicKey -cert "${CHROOT_DIR}/${name}.crt" > "${CHROOT_DIR}/${name}.keyb"
  futility vbutil_key --pack "${CHROOT_DIR}/${name}.vbpubk" \
    --key "${CHROOT_DIR}/${name}.keyb" --version 1 --algorithm "${alg}"
  futility vbutil_key --pack "${CHROOT_DIR}/${name}.vbprivk" \
    --key "${CHROOT_DIR}/${name}.pem" --algorithm "${alg}"
done
futility vbutil_keyblock --pack "${CHROOT_DIR}/kernel.keyblock" \
  --datapubkey "${CHROOT_DIR}/kernel_data_key.vbpubk" \
  --signprivate "${CHROOT_DIR}/root_key.vbprivk" \
  --flags 15
futility vbutil_keyblock --unpack "${CHROOT_DIR}/kernel.keyblock" \
  --signpubkey "${CHROOT_DIR}/root_key.vbpubk" >/dev/null
EOF
    chmod +x "${VBOOT_STAGE}/pack-vboot-keys.sh"
    (
      cd "${CROS_ROOT}"
      cros_sdk -- bash "${CHROOT_VBOOT_STAGE}/pack-vboot-keys.sh" "${CHROOT_VBOOT_STAGE}"
    )
    install -m 0644 "${VBOOT_STAGE}/root_key.vbpubk" "${IMAGE_DIR}/root_key.vbpubk"

    signed_p2="false"
    for kpart in 2 4; do
      sudo dd if="${SIGN_LOOP}p${kpart}" of="${VBOOT_STAGE}/kern_p${kpart}.bin" bs=1M status=none
      sudo chown "$(id -u):$(id -g)" "${VBOOT_STAGE}/kern_p${kpart}.bin"
      chmod 0644 "${VBOOT_STAGE}/kern_p${kpart}.bin"

      if ! (cd "${CROS_ROOT}" && cros_sdk -- futility vbutil_kernel --verify "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.bin" >/dev/null 2>&1); then
        echo "Skipping empty or uninitialized KERN partition p${kpart}."
        rm -f "${VBOOT_STAGE}/kern_p${kpart}.bin"
        continue
      fi

      (
        cd "${CROS_ROOT}"
        cros_sdk -- futility dump_kernel_config "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.bin" > "${VBOOT_STAGE}/kern_p${kpart}.raw.cfg"
      )
      python3 - "${VBOOT_STAGE}/kern_p${kpart}.raw.cfg" "${VBOOT_STAGE}/kern_p${kpart}.cfg" <<'PY'
import pathlib, sys
tokens = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").split()
out = []
seen_eio = False
for tok in tokens:
    if tok == "dm_verity.error_behavior=3":
        continue
    if tok == "dm_verity.error_behavior=eio":
        if seen_eio:
            continue
        seen_eio = True
    out.append(tok)
if not seen_eio:
    out.append("dm_verity.error_behavior=eio")
pathlib.Path(sys.argv[2]).write_text(" ".join(out) + "\n", encoding="utf-8")
PY
      (
        cd "${CROS_ROOT}"
        cros_sdk -- futility vbutil_kernel \
          --repack "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.signed.bin" \
          --keyblock "${CHROOT_VBOOT_STAGE}/kernel.keyblock" \
          --signprivate "${CHROOT_VBOOT_STAGE}/kernel_data_key.vbprivk" \
          --oldblob "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.bin" \
          --config "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.cfg"
        cros_sdk -- futility vbutil_kernel \
          --verify "${CHROOT_VBOOT_STAGE}/kern_p${kpart}.signed.bin" \
          --signpubkey "${CHROOT_VBOOT_STAGE}/root_key.vbpubk"
      )
      sudo dd if="${VBOOT_STAGE}/kern_p${kpart}.signed.bin" of="${SIGN_LOOP}p${kpart}" bs=4M conv=notrunc status=none
      if [[ "${kpart}" == "2" ]]; then
        signed_p2="true"
      fi
      echo "Signed and verified vboot partition p${kpart} cleanly."
    done

    if [[ "${signed_p2}" != "true" ]]; then
      echo "SECURITY ERROR: Primary KERN-A partition (p2) was not signed and verified." >&2
      exit 1
    fi

    sync
  )

  cp --sparse=auto "${RAW_IMAGE}" "${OUT_IMAGE}"
fi

PAYLOAD_OUT="${IMAGE_DIR}/titaniumos-${VERSION}-full.bin"
PAYLOAD_METADATA_SIZE=""
if [[ -f "${RAW_IMAGE}" ]]; then
  SIG_BITS="$(openssl pkey -pubin -in "${KEYS_DIR}/offutt/update-payload-key.pub.pem" -text -noout | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n 1)"
  if [[ -z "${SIG_BITS}" || "${SIG_BITS}" -lt 4096 ]]; then
    echo "SECURITY ERROR: Offutt payload signing RSA key must be >= 4096 bits (got '${SIG_BITS:-unknown}')." >&2
    exit 1
  fi
  SIG_BYTES=$((SIG_BITS / 8))

  rm -rf "${SIGNING_STAGE_DIR}"
  mkdir -p "${SIGNING_STAGE_DIR}"
  chmod 0700 "${SIGNING_STAGE_DIR}"
  install -m 0644 "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
    "${SIGNING_STAGE_DIR}/update-payload-key.pub.pem"

  CHROOT_IMAGE_DIR="/mnt/host/source/src/build/images/${BOARD}/latest"
  CHROOT_SIGNING_DIR="/mnt/host/source/.cache/titaniumos-signing"
  (
    cd "${CROS_ROOT}"
    # Upstream cros_generate_update_payload.py passes GenerateUpdatePayload()'s list
    # return value to sys.exit(), which prints the path list and exits 1 even on success.
    gen_rc=0
    cros_sdk -- cros_generate_update_payload \
      --tgt-image "${CHROOT_IMAGE_DIR}/chromiumos_base_image.bin" \
      --output "${CHROOT_SIGNING_DIR}/unsigned-payload.bin" || gen_rc=$?
    if [[ ! -s "${SIGNING_STAGE_DIR}/unsigned-payload.bin" ]]; then
      echo "Error: unsigned payload generation failed (rc=${gen_rc}; ${SIGNING_STAGE_DIR}/unsigned-payload.bin missing or empty)." >&2
      exit 1
    fi

    if [[ ! -f "${KEYS_DIR}/offutt/update-payload-key.pem" ]]; then
      echo "Error: missing Offutt payload signing private key: ${KEYS_DIR}/offutt/update-payload-key.pem" >&2
      exit 1
    fi

    cros_sdk -- delta_generator \
      --in_file="${CHROOT_SIGNING_DIR}/unsigned-payload.bin" \
      --signature_size="${SIG_BYTES}" \
      --out_hash_file="${CHROOT_SIGNING_DIR}/payload.hash" \
      --out_metadata_hash_file="${CHROOT_SIGNING_DIR}/metadata.hash"

    openssl pkeyutl -sign \
      "${OPENSSL_PASSIN_ARGS[@]}" \
      -inkey "${KEYS_DIR}/offutt/update-payload-key.pem" \
      -pkeyopt rsa_padding_mode:pkcs1 \
      -pkeyopt digest:sha256 \
      -in "${SIGNING_STAGE_DIR}/payload.hash" \
      -out "${SIGNING_STAGE_DIR}/payload.sig"
    openssl pkeyutl -sign \
      "${OPENSSL_PASSIN_ARGS[@]}" \
      -inkey "${KEYS_DIR}/offutt/update-payload-key.pem" \
      -pkeyopt rsa_padding_mode:pkcs1 \
      -pkeyopt digest:sha256 \
      -in "${SIGNING_STAGE_DIR}/metadata.hash" \
      -out "${SIGNING_STAGE_DIR}/metadata.sig"

    cros_sdk -- delta_generator \
      --in_file="${CHROOT_SIGNING_DIR}/unsigned-payload.bin" \
      --signature_size="${SIG_BYTES}" \
      --payload_signature_file="${CHROOT_SIGNING_DIR}/payload.sig" \
      --metadata_signature_file="${CHROOT_SIGNING_DIR}/metadata.sig" \
      --out_metadata_size_file="${CHROOT_SIGNING_DIR}/metadata_size.txt" \
      --out_file="${CHROOT_IMAGE_DIR}/titaniumos-${VERSION}-full.bin"

    cros_sdk -- delta_generator \
      --in_file="${CHROOT_IMAGE_DIR}/titaniumos-${VERSION}-full.bin" \
      --public_key="${CHROOT_SIGNING_DIR}/update-payload-key.pub.pem"
  )
  PAYLOAD_METADATA_SIZE="$(tr -d '[:space:]' < "${SIGNING_STAGE_DIR}/metadata_size.txt")"
  chmod 0644 "${PAYLOAD_OUT}"
  rm -f "${SIGNING_STAGE_DIR}/unsigned-payload.bin"

  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "Error: ssh-keygen (OpenSSH) is required for ECDSA P-521 release signing" >&2
    exit 1
  fi
  if ! grep -q "ecdsa-sha2-nistp521" "${KEYS_DIR}/release/allowed_signers"; then
    echo "SECURITY ERROR: ${KEYS_DIR}/release/allowed_signers must use ecdsa-sha2-nistp521." >&2
    exit 1
  fi
  if [[ -f "${KEYS_DIR}/release/id_ecdsa.pub" ]] && ! grep -q "^ecdsa-sha2-nistp521 " "${KEYS_DIR}/release/id_ecdsa.pub"; then
    echo "SECURITY ERROR: ${KEYS_DIR}/release/id_ecdsa.pub must be an ECDSA P-521 key (ecdsa-sha2-nistp521)." >&2
    exit 1
  fi

  for release_artifact in "${OUT_IMAGE}" "${PAYLOAD_OUT}"; do
    [[ -f "${release_artifact}" ]] || continue
    rm -f "${release_artifact}.sig"
    if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]]; then
      SSH_ASKPASS="${PASS_TMPDIR}/askpass.sh" \
      SSH_ASKPASS_REQUIRE="force" \
      DISPLAY="${DISPLAY:-:0}" \
        ssh-keygen -Y sign -n "titaniumos-images" -f "${KEYS_DIR}/release/id_ecdsa" "${release_artifact}" </dev/null
    else
      ssh-keygen -Y sign -n "titaniumos-images" -f "${KEYS_DIR}/release/id_ecdsa" "${release_artifact}"
    fi
    ssh-keygen -Y verify -f "${KEYS_DIR}/release/allowed_signers" -I "${RELEASE_IDENTITY}" \
      -n "titaniumos-images" -s "${release_artifact}.sig" < "${release_artifact}"
  done

  OFFUTT_RSA_KEY="${KEYS_DIR}/offutt/update-payload-key.pem"
  if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]] && grep -q "BEGIN ENCRYPTED PRIVATE KEY" "${OFFUTT_RSA_KEY}"; then
    OFFUTT_RSA_KEY="${PASS_TMPDIR}/offutt-rsa.pem"
    (umask 077 && openssl pkey -in "${KEYS_DIR}/offutt/update-payload-key.pem" "${OPENSSL_PASSIN_ARGS[@]}" -out "${OFFUTT_RSA_KEY}")
  fi

  if [[ -n "${OFFUTT_CTL}" ]]; then
    resolve_offutt_ed25519_key
    if ! command -v "${OFFUTT_CTL}" >/dev/null 2>&1 && [[ ! -x "${OFFUTT_CTL}" ]]; then
      echo "Error: offutt-ctl binary not found or not executable: ${OFFUTT_CTL}" >&2
      exit 1
    fi
    for sp_kf in \
      "${OFFUTT_RSA_KEY}" \
      "${OFFUTT_ED_KEY}" \
      "${KEYS_DIR}/offutt/offutt-mldsa87.key"; do
      if [[ ! -f "${sp_kf}" ]]; then
        echo "Error: missing Offutt sign-payload private key: ${sp_kf}" >&2
        exit 1
      fi
    done
    "${OFFUTT_CTL}" sign-payload \
      --file "${OUT_IMAGE}" \
      --rsa-key "${OFFUTT_RSA_KEY}" \
      --ed25519-key "${OFFUTT_ED_KEY}" \
      --mldsa87-key "${KEYS_DIR}/offutt/offutt-mldsa87.key" \
      > "${OUT_IMAGE}.offutt.sig.json"
  else
    echo "Notice: offutt-ctl not found; skipping detached .offutt.sig.json signing." >&2
  fi
fi

echo "[6/6] Optional Offutt catalog publication..."
if [[ -n "${PUBLISH_CATALOG}" && ! "${VERSION}" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
  echo "Notice: skipping Offutt catalog publication for non-numeric profile version '${VERSION}' (Omaha requires numeric dot segments)."
elif [[ -n "${PUBLISH_CATALOG}" ]]; then
  if [[ -z "${OFFUTT_CTL}" ]] || { ! command -v "${OFFUTT_CTL}" >/dev/null 2>&1 && [[ ! -x "${OFFUTT_CTL}" ]]; }; then
    echo "Error: --catalog requires offutt-ctl (pass --offutt-ctl <path> or install on PATH)." >&2
    exit 1
  fi
  if [[ ! -f "${PAYLOAD_OUT}" ]]; then
    echo "Error: --catalog specified but OTA payload is missing: ${PAYLOAD_OUT}" >&2
    exit 1
  fi
  OFFUTT_RSA_KEY="${KEYS_DIR}/offutt/update-payload-key.pem"
  if [[ "${HAS_KEY_PASSPHRASE}" == "true" ]] && grep -q "BEGIN ENCRYPTED PRIVATE KEY" "${OFFUTT_RSA_KEY}"; then
    OFFUTT_RSA_KEY="${PASS_TMPDIR}/offutt-rsa.pem"
    if [[ ! -f "${OFFUTT_RSA_KEY}" ]]; then
      (umask 077 && openssl pkey -in "${KEYS_DIR}/offutt/update-payload-key.pem" "${OPENSSL_PASSIN_ARGS[@]}" -out "${OFFUTT_RSA_KEY}")
    fi
  fi
  resolve_offutt_ed25519_key
  for cat_kf in \
    "${OFFUTT_RSA_KEY}" \
    "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
    "${OFFUTT_ED_KEY}" \
    "${KEYS_DIR}/offutt/offutt-mldsa87.key" \
    "${KEYS_DIR}/offutt/offutt-mldsa87.pub"; do
    if [[ ! -f "${cat_kf}" ]]; then
      echo "Error: --catalog requires Offutt key file: ${cat_kf}" >&2
      exit 1
    fi
  done
  if [[ ! -f "${PUBLISH_CATALOG}" ]]; then
    mkdir -p "$(dirname "${PUBLISH_CATALOG}")"
    "${OFFUTT_CTL}" init-catalog \
      --board "${BOARD}" \
      --ed25519-key "${OFFUTT_ED_KEY}" \
      --mldsa87-key "${KEYS_DIR}/offutt/offutt-mldsa87.key" \
      --mldsa87-pubkey "${KEYS_DIR}/offutt/offutt-mldsa87.pub" \
      --rsa-pubkey "${KEYS_DIR}/offutt/update-payload-key.pub.pem" \
      --out "${PUBLISH_CATALOG}"
  fi
  pub_args=(
    publish
    --catalog "${PUBLISH_CATALOG}"
    --channel "${CHANNEL}"
    --version "${VERSION}"
    --file "${PAYLOAD_OUT}"
    --rsa-key "${OFFUTT_RSA_KEY}"
    --ed25519-key "${OFFUTT_ED_KEY}"
    --mldsa87-key "${KEYS_DIR}/offutt/offutt-mldsa87.key"
    --mldsa87-pubkey "${KEYS_DIR}/offutt/offutt-mldsa87.pub"
  )
  if [[ -n "${PAYLOAD_METADATA_SIZE}" ]]; then
    pub_args+=(--metadata-size "${PAYLOAD_METADATA_SIZE}")
  fi
  if [[ -n "${STORAGE_DIR}" ]]; then
    pub_args+=(--storage-dir "${STORAGE_DIR}")
  fi
  "${OFFUTT_CTL}" "${pub_args[@]}"
fi

echo "TitaniumOS build pipeline complete for ${BOARD} version ${VERSION}."
