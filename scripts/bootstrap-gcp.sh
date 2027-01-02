#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Idempotent GCP build VM bootstrap for TitaniumOS (amd64-titanium).
# Resolves upstream git-repo limitations with SHA-256 TitaniumOS git objects
# and tag-pinned dependencies (GrapheneOS/hardened_malloc).

set -euo pipefail

WORK_DIR="/opt/titaniumos-build"
CROS_BRANCH="stable"
TITANIUMOS_URL="https://github.com/TitanHold/TitaniumOS.git"
TITANIUMOS_BRANCH="main"
HARDENED_MALLOC_URL="https://github.com/GrapheneOS/hardened_malloc.git"
HARDENED_MALLOC_REF="caa826e2fa07c731d599dc47ed1814b5c08cdd97"
OFFUTT_URL="https://github.com/TitanHold/Offutt.git"
JOBS="$(nproc)"
IDLE_SHUTDOWN_MINUTES="30"

usage() {
  cat <<'EOF'
Usage: bootstrap-gcp.sh [options]

Options:
  --work-dir <dir>         Root build directory (default: /opt/titaniumos-build)
  --branch <cros-branch>   Upstream ChromiumOS manifest branch (default: stable)
  --titaniumos-url <url>   TitaniumOS Git URL (default: https://github.com/TitanHold/TitaniumOS.git)
  --titaniumos-branch <r>  TitaniumOS branch/ref (default: main)
  --jobs <N>               Parallel repo sync jobs (default: nproc)
  --idle-shutdown-minutes <N> Guest idle poweroff timer in minutes (default: 30)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --work-dir) WORK_DIR="${2:?}"; shift 2 ;;
    --branch) CROS_BRANCH="${2:?}"; shift 2 ;;
    --titaniumos-url) TITANIUMOS_URL="${2:?}"; shift 2 ;;
    --titaniumos-branch) TITANIUMOS_BRANCH="${2:?}"; shift 2 ;;
    --jobs) JOBS="${2:?}"; shift 2 ;;
    --idle-shutdown-minutes) IDLE_SHUTDOWN_MINUTES="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "${IDLE_SHUTDOWN_MINUTES}" =~ ^[1-9][0-9]{0,4}$ ]] || (( IDLE_SHUTDOWN_MINUTES > 10080 )); then
  echo "Error: --idle-shutdown-minutes must be an integer between 1 and 10080 (got '${IDLE_SHUTDOWN_MINUTES}')" >&2
  exit 2
fi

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
  mkdir -p "${HM_DIR}"
  git -C "${HM_DIR}" init
  git -C "${HM_DIR}" remote add origin "${HARDENED_MALLOC_URL}"
fi
if [[ "$(git -C "${HM_DIR}" rev-parse HEAD 2>/dev/null || true)" != "${HARDENED_MALLOC_REF}" ]]; then
  git -C "${HM_DIR}" fetch --depth=1 origin "${HARDENED_MALLOC_REF}" || {
    git -C "${HM_DIR}" fetch origin
  }
  git -C "${HM_DIR}" checkout --detach "${HARDENED_MALLOC_REF}"
fi

if [[ ! -f "${WORK_DIR}/keys-dev/offutt/offutt-mldsa87.pub" ]]; then
  bash "${OVERLAY_DIR}/scripts/generate-keys.sh" \
    --out-dir "${WORK_DIR}/keys-dev" \
    --offutt-ctl "${WORK_DIR}/offutt/target/release/offutt-ctl"
fi

if [[ ! -d "${WORK_DIR}/chromiumos/chroot/etc" ]]; then
  cros_sdk --create
fi

# Guest-side idle auto-shutdown watchdog (default: 30 continuous idle minutes; zero cloud creds).
sudo tee /usr/local/sbin/titaniumos-idle-watchdog.sh >/dev/null <<EOF
#!/usr/bin/env bash
set -euo pipefail
IDLE_DIR="/run/titaniumos-idle"
IDLE_FILE="\${IDLE_DIR}/idle_since"
LIMIT_SEC=\$((${IDLE_SHUTDOWN_MINUTES} * 60))
mkdir -p "\${IDLE_DIR}"

if pgrep -f '(build-image\.sh|verify-kvm\.py|package-build-archive\.sh|refresh-dev-catalog\.sh|ota_e2e_stage\.py|\bcros_sdk\b|\bemerge\b|\bsync_chrome\b|\bgclient\b|(^|[[:space:]/])repo([[:space:]]|$)|\boffutt-ctl\b|\bgit\b|\bninja\b|\bcargo\b|\brustc\b|\bzstd\b|\bqemu-img\b|\bsftp-server\b|\bscp\b|\brsync\b)' >/dev/null 2>&1; then
  rm -f "\${IDLE_FILE}"
  exit 0
fi

if who 2>/dev/null | grep -qE '[[:space:]]pts/'; then
  rm -f "\${IDLE_FILE}"
  exit 0
fi

NOW="\$(date +%s)"
if [[ ! -f "\${IDLE_FILE}" ]]; then
  echo "\${NOW}" > "\${IDLE_FILE}"
  exit 0
fi

SINCE="\$(cat "\${IDLE_FILE}" 2>/dev/null || true)"
if [[ ! "\${SINCE}" =~ ^[1-9][0-9]*$ ]]; then
  echo "\${NOW}" > "\${IDLE_FILE}"
  exit 0
fi
if (( NOW - SINCE >= LIMIT_SEC )); then
  logger -t titaniumos-idle-watchdog "Idle for >=${IDLE_SHUTDOWN_MINUTES}m; powering off builder VM."
  systemctl poweroff
fi
EOF
sudo chmod 0755 /usr/local/sbin/titaniumos-idle-watchdog.sh

sudo tee /etc/systemd/system/builder-autoshutdown.service >/dev/null <<EOF
[Unit]
Description=TitaniumOS GCP Builder ${IDLE_SHUTDOWN_MINUTES}-Minute Idle Auto-Shutdown Check

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/titaniumos-idle-watchdog.sh
EOF

sudo tee /etc/systemd/system/builder-autoshutdown.timer >/dev/null <<'EOF'
[Unit]
Description=Run TitaniumOS GCP Builder idle watchdog every 5 minutes

[Timer]
OnBootSec=10min
OnUnitActiveSec=5min
Unit=builder-autoshutdown.service

[Install]
WantedBy=timers.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now builder-autoshutdown.timer

echo "TitaniumOS GCP bootstrap complete at ${WORK_DIR}."
echo "NOTE: Powering off stops compute billing only. Delete the VM and all persistent disks after archiving (titaniumos-gcp.ps1 destroy -ConfirmDestroy) to stop storage charges."
