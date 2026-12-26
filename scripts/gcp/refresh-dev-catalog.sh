#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Re-sign an Offutt dev catalog before it expires: back it up, run `offutt-ctl refresh-catalog`
# (epoch + 1, new expires_at), then check the result with `offutt-ctl verify-catalog`.
# Run on the GCP builder (or the offline signing host), never against production keys by accident.

set -euo pipefail
umask 077

CATALOG=""
KEYS_DIR=""
OFFUTT_CTL="${OFFUTT_CTL:-}"
TTL_HOURS="168"

usage() {
  cat <<'EOF'
Usage: refresh-dev-catalog.sh --catalog <catalog.json> --keys-dir <dir> [options]

Options:
  --catalog <file>      Signed Offutt catalog to refresh (e.g. /opt/titaniumos-build/offutt-out/catalog.json)
  --keys-dir <dir>      Keys from generate-keys.sh (uses offutt/offutt-ed25519.{key,pub}, offutt-mldsa87.{key,pub})
  --offutt-ctl <path>   offutt-ctl binary (default: $OFFUTT_CTL or offutt-ctl on PATH)
  --ttl-hours <N>       Hours until the new expires_at (default: 168)

Environment (only needed when offutt-ed25519.key is encrypted by encrypt-keys.sh):
  TITANIUMOS_KEY_PASSPHRASE_FD    File descriptor supplying the key passphrase
  TITANIUMOS_KEY_PASSPHRASE_FILE  File supplying the key passphrase

The original catalog is kept as <catalog>.bak-<UTC timestamp>. offutt-ctl writes the new catalog
atomically, so a failed refresh leaves the original in place.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --catalog) CATALOG="${2:?}"; shift 2 ;;
    --keys-dir) KEYS_DIR="${2:?}"; shift 2 ;;
    --offutt-ctl) OFFUTT_CTL="${2:?}"; shift 2 ;;
    --ttl-hours) TTL_HOURS="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${CATALOG}" || -z "${KEYS_DIR}" ]]; then
  usage >&2
  exit 2
fi
if [[ ! "${TTL_HOURS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --ttl-hours must be a positive integer (got '${TTL_HOURS}')" >&2
  exit 2
fi
if [[ ! -f "${CATALOG}" ]]; then
  echo "Error: catalog not found: ${CATALOG}" >&2
  exit 1
fi
if [[ -z "${OFFUTT_CTL}" ]] && command -v offutt-ctl >/dev/null 2>&1; then
  OFFUTT_CTL="offutt-ctl"
fi
if [[ -z "${OFFUTT_CTL}" ]] || { ! command -v "${OFFUTT_CTL}" >/dev/null 2>&1 && [[ ! -x "${OFFUTT_CTL}" ]]; }; then
  echo "Error: offutt-ctl not found (pass --offutt-ctl <path> or put it on PATH)." >&2
  exit 1
fi

OFF="${KEYS_DIR}/offutt"
for kf in "${OFF}/offutt-ed25519.key" "${OFF}/offutt-ed25519.pub" "${OFF}/offutt-mldsa87.key" "${OFF}/offutt-mldsa87.pub"; do
  if [[ ! -f "${kf}" ]]; then
    echo "Error: missing Offutt key file: ${kf}" >&2
    exit 1
  fi
done

PASS_TMPDIR=""
wipe_tmp_file() {
  local f="$1"
  [[ -f "${f}" ]] || return 0
  if command -v shred >/dev/null 2>&1; then
    shred -u "${f}" 2>/dev/null || rm -f "${f}"
  else
    local size
    size="$(wc -c < "${f}" 2>/dev/null | tr -d '[:space:]')"
    if [[ "${size}" =~ ^[0-9]+$ && "${size}" -gt 0 ]]; then
      dd if=/dev/urandom of="${f}" bs=65536 count=$(( (size + 65535) / 65536 )) conv=notrunc 2>/dev/null || true
    fi
    sync || true
    rm -f "${f}"
  fi
}

cleanup() {
  if [[ -n "${PASS_TMPDIR}" && -d "${PASS_TMPDIR}" ]]; then
    wipe_tmp_file "${PASS_TMPDIR}/offutt-ed25519.key"
    wipe_tmp_file "${PASS_TMPDIR}/passphrase"
    rm -rf "${PASS_TMPDIR}"
  fi
}
trap cleanup EXIT

ED_KEY="${OFF}/offutt-ed25519.key"
if grep -q "BEGIN ENCRYPTED PRIVATE KEY" "${ED_KEY}"; then
  fd_val="${TITANIUMOS_KEY_PASSPHRASE_FD:-}"
  file_val="${TITANIUMOS_KEY_PASSPHRASE_FILE:-}"
  if [[ -n "${fd_val}" && -n "${file_val}" ]]; then
    echo "Error: set only one of TITANIUMOS_KEY_PASSPHRASE_FD or TITANIUMOS_KEY_PASSPHRASE_FILE." >&2
    exit 2
  fi
  if [[ -z "${fd_val}" && -z "${file_val}" ]]; then
    echo "Error: ${ED_KEY} is encrypted; set TITANIUMOS_KEY_PASSPHRASE_FD or TITANIUMOS_KEY_PASSPHRASE_FILE." >&2
    exit 1
  fi
  shm_dir="${TITANIUMOS_SHM_DIR:-/dev/shm}"
  if [[ -d "${shm_dir}" && -w "${shm_dir}" ]]; then
    PASS_TMPDIR="$(mktemp -d "${shm_dir%/}/titaniumos-refresh.XXXXXXXXXX")"
  elif [[ "${TITANIUMOS_ALLOW_DISK_TMP:-false}" == "true" ]]; then
    PASS_TMPDIR="$(mktemp -d)"
    echo "Warning: ${shm_dir} unavailable; using disk-backed temp dir ${PASS_TMPDIR} (TITANIUMOS_ALLOW_DISK_TMP=true)." >&2
  else
    echo "Error: ${shm_dir} is not writable; refusing to decrypt signing key onto disk (set TITANIUMOS_ALLOW_DISK_TMP=true to override)." >&2
    exit 1
  fi
  chmod 0700 "${PASS_TMPDIR}"
  if [[ -n "${fd_val}" ]]; then
    if [[ ! "${fd_val}" =~ ^[0-9]+$ ]]; then
      echo "Error: TITANIUMOS_KEY_PASSPHRASE_FD must be a numeric file descriptor (got '${fd_val}')." >&2
      exit 2
    fi
    key_pass=""
    IFS= read -r -u "${fd_val}" key_pass || [[ -n "${key_pass}" ]]
    printf '%s\n' "${key_pass}" > "${PASS_TMPDIR}/passphrase"
    unset key_pass
    passin=(-passin "file:${PASS_TMPDIR}/passphrase")
  else
    if [[ ! -r "${file_val}" ]]; then
      echo "Error: TITANIUMOS_KEY_PASSPHRASE_FILE is missing or unreadable: ${file_val}" >&2
      exit 1
    fi
    passin=(-passin "file:${file_val}")
  fi
  if ! openssl pkey -in "${ED_KEY}" "${passin[@]}" -out "${PASS_TMPDIR}/offutt-ed25519.key" 2>/dev/null; then
    echo "Error: could not decrypt ${ED_KEY} with the supplied passphrase." >&2
    exit 1
  fi
  ED_KEY="${PASS_TMPDIR}/offutt-ed25519.key"
fi

BACKUP="${CATALOG}.bak-$(date -u +%Y%m%dT%H%M%SZ)"
cp -p "${CATALOG}" "${BACKUP}"
echo "Backed up ${CATALOG} -> ${BACKUP}"

"${OFFUTT_CTL}" refresh-catalog \
  --catalog "${CATALOG}" \
  --ed25519-key "${ED_KEY}" \
  --mldsa87-key "${OFF}/offutt-mldsa87.key" \
  --mldsa87-pubkey "${OFF}/offutt-mldsa87.pub" \
  --ttl-hours "${TTL_HOURS}"

if ! "${OFFUTT_CTL}" verify-catalog \
  --catalog "${CATALOG}" \
  --pubkey "${OFF}/offutt-ed25519.pub" \
  --mldsa87-pubkey "${OFF}/offutt-mldsa87.pub"; then
  echo "Error: refreshed catalog failed verification; restoring ${BACKUP}." >&2
  RESTORE_TMP="${CATALOG}.restore.tmp"
  cp -p "${BACKUP}" "${RESTORE_TMP}"
  mv -f "${RESTORE_TMP}" "${CATALOG}"
  exit 1
fi
echo "[OK] ${CATALOG} refreshed and verified (backup: ${BACKUP})."
