#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Encrypts or re-encrypts TitaniumOS signing keys at rest in tmpfs using
# PKCS#8 scrypt + AES-256 (and OpenSSH bcrypt KDF for ECDSA P-521 release keys).

set -euo pipefail
umask 077

if [[ $# -ne 1 ]]; then
  echo "Usage: encrypt-keys.sh <keys-dir>" >&2
  exit 2
fi

KEYS_DIR="$1"
if [[ ! -d "${KEYS_DIR}" ]]; then
  echo "Error: keys directory does not exist: ${KEYS_DIR}" >&2
  exit 1
fi

for tool in openssl ssh-keygen; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Error: ${tool} is required" >&2
    exit 1
  fi
done

shm_dir="${TITANIUMOS_SHM_DIR:-/dev/shm}"
active_tmp_target=""
if [[ -d "${shm_dir}" && -w "${shm_dir}" ]]; then
  tmp="$(mktemp -d "${shm_dir%/}/titaniumos-encrypt-keys.XXXXXXXXXX")"
elif [[ "${TITANIUMOS_ALLOW_DISK_TMP:-false}" == "true" ]]; then
  tmp="$(mktemp -d)"
  echo "Warning: ${shm_dir} is not available; using disk-backed temporary directory ${tmp} (TITANIUMOS_ALLOW_DISK_TMP=true)." >&2
else
  echo "Error: ${shm_dir} is not writable; refusing to stage plaintext signing keys on disk (set TITANIUMOS_ALLOW_DISK_TMP=true to override)." >&2
  exit 1
fi

wipe_tmp_file() {
  local f="$1"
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

shred_tmp_tree() {
  local dir="$1"
  local entry base
  for entry in "${dir}"/*; do
    base="${entry##*/}"
    if [[ "${base}" == "." || "${base}" == ".." ]]; then
      continue
    fi
    if [[ -L "${entry}" ]]; then
      rm -f "${entry}"
    elif [[ -d "${entry}" ]]; then
      shred_tmp_tree "${entry}"
    elif [[ -f "${entry}" ]]; then
      wipe_tmp_file "${entry}"
    fi
  done
}

cleanup_tmp() {
  local rc=$?
  if [[ -n "${active_tmp_target:-}" ]]; then
    rm -f "${active_tmp_target}" || true
  fi
  if [[ -n "${tmp:-}" && -d "${tmp}" ]]; then
    (
      shopt -s nullglob dotglob
      shred_tmp_tree "${tmp}"
    )
    rm -rf "${tmp}"
  fi
  return "${rc}"
}
trap cleanup_tmp EXIT
chmod 700 "${tmp}"

read -rsp "Enter old key passphrase (empty if unencrypted): " old_password
echo
read -rsp "Enter new key passphrase: " new_password
echo
read -rsp "Confirm new key passphrase: " confirm_new_password
echo

if [[ -z "${new_password}" ]]; then
  echo "Error: new key passphrase must not be empty" >&2
  exit 1
fi

if [[ "${new_password}" != "${confirm_new_password}" ]]; then
  echo "Error: passphrases do not match" >&2
  exit 1
fi

export old_password
export new_password

pkcs8_keys=(
  "uefi/PK.key"
  "uefi/KEK.key"
  "uefi/db.key"
  "vboot/root_key.pem"
  "vboot/recovery_key.pem"
  "vboot/kernel_data_key.pem"
  "offutt/update-payload-key.pem"
  "offutt/offutt-p384.key"
)

encrypt_pkcs8_file() {
  local src="$1"
  local dst="$2"
  if [[ -n "${old_password}" ]]; then
    openssl pkcs8 -topk8 -in "${src}" -passin env:old_password \
      -out "${dst}" -passout env:new_password -scrypt
  else
    openssl pkcs8 -topk8 -in "${src}" \
      -out "${dst}" -passout env:new_password -scrypt
  fi
}

for rel in "${pkcs8_keys[@]}"; do
  src="${KEYS_DIR}/${rel}"
  [[ -f "${src}" ]] || continue
  dst="${tmp}/${rel}"
  mkdir -p "$(dirname "${dst}")"
  encrypt_pkcs8_file "${src}" "${dst}"
  chmod 0600 "${dst}"
done

if [[ -f "${KEYS_DIR}/offutt/offutt-ed25519.key" ]]; then
  dst="${tmp}/offutt/offutt-ed25519.key"
  mkdir -p "$(dirname "${dst}")"
  if encrypt_pkcs8_file "${KEYS_DIR}/offutt/offutt-ed25519.key" "${dst}" 2>/dev/null; then
    chmod 0600 "${dst}"
  else
    rm -f "${dst}"
    echo "Notice: offutt/offutt-ed25519.key uses unencrypted RFC 5958 v2 format for offutt-ctl; keep the keys volume on encrypted offline storage (e.g., LUKS2)." >&2
  fi
fi

if [[ -f "${KEYS_DIR}/release/id_ecdsa" ]]; then
  mkdir -p "${tmp}/release"
  cp "${KEYS_DIR}/release/id_ecdsa" "${tmp}/release/id_ecdsa"
  chmod 0600 "${tmp}/release/id_ecdsa"
  askpass="${tmp}/ssh-askpass.sh"
  askpass_state="${tmp}/ssh-askpass.old-tried"
  rm -f "${askpass_state}"
  cat > "${askpass}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
prompt="${1:-}"
case "${prompt}" in
  *[Oo]ld*|*[Cc]urrent*)
    if [[ -f "${TITANIUMOS_ASKPASS_STATE}" ]]; then
      exit 1
    fi
    : > "${TITANIUMOS_ASKPASS_STATE}"
    printf '%s\n' "${old_password}"
    ;;
  *[Nn]ew*|*[Ss]ame*|*[Aa]gain*)
    printf '%s\n' "${new_password}"
    ;;
  *)
    if [[ -n "${old_password}" && ! -f "${TITANIUMOS_ASKPASS_STATE}" ]]; then
      : > "${TITANIUMOS_ASKPASS_STATE}"
      printf '%s\n' "${old_password}"
    else
      printf '%s\n' "${new_password}"
    fi
    ;;
esac
EOF
  chmod 0700 "${askpass}"
  LC_ALL=C TITANIUMOS_ASKPASS_STATE="${askpass_state}" \
    DISPLAY=titaniumos:0 SSH_ASKPASS="${askpass}" SSH_ASKPASS_REQUIRE=force \
    ssh-keygen -q -p -o -a 100 -f "${tmp}/release/id_ecdsa" </dev/null
  rm -f "${askpass}" "${askpass_state}"
fi

was_unencrypted="false"
if [[ -z "${old_password}" ]]; then
  was_unencrypted="true"
fi

unset old_password
unset new_password
unset confirm_new_password

wipe_plaintext_file() {
  local target="$1"
  if command -v shred >/dev/null 2>&1; then
    shred -u "${target}"
  else
    local size
    size="$(wc -c < "${target}" | tr -d '[:space:]')"
    if [[ "${size}" =~ ^[0-9]+$ && "${size}" -gt 0 ]]; then
      dd if=/dev/urandom of="${target}" bs=65536 count=$(( (size + 65535) / 65536 )) conv=notrunc 2>/dev/null
    fi
    sync
    rm -f "${target}"
  fi
}

sanitized_plaintext="false"
for rel in "${pkcs8_keys[@]}" "offutt/offutt-ed25519.key" "release/id_ecdsa"; do
  staged="${tmp}/${rel}"
  if [[ -f "${staged}" ]]; then
    target="${KEYS_DIR}/${rel}"
    tmp_target="$(mktemp "${target}.enc.tmp.XXXXXXXXXX")"
    active_tmp_target="${tmp_target}"
    if ! (
      cp -f "${staged}" "${tmp_target}" &&
      chmod 0600 "${tmp_target}" &&
      [[ -s "${tmp_target}" ]] &&
      sync
    ); then
      rm -f "${tmp_target}"
      active_tmp_target=""
      echo "Error: failed to stage encrypted key onto destination filesystem: ${tmp_target}" >&2
      exit 1
    fi
    # Clear active_tmp_target BEFORE wiping the original plaintext file so a signal
    # or failed mv never deletes the only encrypted copy.
    active_tmp_target=""
    if [[ "${was_unencrypted}" == "true" && -f "${target}" && ! -L "${target}" ]]; then
      wipe_plaintext_file "${target}"
      sanitized_plaintext="true"
    fi
    if ! mv -f "${tmp_target}" "${target}"; then
      echo "Error: failed to move encrypted key into ${target}; encrypted copy preserved at ${tmp_target}" >&2
      exit 1
    fi
    chmod 0600 "${target}"
  fi
done

echo "Encrypted TitaniumOS PKCS#8 (scrypt + AES-256) and OpenSSH (bcrypt) private keys in: ${KEYS_DIR}"
if [[ "${sanitized_plaintext}" == "true" ]]; then
  echo "Note: CoW filesystems and SSD wear-leveling FTLs require full-disk encryption (such as LUKS2) for guaranteed media sanitization."
fi
if [[ -f "${KEYS_DIR}/offutt/offutt-mldsa87.key" ]]; then
  echo "Note: offutt/offutt-mldsa87.key uses raw FIPS 204 format for offutt-ctl; keep the keys volume on encrypted offline storage (e.g., LUKS2)."
fi
