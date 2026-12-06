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

if [[ -d /dev/shm && -w /dev/shm ]]; then
  tmp="$(mktemp -d /dev/shm/titaniumos-encrypt-keys.XXXXXXXXXX)"
else
  tmp="$(mktemp -d)"
fi
trap 'rm -rf "${tmp}"' EXIT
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
  ssh-keygen -q -p -P "${old_password}" -N "${new_password}" -o -a 100 \
    -f "${tmp}/release/id_ecdsa"
fi

unset old_password
unset new_password
unset confirm_new_password

for rel in "${pkcs8_keys[@]}" "offutt/offutt-ed25519.key" "release/id_ecdsa"; do
  staged="${tmp}/${rel}"
  if [[ -f "${staged}" ]]; then
    mv -f "${staged}" "${KEYS_DIR}/${rel}"
    chmod 0600 "${KEYS_DIR}/${rel}"
  fi
done

echo "Encrypted TitaniumOS PKCS#8 (scrypt + AES-256) and OpenSSH (bcrypt) private keys in: ${KEYS_DIR}"
if [[ -f "${KEYS_DIR}/offutt/offutt-mldsa87.key" ]]; then
  echo "Note: offutt/offutt-mldsa87.key uses raw FIPS 204 format for offutt-ctl; keep the keys volume on encrypted offline storage (e.g., LUKS2)."
fi
