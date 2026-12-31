#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Generates TitaniumOS UEFI Secure Boot (PK/KEK/db), ChromiumOS vboot,
# OpenSSH ECDSA P-521 release signing, and Offutt hybrid PQC signing keys.

set -euo pipefail
umask 077

OUT_DIR="./titaniumos-keys"
RSA_BITS="4096"
VBOOT_ROOT_BITS="8192"
RELEASE_IDENTITY="release@titaniumos.org"
OFFUTT_CTL="${OFFUTT_CTL:-}"
OFFUTT_PROFILE="all"

usage() {
  cat <<'EOF'
Usage: generate-keys.sh [--out-dir <dir>] [--bits <4096>] [--vboot-root-bits <4096|8192>] [--release-identity <email>] [--offutt-ctl <path>] [--profile <hybrid-p384|pure-mldsa87|hybrid-ed25519|all>]

Generates air-gapped key hierarchy for TitaniumOS (amd64-titanium):
  <out-dir>/uefi/     PK, KEK, db RSA-4096 private keys, X.509 PEMs, DER certificates, and optional .esl/.auth payloads
  <out-dir>/vboot/    root_key & recovery_key (RSA-8192 default) + kernel_data_key (RSA-4096) PEMs (SHA-512 in futility)
  <out-dir>/release/  OpenSSH ECDSA P-521 id_ecdsa(.pub) + allowed_signers for factory/disk images & release artifacts
  <out-dir>/offutt/   offutt-p384.key/.pub, offutt-mldsa87.key/.pub, optional legacy offutt-ed25519.key/.pub, and update-payload-key.pem/.pub.pem
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="${2:?missing value for --out-dir}"
      shift 2
      ;;
    --bits)
      RSA_BITS="${2:?missing value for --bits}"
      shift 2
      ;;
    --vboot-root-bits)
      VBOOT_ROOT_BITS="${2:?missing value for --vboot-root-bits}"
      shift 2
      ;;
    --release-identity)
      RELEASE_IDENTITY="${2:?missing value for --release-identity}"
      shift 2
      ;;
    --offutt-ctl)
      OFFUTT_CTL="${2:?missing value for --offutt-ctl}"
      shift 2
      ;;
    --profile)
      OFFUTT_PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "${OFFUTT_PROFILE}" in
  all|hybrid-p384|pure-mldsa87|hybrid-ed25519) ;;
  *)
    echo "Error: --profile must be one of all, hybrid-p384, pure-mldsa87, hybrid-ed25519 (got '${OFFUTT_PROFILE}')" >&2
    exit 2
    ;;
esac

if [[ "${RSA_BITS}" != "4096" ]]; then
  echo "Error: --bits must be 4096 (RSA-2048 is prohibited; got '${RSA_BITS}')" >&2
  exit 2
fi

if [[ "${VBOOT_ROOT_BITS}" != "4096" && "${VBOOT_ROOT_BITS}" != "8192" ]]; then
  echo "Error: --vboot-root-bits must be 4096 or 8192 (got '${VBOOT_ROOT_BITS}')" >&2
  exit 2
fi

if [[ -z "${RELEASE_IDENTITY}" ]]; then
  echo "Error: --release-identity must be non-empty" >&2
  exit 2
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required" >&2
  exit 1
fi

if ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "Error: ssh-keygen (OpenSSH) is required for ECDSA P-521 release signing" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}/uefi" "${OUT_DIR}/vboot" "${OUT_DIR}/release" "${OUT_DIR}/offutt"
chmod 700 "${OUT_DIR}" "${OUT_DIR}/uefi" "${OUT_DIR}/vboot" "${OUT_DIR}/release" "${OUT_DIR}/offutt"

UEFI_ESL_GENERATED=0
UEFI_AUTH_GENERATED=0

gen_uefi_cert() {
  local name="$1"
  local cn="$2"
  local signer_name="$3"
  local key_file="${OUT_DIR}/uefi/${name}.key"
  local crt_file="${OUT_DIR}/uefi/${name}.crt"
  local der_file="${OUT_DIR}/uefi/${name}.der"
  local esl_file="${OUT_DIR}/uefi/${name}.esl"
  local auth_file="${OUT_DIR}/uefi/${name}.auth"

  openssl req -newkey "rsa:${RSA_BITS}" -nodes -keyout "${key_file}" \
    -x509 -sha256 -days 3650 -subj "/CN=${cn}/O=TitaniumOS/" \
    -out "${crt_file}" >/dev/null 2>&1
  openssl x509 -in "${crt_file}" -outform DER -out "${der_file}"
  chmod 0600 "${key_file}"
  chmod 0644 "${crt_file}" "${der_file}"

  if command -v cert-to-efi-sig-list >/dev/null 2>&1; then
    local guid
    guid="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || python3 -c 'import uuid; print(uuid.uuid4())')"
    cert-to-efi-sig-list -g "${guid}" "${crt_file}" "${esl_file}"
    chmod 0644 "${esl_file}"
    UEFI_ESL_GENERATED=1

    if command -v sign-efi-sig-list >/dev/null 2>&1; then
      sign-efi-sig-list -g "${guid}" \
        -c "${OUT_DIR}/uefi/${signer_name}.crt" \
        -k "${OUT_DIR}/uefi/${signer_name}.key" \
        "${name}" "${esl_file}" "${auth_file}" >/dev/null
      chmod 0644 "${auth_file}"
      UEFI_AUTH_GENERATED=1
    fi
  fi
}

gen_uefi_cert "PK" "TitaniumOS Platform Key (PK)" "PK"
gen_uefi_cert "KEK" "TitaniumOS Key Exchange Key (KEK)" "PK"
gen_uefi_cert "db" "TitaniumOS Image Signature Database (db)" "KEK"

if ! command -v cert-to-efi-sig-list >/dev/null 2>&1; then
  echo "Notice: cert-to-efi-sig-list (efitools) not found; skipping UEFI .esl and .auth payload generation." >&2
elif ! command -v sign-efi-sig-list >/dev/null 2>&1; then
  echo "Notice: sign-efi-sig-list (efitools) not found; skipping signed UEFI .auth payload generation." >&2
fi

for vname in root_key recovery_key kernel_data_key; do
  priv="${OUT_DIR}/vboot/${vname}.pem"
  pub="${OUT_DIR}/vboot/${vname}.pub.pem"
  vbits="${RSA_BITS}"
  if [[ "${vname}" == "root_key" || "${vname}" == "recovery_key" ]]; then
    vbits="${VBOOT_ROOT_BITS}"
  fi
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${vbits}" -out "${priv}" >/dev/null 2>&1
  openssl pkey -in "${priv}" -pubout -out "${pub}" >/dev/null 2>&1
  chmod 0600 "${priv}"
  chmod 0644 "${pub}"

  if command -v futility >/dev/null 2>&1; then
    futility create --hash_alg 3 --desc="TitaniumOS ${vname}" "${priv}" "${OUT_DIR}/vboot/${vname}" >/dev/null 2>&1 || true
  fi
done

rm -f "${OUT_DIR}/release/id_ecdsa" "${OUT_DIR}/release/id_ecdsa.pub"
ssh-keygen -q -t ecdsa -b 521 -N "" -C "${RELEASE_IDENTITY}" -f "${OUT_DIR}/release/id_ecdsa"
printf '%s %s\n' "${RELEASE_IDENTITY}" "$(cat "${OUT_DIR}/release/id_ecdsa.pub")" > "${OUT_DIR}/release/allowed_signers"
chmod 0600 "${OUT_DIR}/release/id_ecdsa"
chmod 0644 "${OUT_DIR}/release/id_ecdsa.pub" "${OUT_DIR}/release/allowed_signers"

if [[ -z "${OFFUTT_CTL}" ]] && command -v offutt-ctl >/dev/null 2>&1; then
  OFFUTT_CTL="offutt-ctl"
fi

if [[ -n "${OFFUTT_CTL}" ]]; then
  if "${OFFUTT_CTL}" keygen --help 2>&1 | grep -q -- '--profile'; then
    "${OFFUTT_CTL}" keygen --out-dir "${OUT_DIR}/offutt" --rsa-bits "${RSA_BITS}" --profile "${OFFUTT_PROFILE}" >/dev/null
  else
    "${OFFUTT_CTL}" keygen --out-dir "${OUT_DIR}/offutt" --rsa-bits "${RSA_BITS}" >/dev/null
  fi
  if [[ "${OFFUTT_PROFILE}" == "all" || "${OFFUTT_PROFILE}" == "hybrid-p384" ]]; then
    if [[ ! -f "${OUT_DIR}/offutt/offutt-p384.key" ]]; then
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "${OUT_DIR}/offutt/offutt-p384.key" >/dev/null 2>&1
      openssl pkey -in "${OUT_DIR}/offutt/offutt-p384.key" -pubout -out "${OUT_DIR}/offutt/offutt-p384.pub" >/dev/null 2>&1
    fi
  fi
  if [[ "${OFFUTT_PROFILE}" == "hybrid-p384" || "${OFFUTT_PROFILE}" == "pure-mldsa87" ]]; then
    rm -f "${OUT_DIR}/offutt/offutt-ed25519.key" "${OUT_DIR}/offutt/offutt-ed25519.pub"
  fi
  if [[ "${OFFUTT_PROFILE}" == "hybrid-ed25519" || "${OFFUTT_PROFILE}" == "pure-mldsa87" ]]; then
    rm -f "${OUT_DIR}/offutt/offutt-p384.key" "${OUT_DIR}/offutt/offutt-p384.pub"
  fi
else
  if [[ "${OFFUTT_PROFILE}" == "all" || "${OFFUTT_PROFILE}" == "hybrid-ed25519" ]]; then
    openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/offutt/offutt-ed25519.key" >/dev/null 2>&1
    openssl pkey -in "${OUT_DIR}/offutt/offutt-ed25519.key" -pubout -out "${OUT_DIR}/offutt/offutt-ed25519.pub" >/dev/null 2>&1
  fi
  if [[ "${OFFUTT_PROFILE}" == "all" || "${OFFUTT_PROFILE}" == "hybrid-p384" ]]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "${OUT_DIR}/offutt/offutt-p384.key" >/dev/null 2>&1
    openssl pkey -in "${OUT_DIR}/offutt/offutt-p384.key" -pubout -out "${OUT_DIR}/offutt/offutt-p384.pub" >/dev/null 2>&1
  fi
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${RSA_BITS}" -out "${OUT_DIR}/offutt/update-payload-key.pem" >/dev/null 2>&1
  openssl pkey -in "${OUT_DIR}/offutt/update-payload-key.pem" -pubout -out "${OUT_DIR}/offutt/update-payload-key.pub.pem" >/dev/null 2>&1
  if openssl genpkey -algorithm ML-DSA-87 -out "${OUT_DIR}/offutt/offutt-mldsa87.key" >/dev/null 2>&1; then
    openssl pkey -in "${OUT_DIR}/offutt/offutt-mldsa87.key" -pubout -out "${OUT_DIR}/offutt/offutt-mldsa87.pub" >/dev/null 2>&1
  else
    rm -f "${OUT_DIR}/offutt/offutt-mldsa87.key"
    echo "Notice: OpenSSL lacks native ML-DSA-87 (requires OpenSSL >= 3.5); pass --offutt-ctl <path> to generate FIPS 204 offutt-mldsa87.{key,pub}." >&2
  fi
fi

for priv in "${OUT_DIR}/offutt/offutt-ed25519.key" "${OUT_DIR}/offutt/offutt-p384.key" "${OUT_DIR}/offutt/offutt-mldsa87.key" "${OUT_DIR}/offutt/update-payload-key.pem"; do
  if [[ -f "${priv}" ]]; then
    chmod 0600 "${priv}"
  fi
done
for pub in "${OUT_DIR}/offutt/offutt-ed25519.pub" "${OUT_DIR}/offutt/offutt-p384.pub" "${OUT_DIR}/offutt/offutt-mldsa87.pub" "${OUT_DIR}/offutt/update-payload-key.pub.pem"; do
  if [[ -f "${pub}" ]]; then
    chmod 0644 "${pub}"
  fi
done

uefi_exts="key,crt,der"
if [[ "${UEFI_AUTH_GENERATED}" -eq 1 ]]; then
  uefi_exts="key,crt,der,esl,auth"
elif [[ "${UEFI_ESL_GENERATED}" -eq 1 ]]; then
  uefi_exts="key,crt,der,esl"
fi

offutt_keys_desc=""
for k in offutt-ed25519.key offutt-p384.key offutt-mldsa87.key update-payload-key.pem; do
  if [[ -f "${OUT_DIR}/offutt/${k}" ]]; then
    offutt_keys_desc="${offutt_keys_desc:+${offutt_keys_desc},}${k}"
  fi
done

echo "Generated TitaniumOS key hierarchy in: ${OUT_DIR}"
echo "  UEFI Secure Boot : ${OUT_DIR}/uefi/{PK,KEK,db}.{${uefi_exts}} (RSA-${RSA_BITS})"
echo "  vboot keys       : ${OUT_DIR}/vboot/{root_key,recovery_key}.pem (RSA-${VBOOT_ROOT_BITS}, SHA-512), kernel_data_key.pem (RSA-${RSA_BITS}, SHA-512)"
echo "  Release SSH key  : ${OUT_DIR}/release/{id_ecdsa,id_ecdsa.pub,allowed_signers} (ECDSA P-521)"
if [[ -f "${OUT_DIR}/offutt/offutt-mldsa87.key" ]]; then
  echo "  Offutt keys      : ${OUT_DIR}/offutt/{${offutt_keys_desc}} (profile=${OFFUTT_PROFILE}, RSA-${RSA_BITS})"
else
  echo "  Offutt keys      : ${OUT_DIR}/offutt/{${offutt_keys_desc}} (profile=${OFFUTT_PROFILE}, ML-DSA-87 skipped; re-run with --offutt-ctl)"
fi
echo "Keep private keys (*.key, *.pem, id_ecdsa) offline; run scripts/encrypt-keys.sh to protect keys at rest."
