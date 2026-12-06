#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Generates TitaniumOS UEFI Secure Boot (PK/KEK/db), ChromiumOS vboot, and Offutt signing keys.

set -euo pipefail
umask 077

OUT_DIR="./titaniumos-keys"
RSA_BITS="4096"
OFFUTT_CTL="${OFFUTT_CTL:-}"

usage() {
  cat <<'EOF'
Usage: generate-keys.sh [--out-dir <dir>] [--bits <2048|4096>] [--offutt-ctl <path>]

Generates air-gapped key hierarchy for TitaniumOS (amd64-titanium):
  <out-dir>/uefi/    PK, KEK, db RSA private keys, X.509 PEMs, and DER certificates
  <out-dir>/vboot/   root_key, recovery_key, kernel_data_key PEMs (plus .vbprivk/.vbpubk if futility exists)
  <out-dir>/offutt/  offutt-ed25519.key/.pub, offutt-mldsa87.key/.pub, and update-payload-key.pem/.pub.pem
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
    --offutt-ctl)
      OFFUTT_CTL="${2:?missing value for --offutt-ctl}"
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

if [[ "${RSA_BITS}" != "2048" && "${RSA_BITS}" != "4096" ]]; then
  echo "Error: --bits must be 2048 or 4096 (got '${RSA_BITS}')" >&2
  exit 2
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}/uefi" "${OUT_DIR}/vboot" "${OUT_DIR}/offutt"
chmod 700 "${OUT_DIR}" "${OUT_DIR}/uefi" "${OUT_DIR}/vboot" "${OUT_DIR}/offutt"

gen_uefi_cert() {
  local name="$1"
  local cn="$2"
  local key_file="${OUT_DIR}/uefi/${name}.key"
  local crt_file="${OUT_DIR}/uefi/${name}.crt"
  local der_file="${OUT_DIR}/uefi/${name}.der"

  openssl req -newkey "rsa:${RSA_BITS}" -nodes -keyout "${key_file}" \
    -x509 -sha256 -days 3650 -subj "/CN=${cn}/O=TitaniumOS/" \
    -out "${crt_file}" >/dev/null 2>&1
  openssl x509 -in "${crt_file}" -outform DER -out "${der_file}"
  chmod 0600 "${key_file}"
  chmod 0644 "${crt_file}" "${der_file}"

  if command -v cert-to-efi-sig-list >/dev/null 2>&1; then
    local guid
    guid="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || python3 -c 'import uuid; print(uuid.uuid4())')"
    cert-to-efi-sig-list -g "${guid}" "${crt_file}" "${OUT_DIR}/uefi/${name}.esl"
    chmod 0644 "${OUT_DIR}/uefi/${name}.esl"
  fi
}

gen_uefi_cert "PK" "TitaniumOS Platform Key (PK)"
gen_uefi_cert "KEK" "TitaniumOS Key Exchange Key (KEK)"
gen_uefi_cert "db" "TitaniumOS Image Signature Database (db)"

for vname in root_key recovery_key kernel_data_key; do
  priv="${OUT_DIR}/vboot/${vname}.pem"
  pub="${OUT_DIR}/vboot/${vname}.pub.pem"
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${RSA_BITS}" -out "${priv}" >/dev/null 2>&1
  openssl pkey -in "${priv}" -pubout -out "${pub}" >/dev/null 2>&1
  chmod 0600 "${priv}"
  chmod 0644 "${pub}"

  if command -v futility >/dev/null 2>&1; then
    futility create --desc="TitaniumOS ${vname}" "${priv}" "${OUT_DIR}/vboot/${vname}" >/dev/null 2>&1 || true
  fi
done

if [[ -z "${OFFUTT_CTL}" ]] && command -v offutt-ctl >/dev/null 2>&1; then
  OFFUTT_CTL="offutt-ctl"
fi

if [[ -n "${OFFUTT_CTL}" ]]; then
  "${OFFUTT_CTL}" keygen --out-dir "${OUT_DIR}/offutt" --rsa-bits "${RSA_BITS}" >/dev/null
else
  openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/offutt/offutt-ed25519.key" >/dev/null 2>&1
  openssl pkey -in "${OUT_DIR}/offutt/offutt-ed25519.key" -pubout -out "${OUT_DIR}/offutt/offutt-ed25519.pub" >/dev/null 2>&1
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${RSA_BITS}" -out "${OUT_DIR}/offutt/update-payload-key.pem" >/dev/null 2>&1
  openssl pkey -in "${OUT_DIR}/offutt/update-payload-key.pem" -pubout -out "${OUT_DIR}/offutt/update-payload-key.pub.pem" >/dev/null 2>&1
  if openssl genpkey -algorithm ML-DSA-87 -out "${OUT_DIR}/offutt/offutt-mldsa87.key" >/dev/null 2>&1; then
    openssl pkey -in "${OUT_DIR}/offutt/offutt-mldsa87.key" -pubout -out "${OUT_DIR}/offutt/offutt-mldsa87.pub" >/dev/null 2>&1
  else
    rm -f "${OUT_DIR}/offutt/offutt-mldsa87.key"
    echo "Notice: OpenSSL lacks native ML-DSA-87 (requires OpenSSL >= 3.5); pass --offutt-ctl <path> to generate FIPS 204 offutt-mldsa87.{key,pub}." >&2
  fi
fi

chmod 0600 "${OUT_DIR}/offutt/offutt-ed25519.key" "${OUT_DIR}/offutt/update-payload-key.pem"
chmod 0644 "${OUT_DIR}/offutt/offutt-ed25519.pub" "${OUT_DIR}/offutt/update-payload-key.pub.pem"
if [[ -f "${OUT_DIR}/offutt/offutt-mldsa87.key" ]]; then
  chmod 0600 "${OUT_DIR}/offutt/offutt-mldsa87.key"
fi
if [[ -f "${OUT_DIR}/offutt/offutt-mldsa87.pub" ]]; then
  chmod 0644 "${OUT_DIR}/offutt/offutt-mldsa87.pub"
fi

echo "Generated TitaniumOS key hierarchy (RSA-${RSA_BITS} + Ed25519 + ML-DSA-87) in: ${OUT_DIR}"
echo "  UEFI Secure Boot : ${OUT_DIR}/uefi/{PK,KEK,db}.{key,crt,der}"
echo "  vboot keys       : ${OUT_DIR}/vboot/{root_key,recovery_key,kernel_data_key}.pem"
if [[ -f "${OUT_DIR}/offutt/offutt-mldsa87.key" ]]; then
  echo "  Offutt keys      : ${OUT_DIR}/offutt/{offutt-ed25519.key,offutt-mldsa87.key,update-payload-key.pem}"
else
  echo "  Offutt keys      : ${OUT_DIR}/offutt/{offutt-ed25519.key,update-payload-key.pem} (ML-DSA-87 skipped; re-run with --offutt-ctl)"
fi
echo "Keep private keys (*.key, *.pem) offline; deploy only public keys/certificates."
