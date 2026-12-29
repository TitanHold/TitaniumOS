#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Unified TitaniumOS Tier 1 (unit/contract/static) & Tier 2 (property/fuzz) runner.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STRICT=0
FUZZ_SECONDS=15

usage() {
  cat <<'EOF'
Usage: run-tests.sh [--strict] [--fuzz-seconds <N>]

Options:
  --strict            Fail if optional CI tools (pytest, hypothesis, shellcheck, nft, clang, libssl-dev, zstd, rsvg-convert, cargo) are missing
  --fuzz-seconds <N>  Duration per libFuzzer target when clang is installed (default: 15; 0 runs ASan/UBSan standalone self-tests + mutations only)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict)
      STRICT=1
      shift
      ;;
    --fuzz-seconds)
      FUZZ_SECONDS="${2:?missing value for --fuzz-seconds}"
      if [[ ! "${FUZZ_SECONDS}" =~ ^[0-9]+$ ]]; then
        echo "ERROR: --fuzz-seconds must be a non-negative integer, got: ${FUZZ_SECONDS}" >&2
        exit 2
      fi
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

export TITANIUMOS_TEST_STRICT="${STRICT}"
export PYTHONDONTWRITEBYTECODE=1

if ! command -v cargo >/dev/null 2>&1 && [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

if [[ "${STRICT}" -eq 1 ]]; then
  for cmd in python3 pytest shellcheck nft clang clang++ gcc g++ jq zstd rsvg-convert openssl ssh-keygen cargo; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      echo "ERROR: Required strict-mode tool missing: ${cmd}" >&2
      exit 1
    fi
  done
  python3 -c 'import PIL, hypothesis' >/dev/null 2>&1 || {
    echo "ERROR: Required Python packages (PIL, hypothesis) missing under --strict" >&2
    exit 1
  }
fi

echo "=== [1/5] Repository Static & Policy Gate ==="
python3 "${REPO_ROOT}/scripts/verify-repo.py"

echo "=== [2/5] Tier 1 Unit & Contract Suite ==="
if command -v pytest >/dev/null 2>&1; then
  pytest -v "${REPO_ROOT}/tests/unit"
else
  python3 -m unittest discover -s "${REPO_ROOT}/tests/unit" -t "${REPO_ROOT}" -v
fi

echo "=== [3/5] Tier 2 Python Property & Fuzz Suite ==="
python3 "${REPO_ROOT}/tests/fuzz/fuzz_datapack_v5.py"
python3 "${REPO_ROOT}/tests/fuzz/fuzz_rebrand_text.py"

echo "=== [4/5] Tier 2 C/C++ ASan + UBSan Harnesses ==="
TMP_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/tios-fuzz-build.XXXXXX")"
trap 'rm -rf "${TMP_BUILD}"' EXIT

CC_BIN="${CC:-gcc}"
CXX_BIN="${CXX:-g++}"
CFLAGS=(-O1 -g "-fsanitize=address,undefined" -fno-omit-frame-pointer -Wall -Wextra -Werror)
CXXFLAGS=(-std=c++17 -O1 -g "-fsanitize=address,undefined" -fno-omit-frame-pointer -Wall -Wextra -Werror)

CRYPTO_LIBS=()
if "${CXX_BIN}" -x c++ -E - <<<'#include <openssl/evp.h>' >/dev/null 2>&1; then
  CRYPTO_LIBS=(-lcrypto)
elif [[ "${STRICT}" -eq 1 ]]; then
  echo "ERROR: OpenSSL development headers (<openssl/evp.h>) missing under --strict" >&2
  exit 1
fi

run_standalone_target() {
  local name="$1"
  local corpus_dir="${REPO_ROOT}/tests/fuzz/corpus/${name#fuzz_}"
  "${TMP_BUILD}/${name}" "${corpus_dir}"
}

"${CC_BIN}" "${CFLAGS[@]}" -DSTANDALONE_FUZZ_DRIVER \
  "${REPO_ROOT}/tests/fuzz/standalone_driver.c" \
  "${REPO_ROOT}/tests/fuzz/fuzz_hyperv_mouse.c" \
  -o "${TMP_BUILD}/fuzz_hyperv_mouse"
run_standalone_target fuzz_hyperv_mouse

"${CC_BIN}" "${CFLAGS[@]}" -DSTANDALONE_FUZZ_DRIVER \
  "${REPO_ROOT}/tests/fuzz/standalone_driver.c" \
  "${REPO_ROOT}/tests/fuzz/fuzz_hyperv_cursor.c" \
  -o "${TMP_BUILD}/fuzz_hyperv_cursor"
run_standalone_target fuzz_hyperv_cursor

"${CC_BIN}" "${CFLAGS[@]}" -DSTANDALONE_FUZZ_DRIVER \
  "${REPO_ROOT}/tests/fuzz/standalone_driver.c" \
  "${REPO_ROOT}/tests/fuzz/fuzz_cups_stub.c" \
  "${REPO_ROOT}/overlay-amd64-titanium/chromeos-base/titaniumos-cups-stub/files/cups-stub.c" \
  -o "${TMP_BUILD}/fuzz_cups_stub"
run_standalone_target fuzz_cups_stub

"${CC_BIN}" "${CFLAGS[@]}" -DSTANDALONE_FUZZ_DRIVER -c \
  "${REPO_ROOT}/tests/fuzz/standalone_driver.c" -o "${TMP_BUILD}/standalone_driver.o"
"${CXX_BIN}" "${CXXFLAGS[@]}" -DSTANDALONE_FUZZ_DRIVER \
  "${TMP_BUILD}/standalone_driver.o" \
  "${REPO_ROOT}/tests/fuzz/fuzz_offutt_pqc.cc" \
  "${CRYPTO_LIBS[@]}" \
  -o "${TMP_BUILD}/fuzz_offutt_pqc"
run_standalone_target fuzz_offutt_pqc

if [[ "${FUZZ_SECONDS}" -gt 0 ]] && command -v clang >/dev/null 2>&1 && command -v clang++ >/dev/null 2>&1; then
  echo "=== [4b] Native libFuzzer ASan/UBSan Runs (${FUZZ_SECONDS}s/target) ==="
  FUZZ_CFLAGS=(-O1 -g "-fsanitize=fuzzer,address,undefined" -fno-omit-frame-pointer -Wall -Wextra -Werror)
  FUZZ_CXXFLAGS=(-std=c++17 -O1 -g "-fsanitize=fuzzer,address,undefined" -fno-omit-frame-pointer -Wall -Wextra -Werror)

  run_libfuzzer_target() {
    local bin="$1"
    local corpus_dir="$2"
    local work_corpus="${TMP_BUILD}/corpus_${bin##*/}"
    mkdir -p "${work_corpus}"
    if ! "${bin}" "${work_corpus}" "${corpus_dir}" \
      -max_total_time="${FUZZ_SECONDS}" \
      -artifact_prefix="${TMP_BUILD}/"; then
      echo "ERROR: libFuzzer target failed: ${bin}" >&2
      local artifact_out="${TITANIUMOS_FUZZ_ARTIFACT_DIR:-${REPO_ROOT}/tests/fuzz}"
      local artifact
      for artifact in "${TMP_BUILD}"/crash-* "${TMP_BUILD}"/leak-* "${TMP_BUILD}"/timeout-* "${TMP_BUILD}"/oom-*; do
        if [[ -e "${artifact}" ]]; then
          mkdir -p "${artifact_out}"
          cp -f "${artifact}" "${artifact_out}/"
          echo "ERROR: libFuzzer crash artifact copied to: ${artifact_out}/$(basename "${artifact}")" >&2
        fi
      done
      return 1
    fi
  }

  clang "${FUZZ_CFLAGS[@]}" "${REPO_ROOT}/tests/fuzz/fuzz_hyperv_mouse.c" -o "${TMP_BUILD}/lf_hyperv_mouse"
  run_libfuzzer_target "${TMP_BUILD}/lf_hyperv_mouse" "${REPO_ROOT}/tests/fuzz/corpus/hyperv_mouse"

  clang "${FUZZ_CFLAGS[@]}" "${REPO_ROOT}/tests/fuzz/fuzz_hyperv_cursor.c" -o "${TMP_BUILD}/lf_hyperv_cursor"
  run_libfuzzer_target "${TMP_BUILD}/lf_hyperv_cursor" "${REPO_ROOT}/tests/fuzz/corpus/hyperv_cursor"

  clang "${FUZZ_CFLAGS[@]}" "${REPO_ROOT}/tests/fuzz/fuzz_cups_stub.c" \
    "${REPO_ROOT}/overlay-amd64-titanium/chromeos-base/titaniumos-cups-stub/files/cups-stub.c" \
    -o "${TMP_BUILD}/lf_cups_stub"
  run_libfuzzer_target "${TMP_BUILD}/lf_cups_stub" "${REPO_ROOT}/tests/fuzz/corpus/cups_stub"

  clang++ "${FUZZ_CXXFLAGS[@]}" "${REPO_ROOT}/tests/fuzz/fuzz_offutt_pqc.cc" "${CRYPTO_LIBS[@]}" \
    -o "${TMP_BUILD}/lf_offutt_pqc"
  run_libfuzzer_target "${TMP_BUILD}/lf_offutt_pqc" "${REPO_ROOT}/tests/fuzz/corpus/offutt_pqc"
fi

echo "=== [5/5] Rust titanium-entd Gate ==="
if command -v cargo >/dev/null 2>&1; then
  (
    cd "${REPO_ROOT}/crates/titanium-entd"
    if [[ "${STRICT}" -eq 1 ]] || cargo fmt --version >/dev/null 2>&1; then
      cargo fmt --check
    fi
    if [[ "${STRICT}" -eq 1 ]] || cargo clippy --version >/dev/null 2>&1; then
      cargo clippy --all-targets --locked -- -D warnings
    fi
    cargo test --locked
  )
else
  echo "SKIP: cargo not installed; skipping crates/titanium-entd Rust checks (required under --strict)"
fi

echo "ALL_TITANIUMOS_TESTS_PASSED"
