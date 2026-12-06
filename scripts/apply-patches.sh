#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Applies or dry-run checks TitaniumOS patch series against a ChromiumOS checkout.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERIES_FILE="${REPO_ROOT}/patches/chromiumos/SERIES"
CROS_ROOT="${1:-}"
DRY_RUN="${DRY_RUN:-false}"
REQUIRE_CHROMIUM_SRC="${REQUIRE_CHROMIUM_SRC:-false}"

if [[ -z "${CROS_ROOT}" || "${CROS_ROOT}" == "-h" || "${CROS_ROOT}" == "--help" ]]; then
  cat <<'EOF'
Usage: DRY_RUN=true|false [REQUIRE_CHROMIUM_SRC=true|false] apply-patches.sh <chromiumos-checkout-root>

Reads patches/chromiumos/SERIES and applies each patch cleanly with `git apply`.
When src/third_party/chromium/src is not checked out locally (e.g., CHROME_ORIGIN
uses prebuilt/SERVER_SOURCE), optional Chromium source patches are skipped with a
notice unless REQUIRE_CHROMIUM_SRC=true is set.
EOF
  exit 2
fi

if [[ ! -f "${SERIES_FILE}" ]]; then
  echo "Error: SERIES file not found at ${SERIES_FILE}" >&2
  exit 1
fi

while IFS= read -r line || [[ -n "${line}" ]]; do
  line="${line%$'\r'}"
  [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
  read -r target_rel patch_name <<<"${line}"
  target_dir="${CROS_ROOT}/${target_rel}"
  patch_path="${REPO_ROOT}/patches/chromiumos/${patch_name}"

  if [[ ! -f "${patch_path}" ]]; then
    echo "Error: patch file missing: ${patch_path}" >&2
    exit 1
  fi

  if [[ ! -d "${target_dir}" ]]; then
    if [[ "${target_rel}" == "src/third_party/chromium/src" && "${REQUIRE_CHROMIUM_SRC}" != "true" ]]; then
      echo "Notice: optional Chromium source tree absent at ${target_dir}; skipping ${patch_name}."
      echo "        (Pass REQUIRE_CHROMIUM_SRC=true to treat missing Chromium source as fatal.)"
      continue
    fi
    echo "Error: target checkout directory missing: ${target_dir}" >&2
    exit 1
  fi

  echo "Checking ${patch_name} -> ${target_rel}..."
  if [[ "${DRY_RUN}" == "true" ]]; then
    git -C "${target_dir}" apply --check "${patch_path}"
  else
    if git -C "${target_dir}" apply --reverse --check "${patch_path}" >/dev/null 2>&1; then
      echo "  (already applied; skipping)"
    else
      git -C "${target_dir}" apply --3way "${patch_path}"
    fi
  fi
done < "${SERIES_FILE}"

echo "Patch processing complete."
