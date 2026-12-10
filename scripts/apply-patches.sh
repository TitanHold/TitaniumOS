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
REQUIRE_MINIGBM_SRC="${REQUIRE_MINIGBM_SRC:-false}"
REQUIRE_MESA_REVEN_SRC="${REQUIRE_MESA_REVEN_SRC:-false}"
REQUIRE_VBOOT_SRC="${REQUIRE_VBOOT_SRC:-false}"

if [[ -z "${CROS_ROOT}" || "${CROS_ROOT}" == "-h" || "${CROS_ROOT}" == "--help" ]]; then
  cat <<'EOF'
Usage: DRY_RUN=true|false [REQUIRE_CHROMIUM_SRC=true|false] [REQUIRE_MINIGBM_SRC=true|false] [REQUIRE_MESA_REVEN_SRC=true|false] apply-patches.sh <chromiumos-checkout-root>

Reads patches/chromiumos/SERIES and applies each patch cleanly with `git apply`.
When src/third_party/chromium/src, src/platform/minigbm, or src/third_party/mesa-reven is not checked out locally,
optional patches targeting those trees are skipped with a notice unless REQUIRE_*_SRC=true.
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
    if [[ "${target_rel}" == "src/platform/minigbm" && "${REQUIRE_MINIGBM_SRC}" != "true" ]]; then
      echo "Notice: optional minigbm source tree absent at ${target_dir}; skipping ${patch_name}."
      echo "        (Pass REQUIRE_MINIGBM_SRC=true to treat missing minigbm source as fatal.)"
      continue
    fi
    if [[ "${target_rel}" == "src/third_party/mesa-reven" && "${REQUIRE_MESA_REVEN_SRC}" != "true" ]]; then
      echo "Notice: optional mesa-reven source tree absent at ${target_dir}; skipping ${patch_name}."
      echo "        (Pass REQUIRE_MESA_REVEN_SRC=true to treat missing mesa-reven source as fatal.)"
      continue
    fi
    if [[ "${target_rel}" == "src/platform/vboot_reference" && "${REQUIRE_VBOOT_SRC}" != "true" ]]; then
      echo "Notice: optional vboot_reference source tree absent at ${target_dir}; skipping ${patch_name}."
      echo "        (Pass REQUIRE_VBOOT_SRC=true to treat missing vboot_reference source as fatal.)"
      continue
    fi
    echo "Error: target checkout directory missing: ${target_dir}" >&2
    exit 1
  fi

  echo "Checking ${patch_name} -> ${target_rel}..."
  if [[ "${DRY_RUN}" == "true" ]]; then
    if git -C "${target_dir}" apply --reverse --check "${patch_path}" >/dev/null 2>&1; then
      echo "  (already applied cleanly)"
    else
      git -C "${target_dir}" apply --check "${patch_path}"
    fi
  else
    if git -C "${target_dir}" apply --reverse --check "${patch_path}" >/dev/null 2>&1; then
      echo "  (already applied; skipping)"
    elif git -C "${target_dir}" apply --check "${patch_path}" >/dev/null 2>&1; then
      git -C "${target_dir}" apply "${patch_path}"
    else
      # Neither fully applied nor cleanly applicable. If the files this patch
      # touches already carry local changes (typically an older revision of
      # the same patch), a 3-way merge would layer the new revision on top
      # and leave conflict markers. Refuse and name the files instead.
      mapfile -t patch_files < <(git -C "${target_dir}" apply --numstat "${patch_path}" 2>/dev/null | cut -f3-)
      dirty_files=""
      if [[ "${#patch_files[@]}" -gt 0 ]]; then
        dirty_files="$(git -C "${target_dir}" status --porcelain -- "${patch_files[@]}")"
      fi
      if [[ -n "${dirty_files}" ]]; then
        echo "Error: ${patch_name} is not applied and does not apply cleanly, and files it" >&2
        echo "       touches in ${target_rel} already have local changes (likely an older" >&2
        echo "       revision of this patch). Back them up, restore them to HEAD, and rerun:" >&2
        printf '         %s\n' "${dirty_files}" >&2
        exit 1
      fi
      # Clean tree, upstream drift only: try a 3-way merge, but never leave
      # conflict markers behind silently.
      if ! git -C "${target_dir}" apply --3way "${patch_path}"; then
        echo "Error: ${patch_name} failed to apply (3-way) to ${target_rel}." >&2
        exit 1
      fi
      unmerged="$(git -C "${target_dir}" diff --name-only --diff-filter=U)"
      if [[ -n "${unmerged}" ]]; then
        echo "Error: ${patch_name} left merge conflicts in ${target_rel}:" >&2
        printf '         %s\n' "${unmerged}" >&2
        exit 1
      fi
    fi
  fi
done < "${SERIES_FILE}"

echo "Patch processing complete."
