#!/usr/bin/env bash
# Copyright (c) 2026 Andrew D. Paolucci
# Apply TitaniumOS rootfs branding idempotently inside board_finalize_base_image().

set -euo pipefail

ROOTFS_DIR="${1:?Usage: rebrand_rootfs.sh <root_fs_dir>}"
BRAND_DIR="${ROOTFS_DIR}/usr/share/titaniumos/branding"
ASSETS_DIR="${BRAND_DIR}/assets"

if [[ ! -d "${ASSETS_DIR}/splash/100_percent" || ! -d "${ASSETS_DIR}/logos" ]]; then
  echo "ERROR: TitaniumOS branding assets missing under ${ASSETS_DIR}" >&2
  exit 1
fi

# 1. Boot splash frames (100% 322x83 RGB, 200% 644x166 RGB)
install -d -m 0755 \
  "${ROOTFS_DIR}/usr/share/chromeos-assets/images_100_percent" \
  "${ROOTFS_DIR}/usr/share/chromeos-assets/images_200_percent"
install -m 0644 "${ASSETS_DIR}/splash/100_percent"/boot_splash_frame*.png \
  "${ROOTFS_DIR}/usr/share/chromeos-assets/images_100_percent/"
install -m 0644 "${ASSETS_DIR}/splash/200_percent"/boot_splash_frame*.png \
  "${ROOTFS_DIR}/usr/share/chromeos-assets/images_200_percent/"

# 2. Chrome product_logo_48.png and DataPack v5 .pak branding
CHROME_DIR="${ROOTFS_DIR}/opt/google/chrome"
if [[ ! -d "${CHROME_DIR}" ]]; then
  echo "ERROR: Chrome directory missing at ${CHROME_DIR}" >&2
  exit 1
fi
install -m 0644 "${ASSETS_DIR}/logos/product_logo_48.png" "${CHROME_DIR}/product_logo_48.png"
python3 "${BRAND_DIR}/rebrand_chrome_paks.py" \
  --chrome-dir "${CHROME_DIR}" \
  --assets-dir "${ASSETS_DIR}"

# 2b. Input method manifest names, OS credits HTML, and boot messages
python3 - "${ROOTFS_DIR}" <<'PYEOF'
import json, pathlib, re, shutil, subprocess, sys

rootfs = pathlib.Path(sys.argv[1])

# Input method manifests (supports JSONC leading/full-line // license headers)
im_dir = rootfs / "usr/share/chromeos-assets/input_methods"
if im_dir.is_dir():
    for mf in sorted(im_dir.glob("*/manifest.json")):
        raw_text = mf.read_text(encoding="utf-8")
        lines = raw_text.splitlines(keepends=True)
        header_lines = []
        idx = 0
        while idx < len(lines) and re.match(r"^\s*(?://.*)?$", lines[idx]):
            header_lines.append(lines[idx])
            idx += 1
        body_text = "".join(lines[idx:])
        stripped_body = re.sub(r"(?m)^\s*//.*$", "", body_text)
        obj = json.loads(stripped_body)
        changed = False
        for key in ("name", "description"):
            val = obj.get(key)
            if isinstance(val, str):
                new_val = re.sub(
                    r"\b(?:Google\s+)?(?:Chrome|Chromium)\s*OS\b",
                    "TitaniumOS",
                    val,
                    flags=re.IGNORECASE,
                )
                if new_val != val:
                    obj[key] = new_val
                    changed = True
        if changed:
            mf.write_text(
                "".join(header_lines) + json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

# OS credits (about_os_credits.html.br): keep all package licenses & credit upstream Chromium/Google
credits_br = rootfs / "opt/google/chrome/resources/about_os_credits.html.br"
old_h2 = "<h2>List of Packages used in Google ChromeOS</h2>"
new_h2 = (
    "<h2>List of Open-Source Packages used in TitaniumOS</h2>\n"
    "<p>TitaniumOS is an independent hardened operating system built on open-source software, "
    "including upstream Chromium, ChromiumOS, Linux, and Google open-source components. "
    "TitaniumOS is not affiliated with or endorsed by Google LLC.</p>"
)
if credits_br.is_file():
    raw_br = credits_br.read_bytes()
    html_bytes = None
    use_cli = shutil.which("brotli") is not None
    if use_cli:
        html_bytes = subprocess.run(
            ["brotli", "-d", "-c"], input=raw_br, capture_output=True, check=True
        ).stdout
    else:
        try:
            import brotli  # type: ignore
            html_bytes = brotli.decompress(raw_br)
        except ImportError:
            print("WARNING: neither brotli CLI nor python brotli available; skipping about_os_credits.html.br", file=sys.stderr)
    if html_bytes is not None:
        html_text = html_bytes.decode("utf-8")
        if old_h2 in html_text:
            html_text = html_text.replace(old_h2, new_h2, 1)
            out_raw = html_text.encode("utf-8")
            if use_cli:
                comp = subprocess.run(
                    ["brotli", "-q", "6", "-c"], input=out_raw, capture_output=True, check=True
                ).stdout
            else:
                import brotli  # type: ignore
                comp = brotli.compress(out_raw, quality=6)
            credits_br.write_bytes(comp)

# Boot messages text
bm_dir = rootfs / "usr/share/chromeos-assets/text/boot_messages/en"
if bm_dir.is_dir():
    for tf in sorted(bm_dir.glob("*.txt")):
        txt = tf.read_text(encoding="utf-8")
        updated = re.sub(
            r"\b(?:Google\s+)?(?:Chrome|Chromium)\s*OS(?:\s+Flex)?\b",
            "TitaniumOS",
            txt,
            flags=re.IGNORECASE,
        )
        updated = re.sub(r"\bChromebooks\b", "TitaniumOS devices", updated, flags=re.IGNORECASE)
        updated = re.sub(r"\bChromebook\b", "TitaniumOS device", updated, flags=re.IGNORECASE)
        if updated != txt:
            tf.write_text(updated, encoding="utf-8")
PYEOF

# 3. GRUB EFI template menuentry titles (keep slot ordering, vmlinuz.{A,B}, dm=, root=, cros_efi intact)
GRUB_CFG="${ROOTFS_DIR}/boot/efi/boot/grub.cfg"
if [[ -f "${GRUB_CFG}" ]]; then
  sed -i -E \
    -e 's/^menuentry "local image A" \{/menuentry "TitaniumOS (Slot A)" \{/' \
    -e 's/^menuentry "local image B" \{/menuentry "TitaniumOS (Slot B)" \{/' \
    -e 's/^menuentry "verified image A" \{/menuentry "TitaniumOS Verified (Slot A)" \{/' \
    -e 's/^menuentry "verified image B" \{/menuentry "TitaniumOS Verified (Slot B)" \{/' \
    -e 's/^menuentry "Alternate USB Boot" \{/menuentry "TitaniumOS USB Boot" \{/' \
    -e 's/dm_verity\.error_behavior=3/dm_verity.error_behavior=eio/g' \
    "${GRUB_CFG}"
  python3 - "${GRUB_CFG}" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
out = []
for ln in p.read_text(encoding="utf-8").splitlines(keepends=True):
    if "dm_verity.error_behavior=eio" in ln:
        toks = ln.rstrip("\n").split(" ")
        seen = False
        dedup = []
        for t in toks:
            if t == "dm_verity.error_behavior=eio":
                if seen:
                    continue
                seen = True
            dedup.append(t)
        ln = " ".join(dedup) + "\n"
    out.append(ln)
p.write_text("".join(out), encoding="utf-8")
PYEOF
  if grep -q 'dm_verity\.error_behavior=3' "${GRUB_CFG}"; then
    echo "ERROR: ${GRUB_CFG} still contains dm_verity.error_behavior=3" >&2
    exit 1
  fi
  for required in "/syslinux/vmlinuz.A" "/syslinux/vmlinuz.B" "DMTABLEA" "DMTABLEB" "cros_efi" "TitaniumOS Verified (Slot A)"; do
    if ! grep -qF "${required}" "${GRUB_CFG}"; then
      echo "ERROR: GRUB template invariant check failed (missing '${required}' in ${GRUB_CFG})" >&2
      exit 1
    fi
  done
fi

# 4. Syslinux menu label lines (keep internal `label chromeos-*` identifiers intact for chromeos_legacy.cc)
SYSLINUX_DIR="${ROOTFS_DIR}/boot/syslinux"
if [[ -d "${SYSLINUX_DIR}" ]]; then
  for cfg in "${SYSLINUX_DIR}"/*.cfg; do
    [[ -f "${cfg}" ]] || continue
    sed -i \
      -e 's/menu label chromeos-usb\.A/menu label TitaniumOS USB (Slot A)/g' \
      -e 's/menu label chromeos-vusb\.A/menu label TitaniumOS Verified USB (Slot A)/g' \
      -e 's/menu label chromeos-hd\.A/menu label TitaniumOS (Slot A)/g' \
      -e 's/menu label chromeos-vhd\.A/menu label TitaniumOS Verified (Slot A)/g' \
      -e 's/menu label chromeos-hd\.B/menu label TitaniumOS (Slot B)/g' \
      -e 's/menu label chromeos-vhd\.B/menu label TitaniumOS Verified (Slot B)/g' \
      -e 's/dm_verity\.error_behavior=3/dm_verity.error_behavior=eio/g' \
      "${cfg}"
    python3 - "${cfg}" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
out = []
for ln in p.read_text(encoding="utf-8").splitlines(keepends=True):
    if "dm_verity.error_behavior=eio" in ln:
        toks = ln.rstrip("\n").split(" ")
        seen = False
        dedup = []
        for t in toks:
            if t == "dm_verity.error_behavior=eio":
                if seen:
                    continue
                seen = True
            dedup.append(t)
        ln = " ".join(dedup) + "\n"
    out.append(ln)
p.write_text("".join(out), encoding="utf-8")
PYEOF
  done
  if [[ -f "${SYSLINUX_DIR}/README" ]]; then
    sed -i 's/non-Chrome OS BIOS/non-ChromiumOS\/TitaniumOS legacy BIOS/g' "${SYSLINUX_DIR}/README"
  fi
fi

# 5. /etc/lsb-release: keep CHROMEOS_RELEASE_NAME=Chromium OS for base::SysInfo::IsRunningOnChromeOS()
#    while branding CHROMEOS_RELEASE_DESCRIPTION as TitaniumOS.
LSB_RELEASE="${ROOTFS_DIR}/etc/lsb-release"
if [[ -f "${LSB_RELEASE}" ]]; then
  ver="$(sed -n 's/^CHROMEOS_RELEASE_VERSION=//p' "${LSB_RELEASE}" | head -n 1)"
  track="$(sed -n 's/^CHROMEOS_RELEASE_TRACK=//p' "${LSB_RELEASE}" | head -n 1)"
  board="$(sed -n 's/^CHROMEOS_RELEASE_BOARD=//p' "${LSB_RELEASE}" | head -n 1)"
  sed -i -E \
    -e "s|^CHROMEOS_RELEASE_DESCRIPTION=.*|CHROMEOS_RELEASE_DESCRIPTION=TitaniumOS ${ver} (${track:-stable-channel}) ${board:-amd64-titanium}|" \
    -e "s|^CHROMEOS_DEVSERVER=.*|CHROMEOS_DEVSERVER=|" \
    -e "s|^CHROMEOS_RELEASE_KEYSET=.*|CHROMEOS_RELEASE_KEYSET=titaniumos|" \
    "${LSB_RELEASE}"
  if ! grep -q '^CHROMEOS_RELEASE_NAME=Chromium OS$' "${LSB_RELEASE}"; then
    echo "ERROR: /etc/lsb-release CHROMEOS_RELEASE_NAME must remain 'Chromium OS' for IsRunningOnChromeOS()" >&2
    exit 1
  fi
fi

# 6. Verify /etc/os-release generated by cros_generate_os_release
OS_RELEASE="${ROOTFS_DIR}/etc/os-release"
if [[ ! -f "${OS_RELEASE}" ]] || ! grep -q '^NAME=TitaniumOS$' "${OS_RELEASE}" || ! grep -q '^ID=chromiumos$' "${OS_RELEASE}"; then
  echo "ERROR: ${OS_RELEASE} missing expected NAME=TitaniumOS and ID=chromiumos" >&2
  exit 1
fi

echo "TitaniumOS rootfs branding applied cleanly to ${ROOTFS_DIR}."
