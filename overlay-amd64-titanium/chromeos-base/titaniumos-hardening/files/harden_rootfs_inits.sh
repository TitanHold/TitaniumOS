#!/bin/bash
# Copyright (c) 2026 Andrew D. Paolucci
# Finalizes rootfs init/minijail definitions so TitaniumOS stripped services do
# not crash-loop on missing optional kernel/bluetooth/camera paths.
set -euo pipefail

ROOTFS_DIR="${1:-}"
if [[ -z "${ROOTFS_DIR}" || ! -d "${ROOTFS_DIR}" ]]; then
  echo "Usage: $0 <rootfs-dir>" >&2
  exit 1
fi

python3 - "${ROOTFS_DIR}" <<'PYEOF'
import pathlib
import sys

rootfs = pathlib.Path(sys.argv[1])

# 1. vm_concierge.conf: guard optional /sys/kernel/tracing and ${CAMERA_LIBFS_DIR} bind mounts
vm_concierge = rootfs / "etc/init/vm_concierge.conf"
if vm_concierge.is_file():
    text = vm_concierge.read_text(encoding="utf-8")
    anchor = '  if [ -d "/run/pvm" ]; then\n    set -- "$@" -b /run/pvm,,1\n  fi\n'
    guard = (
        anchor
        + '  if [ -d "/sys/kernel/tracing" ]; then\n'
        + '    set -- "$@" -b /sys/kernel/tracing,,1\n'
        + '  fi\n'
        + '  if [ -d "${CAMERA_LIBFS_DIR}" ]; then\n'
        + '    set -- "$@" -b "${CAMERA_LIBFS_DIR}"\n'
        + '  fi\n'
    )
    if anchor in text and '/sys/kernel/tracing,,1' in text:
        text = text.replace(anchor, guard, 1)
        text = text.replace('     -b /sys/kernel/tracing,,1 \\\n', '')
        text = text.replace('     -b "${CAMERA_LIBFS_DIR}" \\\n', '')
        vm_concierge.write_text(text, encoding="utf-8")

# 2. vhost_user_starter minijail policy: remove mandatory /sys/kernel/tracing bind-mount
vhost_mj = rootfs / "usr/share/minijail/vhost_user_starter.conf"
if vhost_mj.is_file():
    lines = vhost_mj.read_text(encoding="utf-8").splitlines(keepends=True)
    filtered = [ln for ln in lines if "/sys/kernel/tracing" not in ln]
    if len(filtered) != len(lines):
        vhost_mj.write_text("".join(filtered), encoding="utf-8")

# 3. update-engine.conf: fix set -e abort when flashrom GBB read returns non-zero in VM/OVMF
ue_conf = rootfs / "etc/init/update-engine.conf"
if ue_conf.is_file():
    text = ue_conf.read_text(encoding="utf-8")
    old_block = (
        '  flashrom -i GBB:"${recovery_key_tmp}" -r\n'
        '  if [ "$?" -ne 0 ]; then'
    )
    new_block = '  if ! flashrom -i GBB:"${recovery_key_tmp}" -r; then'
    if old_block in text:
        ue_conf.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")
PYEOF
