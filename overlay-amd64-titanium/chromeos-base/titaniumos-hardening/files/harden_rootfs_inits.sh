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
    if anchor in text and '     -b /sys/kernel/tracing,,1 \\\n' in text and 'if [ -d "/sys/kernel/tracing" ]' not in text:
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

# 4. vkms.conf: skip loading phantom vkms when any DRM KMS display is already connected
vkms_conf = rootfs / "etc/init/vkms.conf"
if vkms_conf.is_file():
    vtext = vkms_conf.read_text(encoding="utf-8")
    old_vkms = (
        '  if lsmod | grep -q "vkms"; then\n'
        '    logger -t "${UPSTART_JOB}" \\\n'
        '        "vkms module is already loaded; do nothing"\n'
        '    exit 0\n'
        '  fi'
    )
    new_vkms = (
        '  for _drm_status in /sys/class/drm/card*-*/status; do\n'
        '    if [ -r "${_drm_status}" ] && grep -qx "connected" "${_drm_status}" 2>/dev/null; then\n'
        '      logger -t "${UPSTART_JOB}" "DRM display already connected (${_drm_status}); skipping vkms"\n'
        '      exit 0\n'
        '    fi\n'
        '  done\n'
        '\n'
        + old_vkms
    )
    if old_vkms in vtext and "skipping vkms" not in vtext:
        vkms_conf.write_text(vtext.replace(old_vkms, new_vkms, 1), encoding="utf-8")

# 5. 99-tflite.rules: remove rule referencing absent 'ml-core' group
tflite_rule = rootfs / "lib/udev/rules.d/99-tflite.rules"
if tflite_rule.is_file():
    tflite_rule.unlink()

# 6. 99-resourced.rules: guard CPU scaling_governor chown when cpufreq is absent in VMs
resourced_rule = rootfs / "lib/udev/rules.d/99-resourced.rules"
if resourced_rule.is_file():
    rtext = resourced_rule.read_text(encoding="utf-8")
    old_cpu = (
        'KERNEL=="cpu*", SUBSYSTEM=="cpu", ACTION=="add", \\\n'
        '  RUN+="/bin/chown resourced:resourced $sys$devpath/cpufreq/scaling_governor"'
    )
    new_cpu = (
        'KERNEL=="cpu*", SUBSYSTEM=="cpu", ACTION=="add", \\\n'
        '  TEST=="$sys$devpath/cpufreq/scaling_governor", \\\n'
        '  RUN+="/bin/chown resourced:resourced $sys$devpath/cpufreq/scaling_governor"'
    )
    if old_cpu in rtext and 'TEST=="$sys$devpath/cpufreq/scaling_governor"' not in rtext:
        resourced_rule.write_text(rtext.replace(old_cpu, new_cpu, 1), encoding="utf-8")

# 7. tmpfiles.d/debugd.conf: drop entries referencing absent print users/groups
debugd_tmpfiles = rootfs / "usr/lib/tmpfiles.d/debugd.conf"
passwd_file = rootfs / "etc/passwd"
group_file = rootfs / "etc/group"
if debugd_tmpfiles.is_file() and passwd_file.is_file() and group_file.is_file():
    users = {
        line.split(":", 1)[0]
        for line in passwd_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#") and ":" in line
    }
    groups = {
        line.split(":", 1)[0]
        for line in group_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#") and ":" in line
    }
    d_lines = debugd_tmpfiles.read_text(encoding="utf-8").splitlines(keepends=True)
    kept: list[str] = []
    for ln in d_lines:
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            kept.append(ln)
            continue
        parts = stripped.split()
        if parts[0] in ("d", "d=", "z", "z-") and len(parts) >= 5:
            u, g = parts[3], parts[4]
            if (u != "-" and u not in users) or (g != "-" and g not in groups):
                continue
        kept.append(ln)
    if len(kept) != len(d_lines):
        debugd_tmpfiles.write_text("".join(kept), encoding="utf-8")
PYEOF
