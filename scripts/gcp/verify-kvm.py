#!/usr/bin/env python3
"""KVM-accelerated 3-boot UEFI verification & encstateful security audit for TitaniumOS."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import time
from PIL import Image, ImageChops


def find_latest_image(cros_root: str) -> str:
    pattern = f"{cros_root}/src/build/images/amd64-titanium/latest/titaniumos-*-amd64-titanium.bin"
    matches = sorted(glob.glob(pattern))
    if not matches:
        raise FileNotFoundError(f"No TitaniumOS disk image matching {pattern}")
    return matches[-1]


def find_ovmf() -> tuple[str, str]:
    code = next(
        (
            p
            for p in (
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_CODE.fd",
                "/usr/share/edk2/OvmfX64/OVMF_CODE.fd",
            )
            if os.path.exists(p)
        ),
        "",
    )
    vars_fd = next(
        (
            p
            for p in (
                "/usr/share/OVMF/OVMF_VARS_4M.fd",
                "/usr/share/OVMF/OVMF_VARS.fd",
                "/usr/share/edk2/OvmfX64/OVMF_VARS.fd",
            )
            if os.path.exists(p)
        ),
        "",
    )
    if not code or not vars_fd:
        raise FileNotFoundError("Missing OVMF firmware files under /usr/share/{OVMF,edk2}")
    return code, vars_fd


def qmp(sock: socket.socket, cmd: str, args: dict | None = None):
    payload: dict = {"execute": cmd}
    if args is not None:
        payload["arguments"] = args
    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("QMP socket closed unexpectedly")
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            msg = json.loads(line.decode("utf-8"))
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise RuntimeError(f"QMP error on {cmd}: {msg['error']}")


def connect_qmp(sock_path: str, proc: subprocess.Popen | None = None) -> socket.socket:
    for _ in range(60):
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"QEMU exited prematurely (rc={proc.returncode}) before QMP ready: {err}")
        if os.path.exists(sock_path):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(sock_path)
            s.recv(4096)
            qmp(s, "qmp_capabilities")
            return s
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for QMP socket {sock_path}")


def capture(sock: socket.socket, workdir: str, out_dir: str, name: str) -> tuple[str, str]:
    ppm = f"{workdir}/{name}.ppm"
    png = f"{out_dir}/{name}.png"
    qmp(sock, "screendump", {"filename": ppm})
    with Image.open(ppm) as im:
        im.save(png, "PNG")
        digest = hashlib.sha256(im.tobytes()).hexdigest()[:12]
        sz = im.size
    if os.path.exists(ppm):
        os.remove(ppm)
    print(f"CAP {name}: {sz} sha={digest}", flush=True)
    return png, digest


def hmp_move(sock: socket.socket, dx: int, dy: int) -> None:
    qmp(sock, "human-monitor-command", {"command-line": f"mouse_move {dx} {dy}"})


def reset_pointer(sock: socket.socket) -> None:
    for _ in range(15):
        hmp_move(sock, -150, -150)
        time.sleep(0.02)


def move_and_verify_cursor(
    sock: socket.socket, workdir: str, out_dir: str, name1: str, name2: str
) -> tuple[tuple[int, int, int, int] | None, str, str]:
    reset_pointer(sock)
    for _ in range(3):
        hmp_move(sock, 45, 40)
        time.sleep(0.08)
    time.sleep(1.0)
    p1, _ = capture(sock, workdir, out_dir, name1)

    for _ in range(4):
        hmp_move(sock, 55, 30)
        time.sleep(0.08)
    time.sleep(1.0)
    p2, _ = capture(sock, workdir, out_dir, name2)

    with Image.open(p1).convert("RGB") as i1, Image.open(p2).convert("RGB") as i2:
        bbox = ImageChops.difference(i1, i2).getbbox()
    if bbox is None:
        # Fallback if pointer acceleration clamped pos1 at bottom-right edge: move up-left.
        for _ in range(4):
            hmp_move(sock, -75, -60)
            time.sleep(0.08)
        time.sleep(1.0)
        p2, _ = capture(sock, workdir, out_dir, name2)
        with Image.open(p1).convert("RGB") as i1, Image.open(p2).convert("RGB") as i2:
            bbox = ImageChops.difference(i1, i2).getbbox()
    print(f"CURSOR_DIFF {name1}->{name2}: {bbox}", flush=True)
    return bbox, p1, p2


def verify_pointer_reach(
    sock: socket.socket, workdir: str, out_dir: str, name_tl: str, name_br: str
) -> tuple[tuple[int, int, int, int] | None, tuple[int, int]]:
    """Drive pointer from top-left toward lower-right quadrant to catch scaling cutoffs."""
    reset_pointer(sock)
    time.sleep(0.6)
    p_tl, _ = capture(sock, workdir, out_dir, name_tl)
    for _ in range(9):
        hmp_move(sock, 110, 75)
        time.sleep(0.04)
    time.sleep(1.0)
    p_br, _ = capture(sock, workdir, out_dir, name_br)
    with Image.open(p_tl).convert("RGB") as i1, Image.open(p_br).convert("RGB") as i2:
        sz = i1.size
        bbox = ImageChops.difference(i1, i2).getbbox()
    print(f"CORNER_REACH_DIFF {name_tl}->{name_br}: size={sz} bbox={bbox}", flush=True)
    return bbox, sz


def load_daemons_list(daemons_file: str) -> list[str]:
    default_daemons = [
        "update-engine",
        "shill",
        "cryptohomed",
        "chapsd",
        "trunksd",
        "attestationd",
    ]
    path = daemons_file
    if not path:
        candidate = (
            pathlib.Path(__file__).resolve().parents[2]
            / "overlay-amd64-titanium"
            / "sys-libs"
            / "hardened_malloc"
            / "files"
            / "hardened-malloc-daemons.list"
        )
        if candidate.is_file():
            path = str(candidate)
    if not path or not os.path.isfile(path):
        return default_daemons
    out: list[str] = []
    for raw in pathlib.Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out or default_daemons


def wait_for_desktop(
    sock: socket.socket, workdir: str, out_dir: str, label: str, min_wait: int, max_wait: int
) -> int:
    t0 = time.time()
    prev_h = None
    early_hashes: set[str] = {"972c4d31378f"}
    saw_transition = False
    while time.time() - t0 < max_wait:
        elapsed = int(time.time() - t0)
        _, h = capture(sock, workdir, out_dir, f"{label}_t{elapsed:03d}")
        if elapsed < 14:
            early_hashes.add(h)
        if elapsed >= 10 and h not in early_hashes:
            saw_transition = True
        if elapsed >= min_wait and saw_transition and h == prev_h:
            return elapsed
        prev_h = h
        time.sleep(6 if elapsed < min_wait else 4)
    return int(time.time() - t0)


def start_swtpm(tpm_state_dir: str, tpm_sock: str) -> subprocess.Popen:
    if not shutil.which("swtpm"):
        raise FileNotFoundError("Missing 'swtpm' binary required for --swtpm")
    os.makedirs(tpm_state_dir, exist_ok=True)
    if os.path.exists(tpm_sock):
        os.remove(tpm_sock)
    vol_state = f"{tpm_state_dir}/tpm2-00.volatilestate"
    if os.path.exists(vol_state):
        os.remove(vol_state)
    tpm_log = f"{tpm_state_dir}/swtpm.log"
    cmd = [
        "swtpm",
        "socket",
        "--tpmstate",
        f"dir={tpm_state_dir}",
        "--ctrl",
        f"type=unixio,path={tpm_sock}",
        "--tpm2",
        "--flags",
        "startup-clear",
        "--log",
        f"file={tpm_log},level=1",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            err = pathlib.Path(tpm_log).read_text(errors="replace") if os.path.exists(tpm_log) else ""
            raise RuntimeError(f"swtpm exited prematurely ({proc.returncode}): {err}")
        if os.path.exists(tpm_sock):
            return proc
        time.sleep(0.1)
    proc.kill()
    proc.wait()
    raise RuntimeError(f"Timed out waiting for swtpm socket {tpm_sock}")


def stop_swtpm(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def launch_qemu(
    ovmf_code: str,
    vars_fd: str,
    disk_path: str,
    disk_fmt: str,
    qmp_sock: str,
    serial_log: str,
    tpm_sock: str = "",
) -> subprocess.Popen:
    use_kvm = os.path.exists("/dev/kvm")
    cmd = [
        "qemu-system-x86_64",
        *(["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]),
        "-machine",
        "q35",
        "-smp",
        "4",
        "-m",
        "4096",
        "-vga",
        "std",
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        "usb-kbd",
        "-device",
        "usb-mouse",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={vars_fd}",
        "-drive",
        f"if=virtio,format={disk_fmt},file={disk_path}",
        "-display",
        "none",
        "-qmp",
        f"unix:{qmp_sock},server=on,wait=off",
        "-serial",
        f"file:{serial_log}",
    ]
    if tpm_sock:
        cmd.extend(
            [
                "-chardev",
                f"socket,id=chrtpm,path={tpm_sock}",
                "-tpmdev",
                "emulator,id=tpm0,chardev=chrtpm",
                "-device",
                "tpm-tis,tpmdev=tpm0",
            ]
        )
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def shutdown_qemu(proc: subprocess.Popen, sock: socket.socket) -> None:
    try:
        qmp(sock, "system_powerdown")
        proc.wait(timeout=30)
    except Exception:
        try:
            qmp(sock, "quit")
        except Exception:
            proc.kill()
        proc.wait(timeout=15)
    finally:
        sock.close()


def inspect_encstateful(raw_disk: str, label: str, tpm_dir: str = "") -> dict:
    script = r"""#!/usr/bin/env bash
set -euo pipefail
export PATH="/sbin:/usr/sbin:$PATH"
RAW="$1"
TPM_DIR="${2:-}"
WORK="$(mktemp -d /tmp/tios-enc-XXXXXX)"
mkdir -p "$WORK/s" "$WORK/e"
LOOP="$(losetup --show -f -P "$RAW")"
DM=""
BL=""
cleanup() {
  umount "$WORK/e" 2>/dev/null || true
  if [ -n "$DM" ]; then dmsetup remove "$DM" --noudevsync 2>/dev/null || true; fi
  if [ -n "$BL" ]; then losetup -d "$BL" 2>/dev/null || true; fi
  umount "$WORK/s" 2>/dev/null || true
  losetup -d "$LOOP" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

mount -o ro "${LOOP}p1" "$WORK/s"
echo "=== STATEFILES ==="
KEY_FILE=""
if [ -f "$WORK/s/encrypted.key" ]; then
  KEY_FILE="$WORK/s/encrypted.key"
elif [ -f "$WORK/s/encrypted.needs-finalization" ]; then
  KEY_FILE="$WORK/s/encrypted.needs-finalization"
fi
if [ -z "$KEY_FILE" ] || [ ! -f "$WORK/s/encrypted.block" ]; then
  echo "NO_ENCSTATEFUL"
  ls -la "$WORK/s" || true
  exit 0
fi
ls -l "$KEY_FILE" "$WORK/s/encrypted.block"
ls -1 "$WORK/s/home/.shadow" 2>/dev/null || true
echo "=== ENCLOGS ==="
mapfile -t SK_CANDIDATES < <(python3 - "$TPM_DIR" <<'PYSK'
import hashlib, pathlib, struct, sys

seen = []
tpm_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
if tpm_dir and tpm_dir.is_dir():
    hdrs = (
        struct.pack("<II", 0x54504D32, 1),
        struct.pack(">II", 0x54504D32, 1),
    )
    for fp in sorted(tpm_dir.rglob("*")):
        if not fp.is_file():
            continue
        blob = fp.read_bytes()
        for hdr in hdrs:
            pos = 0
            while True:
                idx = blob.find(hdr, pos)
                if idx < 0 or idx + 40 > len(blob):
                    break
                km = blob[idx + 8 : idx + 40]
                sk = hashlib.sha256(km).hexdigest()
                if sk not in seen:
                    seen.append(sk)
                pos = idx + 1
for fallback_phrase in (b"default unsafe static key", b"needs finalization"):
    fallback_sk = hashlib.sha256(fallback_phrase).hexdigest()
    if fallback_sk not in seen:
        seen.append(fallback_sk)
for s in seen:
    print(s)
PYSK
)
BL="$(losetup --show -f -r "$WORK/s/encrypted.block")"
SEC="$(blockdev --getsz "$BL")"
MOUNTED_ENC=0
for SK in "${SK_CANDIDATES[@]}"; do
  EK="$(openssl enc -d -aes-256-cbc -K "$SK" -iv 00000000000000000000000000000000 -in "$KEY_FILE" 2>/dev/null | xxd -p -c 64 | tr -d '\n' || true)"
  if [ "${#EK}" -ne 64 ]; then
    continue
  fi
  DM="tios_audit_$$"
  dmsetup create "$DM" --noudevsync --table "0 $SEC crypt aes-cbc-essiv:sha256 $EK 0 $BL 0" --readonly
  MIN="$(dmsetup info -c --noheadings -o minor "$DM")"
  if mount -o ro,noload "/dev/dm-$MIN" "$WORK/e" 2>/dev/null; then
    MOUNTED_ENC=1
    break
  fi
  dmsetup remove "$DM" --noudevsync 2>/dev/null || true
  DM=""
done
if [ "$MOUNTED_ENC" -ne 1 ]; then
  echo "NO_ENCSTATEFUL"
  exit 0
fi

ls -l "$WORK/e/var/lib/titaniumos/autologin.key" 2>/dev/null || true
echo "--- AVC_DENIALS ---"
{
  grep -a -i "avc:  denied" "$WORK/e/var/log/messages" 2>/dev/null || true
  grep -a -i "avc:  denied" "$WORK/e/var/log/audit/audit.log" 2>/dev/null || true
} | sort -u || true
echo "--- SECCOMP_SIGSYS ---"
grep -a -E "sig=31|SIGSYS|seccomp.*kill|minijail.*killed" "$WORK/e/var/log/messages" 2>/dev/null || true
echo "--- HARDENING_AUDIT ---"
grep -aE "titaniumos-hardening(\[[0-9]+\])?:" "$WORK/e/var/log/messages" 2>/dev/null | tail -n 80 || true
echo "--- CRYPTOHOME_AUTOLOGIN ---"
grep -a -E "titaniumos-autologin|AuthSession:|Not a first mount|Mounted persistent cryptohome vault" "$WORK/e/var/log/messages" 2>/dev/null | tail -n 40 || true
echo "--- AUDIT_LOG ---"
grep -a -iE "avc:|seccomp|sig=31|SYSCALL" "$WORK/e/var/log/audit/audit.log" 2>/dev/null | tail -n 60 || true
echo "--- RESPAWN_ERRORS ---"
grep -a -iE "respawning too fast|respawning|terminated with status [1-9]|post-start process.*terminated" "$WORK/e/var/log/messages" 2>/dev/null || true
echo "--- UNKNOWN_CMDLINE ---"
grep -a -i "Unknown kernel command line parameters" "$WORK/e/var/log/messages" 2>/dev/null || true
echo "--- DAEMON_ERRORS ---"
grep -a -iE "hardened_malloc|ld\.so|cannot open shared object|symbol lookup|abort|segfault|sig=31|SIGSYS|killed|respawning|pre-start|post-start|main process|cryptohomed|trunksd|chapsd|attestationd|shill|update_engine|update-engine|minijail|titaniumos-autologin|ui-pre-start|mount-encrypted|cros-disks|cras|vm_concierge|vhost_user_starter|chrony|tmpfiles\.d|usbguard|u2fd|traced_probes|traced|heartd|tlsdated|titaniumos-net-hardening" "$WORK/e/var/log/messages" 2>/dev/null | tail -n 160 || true
echo "--- CHROME_CMDLINE ---"
grep -a -E "EncryptedClientHello|chromiumos_command_builder|chromeos-chrome|Browser command|--disable-default-apps|Mall,Projector,LensOverlay" "$WORK/e/var/log/ui/ui.LATEST" "$WORK/e/var/log/messages" "$WORK/e/var/log/chrome/chrome" 2>/dev/null | tail -n 40 || true
echo "--- UPSTART_LOG ---"
tail -n 120 "$WORK/e/var/log/upstart.log" 2>/dev/null || true
echo "--- UI_LATEST ---"
tail -n 60 "$WORK/e/var/log/ui/ui.LATEST" 2>/dev/null || true
echo "--- LOCAL_STATE_AUDIT ---"
python3 - "$WORK/e/chronos/Local State" "$WORK/e/var/log/ui/ui.LATEST" "$WORK/e/var/log/chrome/chrome" <<'PYLS'
import glob, json, pathlib, sys

ls_path = pathlib.Path(sys.argv[1])
if not ls_path.is_file():
    print("local_state_present=NO")
    sys.exit(0)
print("local_state_present=YES")
try:
    data = json.loads(ls_path.read_text(encoding="utf-8", errors="replace"))
except Exception as exc:
    print(f"local_state_json_error={exc}")
    sys.exit(0)

pol = data.get("policy") if isinstance(data.get("policy"), dict) else {}
disable_list = pol.get("system_features_disable_list")
disable_mode = pol.get("system_features_disable_mode")
disable_list_ok = isinstance(disable_list, list) and all(x in disable_list for x in (1, 4, 5, 8, 12))
disable_mode_ok = disable_mode == "hidden"
print(f"local_state_disable_list={json.dumps(disable_list)}")
print(f"local_state_disable_list_ok={'YES' if disable_list_ok else 'NO'}")
print(f"local_state_disable_mode={disable_mode!r}")
print(f"local_state_disable_mode_ok={'YES' if disable_mode_ok else 'NO'}")

def has_local_test_policy(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if "local_test_polic" in str(k).lower() and bool(v):
                return True
            if has_local_test_policy(v):
                return True
    elif isinstance(obj, list):
        return any(has_local_test_policy(x) for x in obj)
    return False

ltp_active = has_local_test_policy(data)
for pref_file in ls_path.parent.glob("u-*/Preferences"):
    if pref_file.is_file():
        try:
            pref_data = json.loads(pref_file.read_text(encoding="utf-8", errors="replace"))
            if has_local_test_policy(pref_data):
                ltp_active = True
        except Exception:
            pass
for log_arg in sys.argv[2:]:
    lp = pathlib.Path(log_arg)
    if lp.is_file():
        txt = lp.read_text(encoding="utf-8", errors="replace")
        if "Local test policies" in txt:
            ltp_active = True
print(f"local_test_policies_active={'YES' if ltp_active else 'NO'}")
PYLS
"""
    proc = subprocess.run(
        ["sudo", "bash", "-s", raw_disk, tpm_dir],
        input=script.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    txt = proc.stdout.decode("utf-8", errors="replace").replace("\x00", "")

    sections: dict[str, list[str]] = {}
    cur: str | None = None
    for raw_line in txt.splitlines():
        m = re.match(r"^--- ([A-Z0-9_]+) ---$", raw_line.strip())
        if m:
            cur = m.group(1)
            sections.setdefault(cur, [])
        elif cur is not None and raw_line.strip():
            sections[cur].append(raw_line)

    known_upstream_avc_patterns = (
        re.compile(
            r'avc:\s+denied\s+\{\s*create\s*\}.*comm="pvs"\s+name="lvm".*'
            r'scontext=u:r:cros_spaced:s0\s+tcontext=u:object_r:cros_var_lock:s0\s+tclass=dir\s+permissive=0'
        ),
        re.compile(
            r'avc:\s+denied\s+\{\s*getattr\s*\}.*comm="MountThread"\s+'
            r'path="/mnt/stateful_partition/unencrypted/tpm2-simulator/NVChip".*'
            r'scontext=u:r:cros_cryptohomed:s0\s+tcontext=u:object_r:cros_stateful_partition_unencrypted:s0\s+tclass=file\s+permissive=0'
        ),
        re.compile(
            r'avc:\s+denied\s+\{\s*associate\s*\}.*comm="kdevtmpfs"\s+name="(?:event|hidraw|mouse|js)\d+".*'
            r'scontext=u:object_r:unlabeled:s0\s+tcontext=u:object_r:device:s0\s+tclass=filesystem\s+permissive=0'
        ),
    )
    all_avcs = sections.get("AVC_DENIALS", [])
    known_upstream_avcs = [
        ln for ln in all_avcs if any(rx.search(ln) for rx in known_upstream_avc_patterns)
    ]
    avcs = [
        ln for ln in all_avcs if not any(rx.search(ln) for rx in known_upstream_avc_patterns)
    ]
    sigs = sections.get("SECCOMP_SIGSYS", [])
    hard = sections.get("HARDENING_AUDIT", [])
    auth = sections.get("CRYPTOHOME_AUTOLOGIN", [])
    respawn_errs = sections.get("RESPAWN_ERRORS", [])
    unknown_cmdline = sections.get("UNKNOWN_CMDLINE", [])
    daemon_errs = sections.get("DAEMON_ERRORS", [])
    chrome_lines = sections.get("CHROME_CMDLINE", [])
    local_state_audit: dict[str, str] = {}
    for ln in sections.get("LOCAL_STATE_AUDIT", []):
        if "=" in ln:
            k, v = ln.split("=", 1)
            local_state_audit[k.strip()] = v.strip()
    return {
        "label": label,
        "raw_report": txt,
        "no_encstateful": "NO_ENCSTATEFUL" in txt,
        "avc_count": len(avcs),
        "avcs": avcs,
        "known_upstream_avc_count": len(known_upstream_avcs),
        "known_upstream_avcs": known_upstream_avcs,
        "sigsys_count": len(sigs),
        "sigsys": sigs,
        "hardening_lines": hard,
        "cryptohome_lines": auth,
        "respawn_error_lines": respawn_errs,
        "unknown_cmdline_lines": unknown_cmdline,
        "daemon_error_lines": daemon_errs,
        "chrome_lines": chrome_lines,
        "local_state_audit": local_state_audit,
    }


def inspect_disk_boot(raw_disk: str, keys_dir: str = "/opt/titaniumos-build/keys-dev") -> dict[str, str]:
    script = r"""#!/usr/bin/env bash
set -euo pipefail
export PATH="/sbin:/usr/sbin:$PATH"
RAW="$1"
KEYS_DIR="${2:-/opt/titaniumos-build/keys-dev}"
OTA_CHECK="${3:-}"
WORK="$(mktemp -d /tmp/tios-diskchk-XXXXXX)"
mkdir -p "$WORK/e" "$WORK/r"
LOOP="$(losetup --show -f -P "$RAW")"
STAGE_KA=""
STAGE_VK=""
cleanup() {
  umount "$WORK/e" 2>/dev/null || true
  umount "$WORK/r" 2>/dev/null || true
  losetup -d "$LOOP" 2>/dev/null || true
  rm -rf "$WORK"
  if [ -n "${STAGE_KA:-}" ]; then rm -f "$STAGE_KA" 2>/dev/null || true; fi
  if [ -n "${STAGE_VK:-}" ]; then rm -f "$STAGE_VK" 2>/dev/null || true; fi
}
trap cleanup EXIT
mount -o ro "${LOOP}p12" "$WORK/e"
mount -o ro "${LOOP}p3" "$WORK/r"
grub_cfg=""
for cand in "$WORK/e/efi/boot/grub.cfg" "$WORK/e/EFI/BOOT/grub.cfg"; do
  if [ -f "$cand" ]; then
    grub_cfg="$cand"
    break
  fi
done
if [ -n "$grub_cfg" ]; then
  if grep -q 'dm_verity\.error_behavior=3' "$grub_cfg"; then
    echo "grub_verity_behavior=3"
  elif grep -q 'dm_verity\.error_behavior=eio' "$grub_cfg"; then
    echo "grub_verity_behavior=eio"
  else
    echo "grub_verity_behavior=missing"
  fi
else
  echo "grub_verity_behavior=no_grub_cfg"
fi
efi_bin=""
for cand in "$WORK/e/efi/boot/bootx64.efi" "$WORK/e/EFI/BOOT/bootx64.efi"; do
  if [ -f "$cand" ]; then
    efi_bin="$cand"
    break
  fi
done
if [ -n "$efi_bin" ] && [ -f "$KEYS_DIR/uefi/db.crt" ] && command -v sbverify >/dev/null 2>&1; then
  if sbverify --cert "$KEYS_DIR/uefi/db.crt" "$efi_bin" >/dev/null 2>&1; then
    echo "uefi_sbsign=VERIFIED"
  else
    echo "uefi_sbsign=INVALID"
  fi
else
  echo "uefi_sbsign=UNCHECKED"
fi
if [ -f "$WORK/r/etc/lsb-release" ]; then
  devsrv="$(sed -n 's/^CHROMEOS_DEVSERVER=//p' "$WORK/r/etc/lsb-release" | head -n 1)"
  keyset="$(sed -n 's/^CHROMEOS_RELEASE_KEYSET=//p' "$WORK/r/etc/lsb-release" | head -n 1)"
  lsb_name="$(sed -n 's/^CHROMEOS_RELEASE_NAME=//p' "$WORK/r/etc/lsb-release" | head -n 1)"
  lsb_ver="$(sed -n 's/^CHROMEOS_RELEASE_VERSION=//p' "$WORK/r/etc/lsb-release" | head -n 1)"
  echo "lsb_devserver=${devsrv:-EMPTY}"
  echo "lsb_keyset=${keyset:-EMPTY}"
  echo "lsb_release_version=${lsb_ver:-EMPTY}"
  if [ "$lsb_name" = "Chromium OS" ]; then
    echo "lsb_release_name_ok=YES"
  else
    echo "lsb_release_name_ok=NO"
  fi
  if printf '%s\n' "$lsb_ver" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "lsb_release_version_offutt_ok=YES"
  else
    echo "lsb_release_version_offutt_ok=NO"
  fi
else
  echo "lsb_devserver=MISSING"
  echo "lsb_keyset=MISSING"
  echo "lsb_release_version=MISSING"
  echo "lsb_release_name_ok=MISSING"
  echo "lsb_release_version_offutt_ok=MISSING"
fi
if [ -f "$WORK/r/etc/os-release" ] && grep -qx 'NAME=TitaniumOS' "$WORK/r/etc/os-release" && grep -qx 'ID=chromiumos' "$WORK/r/etc/os-release"; then
  echo "os_release_ok=YES"
else
  echo "os_release_ok=NO"
fi
ue_conf="$WORK/r/etc/titaniumos/update_engine.conf"
if [ -f "$ue_conf" ]; then
  if grep -qx 'REQUIRE_PQC_HYBRID_SIG=true' "$ue_conf" && grep -qx 'AUSERVER=https://offutt\.ca/service/update2' "$ue_conf"; then
    echo "rootfs_update_engine_conf=VERIFIED"
  else
    echo "rootfs_update_engine_conf=INVALID"
  fi
else
  echo "rootfs_update_engine_conf=MISSING"
fi
offutt_pubkeys_ok="YES"
for pk in update-payload-key.pub.pem offutt-ed25519.pub offutt-mldsa87.pub; do
  rp="$WORK/r/usr/share/update_engine/$pk"
  if [ ! -s "$rp" ]; then
    offutt_pubkeys_ok="MISSING:$pk"
    break
  fi
  if [ -f "$KEYS_DIR/offutt/$pk" ] && ! cmp -s "$rp" "$KEYS_DIR/offutt/$pk"; then
    offutt_pubkeys_ok="MISMATCH:$pk"
    break
  fi
done
echo "rootfs_offutt_pubkeys=${offutt_pubkeys_ok}"
# Patch 0002 verifies ML-DSA-87 through OpenSSL's EVP provider (OpenSSL >= 3.5).
ossl_ver="MISSING"
for lib in "$WORK/r/usr/lib64/libcrypto.so.3" "$WORK/r/usr/lib/libcrypto.so.3"; do
  if [ -e "$lib" ]; then
    ossl_ver="$(LC_ALL=C grep -a -o -m1 -E 'OpenSSL [0-9]+\.[0-9]+\.[0-9]+' "$(readlink -f "$lib")" | head -n1 | awk '{print $2}')"
    [ -n "$ossl_ver" ] || ossl_ver="UNKNOWN"
    break
  fi
done
echo "rootfs_openssl_version=${ossl_ver}"
if [ -f "$WORK/r/etc/chrony/chrony.conf" ] && [ -f "$WORK/r/etc/titaniumos/chrony-nts.conf" ] && cmp -s "$WORK/r/etc/chrony/chrony.conf" "$WORK/r/etc/titaniumos/chrony-nts.conf"; then
  echo "rootfs_chrony_nts=VERIFIED"
elif [ -f "$WORK/r/etc/chrony/chrony.conf" ] && grep -qE '^server[[:space:]].*[[:space:]]nts([[:space:]]|$)' "$WORK/r/etc/chrony/chrony.conf"; then
  echo "rootfs_chrony_nts=ACTIVE"
else
  echo "rootfs_chrony_nts=INVALID"
fi
if [ -e "$WORK/r/etc/init/tlsdated.conf" ] || [ -e "$WORK/r/usr/bin/tlsdated" ] || [ -e "$WORK/r/usr/sbin/tlsdated" ]; then
  echo "rootfs_tlsdated_absent=NO"
else
  echo "rootfs_tlsdated_absent=YES"
fi
vm_tools_found=""
vm_tools_count=0
for rel in \
  usr/bin/crosvm \
  usr/bin/vm_concierge \
  usr/bin/vm_cicerone \
  usr/bin/seneschal \
  usr/bin/chunnel \
  usr/bin/vhost_user_starter \
  etc/init/vm_concierge.conf \
  etc/init/vm_cicerone.conf \
  etc/init/seneschal.conf \
  etc/init/chunneld.conf \
  etc/titaniumos/vm-hardening.json \
  usr/share/policy/crosvm-seccomp-strict.policy; do
  if [ -e "$WORK/r/$rel" ]; then
    vm_tools_count=$((vm_tools_count + 1))
    vm_tools_found="${vm_tools_found:+${vm_tools_found},}$rel"
  fi
done
echo "rootfs_vm_host_tools_count=${vm_tools_count}"
echo "rootfs_vm_host_tools_found=${vm_tools_found:-NONE}"
python3 - "$WORK/r" <<'PYEOF'
import gzip, json, lzma, pathlib, re, shutil, struct, subprocess, sys

rootfs = pathlib.Path(sys.argv[1])
brand_p = rootfs / "etc/chromium/policies/managed/titaniumos-branding.json"
if not brand_p.is_file():
    print("branding_policy_ddg=MISSING")
else:
    bp = json.loads(brand_p.read_text(encoding="utf-8"))
    ok = (
        bp.get("DefaultSearchProviderEnabled") is True
        and bp.get("DefaultSearchProviderName") == "DuckDuckGo"
        and bp.get("DefaultSearchProviderKeyword") == "ddg"
        and bp.get("DefaultSearchProviderSearchURL") == "https://duckduckgo.com/?q={searchTerms}"
    )
    print("branding_policy_ddg=" + ("VERIFIED" if ok else "INVALID"))

hard_p = rootfs / "etc/chromium/policies/managed/titaniumos-hardening.json"
if not hard_p.is_file():
    print("hardening_policy_degoogle=MISSING")
else:
    hp = json.loads(hard_p.read_text(encoding="utf-8"))
    expected = {
        "DriveDisabled": True,
        "ArcEnabled": False,
        "GoogleSearchSidePanelEnabled": False,
        "LensOverlaySettings": 1,
        "GenAiDefaultSettings": 2,
        "HelpMeWriteSettings": 2,
        "SystemFeaturesDisableMode": "hidden",
        "SystemFeaturesDisableList": ["camera", "explore", "print_jobs", "scanning", "web_store"],
        "HideWebStoreIcon": True,
        "ProjectorEnabled": False,
        "PinnedLauncherApps": [
            "mgndgikekgjfcpckkfioiadnlibdjbkf",
            "fkiggjmkendpmbegkagpmagjepfkpmeb",
        ],
    }
    ok = all(hp.get(k) == v for k, v in expected.items())
    print("hardening_policy_degoogle=" + ("VERIFIED" if ok else "INVALID"))

chrome_dev_p = rootfs / "etc/chrome_dev.conf"
if not chrome_dev_p.is_file():
    print("chrome_dev_flags_ok=MISSING")
else:
    cd_txt = chrome_dev_p.read_text(encoding="utf-8", errors="replace")
    cd_ok = "--disable-default-apps" in cd_txt and "Mall,Projector,LensOverlay" in cd_txt
    print("chrome_dev_flags_ok=" + ("YES" if cd_ok else "NO"))

chrome_bin_p = rootfs / "opt/google/chrome/chrome"
if not chrome_bin_p.is_file():
    print("chrome_config_dir_policy_loader=MISSING")
else:
    found_loader = False
    needles = (b"ConfigDirPolicyLoader", b"config_dir_policy_loader")
    overlap = max(len(n) for n in needles) - 1
    tail = b""
    with chrome_bin_p.open("rb") as fh:
        while True:
            chunk = fh.read(4 * 1024 * 1024)
            if not chunk:
                break
            buf = tail + chunk
            if any(n in buf for n in needles):
                found_loader = True
                break
            tail = buf[-overlap:]
    print("chrome_config_dir_policy_loader=" + ("VERIFIED" if found_loader else "MISSING"))

def parse_pak(data):
    _ver, _enc, _pad, rcnt, _acnt = struct.unpack_from("<IB3sHH", data, 0)
    entries = [struct.unpack_from("<HI", data, 12 + i * 6) for i in range(rcnt + 1)]
    return [(entries[i][0], data[entries[i][1]:entries[i + 1][1]]) for i in range(rcnt)]

protected_re = re.compile(
    r"(?:"
    r"(?:chrome|chrome-extension|chrome-untrusted|chrome-search|https?|file)://[^\s\"'<>]+"
    r"|\b[a-z0-9.-]+\.google\.com(?:/[^\s\"'<>]*)?"
    r"|\bg\.co/[^\s\"'<>.,;:!?)]+"
    r"|(?:<a[^>]*>)?Chromium(?:</a>)?\s+open\s+source\s+project"
    r"|<[^>]+>"
    r"|\$i18n\{[^}]+\}"
    r"|\$[0-9]+"
    r"|\{[A-Z0-9_]+\s*,\s*(?:plural|select|selectordinal)\s*,"
    r"|\{[0-9]+,[^}]+\}"
    r"|\b(?:chromedriver|chromoting|chromevox_[a-z0-9_]+|chromevox-[a-z0-9_-]+|chromeosflex_[a-z0-9_]*|chromeos-[a-z0-9_-]+|chrome-[a-z0-9_-]+|chrome_[a-z0-9_]+|chromium_[a-z0-9_]+)\b"
    r"|\bchrome\s+(?:spheres?|architectural|finish|plated|metallic)\b"
    r"|\bThe\s+Chromium(?:\s*OS)?\s+Authors\b"
    r"|\bGoogle\s+(?:LLC|Inc\.?)\b"
    r")",
    re.IGNORECASE,
)

for loc, key in (("en-US.pak", "pak_en_us_chrome_rem"), ("en-GB.pak", "pak_en_gb_chrome_rem")):
    lp = rootfs / "opt/google/chrome/locales" / loc
    if not lp.is_file():
        print(f"{key}=-1")
        if loc == "en-US.pak":
            print("pak_en_us_titanium_browser_rem=-1")
            print("pak_en_us_browser_ok=MISSING")
        continue
    raw = lp.read_bytes()
    data = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    rem = 0
    tb_rem = 0
    browser_hits = 0
    for _rid, payload in parse_pak(data):
        if payload[:4] == b"\x28\xb5\x2f\xfd" or payload[:2] == b"\x1f\x8b":
            continue
        try:
            txt = payload.decode("utf-8")
        except UnicodeDecodeError:
            continue
        cleaned = protected_re.sub("", txt)
        if re.search(r"\b(?:chrome|chromium|chromeos|chromebooks?|chromevox|chromecasts?)\b", cleaned, re.IGNORECASE):
            rem += 1
        if loc == "en-US.pak":
            if "Titanium Browser" in txt:
                tb_rem += 1
            if re.search(r"\bBrowser\b", txt):
                browser_hits += 1
    print(f"{key}={rem}")
    if loc == "en-US.pak":
        print(f"pak_en_us_titanium_browser_rem={tb_rem}")
        print(f"pak_en_us_browser_ok={'YES' if browser_hits > 0 else 'NO'}")

res_p = rootfs / "opt/google/chrome/resources.pak"
if not res_p.is_file():
    print("pak_resources_svgs=MISSING")
else:
    res_map = dict(parse_pak(res_p.read_bytes()))
    ok = True
    for rid in (18302, 52371, 28698):
        p = res_map.get(rid)
        if not p:
            ok = False
            break
        if p[:4] == b"\x28\xb5\x2f\xfd":
            txt = subprocess.run(["zstd", "-d", "-q", "--stdout"], input=p, capture_output=True, check=True).stdout.decode("utf-8")
        else:
            txt = p.decode("utf-8", errors="replace")
        if rid == 28698:
            m = re.search(r'<g\b[^>]*\bid="google-g"[^>]*>.*?</g>', txt, re.S)
            if not m or "#1f4e79" not in m.group(0) or "#6ea8de" not in m.group(0):
                ok = False
        elif "#1f4e79" not in txt or "#6ea8de" not in txt:
            ok = False
    print("pak_resources_svgs=" + ("VERIFIED" if ok else "INVALID"))

ko_files = (
    sorted(
        p
        for p in (rootfs / "lib/modules").rglob("*")
        if p.is_file() and (p.name.endswith(".ko") or p.name.endswith((".ko.gz", ".ko.xz", ".ko.zst")))
    )
    if (rootfs / "lib/modules").is_dir()
    else []
)
unsigned_kos = []
sig_magic = b"~Module signature appended~\n"
has_openssl = shutil.which("openssl") is not None
for ko in ko_files:
    raw_ko = ko.read_bytes()
    if ko.name.endswith(".ko.gz"):
        data = gzip.decompress(raw_ko)
    elif ko.name.endswith(".ko.xz"):
        data = lzma.decompress(raw_ko)
    elif ko.name.endswith(".ko.zst"):
        data = subprocess.run(["zstd", "-d", "-q", "--stdout"], input=raw_ko, capture_output=True, check=True).stdout
    else:
        data = raw_ko
    if len(data) < len(sig_magic) + 12 or not data.endswith(sig_magic):
        unsigned_kos.append(str(ko.relative_to(rootfs)))
        continue
    hdr_off = len(data) - len(sig_magic) - 12
    _algo, _hash_alg, id_type, _slen, _klen, _p0, _p1, _p2, sig_len = struct.unpack_from(">BBBBBBBBI", data, hdr_off)
    if id_type != 2 or sig_len == 0 or hdr_off < sig_len:
        unsigned_kos.append(str(ko.relative_to(rootfs)))
        continue
    pkcs7_der = data[hdr_off - sig_len : hdr_off]
    if pkcs7_der[0] != 0x30:
        unsigned_kos.append(str(ko.relative_to(rootfs)))
        continue
    if has_openssl:
        chk = subprocess.run(
            ["openssl", "pkcs7", "-inform", "DER", "-print_certs", "-noout"],
            input=pkcs7_der,
            capture_output=True,
        )
        if chk.returncode != 0:
            unsigned_kos.append(str(ko.relative_to(rootfs)))
print(f"kernel_modules_total={len(ko_files)}")
print(f"kernel_modules_unsigned={len(unsigned_kos)}")
if unsigned_kos:
    print("kernel_modules_unsigned_list=" + ",".join(unsigned_kos[:10]))
PYEOF
# BEGIN ota-override-check
# Release guard (docs/OTA-E2E-TEST-DESIGN.md 2.2): no OTA test CA or offutt.ca hosts override in ROOT-A.
if [ -n "$OTA_CHECK" ] && [ -f "$OTA_CHECK" ]; then
  if python3 "$OTA_CHECK" --rootfs "$WORK/r" >/dev/null 2>"$WORK/ota.err"; then
    echo "rootfs_ota_test_overrides=NONE"
  else
    ota_rc=$?
    if [ "$ota_rc" -eq 1 ]; then
      echo "rootfs_ota_test_overrides=FOUND"
    else
      echo "rootfs_ota_test_overrides=ERROR"
    fi
    echo "rootfs_ota_test_overrides_detail=$(head -n 1 "$WORK/ota.err" | tr -d '\r')"
  fi
else
  echo "rootfs_ota_test_overrides=UNCHECKED"
fi
# END ota-override-check
dd if="${LOOP}p2" of="$WORK/kern_a.bin" bs=1M status=none
chmod 644 "$WORK/kern_a.bin"
CROS_ROOT="/opt/titaniumos-build/chromiumos"
if [ -d "$CROS_ROOT/.cache" ] && [ -f "$KEYS_DIR/vboot/root_key.vbpubk" ]; then
  STAGE_KA="$CROS_ROOT/.cache/tios-verify-kern-a-$$.bin"
  STAGE_VK="$CROS_ROOT/.cache/tios-verify-root-$$.vbpubk"
  cp "$WORK/kern_a.bin" "$STAGE_KA"
  cp "$KEYS_DIR/vboot/root_key.vbpubk" "$STAGE_VK"
  chown builder:builder "$STAGE_KA" "$STAGE_VK" 2>/dev/null || true
  if su - builder -c "export PATH=/opt/titaniumos-build/depot_tools:\$PATH; cd '$CROS_ROOT' && cros_sdk -- futility vbutil_kernel --verify '/mnt/host/source/.cache/$(basename "$STAGE_KA")' --signpubkey '/mnt/host/source/.cache/$(basename "$STAGE_VK")' >/dev/null 2>&1"; then
    echo "vboot_kern_a=VERIFIED"
  else
    echo "vboot_kern_a=INVALID"
  fi
  kcfg="$(su - builder -c "export PATH=/opt/titaniumos-build/depot_tools:\$PATH; cd '$CROS_ROOT' && cros_sdk -- futility dump_kernel_config '/mnt/host/source/.cache/$(basename "$STAGE_KA")'" 2>/dev/null || true)"
  rm -f "$STAGE_KA" "$STAGE_VK"
  if echo "$kcfg" | grep -q 'dm_verity\.error_behavior=3'; then
    echo "kern_a_verity_behavior=3"
  elif echo "$kcfg" | grep -q 'dm_verity\.error_behavior=eio'; then
    echo "kern_a_verity_behavior=eio"
  else
    echo "kern_a_verity_behavior=missing"
  fi
else
  echo "vboot_kern_a=UNCHECKED"
  echo "kern_a_verity_behavior=UNCHECKED"
fi
"""
    ota_check = str(pathlib.Path(__file__).resolve().parents[1] / "check-ota-test-ca.py")
    proc = subprocess.run(
        ["sudo", "bash", "-s", raw_disk, keys_dir, ota_check],
        input=script.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    out: dict[str, str] = {}
    for ln in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def make_orphan_inplace(raw_disk: str) -> None:
    script = r"""#!/usr/bin/env bash
set -euo pipefail
export PATH="/sbin:/usr/sbin:$PATH"
RAW="$1"
WORK="$(mktemp -d /tmp/tios-orphan-XXXXXX)"
mkdir -p "$WORK/s"
LOOP="$(losetup --show -f -P "$RAW")"
cleanup() {
  umount "$WORK/s" 2>/dev/null || true
  losetup -d "$LOOP" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
e2fsck -fp "${LOOP}p1" >/dev/null 2>&1 || true
mount "${LOOP}p1" "$WORK/s"
rm -f "$WORK/s/encrypted.block" "$WORK/s/encrypted.key" "$WORK/s/encrypted.needs-finalization"
sync
"""
    subprocess.run(["sudo", "bash", "-s", raw_disk], input=script.encode("utf-8"), check=True)


def test_dm_verity_tamper(
    base_img: str, ovmf_code: str, ovmf_vars: str, workdir: str, out_dir: str, use_swtpm: bool = False
) -> tuple[bool, str]:
    """Flip 1 bit inside ROOT-A on a throwaway copy and verify dm-verity rejects boot."""
    tamper_img = f"{workdir}/verity_tamper.raw"
    tamper_vars = f"{workdir}/vars_tamper.fd"
    tamper_qmp = f"{workdir}/qmp_tamper.sock"
    tamper_ser = f"{out_dir}/serial-verity-tamper.log"
    shutil.copy2(ovmf_vars, tamper_vars)

    tamper_script = r"""#!/usr/bin/env bash
set -euo pipefail
export PATH="/sbin:/usr/sbin:$PATH"
SRC="$1"
DST="$2"
cp --sparse=always "$SRC" "$DST"
START_SEC="$(partx -g -o START -n 3 "$DST" | tr -d '[:space:]')"
if [ -z "$START_SEC" ]; then
  echo "ERR: cannot find partition 3" >&2
  exit 1
fi
OFF=$(( START_SEC * 512 + 4 * 1024 * 1024 ))
python3 - "$DST" "$OFF" <<'PYEOF'
import sys
p, off = sys.argv[1], int(sys.argv[2])
with open(p, "r+b") as fh:
    fh.seek(off)
    b = fh.read(1)
    fh.seek(off)
    fh.write(bytes([b[0] ^ 0x01]))
PYEOF
chown "${3}:${4}" "$DST"
chmod 0644 "$DST"
sync
"""
    subprocess.run(
        ["sudo", "bash", "-s", base_img, tamper_img, str(os.getuid()), str(os.getgid())],
        input=tamper_script.encode("utf-8"),
        check=True,
    )
    tpm_proc = None
    tpm_sock = ""
    tpm_tamper_dir = f"/tmp/tios-swtpm-tamper-{os.getpid()}"
    if use_swtpm:
        tpm_sock = f"{tpm_tamper_dir}/swtpm_tamper.sock"
        tpm_proc = start_swtpm(tpm_tamper_dir, tpm_sock)
    proc = launch_qemu(ovmf_code, tamper_vars, tamper_img, "raw", tamper_qmp, tamper_ser, tpm_sock=tpm_sock)
    try:
        sock = connect_qmp(tamper_qmp, proc=proc)
        t0 = time.time()
        saw_verity_err = False
        ser_txt = ""
        while time.time() - t0 < 45:
            if proc.poll() is not None:
                saw_verity_err = True
                break
            ser_txt = pathlib.Path(tamper_ser).read_text(errors="replace") if os.path.exists(tamper_ser) else ""
            if re.search(r"verity.*(corrupted|I/O error|eio)|EXT4-fs error|Kernel panic", ser_txt, re.I):
                saw_verity_err = True
                break
            time.sleep(2)
        shutdown_qemu(proc, sock)
        return saw_verity_err, ser_txt[-800:] if 'ser_txt' in locals() else ""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        stop_swtpm(tpm_proc)
        if os.path.isdir(tpm_tamper_dir):
            shutil.rmtree(tpm_tamper_dir, ignore_errors=True)
        if os.path.exists(tamper_img):
            os.remove(tamper_img)


def collect_serial_checks(serial_text: str) -> dict[str, int]:
    tokens = (
        "Kernel is locked down",
        "Using kCFI",
        "LoadPin: load pinning engaged",
        "enforcing=1",
        "dm-verity-chromeos registered",
        "Initialized simpledrm",
    )
    return {tok: serial_text.count(tok) for tok in tokens}


def collect_unknown_cmdline_lines(*sources: list[str] | str) -> list[str]:
    seen: list[str] = []
    for src in sources:
        lines = src.splitlines() if isinstance(src, str) else src
        for raw in lines:
            line = raw.strip()
            if "Unknown kernel command line parameters" in line and line not in seen:
                seen.append(line)
    return seen


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify TitaniumOS image in KVM QEMU.")
    ap.add_argument("--cros-root", default="/opt/titaniumos-build/chromiumos")
    ap.add_argument("--keys-dir", default="/opt/titaniumos-build/keys-dev")
    ap.add_argument("--image", default="")
    ap.add_argument("--out-dir", default="/tmp/titaniumos-kvm-verify")
    ap.add_argument("--work-dir", default="")
    ap.add_argument("--daemons-file", default="")
    ap.add_argument(
        "--profile",
        choices=("base", "appliance", "dev-autologin"),
        default="dev-autologin",
        help="TitaniumOS board profile under verification (default: dev-autologin)",
    )
    ap.add_argument("--swtpm", action="store_true", help="Attach swtpm TPM2 emulator socket to QEMU")
    ap.add_argument("--boot1-only", action="store_true")
    ap.add_argument("--skip-corners", action="store_true")
    ap.add_argument("--test-verity-tamper", action="store_true")
    ap.add_argument("--keep-work", action="store_true")
    ap.add_argument("--ota-e2e", action="store_true", help="Run dev-only N -> N+1 OTA end-to-end KVM test stage")
    ap.add_argument("--ota-payload-n1", default="", help="Signed N+1 full CrAU payload for --ota-e2e")
    ap.add_argument("--ota-version-n", default="", help="Running version V_N of --image for --ota-e2e")
    ap.add_argument("--ota-version-n1", default="", help="Target version V_{N+1} of --ota-payload-n1")
    ap.add_argument("--ota-version-n2", default="", help="Optional V_{N+2} version string for epoch-rollback negative check")
    ap.add_argument("--ota-pki-dir", default="", help="Directory holding leaf.pem and leaf.key from ota_tls_proxy.py make-pki")
    ap.add_argument("--offutt-ctl", default="/opt/titaniumos-build/offutt/target/release/offutt-ctl")
    ap.add_argument("--offutt-server", default="/opt/titaniumos-build/offutt/target/release/offutt-server")
    args = ap.parse_args()

    base_img = args.image or find_latest_image(args.cros_root)
    ovmf_code, ovmf_vars = find_ovmf()
    out_dir = args.out_dir
    if args.work_dir:
        workdir = args.work_dir
    elif os.path.isdir("/opt/titaniumos-build") and os.access("/opt/titaniumos-build", os.W_OK):
        workdir = f"/opt/titaniumos-build/.verify-work-{os.getpid()}"
    else:
        workdir = f"{out_dir}/work"
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(workdir, exist_ok=True)

    if args.ota_e2e:
        if args.profile != "dev-autologin":
            raise SystemExit("SECURITY ERROR: --ota-e2e is restricted to --profile dev-autologin.")
        for req_name, req_val in (
            ("--ota-payload-n1", args.ota_payload_n1),
            ("--ota-version-n", args.ota_version_n),
            ("--ota-version-n1", args.ota_version_n1),
            ("--ota-pki-dir", args.ota_pki_dir),
        ):
            if not req_val:
                raise SystemExit(f"ERROR: --ota-e2e requires {req_name}")
        version_n2 = args.ota_version_n2
        if not version_n2:
            parts = args.ota_version_n1.split(".")
            parts[-1] = str(int(parts[-1]) + 1)
            version_n2 = ".".join(parts)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("ota_e2e_stage", str(pathlib.Path(__file__).resolve().parent / "ota_e2e_stage.py"))
        assert _spec and _spec.loader
        _ota_mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_ota_mod)
        try:
            _ota_mod.run_ota_e2e_stage(
                cros_root=args.cros_root,
                image_n=base_img,
                payload_n1=args.ota_payload_n1,
                version_n=args.ota_version_n,
                version_n1=args.ota_version_n1,
                version_n2=version_n2,
                keys_dir=args.keys_dir,
                pki_dir=args.ota_pki_dir,
                offutt_ctl=args.offutt_ctl,
                offutt_server=args.offutt_server,
                ovmf_code=ovmf_code,
                ovmf_vars=ovmf_vars,
                workdir=workdir,
                out_dir=out_dir,
                start_swtpm_fn=start_swtpm,
                stop_swtpm_fn=stop_swtpm,
                connect_qmp_fn=connect_qmp,
                shutdown_qemu_fn=shutdown_qemu,
            )
            return 0
        finally:
            if not args.keep_work and os.path.isdir(workdir):
                shutil.rmtree(workdir, ignore_errors=True)

    daemons = load_daemons_list(args.daemons_file)

    disk12 = f"{workdir}/boot12.qcow2"
    vars12 = f"{workdir}/vars12.fd"
    qmp12 = f"{workdir}/qmp12.sock"
    ser12 = f"{out_dir}/serial-boot1-2.log"
    post2_raw = f"{workdir}/post_boot2.raw"

    orphan_base = f"{workdir}/boot3_orphan_base.raw"
    disk3 = f"{workdir}/boot3.qcow2"
    vars3 = f"{workdir}/vars3.fd"
    qmp3 = f"{workdir}/qmp3.sock"
    ser3 = f"{out_dir}/serial-boot3.log"

    tpm_dir = f"/tmp/tios-swtpm-{os.getpid()}"
    tpm_sock12 = f"{tpm_dir}/swtpm12.sock"
    tpm_sock3 = f"{tpm_dir}/swtpm3.sock"
    use_swtpm = bool(args.swtpm or args.profile in ("base", "appliance"))

    t_start = time.time()
    try:
        # ---- Boot 1 (+ Boot 2 unless --boot1-only) ----
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", base_img, disk12], check=True)
        shutil.copy2(ovmf_vars, vars12)
        tpm_proc12 = start_swtpm(tpm_dir, tpm_sock12) if use_swtpm else None
        proc = launch_qemu(
            ovmf_code,
            vars12,
            disk12,
            "qcow2",
            qmp12,
            ser12,
            tpm_sock=tpm_sock12 if use_swtpm else "",
        )
        t2 = 0
        b2_diff = None
        try:
            sock = connect_qmp(qmp12)
            boot1_max = 80 if args.boot1_only else 110
            t1 = wait_for_desktop(sock, workdir, out_dir, "boot1", min_wait=28, max_wait=boot1_max)
            b1_diff, _, _ = move_and_verify_cursor(sock, workdir, out_dir, "boot1_cursor_pos1", "boot1_cursor_pos2")

            if not args.boot1_only:
                if use_swtpm:
                    # Simulate hardware TPM #RESET across reboot: tear down Boot 1 QEMU + swtpm
                    # so volatile TPMA_NV_READLOCKED (STCLEAR) clears while persistent tpm2-00.permall
                    # NVRAM 0x800005 and disk12/vars12 remain intact.
                    shutdown_qemu(proc, sock)
                    stop_swtpm(tpm_proc12)
                    tpm_proc12 = None
                    if os.path.exists(qmp12):
                        os.remove(qmp12)
                    ser2 = f"{workdir}/serial-boot2.log"
                    tpm_proc12 = start_swtpm(tpm_dir, tpm_sock12)
                    proc = launch_qemu(
                        ovmf_code,
                        vars12,
                        disk12,
                        "qcow2",
                        qmp12,
                        ser2,
                        tpm_sock=tpm_sock12,
                    )
                    sock = connect_qmp(qmp12, proc=proc)
                    t2 = wait_for_desktop(sock, workdir, out_dir, "boot2", min_wait=22, max_wait=110)
                    b2_diff, _, _ = move_and_verify_cursor(sock, workdir, out_dir, "boot2_cursor_pos1", "boot2_cursor_pos2")
                    if not args.skip_corners:
                        corner_diff, corner_sz = verify_pointer_reach(
                            sock, workdir, out_dir, "boot2_corner_tl", "boot2_corner_br"
                        )
                    else:
                        corner_diff, corner_sz = (0, 0, 1280, 800), (1280, 800)
                    shutdown_qemu(proc, sock)
                    if os.path.exists(ser2):
                        with open(ser12, "a", encoding="utf-8") as fh:
                            fh.write("\n=== TITANIUMOS_MARKER_BEFORE_BOOT2_RESET ===\n")
                            fh.write(pathlib.Path(ser2).read_text(errors="replace"))
                else:
                    with open(ser12, "a", encoding="utf-8") as fh:
                        fh.write("\n=== TITANIUMOS_MARKER_BEFORE_BOOT2_RESET ===\n")
                    qmp(sock, "system_reset")
                    time.sleep(2)
                    t2 = wait_for_desktop(sock, workdir, out_dir, "boot2", min_wait=22, max_wait=110)
                    b2_diff, _, _ = move_and_verify_cursor(sock, workdir, out_dir, "boot2_cursor_pos1", "boot2_cursor_pos2")
                    if not args.skip_corners:
                        corner_diff, corner_sz = verify_pointer_reach(
                            sock, workdir, out_dir, "boot2_corner_tl", "boot2_corner_br"
                        )
                    else:
                        corner_diff, corner_sz = (0, 0, 1280, 800), (1280, 800)
                    shutdown_qemu(proc, sock)
            else:
                shutdown_qemu(proc, sock)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            stop_swtpm(tpm_proc12)

        subprocess.run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", disk12, post2_raw], check=True)
        os.remove(disk12)

        if args.boot1_only:
            audit1 = inspect_encstateful(post2_raw, "Boot 1 Diagnostic", tpm_dir=tpm_dir)
            for fp in glob.glob(f"{out_dir}/boot1_t*.png"):
                os.remove(fp)
            serial1_txt = pathlib.Path(ser12).read_text(errors="replace")
            sec_boot1 = collect_serial_checks(serial1_txt)
            unk1 = collect_unknown_cmdline_lines(serial1_txt, audit1["unknown_cmdline_lines"], audit1["hardening_lines"])
            audit_lines = [
                f"Image: {base_img}",
                f"Profile: {args.profile} (swtpm={use_swtpm})",
                "Mode: boot1-only",
                f"Total elapsed: {int(time.time() - t_start)}s (Boot1 settled={t1}s)",
                f"Cursor diff: boot1={b1_diff}",
                f"Serial security checks (boot1): {json.dumps(sec_boot1)}",
                f"Unknown kernel command line parameters: {unk1 or ['NONE']}",
                "",
                "===== BOOT 1 DIAGNOSTIC AUDIT =====",
                audit1["raw_report"],
            ]
            audit_path = pathlib.Path(out_dir) / "encstateful-audit.txt"
            audit_path.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

            print("HARDENING_AUDIT:\n" + "\n".join(audit1["hardening_lines"]), flush=True)
            print("AVC_DENIALS:\n" + "\n".join(audit1["avcs"]), flush=True)
            print("SECCOMP_SIGSYS:\n" + "\n".join(audit1["sigsys"]), flush=True)
            print(f"unknown_kernel_cmdline_count={len(unk1)}", flush=True)
            for ln in unk1:
                print(f"UNKNOWN_CMDLINE: {ln}", flush=True)
            print("DAEMON_ERRORS (last 40):\n" + "\n".join(audit1["daemon_error_lines"][-40:]), flush=True)
            return 0 if b1_diff else 1

        audit2 = inspect_encstateful(post2_raw, "Boot 2 Persistent", tpm_dir=tpm_dir)

        # ---- Boot 3: Orphan-Vault Recovery (in-place on post2_raw -> orphan_base) ----
        make_orphan_inplace(post2_raw)
        os.replace(post2_raw, orphan_base)
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", orphan_base, disk3], check=True)
        shutil.copy2(ovmf_vars, vars3)
        tpm_proc3 = start_swtpm(tpm_dir, tpm_sock3) if use_swtpm else None
        proc3 = launch_qemu(
            ovmf_code,
            vars3,
            disk3,
            "qcow2",
            qmp3,
            ser3,
            tpm_sock=tpm_sock3 if use_swtpm else "",
        )
        try:
            sock3 = connect_qmp(qmp3)
            t3 = wait_for_desktop(sock3, workdir, out_dir, "boot3", min_wait=28, max_wait=110)
            b3_diff, _, _ = move_and_verify_cursor(sock3, workdir, out_dir, "boot3_orphan_recovery", "boot3_cursor_pos2")
            qmp(sock3, "send-key", {"keys": [{"type": "qcode", "data": "meta_l"}]})
            time.sleep(2.0)
            launcher_png, _ = capture(sock3, workdir, out_dir, "boot3-launcher")
            shutdown_qemu(proc3, sock3)
        finally:
            if proc3.poll() is None:
                proc3.kill()
                proc3.wait()
            stop_swtpm(tpm_proc3)

        subprocess.run(["qemu-img", "commit", disk3], check=True)
        os.remove(disk3)
        audit3 = inspect_encstateful(orphan_base, "Boot 3 Orphan Recovery", tpm_dir=tpm_dir)

        # Remove intermediate timeline frames to keep archive compact, keeping key cursor & recovery PNGs
        for pat in ("boot1_t*.png", "boot2_t*.png", "boot3_t*.png"):
            for fp in glob.glob(f"{out_dir}/{pat}"):
                os.remove(fp)

        serial12_txt = pathlib.Path(ser12).read_text(errors="replace")
        serial3_txt = pathlib.Path(ser3).read_text(errors="replace")
        sec12 = collect_serial_checks(serial12_txt)
        sec3 = collect_serial_checks(serial3_txt)
        sec_checks = {
            tok: {"boot1_2": sec12[tok], "boot3": sec3[tok]}
            for tok in sec12
        }
        unknown_cmdline = collect_unknown_cmdline_lines(
            serial12_txt,
            serial3_txt,
            audit2["unknown_cmdline_lines"],
            audit3["unknown_cmdline_lines"],
            audit2["hardening_lines"],
        )

        audit_lines = [
            f"Image: {base_img}",
            f"Profile: {args.profile} (swtpm={use_swtpm})",
            f"Total elapsed: {int(time.time() - t_start)}s (Boot1 settled={t1}s, Boot2={t2}s, Boot3={t3}s)",
            f"Cursor diffs: boot1={b1_diff}, boot2={b2_diff}, boot3={b3_diff}",
            f"Serial security checks: {json.dumps(sec_checks)}",
            f"Unknown kernel command line parameters: {unknown_cmdline or ['NONE']}",
            "",
            "===== BOOT 2 ENCSTATEFUL AUDIT =====",
            audit2["raw_report"],
            "===== BOOT 3 ORPHAN RECOVERY AUDIT =====",
            audit3["raw_report"],
        ]
        audit_path = pathlib.Path(out_dir) / "encstateful-audit.txt"
        audit_path.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

        failures: list[str] = []
        if not b1_diff or not b2_diff or not b3_diff:
            failures.append(f"Missing cursor diff: b1={b1_diff}, b2={b2_diff}, b3={b3_diff}")
        if not args.skip_corners:
            if not corner_diff or corner_diff[2] <= int(corner_sz[0] * 0.55) or corner_diff[3] <= int(corner_sz[1] * 0.55):
                failures.append(f"Lower-right pointer reach check failed: diff={corner_diff} screen={corner_sz}")
        for tok, counts in sec_checks.items():
            if counts["boot1_2"] < 2 or counts["boot3"] < 1:
                failures.append(f"Missing serial check '{tok}': {counts}")
        for aud in (audit2, audit3):
            if aud["no_encstateful"]:
                failures.append(f"{aud['label']} reported NO_ENCSTATEFUL")
            if aud["avc_count"] > 0:
                failures.append(f"{aud['label']} SELinux AVC denials: {aud['avcs']}")
            if aud["sigsys_count"] > 0:
                failures.append(f"{aud['label']} seccomp SIGSYS events: {aud['sigsys']}")

        # Check hardened_malloc + vm.max_map_count in Boot 2 hardening lines
        h_text = "\n".join(audit2["hardening_lines"])
        if "vm.max_map_count=1048576" not in h_text:
            failures.append(f"Expected vm.max_map_count=1048576 in audit, got: {audit2['hardening_lines']}")
        for svc in daemons:
            matches = [l for l in audit2["hardening_lines"] if f"daemon={svc} " in l]
            if not matches:
                failures.append(f"Missing hardening audit line for daemon {svc}")
            elif "hardened_malloc=ACTIVE" not in matches[-1]:
                failures.append(f"Daemon {svc} did not load hardened_malloc: {matches[-1]}")

        if args.profile == "dev-autologin":
            if "Not a first mount" not in "\n".join(audit2["cryptohome_lines"]):
                failures.append("Boot 2 missing 'Not a first mount' persistent vault confirmation")
            if "Mounted persistent cryptohome vault" not in "\n".join(audit3["cryptohome_lines"]):
                failures.append("Boot 3 missing clean vault mount after orphan recovery")

        required_hardening = [
            "nft_table_titaniumos_fw=ACTIVE",
            "nft_policy_drop=ACTIVE",
            "nft_egress_guards=ACTIVE",
            "service=chronyd status=RUNNING",
            "service=usbguard status=RUNNING",
            "usbguard_rules=PRESENT",
            "service=cros-disks status=RUNNING",
            "service=cras status=RUNNING",
            "service=tlsdated status=NOT_RUNNING",
            "tlsdated_binary=ABSENT",
            "chrome_flag_ech=PRESENT",
            "sysctl_kptr_restrict=2",
            "sysctl_ptrace_scope=2",
            "sysctl_perf_event_paranoid=3",
            "vkms_loaded=NO",
        ]
        if args.profile == "dev-autologin":
            required_hardening.append("service=vm_concierge status=RUNNING")
        else:
            # vm_concierge starts on start-user-session; pre-login base/appliance boots have no active user session.
            required_hardening.append("service=vm_concierge status=NOT_RUNNING")

        for token in required_hardening:
            if token not in h_text:
                failures.append(f"Boot 2 hardening audit missing '{token}'")

        if "chrony_nts_conf=MATCH" not in h_text and "chrony_nts_conf=ACTIVE" not in h_text:
            failures.append("Boot 2 hardening audit missing chrony_nts_conf=MATCH|ACTIVE")

        if use_swtpm:
            if "tpm_version_major=2" not in h_text:
                failures.append("Boot 2 hardening audit missing tpm_version_major=2 with --swtpm")
            tpm_serial_ok = bool(re.search(r"tpm(?:_tis|0|2)|TPM\s*2\.0", serial12_txt, re.I))
            print(f"swtpm_tpm2_init={'VERIFIED' if tpm_serial_ok else 'MISSING'}")
            if not tpm_serial_ok:
                failures.append("Serial log missing TPM2 initialization trace under --swtpm")

        chrome_flag_ech = "PRESENT" if "chrome_flag_ech=PRESENT" in h_text else "MISSING"
        print(f"chrome_flag_ech={chrome_flag_ech}")
        chrome_cmdline_text = "\n".join(audit2["chrome_lines"])
        if "--disable-default-apps" not in chrome_cmdline_text:
            failures.append("Boot 2 Chrome cmdline missing '--disable-default-apps'")
        if "Mall,Projector,LensOverlay" not in chrome_cmdline_text:
            failures.append("Boot 2 Chrome cmdline missing 'Mall,Projector,LensOverlay'")
        ls_audit = audit2.get("local_state_audit", {})
        if ls_audit.get("local_state_present") != "YES":
            failures.append("Boot 2 /home/chronos/Local State missing or unreadable")
        else:
            if ls_audit.get("local_state_disable_list_ok") != "YES":
                failures.append(
                    f"Boot 2 Local State policy.system_features_disable_list invalid: "
                    f"{ls_audit.get('local_state_disable_list')}"
                )
            if ls_audit.get("local_state_disable_mode_ok") != "YES":
                failures.append(
                    f"Boot 2 Local State policy.system_features_disable_mode != 'hidden': "
                    f"{ls_audit.get('local_state_disable_mode')}"
                )
            if ls_audit.get("local_test_policies_active") != "NO":
                failures.append("Boot 2 Local State or Chrome logs show active 'Local test policies' pref")
        if not os.path.isfile(launcher_png):
            failures.append(f"Missing Boot 3 launcher screenshot: {launcher_png}")
        print(f"unknown_kernel_cmdline_count={len(unknown_cmdline)}")
        for ln in unknown_cmdline:
            print(f"UNKNOWN_CMDLINE: {ln}")

        crash_re = re.compile(
            r"(cros-disks|cras|vm_concierge|vhost_user_starter|update-engine|usbguard|chronyd|u2fd|traced_probes|traced|heartd)"
            r".*(respawning too fast|terminated with status [1-9]|post-start process.*terminated|segfault|FATAL|ABRT)",
            re.IGNORECASE,
        )
        for aud in (audit2, audit3):
            seen_err_lines = set(aud["daemon_error_lines"] + aud["respawn_error_lines"])
            for ln in sorted(seen_err_lines):
                if crash_re.search(ln):
                    failures.append(f"{aud['label']} daemon crash-loop detected: {ln}")

        disk_boot = inspect_disk_boot(base_img, args.keys_dir)
        for k, v in sorted(disk_boot.items()):
            print(f"{k}={v}")
        if disk_boot.get("rootfs_ota_test_overrides") != "NONE":
            failures.append(
                "Expected rootfs_ota_test_overrides=NONE (no OTA test CA or offutt.ca hosts override), got "
                f"{disk_boot.get('rootfs_ota_test_overrides')} {disk_boot.get('rootfs_ota_test_overrides_detail', '')}".rstrip()
            )
        if disk_boot.get("grub_verity_behavior") != "eio":
            failures.append(f"Expected grub_verity_behavior=eio, got {disk_boot.get('grub_verity_behavior')}")
        if disk_boot.get("lsb_devserver") != "EMPTY":
            failures.append(f"Expected lsb_devserver=EMPTY, got {disk_boot.get('lsb_devserver')}")
        if disk_boot.get("lsb_keyset") != "titaniumos":
            failures.append(f"Expected lsb_keyset=titaniumos, got {disk_boot.get('lsb_keyset')}")
        if disk_boot.get("uefi_sbsign") != "VERIFIED":
            failures.append(f"Expected uefi_sbsign=VERIFIED, got {disk_boot.get('uefi_sbsign')}")
        if disk_boot.get("vboot_kern_a") != "VERIFIED":
            failures.append(f"Expected vboot_kern_a=VERIFIED, got {disk_boot.get('vboot_kern_a')}")
        if disk_boot.get("kern_a_verity_behavior") != "eio":
            failures.append(f"Expected kern_a_verity_behavior=eio, got {disk_boot.get('kern_a_verity_behavior')}")
        if disk_boot.get("lsb_release_name_ok") != "YES":
            failures.append(f"Expected lsb_release_name_ok=YES, got {disk_boot.get('lsb_release_name_ok')}")
        if disk_boot.get("lsb_release_version_offutt_ok") != "YES":
            failures.append(
                f"Expected 4-part Offutt CHROMEOS_RELEASE_VERSION in /etc/lsb-release, got {disk_boot.get('lsb_release_version')}"
            )
        if disk_boot.get("os_release_ok") != "YES":
            failures.append(f"Expected os_release_ok=YES, got {disk_boot.get('os_release_ok')}")
        if disk_boot.get("branding_policy_ddg") != "VERIFIED":
            failures.append(f"Expected branding_policy_ddg=VERIFIED, got {disk_boot.get('branding_policy_ddg')}")
        if disk_boot.get("hardening_policy_degoogle") != "VERIFIED":
            failures.append(f"Expected hardening_policy_degoogle=VERIFIED, got {disk_boot.get('hardening_policy_degoogle')}")
        if disk_boot.get("chrome_dev_flags_ok") != "YES":
            failures.append(f"Expected chrome_dev_flags_ok=YES, got {disk_boot.get('chrome_dev_flags_ok')}")
        if disk_boot.get("chrome_config_dir_policy_loader") != "VERIFIED":
            failures.append(
                f"Expected chrome_config_dir_policy_loader=VERIFIED, got {disk_boot.get('chrome_config_dir_policy_loader')}"
            )
        if disk_boot.get("pak_en_us_chrome_rem") != "0":
            failures.append(f"Expected pak_en_us_chrome_rem=0, got {disk_boot.get('pak_en_us_chrome_rem')}")
        if disk_boot.get("pak_en_us_titanium_browser_rem") != "0":
            failures.append(
                f"Expected pak_en_us_titanium_browser_rem=0, got {disk_boot.get('pak_en_us_titanium_browser_rem')}"
            )
        if disk_boot.get("pak_en_us_browser_ok") != "YES":
            failures.append(f"Expected pak_en_us_browser_ok=YES, got {disk_boot.get('pak_en_us_browser_ok')}")
        if disk_boot.get("pak_en_gb_chrome_rem") not in ("0", "-1"):
            failures.append(f"Expected pak_en_gb_chrome_rem=0, got {disk_boot.get('pak_en_gb_chrome_rem')}")
        if disk_boot.get("pak_resources_svgs") != "VERIFIED":
            failures.append(f"Expected pak_resources_svgs=VERIFIED, got {disk_boot.get('pak_resources_svgs')}")
        if disk_boot.get("rootfs_update_engine_conf") != "VERIFIED":
            failures.append(f"Expected rootfs_update_engine_conf=VERIFIED, got {disk_boot.get('rootfs_update_engine_conf')}")
        if disk_boot.get("rootfs_offutt_pubkeys") != "YES":
            failures.append(f"Expected rootfs_offutt_pubkeys=YES, got {disk_boot.get('rootfs_offutt_pubkeys')}")
        ossl_ver = disk_boot.get("rootfs_openssl_version", "MISSING")
        try:
            ossl_tuple = tuple(int(x) for x in ossl_ver.split(".")[:2])
        except ValueError:
            ossl_tuple = (0, 0)
        if ossl_tuple < (3, 5):
            failures.append(
                f"Expected rootfs OpenSSL >= 3.5 for Offutt ML-DSA-87 verification, got rootfs_openssl_version={ossl_ver}"
            )
        if disk_boot.get("rootfs_chrony_nts") not in ("VERIFIED", "ACTIVE"):
            failures.append(f"Expected rootfs_chrony_nts=VERIFIED|ACTIVE, got {disk_boot.get('rootfs_chrony_nts')}")
        if disk_boot.get("rootfs_tlsdated_absent") != "YES":
            failures.append(f"Expected rootfs_tlsdated_absent=YES, got {disk_boot.get('rootfs_tlsdated_absent')}")
        if disk_boot.get("kernel_modules_unsigned") != "0":
            failures.append(
                f"Expected zero unsigned *.ko modules, got {disk_boot.get('kernel_modules_unsigned')} "
                f"({disk_boot.get('kernel_modules_unsigned_list', '')})"
            )
        if args.profile == "appliance" and disk_boot.get("rootfs_vm_host_tools_count") != "0":
            failures.append(
                f"Appliance profile must exclude crosvm/vm_host_tools, found {disk_boot.get('rootfs_vm_host_tools_found')}"
            )
        elif args.profile != "appliance" and int(disk_boot.get("rootfs_vm_host_tools_count", "0")) == 0:
            failures.append(
                f"Profile '{args.profile}' must include crosvm/vm_host_tools artifacts in ROOT-A, found 0"
            )

        if args.test_verity_tamper:
            verity_ok, verity_tail = test_dm_verity_tamper(
                base_img, ovmf_code, ovmf_vars, workdir, out_dir, use_swtpm=use_swtpm
            )
            print(f"verity_tamper_rejected={'YES' if verity_ok else 'NO'}")
            if not verity_ok:
                failures.append(f"Adversarial dm-verity tamper was NOT rejected in serial log: {verity_tail}")

        print(f"known_upstream_avc_count_boot2={audit2['known_upstream_avc_count']}")
        print(f"known_upstream_avc_count_boot3={audit3['known_upstream_avc_count']}")
        print(f"KVM_TOTAL_SEC={int(time.time() - t_start)}")
        print("HARDENING_AUDIT_SUMMARY:\n" + h_text)
        if failures:
            for err in failures:
                print(f"FAIL: {err}")
            return 1
        print("KVM_ALL_GATES_PASS")
        return 0
    finally:
        if not args.keep_work:
            if os.path.isdir(workdir):
                shutil.rmtree(workdir, ignore_errors=True)
            if os.path.isdir(tpm_dir):
                shutil.rmtree(tpm_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
