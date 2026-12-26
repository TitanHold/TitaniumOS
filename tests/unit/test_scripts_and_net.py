#!/usr/bin/env python3
"""Unit and contract tests for TitaniumOS operational scripts and network isolation."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RANDOMIZE_MAC_SH = (
    REPO_ROOT
    / "overlay-amd64-titanium/chromeos-base/titaniumos-net-vm-isolation/files/randomize-mac.sh"
)
APPLY_PATCHES_SH = REPO_ROOT / "scripts/apply-patches.sh"
SERIES_FILE = REPO_ROOT / "patches/chromiumos/SERIES"
BUILD_IMAGE_SH = REPO_ROOT / "scripts/build-image.sh"
PACKAGE_ARCHIVE_SH = REPO_ROOT / "scripts/gcp/package-build-archive.sh"
GEN_KEYS_SH = REPO_ROOT / "scripts/generate-keys.sh"
ENC_KEYS_SH = REPO_ROOT / "scripts/encrypt-keys.sh"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"


def _have_host_bash() -> bool:
    if not shutil.which("bash"):
        return False
    return subprocess.run(["bash", "-c", 'test -f "$1"', "_", __file__], capture_output=True).returncode == 0


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@unittest.skipUnless(STRICT or _have_host_bash(), "requires host-path bash")
class ScriptsAndNetTests(unittest.TestCase):
    def test_randomize_mac_locally_administered_unicast_bitmask(self) -> None:
        text = RANDOMIZE_MAC_SH.read_text(encoding="utf-8")
        self.assertIn("& 0xFC) | 0x02", text)
        subprocess.run(["bash", "-n", str(RANDOMIZE_MAC_SH)], check=True)

        # Verify exact bitmask expression across all 256 byte values:
        # bit 0 (multicast) must be 0 (unicast), bit 1 (local admin) must be 1.
        bash_probe = (
            "for b in $(seq 0 255); do "
            "hex=$(printf '%02x' \"$b\"); "
            "out=$(printf '%02x' $(( (0x$hex & 0xFC) | 0x02 ))); "
            "echo \"$out\"; "
            "done"
        )
        res = subprocess.run(
            ["bash", "-c", bash_probe],
            check=True,
            capture_output=True,
            text=True,
        )
        vals = [int(x, 16) for x in res.stdout.splitlines() if x.strip()]
        self.assertEqual(len(vals), 256)
        for v in vals:
            self.assertEqual(v & 0x01, 0, f"Multicast bit set in {v:#04x}")
            self.assertEqual(v & 0x02, 0x02, f"Locally-administered bit missing in {v:#04x}")

        # Exercise MAC format generation expression from randomize-mac.sh
        mac_gen = (
            "b0=\"$(printf '%02x' $(( (0x$(od -An -N1 -tx1 /dev/urandom | tr -d '[:space:]') & 0xFC) | 0x02 )) )\"; "
            "rest=\"$(od -An -N5 -tx1 /dev/urandom | tr -d ' \\n' | sed 's/../:&/g')\"; "
            "echo \"${b0}${rest}\""
        )
        mac_res = subprocess.run(
            ["bash", "-c", mac_gen],
            check=True,
            capture_output=True,
            text=True,
        )
        mac = mac_res.stdout.strip()
        self.assertRegex(mac, r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
        first_octet = int(mac.split(":", 1)[0], 16)
        self.assertEqual(first_octet & 0x03, 0x02)

        # Run randomize-mac.sh safely with stubbed dbus-send, ip, and mock sysfs net interfaces
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            ip_log = root / "ip_calls.log"
            _make_executable(bin_dir / "dbus-send", "#!/bin/sh\nexit 0\n")
            _make_executable(bin_dir / "ip", f"#!/bin/sh\necho \"$*\" >> '{ip_log}'\nexit 0\n")

            sys_net = root / "sys_class_net"
            for iface, flags in (("wlan_up", "0x1003\n"), ("wlan_down", "0x1002\n")):
                iface_dir = sys_net / iface
                (iface_dir / "wireless").mkdir(parents=True)
                (iface_dir / "operstate").write_text("down\n", encoding="utf-8")
                (iface_dir / "flags").write_text(flags, encoding="utf-8")

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["SYS_CLASS_NET"] = str(sys_net)
            run_res = subprocess.run(
                ["bash", str(RANDOMIZE_MAC_SH)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run_res.returncode, 0, run_res.stderr)

            ip_calls = ip_log.read_text(encoding="utf-8").splitlines()
            up_calls = [c for c in ip_calls if "dev wlan_up " in c]
            down_calls = [c for c in ip_calls if "dev wlan_down " in c]

            self.assertEqual(len(up_calls), 3, f"Unexpected wlan_up calls: {up_calls}")
            self.assertEqual(up_calls[0], "link set dev wlan_up down")
            m_up = re.fullmatch(r"link set dev wlan_up address ([0-9a-f]{2}(?::[0-9a-f]{2}){5})", up_calls[1])
            self.assertIsNotNone(m_up, f"Bad wlan_up address call: {up_calls[1]}")
            self.assertEqual(int(m_up.group(1).split(":", 1)[0], 16) & 0x03, 0x02)
            self.assertEqual(up_calls[2], "link set dev wlan_up up")

            self.assertEqual(len(down_calls), 1, f"Unexpected wlan_down calls: {down_calls}")
            m_dn = re.fullmatch(r"link set dev wlan_down address ([0-9a-f]{2}(?::[0-9a-f]{2}){5})", down_calls[0])
            self.assertIsNotNone(m_dn, f"Bad wlan_down address call: {down_calls[0]}")
            self.assertEqual(int(m_dn.group(1).split(":", 1)[0], 16) & 0x03, 0x02)
            self.assertFalse(any(c.endswith(" up") for c in down_calls), f"Must not bring up wlan_down: {down_calls}")

    def test_apply_patches_dry_run_and_optional_guards(self) -> None:
        help_res = subprocess.run(
            ["bash", str(APPLY_PATCHES_SH), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 2)
        self.assertIn("DRY_RUN=true|false", help_res.stdout)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cros_root = root / "cros"
            cros_root.mkdir()

            # Missing required src/platform2 must fail
            missing_p2 = subprocess.run(
                ["bash", str(APPLY_PATCHES_SH), str(cros_root)],
                env={**os.environ, "DRY_RUN": "true"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_p2.returncode, 0)
            self.assertIn("target checkout directory missing", missing_p2.stderr)

            # With src/platform2 present and stubbed git in PATH, DRY_RUN=true checks all platform2 patches
            (cros_root / "src/platform2").mkdir(parents=True)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            git_log = root / "git_calls.log"
            _make_executable(
                bin_dir / "git",
                f"#!/usr/bin/env bash\n"
                f"echo \"$*\" >> '{git_log}'\n"
                f"if [[ \"$*\" == *\"apply --reverse --check\"* ]]; then\n"
                f"  exit 1\n"
                f"fi\n"
                f"exit 0\n",
            )
            env = {**os.environ, "DRY_RUN": "true", "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
            dry_res = subprocess.run(
                ["bash", str(APPLY_PATCHES_SH), str(cros_root)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            self.assertIn("Patch processing complete.", dry_res.stdout)
            self.assertIn("Notice: optional Chromium source tree absent", dry_res.stdout)
            self.assertIn("Notice: optional minigbm source tree absent", dry_res.stdout)
            self.assertIn("Notice: optional mesa-reven source tree absent", dry_res.stdout)

            calls = git_log.read_text(encoding="utf-8")
            for line in SERIES_FILE.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                target_rel, patch_name = stripped.split()
                self.assertTrue((REPO_ROOT / "patches/chromiumos" / patch_name).is_file())
                if target_rel == "src/platform2":
                    self.assertIn(f"apply --check {REPO_ROOT}/patches/chromiumos/{patch_name}", calls)

            # Strict REQUIRE_*_SRC=true flags reject absent optional trees
            for var_name in ("REQUIRE_CHROMIUM_SRC", "REQUIRE_MINIGBM_SRC", "REQUIRE_MESA_REVEN_SRC"):
                strict_res = subprocess.run(
                    ["bash", str(APPLY_PATCHES_SH), str(cros_root)],
                    env={**env, var_name: "true"},
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(strict_res.returncode, 0, f"{var_name}=true should fail")
                self.assertIn("target checkout directory missing", strict_res.stderr)

    def test_apply_patches_refuses_stale_patch_revision(self) -> None:
        """A newer revision of an already-applied patch must stop with the file
        list, not 3-way merge on top and leave conflict markers."""
        if shutil.which("git") is None:
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tool = root / "tool"
            (tool / "scripts").mkdir(parents=True)
            (tool / "patches/chromiumos").mkdir(parents=True)
            shutil.copy(APPLY_PATCHES_SH, tool / "scripts/apply-patches.sh")
            (tool / "patches/chromiumos/SERIES").write_text(
                "src/platform2 0002-test.patch\n", encoding="utf-8"
            )
            p2 = root / "cros/src/platform2"
            p2.mkdir(parents=True)
            git = ["git", "-C", str(p2), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(["git", "init", "-q", str(p2)], check=True)
            (p2 / "f.txt").write_text("a\nb\nc\n", encoding="utf-8")
            subprocess.run(git + ["add", "f.txt"], check=True)
            subprocess.run(git + ["commit", "-qm", "base"], check=True)

            def make_patch(new_text: str) -> str:
                (p2 / "f.txt").write_text(new_text, encoding="utf-8")
                diff = subprocess.run(
                    git + ["diff"], check=True, capture_output=True, text=True
                ).stdout
                subprocess.run(git + ["checkout", "-q", "--", "f.txt"], check=True)
                return diff

            v1 = make_patch("a\nb-v1\nc\n")
            v2 = make_patch("a\nb-v2\nc\n")
            patch_file = tool / "patches/chromiumos/0002-test.patch"
            run = lambda: subprocess.run(  # noqa: E731
                ["bash", str(tool / "scripts/apply-patches.sh"), str(root / "cros")],
                env={**os.environ, "DRY_RUN": "false"},
                capture_output=True,
                text=True,
            )

            # Fresh tree: v1 applies cleanly; rerun skips it.
            patch_file.write_text(v1, encoding="utf-8")
            first = run()
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual((p2 / "f.txt").read_text(encoding="utf-8"), "a\nb-v1\nc\n")
            self.assertIn("already applied", run().stdout)

            # v2 over an applied v1: refuse, name the file, leave it untouched.
            patch_file.write_text(v2, encoding="utf-8")
            stale = run()
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("already have local changes", stale.stderr)
            self.assertIn("f.txt", stale.stderr)
            text = (p2 / "f.txt").read_text(encoding="utf-8")
            self.assertEqual(text, "a\nb-v1\nc\n")
            self.assertNotIn("<<<<<<<", text)

    def test_build_image_help_and_rootfs_verification_rejection(self) -> None:
        help_res = subprocess.run(
            ["bash", str(BUILD_IMAGE_SH), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("Usage: build-image.sh", help_res.stdout)
        self.assertIn("--profile", help_res.stdout)

        for bad_flag in ("--noenable_rootfs_verification", "--no-enable-rootfs-verification"):
            bad = subprocess.run(
                ["bash", str(BUILD_IMAGE_SH), bad_flag],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("SECURITY ERROR", bad.stderr)
            self.assertIn("dm-verity", bad.stderr)

        missing_req = subprocess.run(
            ["bash", str(BUILD_IMAGE_SH)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(missing_req.returncode, 2)

        bad_jobs = subprocess.run(
            ["bash", str(BUILD_IMAGE_SH), "--cros-root", "/tmp", "--keys-dir", "/tmp", "--jobs", "0"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad_jobs.returncode, 2)

    def test_package_build_archive_staging_and_checksums(self) -> None:
        help_res = subprocess.run(
            ["bash", str(PACKAGE_ARCHIVE_SH), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("Usage: package-build-archive.sh", help_res.stdout)

        no_ver = subprocess.run(
            ["bash", str(PACKAGE_ARCHIVE_SH)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(no_ver.returncode, 2)

        for bad_ver in ("../evil", "1.0/2", "1.0 bad", "..", "."):
            bad_v_res = subprocess.run(
                ["bash", str(PACKAGE_ARCHIVE_SH), "--version", bad_ver],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_v_res.returncode, 2, f"Expected exit 2 for bad --version {bad_ver!r}")

        with tempfile.TemporaryDirectory() as home_td:
            fake_home = Path(home_td)
            (fake_home / "keep.txt").write_text("do-not-delete\n", encoding="utf-8")
            for bad_out in ("/", ".", "..", "/tmp/../etc", "/tmp/foo/..", str(fake_home)):
                bad_o_res = subprocess.run(
                    ["bash", str(PACKAGE_ARCHIVE_SH), "--version", "2026.12.08.0", "--out-dir", bad_out],
                    env={**os.environ, "HOME": str(fake_home)},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(bad_o_res.returncode, 2, f"Expected exit 2 for dangerous --out-dir {bad_out!r}")
            self.assertTrue((fake_home / "keep.txt").is_file())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ver = "2026.12.08.0"
            cros_root = root / "cros"
            img_dir = cros_root / "src/build/images/amd64-titanium/latest"
            img_dir.mkdir(parents=True)
            offutt_out = root / "offutt-out"
            offutt_out.mkdir()
            verify_dir = root / "verify"
            verify_dir.mkdir()
            out_dir = root / "archive-out"
            build_log = root / "build.log"
            build_log.write_text("titaniumos test build log\n", encoding="utf-8")

            # Missing raw image should fail with exit 1
            missing_img = subprocess.run(
                [
                    "bash",
                    str(PACKAGE_ARCHIVE_SH),
                    "--version",
                    ver,
                    "--cros-root",
                    str(cros_root),
                    "--offutt-out",
                    str(offutt_out),
                    "--out-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(missing_img.returncode, 1)

            raw_bin = img_dir / f"titaniumos-{ver}-amd64-titanium.bin"
            raw_bin.write_bytes(b"RAWBIN")
            (img_dir / f"titaniumos-{ver}-amd64-titanium.bin.sig").write_text("SIG\n", encoding="utf-8")
            (img_dir / f"titaniumos-{ver}-amd64-titanium.bin.offutt.sig.json").write_text("{}\n", encoding="utf-8")
            (img_dir / f"titaniumos-{ver}-full.bin").write_bytes(b"FULLBIN")
            (img_dir / f"titaniumos-{ver}-full.bin.sig").write_text("FULLSIG\n", encoding="utf-8")
            (offutt_out / "catalog.json").write_text('{"epoch": 42}\n', encoding="utf-8")
            (verify_dir / "serial-boot1-2.log").write_text("KVM serial log\n", encoding="utf-8")
            (verify_dir / "encstateful-audit.txt").write_text("KVM_ALL_GATES_PASS\n", encoding="utf-8")
            (verify_dir / "boot1_cursor_pos1.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            (verify_dir / "hardware-baseline.json").write_text('{"board": "amd64-titanium"}\n', encoding="utf-8")
            overlay_repo = cros_root / "src/overlays/overlay-amd64-titanium-repo"
            overlay_repo.mkdir(parents=True)
            (overlay_repo / ".titaniumos-git-head").write_text("0123456789abcdef0123456789abcdef01234567\n", encoding="utf-8")
            keys_dir = root / "keys"
            (keys_dir / "offutt").mkdir(parents=True)
            (keys_dir / "offutt/offutt-ed25519.pub").write_text("ED25519PUB\n", encoding="utf-8")
            (keys_dir / "offutt/offutt-mldsa87.pub").write_text("MLDSA87PUB\n", encoding="utf-8")

            bin_dir = root / "bin"
            bin_dir.mkdir()
            offutt_log = root / "offutt_calls.log"
            _make_executable(bin_dir / "offutt-ctl", f"#!/bin/sh\necho \"$*\" >> '{offutt_log}'\nexit 0\n")
            if not shutil.which("zstd"):
                self.skipTest("zstd not installed")
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}

            res = subprocess.run(
                [
                    "bash",
                    str(PACKAGE_ARCHIVE_SH),
                    "--version",
                    ver,
                    "--log",
                    str(build_log),
                    "--verify-dir",
                    str(verify_dir),
                    "--cros-root",
                    str(cros_root),
                    "--offutt-out",
                    str(offutt_out),
                    "--keys-dir",
                    str(keys_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Packaged archive bundle", res.stdout)
            self.assertIn("verify-catalog", offutt_log.read_text(encoding="utf-8"))
            self.assertTrue((out_dir / "builds/build-manifest.json").is_file())
            self.assertTrue((out_dir / "SHA512SUMS.txt").is_file())
            self.assertTrue((out_dir / "builds/catalog.json").is_file())
            self.assertTrue((out_dir / "builds/hardware-baseline.json").is_file())
            self.assertTrue((out_dir / f"builds/titaniumos-{ver}-amd64-titanium.bin.sig").is_file())
            self.assertTrue((out_dir / f"builds/titaniumos-{ver}-full.bin").is_file())
            self.assertTrue((out_dir / f"builds/titaniumos-{ver}-full.bin.sig").is_file())
            self.assertTrue((out_dir / "logs/build.log.zst").is_file())
            self.assertTrue((out_dir / "logs/encstateful-audit.txt").is_file())
            self.assertTrue((out_dir / "verification/boot1_cursor_pos1.png").is_file())

            manifest = json.loads((out_dir / "builds/build-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], ver)
            self.assertEqual(manifest["tag"], f"{ver}-gcp-hyperv")
            self.assertEqual(manifest["git_commit"], "0123456789abcdef0123456789abcdef01234567")

            subprocess.run(
                ["sha512sum", "-c", "SHA512SUMS.txt"],
                cwd=out_dir,
                check=True,
                capture_output=True,
                text=True,
            )

            # Verify EXIT trap cleanup_tmp() removes partial VHDX_TMP on early failure during --with-vhdx
            _make_executable(
                bin_dir / "qemu-img",
                "#!/usr/bin/env bash\n"
                "if [ \"$1\" = \"convert\" ]; then\n"
                "  touch \"${@: -1}\"\n"
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
            )
            vhdx_fail = subprocess.run(
                [
                    "bash",
                    str(PACKAGE_ARCHIVE_SH),
                    "--version",
                    ver,
                    "--with-vhdx",
                    "--cros-root",
                    str(cros_root),
                    "--offutt-out",
                    str(offutt_out),
                    "--keys-dir",
                    str(keys_dir),
                    "--out-dir",
                    str(out_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(vhdx_fail.returncode, 0)
            self.assertFalse((out_dir / f"builds/titaniumos-{ver}-amd64-titanium.vhdx").exists())

    @unittest.skipUnless(shutil.which("openssl") and shutil.which("ssh-keygen"), "requires openssl and ssh-keygen")
    def test_generate_and_encrypt_keys_roundtrip_and_ssh_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys_dir = root / "keys"

            bad_vboot = subprocess.run(
                ["bash", str(GEN_KEYS_SH), "--out-dir", str(keys_dir), "--vboot-root-bits", "2048"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_vboot.returncode, 2)

            subprocess.run(
                [
                    "bash",
                    str(GEN_KEYS_SH),
                    "--out-dir",
                    str(keys_dir),
                    "--bits",
                    "4096",
                    "--vboot-root-bits",
                    "4096",
                    "--release-identity",
                    "ci-test@titaniumos.org",
                ],
                check=True,
                capture_output=True,
            )

            allowed = keys_dir / "release/allowed_signers"
            self.assertIn("ci-test@titaniumos.org ecdsa-sha2-nistp521 ", allowed.read_text(encoding="utf-8"))
            if shutil.which("cert-to-efi-sig-list"):
                for name in ("PK", "KEK", "db"):
                    self.assertTrue((keys_dir / f"uefi/{name}.esl").is_file())
                    if shutil.which("sign-efi-sig-list"):
                        self.assertTrue((keys_dir / f"uefi/{name}.auth").is_file())

            sample_file = root / "artifact.bin"
            sample_file.write_bytes(b"TitaniumOS release payload test\n")
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "sign",
                    "-n",
                    "titaniumos-images",
                    "-f",
                    str(keys_dir / "release/id_ecdsa"),
                    str(sample_file),
                ],
                check=True,
                capture_output=True,
            )
            with sample_file.open("rb") as fh:
                subprocess.run(
                    [
                        "ssh-keygen",
                        "-Y",
                        "verify",
                        "-f",
                        str(allowed),
                        "-I",
                        "ci-test@titaniumos.org",
                        "-n",
                        "titaniumos-images",
                        "-s",
                        f"{sample_file}.sig",
                    ],
                    stdin=fh,
                    check=True,
                    capture_output=True,
                )

            # Empty passphrase must be rejected by encrypt-keys.sh
            empty_pw = subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="\n\n\n",
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(empty_pw.returncode, 0)

            # Encrypt keys and verify PKCS#8 scrypt + OpenSSH passphrase protection
            subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="\nRoundTrip#2026!\nRoundTrip#2026!\n",
                text=True,
                check=True,
                capture_output=True,
            )
            for rel in ("uefi/PK.key", "uefi/KEK.key", "uefi/db.key", "vboot/root_key.pem", "offutt/update-payload-key.pem"):
                pem = (keys_dir / rel).read_text(encoding="utf-8")
                self.assertIn("BEGIN ENCRYPTED PRIVATE KEY", pem)
                subprocess.run(
                    ["openssl", "pkey", "-in", str(keys_dir / rel), "-passin", "pass:RoundTrip#2026!", "-noout"],
                    check=True,
                    capture_output=True,
                )
            subprocess.run(
                ["ssh-keygen", "-y", "-P", "RoundTrip#2026!", "-f", str(keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )

    def test_disk_layout_and_build_image_allocate_full_root_b(self):
        layout_path = REPO_ROOT / "overlay-amd64-titanium/scripts/disk_layout.json"
        layout = json.loads(layout_path.read_text(encoding="utf-8"))
        for variant in ("base", "usb", "usb-updatable"):
            self.assertEqual(
                [p["num"] for p in layout["layouts"][variant]],
                [5, 3, 1],
                f"partition order in {variant!r} must match common layout [5, 3, 1]",
            )
            parts = {p["num"]: p for p in layout["layouts"][variant]}
            self.assertIn(5, parts, f"partition 5 (ROOT-B) missing in layout {variant!r}")
            self.assertEqual(parts[5].get("size"), "2 GiB", f"ROOT-B must be 2 GiB in {variant!r}")

        build_sh = (REPO_ROOT / "scripts/build-image.sh").read_text(encoding="utf-8")
        self.assertIn("--disk-layout=base", build_sh)


class RemediationInvariantTests(unittest.TestCase):
    def test_build_image_stages_decrypted_keys_in_tmpfs_with_shred(self) -> None:
        build_sh = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn('SIGN_SHM_WORK="$(mktemp -d "${PASS_TMPDIR%/}/uefi.XXXXXXXXXX")"', build_sh)
        self.assertIn('UEFI_DB_KEY="${SIGN_SHM_WORK}/db.key"', build_sh)
        self.assertNotIn('UEFI_DB_KEY="${SIGN_WORK}/db.key"', build_sh)
        self.assertIn("mount -t tmpfs -o", build_sh)
        self.assertIn('shred_file_best_effort "${SIGN_SHM_WORK}/db.key"', build_sh)
        self.assertIn('shred_file_best_effort "${kf}"', build_sh)
        self.assertIn('sudo umount "${VBOOT_STAGE}"', build_sh)

    def test_concierge_hardening_patch_wires_seccomp_and_fails_closed(self) -> None:
        patch_path = REPO_ROOT / "patches/chromiumos/0010-vm-tools-concierge-hardening.patch"
        text = patch_path.read_text(encoding="utf-8")
        for token in (
            "seccomp_policy_path",
            "--seccomp-policy-dir",
            "enable_vulkan",
            "--vulkan",
            "enable_audio_capture",
            "--sound",
            "--virtio-snd",
            "enable_clipboard_sharing",
            "--enable-clipboard",
            "enforcing fail-closed defaults",
        ):
            self.assertIn(token, text, f"0010-vm-tools-concierge-hardening.patch missing {token}")

    def test_offutt_pinning_and_hyperv_mouse_patch_invariants(self) -> None:
        p0002 = (REPO_ROOT / "patches/chromiumos/0002-update-engine-offutt-pinning.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn("parts.size() > 8", p0002)
        self.assertIn("CompareOffuttVersions", p0002)
        self.assertIn("kOffuttMaxCatalogTtlSecs", p0002)
        self.assertIn("PersistOffuttMaxEpoch", p0002)
        # Strict single <app> check must precede VerifyOffuttFreshness call.
        check_idx = p0002.index("parser_data_.apps.size() != 1")
        fresh_idx = p0002.index("!VerifyOffuttFreshness(*platform_app")
        self.assertLess(check_idx, fresh_idx)

        hv = (REPO_ROOT / "kernel/patches/0002-hid-hyperv-mouse-evdev.patch").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("abs(dx)", hv)
        self.assertNotIn("abs(dy)", hv)
        self.assertIn("dx > 128 || dx < -128", hv)
        self.assertIn("clamp_t(s64,", hv)

    def test_randomize_mac_logs_failures_and_refresh_catalog_atomic_restore(self) -> None:
        rmac = RANDOMIZE_MAC_SH.read_text(encoding="utf-8")
        self.assertIn("logger -t randomize-mac", rmac)
        refresh = (REPO_ROOT / "scripts/gcp/refresh-dev-catalog.sh").read_text(encoding="utf-8")
        self.assertIn('RESTORE_TMP="${CATALOG}.restore.tmp"', refresh)
        self.assertIn('mv -f "${RESTORE_TMP}" "${CATALOG}"', refresh)


if __name__ == "__main__":
    unittest.main()
