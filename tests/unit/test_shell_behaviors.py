#!/usr/bin/env python3
"""Behavioral tests for rootfs scripts, autologin jq seeding, and key encryption."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HARDEN_SH = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files/harden_rootfs_inits.sh"
REBRAND_SH = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files/rebrand_rootfs.sh"
AUTOLOGIN_SH = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-autologin/files/autologin-prepare"
GEN_KEYS_SH = REPO_ROOT / "scripts/generate-keys.sh"
ENC_KEYS_SH = REPO_ROOT / "scripts/encrypt-keys.sh"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"


def _have_host_bash() -> bool:
    if not shutil.which("bash"):
        return False
    return subprocess.run(["bash", "-c", 'test -f "$1"', "_", __file__], capture_output=True).returncode == 0


@unittest.skipUnless(STRICT or _have_host_bash(), "requires host-path bash")
class ShellBehaviorTests(unittest.TestCase):
    def test_harden_rootfs_inits_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "etc/init").mkdir(parents=True)
            (r / "usr/share/minijail").mkdir(parents=True)
            (r / "lib/udev/rules.d").mkdir(parents=True)
            (r / "usr/lib/tmpfiles.d").mkdir(parents=True)

            (r / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\nchronos:x:1000:1000::/home/chronos:/bin/false\n", encoding="utf-8")
            (r / "etc/group").write_text("root:x:0:\nchronos:x:1000:\ndebugd-logs:x:200:debugd\n", encoding="utf-8")

            (r / "etc/init/vm_concierge.conf").write_text(
                'script\n'
                '  if [ -d "/run/pvm" ]; then\n'
                '    set -- "$@" -b /run/pvm,,1\n'
                '  fi\n'
                '  exec minijail0 \\\n'
                '     -b /sys/kernel/tracing,,1 \\\n'
                '     -b "${CAMERA_LIBFS_DIR}" \\\n'
                '     -- /usr/bin/vm_concierge\n'
                'end script\n',
                encoding="utf-8",
            )
            (r / "usr/share/minijail/vhost_user_starter.conf").write_text(
                "mount = /run,/run,tmpfs\nbind-mount = /sys/kernel/tracing,/sys/kernel/tracing\n",
                encoding="utf-8",
            )
            (r / "etc/init/update-engine.conf").write_text(
                '  flashrom -i GBB:"${recovery_key_tmp}" -r\n  if [ "$?" -ne 0 ]; then\n    echo err\n  fi\n',
                encoding="utf-8",
            )
            (r / "etc/init/vkms.conf").write_text(
                '  if lsmod | grep -q "vkms"; then\n'
                '    logger -t "${UPSTART_JOB}" \\\n'
                '        "vkms module is already loaded; do nothing"\n'
                '    exit 0\n'
                '  fi\n',
                encoding="utf-8",
            )
            (r / "lib/udev/rules.d/99-tflite.rules").write_text('ACTION=="add", GROUP="ml-core"\n', encoding="utf-8")
            (r / "lib/udev/rules.d/99-resourced.rules").write_text(
                'KERNEL=="cpu*", SUBSYSTEM=="cpu", ACTION=="add", \\\n'
                '  RUN+="/bin/chown resourced:resourced $sys$devpath/cpufreq/scaling_governor"\n',
                encoding="utf-8",
            )
            (r / "usr/lib/tmpfiles.d/debugd.conf").write_text(
                "d /run/debugd 0755 root debugd-logs -\n"
                "d /run/cups_debug 0755 printscanmgr lpadmin -\n"
                "z /dev/scanner 0660 root saned -\n",
                encoding="utf-8",
            )

            subprocess.run(["bash", str(HARDEN_SH), str(r)], check=True)

            self.assertFalse((r / "lib/udev/rules.d/99-tflite.rules").exists())
            self.assertIn('if [ -d "/sys/kernel/tracing" ]', (r / "etc/init/vm_concierge.conf").read_text(encoding="utf-8"))
            self.assertNotIn("/sys/kernel/tracing", (r / "usr/share/minijail/vhost_user_starter.conf").read_text(encoding="utf-8"))
            self.assertIn('if ! flashrom -i GBB:"${recovery_key_tmp}" -r; then', (r / "etc/init/update-engine.conf").read_text(encoding="utf-8"))
            self.assertIn("skipping vkms", (r / "etc/init/vkms.conf").read_text(encoding="utf-8"))
            self.assertIn('TEST=="$sys$devpath/cpufreq/scaling_governor"', (r / "lib/udev/rules.d/99-resourced.rules").read_text(encoding="utf-8"))
            debugd_out = (r / "usr/lib/tmpfiles.d/debugd.conf").read_text(encoding="utf-8")
            self.assertIn("d /run/debugd 0755 root debugd-logs -", debugd_out)
            self.assertNotIn("printscanmgr", debugd_out)
            self.assertNotIn("saned", debugd_out)

            # Second pass must be byte-identical
            snapshot = {
                p.relative_to(r): p.read_bytes()
                for p in sorted(r.rglob("*"))
                if p.is_file()
            }
            subprocess.run(["bash", str(HARDEN_SH), str(r)], check=True)
            snapshot2 = {
                p.relative_to(r): p.read_bytes()
                for p in sorted(r.rglob("*"))
                if p.is_file()
            }
            self.assertEqual(snapshot, snapshot2)

    def test_rebrand_rootfs_grub_dedup_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "usr/share/titaniumos/branding/assets/splash/100_percent").mkdir(parents=True)
            (r / "usr/share/titaniumos/branding/assets/splash/200_percent").mkdir(parents=True)
            (r / "usr/share/titaniumos/branding/assets/logos").mkdir(parents=True)
            (r / "opt/google/chrome").mkdir(parents=True)
            (r / "boot/efi/boot").mkdir(parents=True)
            (r / "boot/syslinux").mkdir(parents=True)
            (r / "etc").mkdir(parents=True)

            (r / "usr/share/titaniumos/branding/assets/splash/100_percent/boot_splash_frame01.png").write_bytes(b"PNG1")
            (r / "usr/share/titaniumos/branding/assets/splash/200_percent/boot_splash_frame01.png").write_bytes(b"PNG2")
            (r / "usr/share/titaniumos/branding/assets/logos/product_logo_48.png").write_bytes(b"LOGO48")
            (r / "usr/share/titaniumos/branding/rebrand_chrome_paks.py").write_text(
                "import sys\nprint('stub ok')\n", encoding="utf-8"
            )

            grub_path = r / "boot/efi/boot/grub.cfg"
            grub_path.write_text(
                'menuentry "local image A" {\n'
                '  linux /syslinux/vmlinuz.A quiet dm_verity.error_behavior=3 dm_verity.error_behavior=eio cros_efi dm="DMTABLEA"\n'
                '}\n'
                'menuentry "local image B" {\n'
                '  linux /syslinux/vmlinuz.B quiet cros_efi dm="DMTABLEB"\n'
                '}\n'
                'menuentry "verified image A" {\n'
                '  linux /syslinux/vmlinuz.A dm_verity.error_behavior=3 cros_efi\n'
                '}\n'
                'menuentry "verified image B" {\n'
                '  linux /syslinux/vmlinuz.B cros_efi\n'
                '}\n'
                'menuentry "Alternate USB Boot" {\n  echo usb\n}\n',
                encoding="utf-8",
            )
            (r / "boot/syslinux/root.A.cfg").write_text(
                "menu label chromeos-hd.A\nappend dm_verity.error_behavior=3 dm_verity.error_behavior=eio\n",
                encoding="utf-8",
            )
            (r / "etc/lsb-release").write_text(
                "CHROMEOS_RELEASE_NAME=Chromium OS\n"
                "CHROMEOS_RELEASE_VERSION=16913.0.0\n"
                "CHROMEOS_RELEASE_TRACK=stable-channel\n"
                "CHROMEOS_RELEASE_BOARD=amd64-titanium\n"
                "CHROMEOS_RELEASE_DESCRIPTION=Chromium OS\n"
                "CHROMEOS_DEVSERVER=https://example.invalid\n"
                "CHROMEOS_RELEASE_KEYSET=devkeys\n",
                encoding="utf-8",
            )
            (r / "etc/os-release").write_text("NAME=TitaniumOS\nID=chromiumos\n", encoding="utf-8")

            subprocess.run(["bash", str(REBRAND_SH), str(r)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            grub_out = grub_path.read_text(encoding="utf-8")
            self.assertNotIn("dm_verity.error_behavior=3", grub_out)
            self.assertEqual(grub_out.splitlines()[1].count("dm_verity.error_behavior=eio"), 1)
            self.assertIn('menuentry "TitaniumOS Verified (Slot A)"', grub_out)

            lsb_out = (r / "etc/lsb-release").read_text(encoding="utf-8")
            self.assertIn("CHROMEOS_RELEASE_NAME=Chromium OS\n", lsb_out)
            self.assertIn("CHROMEOS_RELEASE_DESCRIPTION=TitaniumOS 16913.0.0 (stable-channel) amd64-titanium", lsb_out)
            self.assertIn("CHROMEOS_DEVSERVER=\n", lsb_out)
            self.assertIn("CHROMEOS_RELEASE_KEYSET=titaniumos\n", lsb_out)

            # Tampered CHROMEOS_RELEASE_NAME must fail closed
            (r / "etc/lsb-release").write_text("CHROMEOS_RELEASE_NAME=TitaniumOS\n", encoding="utf-8")
            bad = subprocess.run(["bash", str(REBRAND_SH), str(r)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertNotEqual(bad.returncode, 0)

    @unittest.skipUnless(shutil.which("jq"), "requires jq")
    def test_autologin_jq_filters_preserve_existing_user_prefs(self) -> None:
        script = AUTOLOGIN_SH.read_text(encoding="utf-8")
        local_match = re.search(
            r'jq\s+\\\s+--arg user.*?\n\s+\'\n(.*?)\n\s+\'\s+>\s+"\$\{tmp_state\}"',
            script,
            re.DOTALL,
        )
        prefs_match = re.search(
            r'jq\s+\\\s+--arg start_url.*?\n\s+\'\n(.*?)\n\s+\'\s+>\s+"\$\{tmp_prefs\}"',
            script,
            re.DOTALL,
        )
        self.assertIsNotNone(local_match)
        self.assertIsNotNone(prefs_match)
        local_jq = local_match.group(1)
        prefs_jq = prefs_match.group(1)

        res1 = subprocess.run(
            [
                "jq",
                "--arg", "user", "titaniumuser@titaniumos.local",
                "--arg", "display", "TitaniumUser",
                "--arg", "gaia", "100000000000000000001",
                "--arg", "avatar", "/usr/share/titaniumos/branding/assets/logos/avatar_384.png",
                local_jq,
            ],
            input="{}",
            text=True,
            capture_output=True,
            check=True,
        )
        local_obj = json.loads(res1.stdout)
        self.assertEqual(local_obj["DeviceRegistered"], 1)
        self.assertEqual(local_obj["KnownUsers"][0]["account_type"], "google")
        self.assertEqual(local_obj["policy"]["system_features_disable_list"], [1, 4, 5, 8, 12])
        self.assertEqual(local_obj["policy"]["system_features_disable_mode"], "hidden")

        res1_existing = subprocess.run(
            [
                "jq",
                "--arg", "user", "titaniumuser@titaniumos.local",
                "--arg", "display", "TitaniumUser",
                "--arg", "gaia", "100000000000000000001",
                "--arg", "avatar", "/usr/share/titaniumos/branding/assets/logos/avatar_384.png",
                local_jq,
            ],
            input=json.dumps({"policy": {"custom_existing": True}}),
            text=True,
            capture_output=True,
            check=True,
        )
        local_existing = json.loads(res1_existing.stdout)
        self.assertIs(local_existing["policy"]["custom_existing"], True)
        self.assertEqual(local_existing["policy"]["system_features_disable_list"], [1, 4, 5, 8, 12])
        self.assertEqual(local_existing["policy"]["system_features_disable_mode"], "hidden")

        # Empty prefs get defaults; existing custom prefs must not be overwritten
        p_empty = subprocess.run(
            ["jq", "--arg", "start_url", "file:///start.html", prefs_jq],
            input="{}",
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        self.assertIn('"acceleration": false', p_empty)
        self.assertIn('"restore_on_startup": 4', p_empty)
        empty_obj = json.loads(p_empty)
        self.assertEqual(empty_obj["default_search_provider"], {"enabled": True})
        self.assertEqual(
            empty_obj["default_search_provider_data"]["template_url_data"],
            {
                "short_name": "DuckDuckGo",
                "keyword": "ddg",
                "url": "https://duckduckgo.com/?q={searchTerms}",
                "favicon_url": "https://duckduckgo.com/favicon.ico",
                "prepopulate_id": 92,
                "safe_for_autoreplace": True,
                "is_active": 1,
            },
        )
        self.assertIs(empty_obj["hide_web_store_icon"], True)
        self.assertEqual(empty_obj["ash"]["shelf"]["mall_app_pin_rolls"], ["v1"])
        self.assertIs(empty_obj["ash"]["projector"]["allow_by_policy"], False)
        self.assertEqual(
            empty_obj["policy_pinned_launcher_apps"],
            [
                {"id": "mgndgikekgjfcpckkfioiadnlibdjbkf"},
                {"id": "fkiggjmkendpmbegkagpmagjepfkpmeb"},
            ],
        )

        custom_search_data = {
            "template_url_data": {
                "short_name": "CustomSearch",
                "keyword": "cs",
                "url": "https://example.org/?q={searchTerms}",
                "favicon_url": "https://example.org/favicon.ico",
                "prepopulate_id": 0,
                "safe_for_autoreplace": False,
                "is_active": 1,
            }
        }
        custom_input = json.dumps(
            {
                "homepage": "https://duckduckgo.com",
                "settings": {"mouse": {"acceleration": True}},
                "default_search_provider": {"enabled": False},
                "default_search_provider_data": custom_search_data,
                "ash": {"shelf": {"existing_key": 1}, "other": "keep"},
            }
        )
        p_existing = subprocess.run(
            ["jq", "--arg", "start_url", "file:///start.html", prefs_jq],
            input=custom_input,
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        self.assertIn('"homepage": "https://duckduckgo.com"', p_existing)
        self.assertIn('"acceleration": true', p_existing)
        existing_obj = json.loads(p_existing)
        self.assertEqual(existing_obj["default_search_provider"], {"enabled": False})
        self.assertEqual(existing_obj["default_search_provider_data"], custom_search_data)
        self.assertIs(existing_obj["hide_web_store_icon"], True)
        self.assertEqual(existing_obj["ash"]["shelf"]["existing_key"], 1)
        self.assertEqual(existing_obj["ash"]["shelf"]["mall_app_pin_rolls"], ["v1"])
        self.assertEqual(existing_obj["ash"]["other"], "keep")
        self.assertIs(existing_obj["ash"]["projector"]["allow_by_policy"], False)
        self.assertEqual(
            existing_obj["policy_pinned_launcher_apps"],
            [
                {"id": "mgndgikekgjfcpckkfioiadnlibdjbkf"},
                {"id": "fkiggjmkendpmbegkagpmagjepfkpmeb"},
            ],
        )

        # Invalid JSON guard
        bad = subprocess.run(
            ["jq", "-e", 'type == "object"'],
            input="[]",
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(bad.returncode, 0)

    @unittest.skipUnless(shutil.which("openssl") and shutil.which("ssh-keygen"), "requires openssl and ssh-keygen")
    def test_generate_and_encrypt_keys_roundtrip(self) -> None:
        enc_script = ENC_KEYS_SH.read_text(encoding="utf-8")
        self.assertIn("SSH_ASKPASS_REQUIRE=force", enc_script)
        self.assertNotIn("-P ", enc_script)
        self.assertNotIn("-N ", enc_script)

        with tempfile.TemporaryDirectory() as td:
            keys_dir = Path(td) / "keys"

            # Reject weak 2048-bit RSA
            weak = subprocess.run(
                ["bash", str(GEN_KEYS_SH), "--out-dir", str(keys_dir), "--bits", "2048"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(weak.returncode, 2)

            # Generate full 4096-bit hierarchy (using 4096 vboot-root-bits for fast CI runtime)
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
                ],
                check=True,
                capture_output=True,
            )
            self.assertTrue((keys_dir / "uefi/PK.crt").is_file())
            self.assertTrue((keys_dir / "vboot/root_key.pem").is_file())
            self.assertTrue((keys_dir / "release/allowed_signers").is_file())
            self.assertTrue((keys_dir / "offutt/update-payload-key.pem").is_file())

            # Encrypt keys from empty -> PassOne!
            enc1 = subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="\nPassOne123!\nPassOne123!\n",
                text=True,
                check=True,
                capture_output=True,
            )
            self.assertIn("LUKS2", enc1.stdout)
            db_key_txt = (keys_dir / "uefi/db.key").read_text(encoding="utf-8")
            self.assertIn("BEGIN ENCRYPTED PRIVATE KEY", db_key_txt)

            # Verify valid & wrong passphrase checks
            subprocess.run(
                ["openssl", "pkey", "-in", str(keys_dir / "uefi/db.key"), "-passin", "pass:PassOne123!", "-noout"],
                check=True,
                capture_output=True,
            )
            wrong = subprocess.run(
                ["openssl", "pkey", "-in", str(keys_dir / "uefi/db.key"), "-passin", "pass:Wrong!", "-noout"],
                capture_output=True,
            )
            self.assertNotEqual(wrong.returncode, 0)
            subprocess.run(
                ["ssh-keygen", "-y", "-P", "PassOne123!", "-f", str(keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )

            # Re-encrypt PassOne123! -> PassTwo456!
            enc2 = subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="PassOne123!\nPassTwo456!\nPassTwo456!\n",
                text=True,
                check=True,
                capture_output=True,
            )
            self.assertNotIn("CoW filesystems", enc2.stdout)
            subprocess.run(
                ["openssl", "pkey", "-in", str(keys_dir / "uefi/db.key"), "-passin", "pass:PassTwo456!", "-noout"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["ssh-keygen", "-y", "-P", "PassTwo456!", "-f", str(keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )

            # Wrong old passphrase during re-encryption must fail and preserve existing keys
            wrong_old = subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="WrongOldPass!\nPassThree!\nPassThree!\n",
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(wrong_old.returncode, 0)
            subprocess.run(
                ["ssh-keygen", "-y", "-P", "PassTwo456!", "-f", str(keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )

            # Mismatched passphrase confirmation must fail without breaking existing encrypted keys
            mismatch = subprocess.run(
                ["bash", str(ENC_KEYS_SH), str(keys_dir)],
                input="PassTwo456!\nPassThree!\nMismatch!\n",
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(mismatch.returncode, 0)
            subprocess.run(
                ["openssl", "pkey", "-in", str(keys_dir / "uefi/db.key"), "-passin", "pass:PassTwo456!", "-noout"],
                check=True,
                capture_output=True,
            )

            # Exercise dd fallback path when shred is absent from PATH
            dd_keys_dir = Path(td) / "keys-no-shred"
            (dd_keys_dir / "release").mkdir(parents=True)
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ecdsa", "-b", "521", "-N", "", "-f", str(dd_keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )
            no_shred_bin = Path(td) / "no-shred-bin"
            no_shred_bin.mkdir()
            for tool in ("bash", "cat", "chmod", "cp", "dd", "dirname", "head", "mkdir", "mktemp", "mv", "openssl", "printf", "rm", "ssh-keygen", "sync", "tr", "wc"):
                tool_path = shutil.which(tool)
                if tool_path:
                    (no_shred_bin / tool).symlink_to(tool_path)
            dd_env = {**os.environ, "PATH": str(no_shred_bin)}
            enc_dd = subprocess.run(
                [str(no_shred_bin / "bash"), str(ENC_KEYS_SH), str(dd_keys_dir)],
                input="\nDdFallback789!\nDdFallback789!\n",
                text=True,
                env=dd_env,
                check=True,
                capture_output=True,
            )
            self.assertIn("LUKS2", enc_dd.stdout)
            subprocess.run(
                ["ssh-keygen", "-y", "-P", "DdFallback789!", "-f", str(dd_keys_dir / "release/id_ecdsa")],
                check=True,
                capture_output=True,
            )


if __name__ == "__main__":
    unittest.main()
