"""Tests for the OTA test-override guardrails (docs/OTA-E2E-TEST-DESIGN.md section 2)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK_SCRIPT = REPO_ROOT / "scripts/check-ota-test-ca.py"
VERIFY_REPO = REPO_ROOT / "scripts/verify-repo.py"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"


def _can_symlink() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.symlink("target", Path(tmp) / "probe")
            return True
        except OSError:
            return False


def _have_host_bash_and_python3() -> bool:
    if not shutil.which("bash"):
        return False
    probe = subprocess.run(
        ["bash", "-c", 'test -f "$1" && command -v python3 >/dev/null && python3 -c "pass"', "_", __file__],
        capture_output=True,
    )
    return probe.returncode == 0


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


check = _load(CHECK_SCRIPT, "check_ota_test_ca")


def fake_der(common_name: str) -> bytes:
    """A DER-shaped blob (ASN.1 SEQUENCE header) that carries `common_name` as a UTF8String, which is
    how the CN appears inside a real certificate's subject and issuer."""
    cn = common_name.encode("utf-8")
    body = b"\x06\x03\x55\x04\x03" + b"\x0c" + bytes([len(cn)]) + cn + b"\x00" * 16
    return b"\x30\x82" + len(body).to_bytes(2, "big") + body


def pem(der: bytes) -> bytes:
    b64 = base64.b64encode(der)
    lines = b"\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return b"-----BEGIN CERTIFICATE-----\n" + lines + b"\n-----END CERTIFICATE-----\n"


class RootfsCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "etc/ssl/certs").mkdir(parents=True)
        (self.root / "usr/share/chromeos-ca-certificates").mkdir(parents=True)
        (self.root / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n", encoding="utf-8")
        (self.root / "usr/share/chromeos-ca-certificates/real-root.pem").write_bytes(pem(fake_der("Real Public Root CA")))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_rootfs_passes(self) -> None:
        self.assertEqual(check.scan_rootfs(self.root), [])
        self.assertEqual(check.main(["--rootfs", str(self.root)]), 0)

    def test_test_ca_in_update_engine_store_fails(self) -> None:
        (self.root / "usr/share/chromeos-ca-certificates/ota-test.pem").write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))
        problems = check.scan_rootfs(self.root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("chromeos-ca-certificates/ota-test.pem", problems[0])
        self.assertEqual(check.main(["--rootfs", str(self.root)]), 1)

    def test_test_ca_inside_a_bundle_fails(self) -> None:
        bundle = pem(fake_der("Real Public Root CA")) + pem(fake_der(check.TEST_CA_COMMON_NAME))
        (self.root / "etc/ssl/certs/ca-certificates.crt").write_bytes(bundle)
        self.assertTrue(any("ca-certificates.crt" in p for p in check.scan_rootfs(self.root)))

    def test_raw_der_test_ca_fails(self) -> None:
        (self.root / "etc/ssl/certs/ota.der").write_bytes(fake_der(check.TEST_CA_COMMON_NAME))
        self.assertTrue(any("ota.der" in p for p in check.scan_rootfs(self.root)))

    @unittest.skipUnless(STRICT or _can_symlink(), "os.symlink requires symlink privilege on Windows")
    def test_hash_symlink_is_resolved_inside_the_rootfs(self) -> None:
        store = self.root / "usr/share/chromeos-ca-certificates"
        hidden = self.root / "opt/hidden"
        hidden.mkdir(parents=True)
        (hidden / "ca.pem").write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))
        # Absolute target: must be re-rooted at the image root, not followed on the host.
        os.symlink("/opt/hidden/ca.pem", store / "deadbeef.0")
        self.assertTrue(any("deadbeef.0" in p for p in check.scan_rootfs(self.root)))

    def test_fingerprint_match_fails_even_without_the_name(self) -> None:
        der = fake_der("Innocuous Looking CA")
        (self.root / "etc/ssl/certs/x.pem").write_bytes(pem(der))
        fp = hashlib.sha256(der).hexdigest()
        colon_fp = ":".join(fp[i : i + 2] for i in range(0, len(fp), 2)).upper()
        self.assertEqual(check.scan_rootfs(self.root), [])
        self.assertTrue(check.scan_rootfs(self.root, {colon_fp}))

    def test_hosts_override_fails_but_comments_do_not(self) -> None:
        hosts = self.root / "etc/hosts"
        hosts.write_text("127.0.0.1 localhost\n# 10.0.2.100 offutt.ca\n", encoding="utf-8")
        self.assertEqual(check.scan_rootfs(self.root), [])
        hosts.write_text("127.0.0.1 localhost\n10.0.2.100 offutt.ca\n", encoding="utf-8")
        self.assertTrue(any("etc/hosts:2" in p for p in check.scan_rootfs(self.root)))
        hosts.write_text("10.0.2.100 updates WWW.Offutt.CA.\n", encoding="utf-8")
        self.assertTrue(check.scan_rootfs(self.root))
        hosts.write_text("10.0.2.100 notoffutt.ca\n", encoding="utf-8")
        self.assertEqual(check.scan_rootfs(self.root), [])

    @unittest.skipUnless(STRICT or _can_symlink(), "os.symlink requires symlink privilege on Windows")
    def test_dangling_and_looping_links_fail_closed_without_crashing(self) -> None:
        store = self.root / "etc/ssl/certs"
        os.symlink("/does/not/exist.pem", store / "dangling.0")
        os.symlink("loop-b", store / "loop-a")
        os.symlink("loop-a", store / "loop-b")
        problems = check.scan_rootfs(self.root)
        self.assertEqual(len(problems), 3, problems)
        for p in problems:
            self.assertIn("failing closed", p)

    @unittest.skipUnless(STRICT or _can_symlink(), "os.symlink requires symlink privilege on Windows")
    def test_absolute_symlink_ca_dir_resolves_inside_rootfs(self) -> None:
        self.assertFalse(Path("/real_ca_dir").exists())
        shutil.rmtree(self.root / "usr/share/chromeos-ca-certificates")
        real_ca_dir = self.root / "real_ca_dir"
        real_ca_dir.mkdir()
        (real_ca_dir / "real-root.pem").write_bytes(pem(fake_der("Real Public Root CA")))
        os.symlink("/real_ca_dir", self.root / "usr/share/chromeos-ca-certificates")
        self.assertEqual(check.scan_rootfs(self.root), [])
        self.assertEqual(check.main(["--rootfs", str(self.root)]), 0)

        (real_ca_dir / "ota-test.pem").write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))
        problems = check.scan_rootfs(self.root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("usr/share/chromeos-ca-certificates/ota-test.pem", problems[0])
        self.assertEqual(check.main(["--rootfs", str(self.root)]), 1)

        with tempfile.TemporaryDirectory() as etc_td:
            etc_root = Path(etc_td)
            real_etc = etc_root / "real_etc"
            (real_etc / "ssl/certs").mkdir(parents=True)
            (real_etc / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
            os.symlink("/real_etc", etc_root / "etc")
            self.assertEqual(check.main(["--rootfs", str(etc_root)]), 0)
            (real_etc / "hosts").write_text("10.0.2.100 offutt.ca\n", encoding="utf-8")
            self.assertEqual(check.main(["--rootfs", str(etc_root)]), 1)

    @unittest.skipUnless(STRICT or _can_symlink(), "os.symlink requires symlink privilege on Windows")
    def test_symlinked_subdirectory_inside_ca_store_is_caught(self) -> None:
        extra = self.root / "opt/extra-certs"
        extra.mkdir(parents=True)
        (extra / "test-ca.pem").write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))
        # Include a directory symlink loop inside the target directory to verify cycle tracking.
        os.symlink("/etc/ssl/certs", extra / "back-to-certs")
        os.symlink("/opt/extra-certs", self.root / "etc/ssl/certs/sub")

        problems = check.scan_rootfs(self.root)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("etc/ssl/certs/sub/test-ca.pem", problems[0])
        self.assertEqual(check.main(["--rootfs", str(self.root)]), 1)

    def test_non_rootfs_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(check.main(["--rootfs", empty]), 2)

    def test_dev_ota_serial_helper_in_rootfs_fails(self) -> None:
        init_dir = self.root / "etc/init"
        init_dir.mkdir(parents=True)
        (init_dir / "titaniumos-ota-e2e-serial.conf").write_text("start on started system-services\n", encoding="utf-8")
        findings = check.scan_rootfs(self.root)
        self.assertTrue(any("titaniumos-ota-e2e-serial.conf" in f for f in findings), findings)


class VerifyRepoGuardTests(unittest.TestCase):
    def test_repo_overlay_has_no_ota_test_overrides(self) -> None:
        verify = _load(VERIFY_REPO, "verify_repo_for_ota_guard")
        errors: list[str] = []
        verify.check_no_ota_test_overrides(errors)
        self.assertEqual(errors, [])

    def test_guard_flags_committed_overrides(self) -> None:
        verify = _load(VERIFY_REPO, "verify_repo_for_ota_guard_neg")
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp)
            files = fake_repo / "overlay-amd64-titanium/chromeos-base/x/files"
            files.mkdir(parents=True)
            (files / "hosts").write_text("10.0.2.100 offutt.ca\n", encoding="utf-8")
            (files / "titaniumos-ota-test-ca.pem").write_text("x", encoding="utf-8")
            (files / "ca.pem").write_bytes(pem(fake_der("TitaniumOS OTA Test CA")))
            (files / "update_engine.conf").write_text("AUSERVER=https://offutt.ca/service/update2\n", encoding="utf-8")
            verify.REPO_ROOT = fake_repo
            errors: list[str] = []
            verify.check_no_ota_test_overrides(errors)
        joined = "\n".join(errors)
        self.assertEqual(len(errors), 3, joined)
        self.assertIn("files/hosts", joined)
        self.assertIn("titaniumos-ota-test-ca.pem", joined)
        self.assertIn("files/ca.pem", joined)
        self.assertNotIn("update_engine.conf", joined)

    def test_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/hosts").write_text("10.0.2.100 offutt.ca\n", encoding="utf-8")
            res = subprocess.run([sys.executable, str(CHECK_SCRIPT), "--rootfs", str(root)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("SECURITY ERROR", res.stderr)
            bad_fp = subprocess.run(
                [sys.executable, str(CHECK_SCRIPT), "--rootfs", str(root), "--fingerprint", "not-a-valid-sha256"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_fp.returncode, 2, bad_fp.stderr)
            self.assertIn("invalid SHA-256 --fingerprint", bad_fp.stderr)



_DEFAULT_OTA_CHECK = str(CHECK_SCRIPT)


@unittest.skipUnless(STRICT or _have_host_bash_and_python3(), "requires host-path bash and python3")
class VerifyKvmSnippetTests(unittest.TestCase):
    """Runs the exact ROOT-A shell snippet from scripts/gcp/verify-kvm.py against fake root filesystems."""

    @classmethod
    def setUpClass(cls) -> None:
        src = (REPO_ROOT / "scripts/gcp/verify-kvm.py").read_text(encoding="utf-8")
        start = src.index("# BEGIN ota-override-check")
        end = src.index("# END ota-override-check")
        cls.snippet = src[start:end]

    def _run(self, populate, ota_check: str | None = _DEFAULT_OTA_CHECK) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "r"
            (root / "etc").mkdir(parents=True)
            (root / "usr/share/chromeos-ca-certificates").mkdir(parents=True)
            (root / "etc/hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
            populate(root)
            script = "set -euo pipefail\n" + f'WORK="{work}"\nOTA_CHECK="{ota_check or ""}"\n' + self.snippet
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
        out: dict[str, str] = {}
        for line in res.stdout.splitlines():
            key, _, value = line.partition("=")
            out[key] = value
        return out

    def test_clean_rootfs_reports_none(self) -> None:
        self.assertEqual(self._run(lambda r: None)["rootfs_ota_test_overrides"], "NONE")

    def test_test_ca_reports_found_with_detail(self) -> None:
        def add_ca(root: Path) -> None:
            (root / "usr/share/chromeos-ca-certificates/t.pem").write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))

        out = self._run(add_ca)
        self.assertEqual(out["rootfs_ota_test_overrides"], "FOUND")
        self.assertIn("SECURITY ERROR", out["rootfs_ota_test_overrides_detail"])

    def test_hosts_override_reports_found(self) -> None:
        def add_hosts(root: Path) -> None:
            (root / "etc/hosts").write_text("10.0.2.100 offutt.ca\n", encoding="utf-8")

        self.assertEqual(self._run(add_hosts)["rootfs_ota_test_overrides"], "FOUND")

    def test_missing_checker_is_unchecked_and_therefore_fails_the_gate(self) -> None:
        out = self._run(lambda r: None, ota_check="/nonexistent/check-ota-test-ca.py")
        self.assertEqual(out["rootfs_ota_test_overrides"], "UNCHECKED")
        src = (REPO_ROOT / "scripts/gcp/verify-kvm.py").read_text(encoding="utf-8")
        self.assertIn('disk_boot.get("rootfs_ota_test_overrides") != "NONE"', src)

    def test_build_image_ota_test_ca_triple_gate(self) -> None:
        build_sh = REPO_ROOT / "scripts/build-image.sh"
        with tempfile.TemporaryDirectory() as tmp:
            ca_file = Path(tmp) / "ca.pem"
            ca_file.write_bytes(pem(fake_der(check.TEST_CA_COMMON_NAME)))
            for bad_args in (
                ["--profile", "base", "--withdebug", "--ota-test-ca", str(ca_file)],
                ["--profile", "appliance", "--withdebug", "--ota-test-ca", str(ca_file)],
                ["--profile", "dev-autologin", "--ota-test-ca", str(ca_file)],
                ["--profile", "dev-autologin", "--withdebug", "--no-debug", "--ota-test-ca", str(ca_file)],
            ):
                res = subprocess.run(["bash", str(build_sh), *bad_args], capture_output=True, text=True)
                self.assertEqual(res.returncode, 1, f"Expected exit 1 for {bad_args}, got {res.returncode}: {res.stderr}")
                self.assertIn("SECURITY ERROR", res.stderr)

    def test_board_specific_setup_checks_autologin_prepare(self) -> None:
        bss = (REPO_ROOT / "overlay-amd64-titanium/scripts/board_specific_setup.sh").read_text(encoding="utf-8")
        ebuild_dir = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-autologin"
        ebuilds = sorted(ebuild_dir.glob("*.ebuild"))
        self.assertTrue(ebuilds, "Missing titaniumos-autologin ebuild")
        ebuild_txt = ebuilds[-1].read_text(encoding="utf-8")
        self.assertIn("/usr/libexec/titaniumos", ebuild_txt)
        self.assertIn("autologin-prepare", ebuild_txt)
        self.assertIn("/usr/libexec/titaniumos/autologin-prepare", bss)
        self.assertNotIn("/usr/share/titaniumos/autologin", bss)
        self.assertIn('[[ -L "${root_fs_dir}/etc/hosts" ]]', bss)
        self.assertNotIn("$'\\r'", bss)

    def test_release_version_stamping_wired_before_rebrand(self) -> None:
        build_sh = (REPO_ROOT / "scripts/build-image.sh").read_text(encoding="utf-8")
        bss = (REPO_ROOT / "overlay-amd64-titanium/scripts/board_specific_setup.sh").read_text(encoding="utf-8")
        self.assertIn('TITANIUMOS_RELEASE_VERSION="${VERSION}"', build_sh)
        stamp_idx = bss.index("CHROMEOS_RELEASE_VERSION=")
        rebrand_idx = bss.index('sudo "${rebrand_script}" "${root_fs_dir}"')
        self.assertLess(stamp_idx, rebrand_idx)

        if STRICT or _have_host_bash_and_python3():
            bss_path = REPO_ROOT / "overlay-amd64-titanium/scripts/board_specific_setup.sh"
            with tempfile.TemporaryDirectory() as tmp:
                rootfs = Path(tmp) / "rootfs"
                (rootfs / "etc").mkdir(parents=True)
                (rootfs / "usr/share/titaniumos/branding").mkdir(parents=True)
                rebrand = rootfs / "usr/share/titaniumos/branding/rebrand_rootfs.sh"
                rebrand.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    "grep -qx 'CHROMEOS_RELEASE_VERSION=2026.12.15.1' \"$1/etc/lsb-release\"\n"
                    "grep -qx 'BUILD_ID=2026.12.15.1' \"$1/etc/os-release\"\n",
                    encoding="utf-8",
                )
                os.chmod(rebrand, 0o755)
                (rootfs / "usr/share/titaniumos/hardening").mkdir(parents=True)
                hardening = rootfs / "usr/share/titaniumos/hardening/harden_rootfs_inits.sh"
                hardening.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexit 0\n", encoding="utf-8")
                os.chmod(hardening, 0o755)
                (rootfs / "etc/lsb-release").write_text(
                    "CHROMEOS_RELEASE_NAME=Chromium OS\nCHROMEOS_RELEASE_VERSION=16913.0.0\n",
                    encoding="utf-8",
                )
                (rootfs / "etc/os-release").write_text(
                    "NAME=TitaniumOS\nID=chromiumos\nBUILD_ID=16913.0.0\n",
                    encoding="utf-8",
                )
                script = (
                    "set -euo pipefail\n"
                    "die() { echo \"DIE: $*\" >&2; exit 1; }\n"
                    "sudo() { \"$@\"; }\n"
                    f"source \"{bss_path.as_posix()}\"\n"
                    f"root_fs_dir=\"{rootfs.as_posix()}\"\n"
                    "TITANIUMOS_RELEASE_VERSION=2026.12.15.1\n"
                    "board_finalize_base_image\n"
                )
                res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(
                    "CHROMEOS_RELEASE_VERSION=2026.12.15.1",
                    (rootfs / "etc/lsb-release").read_text(encoding="utf-8"),
                )
                self.assertIn(
                    "BUILD_ID=2026.12.15.1",
                    (rootfs / "etc/os-release").read_text(encoding="utf-8"),
                )

                bad_script = script.replace("2026.12.15.1", "16913.0.0")
                bad_res = subprocess.run(["bash", "-c", bad_script], capture_output=True, text=True)
                self.assertNotEqual(bad_res.returncode, 0)
                self.assertIn("4 dot-separated parts", bad_res.stderr)

if __name__ == "__main__":
    unittest.main()
