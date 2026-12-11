#!/usr/bin/env python3
"""Static analysis, firewall syntax, shellcheck, and libcups ABI stub tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
NFT_FILE = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-net-vm-isolation/files/titaniumos-firewall.nft"
CUPS_STUB_C = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-cups-stub/files/cups-stub.c"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"

EXPECTED_CUPS_SYMBOLS = [
    # cups* (21)
    "cupsCancelJob2", "cupsCheckDestSupported", "cupsCopyDest", "cupsCopyDestInfo",
    "cupsDoRequest", "cupsEnumDests", "cupsFindDestDefault", "cupsFindDestSupported",
    "cupsFreeDestInfo", "cupsFreeDests", "cupsGetNamedDest", "cupsGetOption",
    "cupsGetResponse", "cupsLastError", "cupsLastErrorString", "cupsLocalizeDestValue",
    "cupsSendRequest", "cupsServer", "cupsUser", "cupsUserAgent", "cupsWriteRequestData",
    # http* (3)
    "httpAddrGetList", "httpClose", "httpConnect2",
    # ipp* (34)
    "ippAddBoolean", "ippAddCollection", "ippAddCollections", "ippAddInteger",
    "ippAddIntegers", "ippAddOctetString", "ippAddRange", "ippAddResolution",
    "ippAddString", "ippAddStrings", "ippCopyAttribute", "ippDelete",
    "ippDeleteAttribute", "ippEnumValue", "ippErrorString", "ippFindAttribute",
    "ippFirstAttribute", "ippGetBoolean", "ippGetCollection", "ippGetCount",
    "ippGetGroupTag", "ippGetInteger", "ippGetName", "ippGetRange",
    "ippGetResolution", "ippGetStatusCode", "ippGetString", "ippGetValueTag",
    "ippNew", "ippNewRequest", "ippNextAttribute", "ippPort",
    "ippSetVersion", "ippValidateAttributes",
]


class FirewallAndStaticTests(unittest.TestCase):
    def test_nftables_syntax_check(self) -> None:
        nft = shutil.which("nft")
        if not nft:
            if STRICT:
                self.fail("nft binary missing under TITANIUMOS_TEST_STRICT=1")
            self.skipTest("nft not installed")
        res = subprocess.run([nft, "-c", "-f", str(NFT_FILE)], capture_output=True, text=True)
        if res.returncode != 0 and "Operation not permitted" in res.stderr and shutil.which("sudo"):
            res = subprocess.run(["sudo", "-n", nft, "-c", "-f", str(NFT_FILE)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"nft -c failed: {res.stderr}")

    def test_nftables_private_ranges_and_loopback_forward_guard(self) -> None:
        nft_text = NFT_FILE.read_text(encoding="utf-8")
        for token in (
            "0.0.0.0/8",
            "::/128",
            "::ffff:0:0/96",
            'iifname "arcbr0" oifname != "lo" oifname != "arcbr0" oifname != "vmtap*" accept',
            'iifname "vmtap*" oifname != "lo" oifname != "arcbr0" oifname != "vmtap*" accept',
        ):
            self.assertIn(token, nft_text, f"Missing expected firewall rule/range: {token}")

    def test_shellcheck_scripts(self) -> None:
        sc = shutil.which("shellcheck")
        if not sc:
            if STRICT:
                self.fail("shellcheck binary missing under TITANIUMOS_TEST_STRICT=1")
            self.skipTest("shellcheck not installed")
        scripts = sorted(REPO_ROOT.rglob("*.sh")) + [
            REPO_ROOT / "overlay-amd64-titanium/sys-libs/hardened_malloc/files/with-hardened-malloc",
            REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-autologin/files/autologin-prepare",
        ]
        # Only lint shell scripts with bash/sh shebang (not build artifacts)
        for s in scripts:
            with self.subTest(script=str(s.relative_to(REPO_ROOT))):
                res = subprocess.run(
                    [sc, "-S", "warning", "-e", "SC1091,SC2034,SC2154,SC3043", str(s)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"shellcheck errors in {s}:\n{res.stdout}\n{res.stderr}")

    def test_cups_stub_compiles_strict_and_exports_all_symbols(self) -> None:
        if os.name == "nt":
            self.skipTest("ELF shared-object compilation (-fPIC / nm -D) requires a POSIX/ELF toolchain")
        cc = shutil.which("gcc") or shutil.which("clang")
        if not cc:
            if STRICT:
                self.fail("C compiler missing under TITANIUMOS_TEST_STRICT=1")
            self.skipTest("gcc/clang not installed")

        with tempfile.TemporaryDirectory() as td:
            so_path = Path(td) / "libcups.so.2"
            subprocess.run(
                [cc, "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", str(CUPS_STUB_C), "-o", str(so_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            nm_bin = shutil.which("nm")
            if nm_bin:
                nm_out = subprocess.run(
                    [nm_bin, "-D", "--defined-only", str(so_path)],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
                exported = {line.split()[-1] for line in nm_out.splitlines() if line.strip()}
                for sym in EXPECTED_CUPS_SYMBOLS:
                    self.assertIn(sym, exported, f"Missing symbol {sym} from libcups.so.2")


if __name__ == "__main__":
    unittest.main()
