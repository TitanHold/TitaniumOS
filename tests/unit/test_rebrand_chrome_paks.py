#!/usr/bin/env python3
"""Unit and contract tests for TitaniumOS DataPack v5 rebranding."""

from __future__ import annotations

import gzip
import importlib.util
import io
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REBRAND_PATH = (
    REPO_ROOT
    / "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files/rebrand_chrome_paks.py"
)

try:
    from PIL import Image as _RealImage  # noqa: F401

    HAS_PIL = True
except ImportError:
    HAS_PIL = False


def load_rebrand_module():
    if "PIL" not in sys.modules:
        try:
            import PIL  # noqa: F401
        except ImportError:
            pil_mod = types.ModuleType("PIL")
            pil_mod.Image = types.SimpleNamespace(open=None)
            sys.modules["PIL"] = pil_mod

    spec = importlib.util.spec_from_file_location("rebrand_chrome_paks", str(REBRAND_PATH))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


MOD = load_rebrand_module()


class DataPackV5Tests(unittest.TestCase):
    def test_roundtrip_unsorted_items_and_aliases(self) -> None:
        items = [
            (200, b"second"),
            (10, b""),
            (100, b"first payload"),
        ]
        aliases = [(500, 100), (400, 200)]
        blob = MOD.build_datapack_v5(MOD.UTF8_ENCODING, items, aliases)
        enc, parsed_items, parsed_aliases = MOD.parse_datapack_v5(blob)
        self.assertEqual(enc, MOD.UTF8_ENCODING)
        self.assertEqual(
            parsed_items,
            [(10, b""), (100, b"first payload"), (200, b"second")],
        )
        self.assertEqual(parsed_aliases, [(400, 200), (500, 100)])

    def test_rejects_truncated_header(self) -> None:
        with self.assertRaises(ValueError):
            MOD.parse_datapack_v5(b"short")

    def test_rejects_wrong_version(self) -> None:
        bad = struct.pack("<IB3sHH", 4, 1, b"\x00\x00\x00", 0, 0) + b"\x00" * 16
        with self.assertRaises(ValueError):
            MOD.parse_datapack_v5(bad)

    def test_rejects_corrupt_offsets_and_bad_alias(self) -> None:
        valid = bytearray(MOD.build_datapack_v5(1, [(1, b"abc")], [(99, 1)]))
        # Corrupt alias index at offset 12 + (1+1)*6 + 2 = 26 to 5 (out of range)
        struct.pack_into("<H", valid, 26, 5)
        with self.assertRaises(ValueError):
            MOD.parse_datapack_v5(bytes(valid))

        # Corrupt entry[1].offset < entry[0].offset
        bad_off = bytearray(MOD.build_datapack_v5(1, [(1, b"abc")], []))
        struct.pack_into("<I", bad_off, 12 + 6 + 2, 0)
        with self.assertRaises(ValueError):
            MOD.parse_datapack_v5(bytes(bad_off))


class RebrandTextRulesTests(unittest.TestCase):
    def test_rebrands_compounds_and_preserves_protected_spans(self) -> None:
        cases = [
            ("Google Chrome OS Flex", "TitaniumOS"),
            ("ChromeOS Flex", "TitaniumOS"),
            ("Chromium OS and Chrome OS", "TitaniumOS and TitaniumOS"),
            ("Chromebook Plus and Chromebooks", "TitaniumOS Device and TitaniumOS devices"),
            ("You and Google", "User & Account"),
            ("Manage your Google Account password and Google Accounts", "Manage your local account password and Local Accounts"),
            ("Google Password Manager & Google Safe Browsing", "Password Manager & Safe Browsing"),
            ("Google Wallet, Google Pay, and Google Play Store", "Digital Wallet, Payment Service, and App Store"),
            ("Google Drive, Google Search, Google Lens, Google AI", "Cloud Drive, Web Search, Visual Search, Cloud AI"),
            ("Sign in to Google or Chrome Web Store", "Sign in or Extension Store"),
            ("Send Google API keys to Google or from Google by Google with Google",
             "Send Upstream API keys to external servers or from external servers externally with external services"),
            ("Google\u2019s terms and Google Privacy Policy", "external terms and Privacy Policy"),
            # Protected legal / URLs / technical identifiers / placeholders
            ("Copyright 2026 Google LLC and Google Inc.", "Copyright 2026 Google LLC and Google Inc."),
            ('Powered by <a href="https://chromium.org">Chromium</a> open source project',
             'Powered by <a href="https://chromium.org">Chromium</a> open source project'),
            ("By The Chromium Authors for chromedriver and chromeos-base",
             "By The Chromium Authors for chromedriver and chromeos-base"),
            ("Visit https://google.com/chrome or support.google.com/chrome for Chrome Web Store",
             "Visit https://google.com/chrome or support.google.com/chrome for Extension Store"),
            ("Open $1 in $i18n{ChromeLink} for {COUNT, plural, =1 {1 Chrome tab} other {# Chrome tabs}}",
             "Open $1 in $i18n{ChromeLink} for {COUNT, plural, =1 {1 Titanium Browser tab} other {# Titanium Browser tabs}}"),
            ("Keep lowercase chrome spheres intact", "Keep lowercase chrome spheres intact"),
        ]
        for src, expected in cases:
            with self.subTest(src=src):
                got = MOD.rebrand_text_entry(src)
                self.assertEqual(got, expected)
                # Strict idempotency
                self.assertEqual(MOD.rebrand_text_entry(got), got)

    def test_rebrand_en_us_pak_preserves_binary_and_zstd(self) -> None:
        zstd_blob = b"\x28\xb5\x2f\xfd" + b"\x00\x01\x02Google Chrome raw bytes"
        invalid_utf8 = b"\xff\xfeChrome\x80"
        items = [
            (1, b"Welcome to Google Chrome"),
            (2, zstd_blob),
            (3, invalid_utf8),
            (4, b"Manage Google Password Manager"),
        ]
        pak = MOD.build_datapack_v5(MOD.UTF8_ENCODING, items, [(90, 1)])
        with tempfile.TemporaryDirectory() as td:
            pak_path = Path(td) / "en-US.pak"
            pak_path.write_bytes(gzip.compress(pak, mtime=0))

            changed = MOD.rebrand_en_us_pak(pak_path)
            self.assertEqual(changed, 2)

            decompressed = gzip.decompress(pak_path.read_bytes())
            enc, out_items, out_aliases = MOD.parse_datapack_v5(decompressed)
            self.assertEqual(enc, MOD.UTF8_ENCODING)
            self.assertEqual(out_aliases, [(90, 1)])
            item_map = dict(out_items)
            self.assertEqual(item_map[1], b"Welcome to Titanium Browser")
            self.assertEqual(item_map[2], zstd_blob)
            self.assertEqual(item_map[3], invalid_utf8)
            self.assertEqual(item_map[4], b"Manage Password Manager")

            # Re-running is idempotent (0 strings changed)
            self.assertEqual(MOD.rebrand_en_us_pak(pak_path), 0)

    @unittest.skipUnless(HAS_PIL and shutil.which("zstd"), "requires Pillow and zstd CLI")
    def test_rebrand_resources_pak_surgical_iconset_and_svgs(self) -> None:
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets_dir = root / "assets"
            logos_dir = assets_dir / "logos"
            logos_dir.mkdir(parents=True)

            # Stage PNGs & SVGs matching RESOURCES_PNG_MAP and RESOURCES_SVG_MAP
            items: list[tuple[int, bytes]] = []
            for rid, (fname, size) in MOD.RESOURCES_PNG_MAP.items():
                buf = io.BytesIO()
                Image.new("RGBA", size, (10, 20, 30, 255)).save(buf, format="PNG")
                png_bytes = buf.getvalue()
                (logos_dir / fname).write_bytes(png_bytes)
                items.append((rid, png_bytes))

            for rid, (sname, _marker) in MOD.RESOURCES_SVG_MAP.items():
                svg_bytes = (
                    f'<svg id="{sname[:-4]}" xmlns="http://www.w3.org/2000/svg" '
                    f'width="32" height="32"><rect width="32" height="32" fill="#1f4e79"/></svg>'
                ).encode("utf-8")
                (logos_dir / sname).write_bytes(svg_bytes)
                orig_svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><g id="card_chrome_product"/></svg>'
                items.append((rid, MOD.zstd_compress_chrome_frame(orig_svg)))

            iconset_orig = (
                '<iron-iconset-svg name="multidevice-setup-icons-32" size="32">'
                '<svg><defs>'
                '<g id="keep-me"><circle cx="16" cy="16" r="10"/></g>'
                '<g id="google-g"><path d="M0 0h32v32z" fill="#4285F4"/></g>'
                '</defs></svg></iron-iconset-svg>'
            ).encode("utf-8")
            items.append((MOD.MULTIDEVICE_GOOGLE_G_RID, MOD.zstd_compress_chrome_frame(iconset_orig)))

            res_pak = root / "resources.pak"
            res_pak.write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, items, []))

            pngs, svgs = MOD.rebrand_resources_pak(res_pak, assets_dir)
            self.assertEqual(pngs, len(MOD.RESOURCES_PNG_MAP))
            self.assertEqual(svgs, len(MOD.RESOURCES_SVG_MAP) + 1)

            _, out_items, _ = MOD.parse_datapack_v5(res_pak.read_bytes())
            out_map = dict(out_items)
            decomp_iconset = subprocess.run(
                ["zstd", "-d", "-q", "--stdout"],
                input=out_map[MOD.MULTIDEVICE_GOOGLE_G_RID],
                capture_output=True,
                check=True,
            ).stdout.decode("utf-8")
            self.assertIn('<g id="keep-me"><circle cx="16" cy="16" r="10"/></g>', decomp_iconset)
            self.assertIn('#1f4e79', decomp_iconset)
            self.assertNotIn('#4285F4', decomp_iconset)

            # Second run must remain idempotent
            pngs2, svgs2 = MOD.rebrand_resources_pak(res_pak, assets_dir)
            self.assertEqual((pngs2, svgs2), (pngs, svgs))

            # Missing <g id="google-g"> must fail closed
            bad_items = [
                (rid, b'<iron-iconset-svg name="multidevice-setup-icons-32"></iron-iconset-svg>'
                 if rid == MOD.MULTIDEVICE_GOOGLE_G_RID else payload)
                for rid, payload in out_items
            ]
            res_pak.write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, bad_items, []))
            with self.assertRaises(ValueError):
                MOD.rebrand_resources_pak(res_pak, assets_dir)


if __name__ == "__main__":
    unittest.main()
