#!/usr/bin/env python3
"""Unit and contract tests for TitaniumOS DataPack v5 rebranding."""

from __future__ import annotations

import contextlib
import gzip
import importlib.util
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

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
             "By TitaniumOS Contributors for chromedriver and chromeos-base"),
            ("The Chromium Authors", "TitaniumOS Contributors"),
            ("Copyright {0,date,y} The Chromium Authors. All rights reserved.",
             "Copyright {0,date,y} TitaniumOS Contributors. Built on the Chromium and ChromiumOS open-source projects."),
            ("Copyright 2026 The Chromium Authors. All Rights Reserved.",
             "Copyright 2026 TitaniumOS Contributors. Built on the Chromium and ChromiumOS open-source projects."),
            ("Chromebox, Chromebase, and Chromebits",
             "TitaniumOS device, TitaniumOS device, and TitaniumOS devices"),
            ("google workspace, browser, workspace, browser, g suite, google, browser, gsuite",
             "workspace, browser"),
            ("browser, browser, browser, google", "browser"),
            ("Ask Google", "Ask web search"),
            ("Signed in using a Google service like Password Manager",
             "Signed in using an external service like Password Manager"),
            ("Visit https://google.com/chrome or support.google.com/chrome for Chrome Web Store",
             "Visit https://titaniumos.org/docs or titaniumos.org/docs for Extension Store"),
            ('Learn more at <a href="https://support.google.com/chromebook?p=app_intent" target="_blank">Learn more</a> or g.co/flex/TPMHelp',
             'Learn more at <a href="https://titaniumos.org/docs" target="_blank">Learn more</a> or titaniumos.org/docs'),
            ('See <a href="$1">chrome://chrome-urls</a> and chromeosflex_data',
             'See <a href="$1">chrome://about</a> and system_data'),
            ("Visit myactivity.google.com, passwords.google.com, or Sign out of google.com",
             "Visit titaniumos.org/docs, titaniumos.org/docs, or Sign out"),
            ("Open $1 in $i18n{ChromeLink} for {COUNT, plural, =1 {1 Chrome tab} other {# Chrome tabs}}",
             "Open $1 in $i18n{ChromeLink} for {COUNT, plural, =1 {1 Browser tab} other {# Browser tabs}}"),
            ("Keep lowercase chrome spheres intact", "Keep lowercase chrome spheres intact"),
            # Generic Browser / lowercase / ChromeVox / Chromecast / double-word prevention
            ("Chrome Browser and Google Chrome browser", "Browser and Browser"),
            ("google chrome browser and chrome browser", "browser and browser"),
            ("Chrome Browsers and chrome browsers", "Browsers and browsers"),
            ("Chrome settings, chrome tabs, and chrome passwords",
             "Browser settings, browser tabs, and browser passwords"),
            ("ChromeVox screen reader and chromevox", "Screen Reader and screen reader"),
            ("Preserve chromevox_next and chromevox-panel IDs",
             "Preserve chromevox_next and chromevox-panel IDs"),
            ("Chromecast device and chromecast devices", "Cast device and cast devices"),
            ("Chromecast and chromecasts", "Cast device and cast devices"),
            ("chromebook plus and lowercase chromebook on chromeos",
             "TitaniumOS device and lowercase TitaniumOS device on TitaniumOS"),
            ("Visit chrome://settings and chrome://os-settings in chrome",
             "Visit chrome://settings and chrome://os-settings in browser"),
            ("The Chromium OS Authors and chrome finish material",
             "TitaniumOS Contributors and chrome finish material"),
        ]
        for src, expected in cases:
            with self.subTest(src=src):
                got = MOD.rebrand_text_entry(src)
                self.assertEqual(got, expected)
                self.assertNotIn("Titanium Browser", got)
                self.assertNotRegex(got, re.compile(r"\bbrowser\s+browser\b", re.IGNORECASE))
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
            self.assertEqual(item_map[1], b"Welcome to Browser")
            self.assertEqual(item_map[2], zstd_blob)
            self.assertEqual(item_map[3], invalid_utf8)
            self.assertEqual(item_map[4], b"Manage Password Manager")

            # Re-running is idempotent (0 strings changed)
            self.assertEqual(MOD.rebrand_en_us_pak(pak_path), 0)

    def test_replace_svg_group_by_id_handles_nested_g_and_is_idempotent(self) -> None:
        svg = (
            '<iron-iconset-svg><svg><defs>'
            '<g id="keep-me"><g><circle cx="1" cy="1" r="1"/></g></g>'
            '<g id="google-g"><g transform="scale(0.5)"><path d="M0 0z"/></g></g>'
            '<g id="after"><rect width="1" height="1"/></g>'
            '</defs></svg></iron-iconset-svg>'
        )
        first, count1 = MOD.replace_svg_group_by_id(svg, "google-g", MOD.TITANIUM_ICONSET_GOOGLE_G)
        self.assertEqual(count1, 1)
        self.assertEqual(first.count("<g"), first.count("</g>"), first)
        self.assertIn('<g id="keep-me"><g><circle cx="1" cy="1" r="1"/></g></g>', first)
        self.assertIn('<g id="after"><rect width="1" height="1"/></g>', first)
        # Re-running over TITANIUM_ICONSET_GOOGLE_G (which itself contains nested <g>) must be strictly idempotent
        second, count2 = MOD.replace_svg_group_by_id(first, "google-g", MOD.TITANIUM_ICONSET_GOOGLE_G)
        self.assertEqual(count2, 1)
        self.assertEqual(second, first)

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


class RebrandCoverageAndCliTests(unittest.TestCase):
    def test_strict_mode_requires_pil_and_zstd(self) -> None:
        if os.environ.get("TITANIUMOS_TEST_STRICT") == "1":
            self.assertTrue(HAS_PIL, "Pillow (PIL) must be installed under TITANIUMOS_TEST_STRICT=1")
            self.assertIsNotNone(shutil.which("zstd"), "zstd must be installed under TITANIUMOS_TEST_STRICT=1")

        # Verify rebrand_chrome_paks.py itself fails closed if PIL is missing
        with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
            spec = importlib.util.spec_from_file_location("rebrand_chrome_paks_no_pil", str(REBRAND_PATH))
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            with self.assertRaises(ImportError):
                spec.loader.exec_module(mod)

    def test_png_resource_maps_contract(self) -> None:
        expected_percent_rids = {
            11241, 11265, 11277, 11279, 11320, 11341, 11345, 11346,
            37214, 37215, 37216, 47120,
        }
        self.assertEqual(set(MOD.CHROME_100_PNG_MAP.keys()), expected_percent_rids)
        self.assertEqual(set(MOD.CHROME_200_PNG_MAP.keys()), expected_percent_rids)
        self.assertIn(52197, MOD.RESOURCES_SVG_MAP)
        self.assertEqual(
            set(MOD.RESOURCES_PNG_MAP.keys()),
            {11185, 11186, 11189, 11150, 11151, 11190, 11152},
        )
        for map_obj in (MOD.CHROME_100_PNG_MAP, MOD.CHROME_200_PNG_MAP, MOD.RESOURCES_PNG_MAP):
            for rid, (fname, size) in map_obj.items():
                self.assertIsInstance(rid, int)
                self.assertTrue(fname.endswith(".png"))
                self.assertEqual(len(size), 2)
                self.assertGreater(size[0], 0)
                self.assertGreater(size[1], 0)
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11241], ("icon_16.png", (16, 16)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11241], ("icon_32.png", (32, 32)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11265], ("icon_80.png", (80, 80)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11265], ("icon_160.png", (160, 160)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11320], ("icon_24.png", (24, 24)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11320], ("icon_48.png", (48, 48)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11341], ("icon_32.png", (32, 32)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11341], ("icon_64.png", (64, 64)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11345], ("icon_64.png", (64, 64)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11345], ("icon_128.png", (128, 128)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[11346], ("wordmark_90x34.png", (90, 34)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[11346], ("wordmark_180x68.png", (180, 68)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[37214], ("wordmark_171x32_light.png", (171, 32)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[37214], ("wordmark_342x64_light.png", (342, 64)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[37215], ("wordmark_171x32_dark.png", (171, 32)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[37215], ("wordmark_342x64_dark.png", (342, 64)))
        self.assertEqual(MOD.CHROME_100_PNG_MAP[47120], ("avatar_384.png", (384, 384)))
        self.assertEqual(MOD.CHROME_200_PNG_MAP[47120], ("avatar_384.png", (384, 384)))

    def test_webui_bundle_transforms_and_idempotency(self) -> None:
        sample = (
            '<cr-iconset name="cr" size="24"><svg><defs>'
            '<g id="chrome-product"><path d="M9.45 14.574z"/></g>'
            '<g id="chrome-product" viewBox="0 -960 960 960"><path d="M336-479z"/></g>'
            '<g id="chrome_product" viewBox="0 0 24 24"><path d="M 9.18 14.9z"/></g>'
            '</defs></svg></cr-iconset>'
            'showAiPageMenuItem_=loadTimeData.getBoolean("showAiPage")&&pageVisibility.ai;'
            'if(pageVisibility.ai&&loadTimeData.getBoolean("showAiPage")){}'
            '<cr-link-row id="googleDriveRow" label="Drive"></cr-link-row>'
            'a=loadTimeData.getBoolean("showOneDriveSettings");'
            'b=loadTimeData.getBoolean("showOfficeSettings");'
            'c=loadTimeData.valueExists("showParentalControls")&&loadTimeData.getBoolean("showParentalControls");'
            'd=loadTimeData.getBoolean("isAppParentalControlsFeatureAvailable");'
            'e=loadTimeData.getBoolean("isCrossDeviceFeatureSuiteEnabled");'
            '<template is="dom-if" if="[[!isSecondaryGoogleAccountSigninAllowed_]]">\n'
            '      <cr-tooltip-icon class="secondary-accounts-disabled-tooltip"></cr-tooltip-icon></template>'
            '<cr-button disabled="[[!isSecondaryGoogleAccountSigninAllowed_]]"\n'
            '        id="addAccountButton" on-click="addAccount_"\n'
            '        deep-link-focus-id$="[[Setting.kAddAccount]]">\n'
            '      <div id="addAccountIcon" slot="prefix-icon"></div>\n'
            '      [[getAddAccountLabel_(isChildUser_, isSecondaryGoogleAccountSigninAllowed_)]]\n'
            '    </cr-button>'
            'addAccount_(){recordSettingChange(Setting.kAddAccount,{intValue:this.accounts.length+1});this.browserProxy_.addAccount()}'
            'userEmail=nameOnlyMatches[1]+"@gmail.com";'
            'onBackButtonCancel(){if(!this.authCompleted){this.cancel(true)}}'
            'class LoadTimeData{getString(id){const value=this.getValue(id);return value}}'
            'const u="https://support.google.com/chromebook?p=text_dictation_m100";'
        )
        out1, ch1 = MOD.rebrand_webui_bundle_text(sample)
        self.assertTrue(ch1)
        self.assertNotIn("M9.45 14.574", out1)
        self.assertNotIn("M336-479", out1)
        self.assertNotIn("M 9.18 14.9", out1)
        self.assertIn('viewBox="0 0 64 64"', out1)
        self.assertIn("showAiPageMenuItem_=false", out1)
        self.assertIn("if(false){}", out1)
        self.assertIn('<cr-link-row hidden id="googleDriveRow"', out1)
        self.assertIn("a=false;b=false;c=false;d=false;e=false;", out1)
        self.assertIn('if="[[false]]"', out1)
        self.assertIn("Sign out to add local account", out1)
        self.assertIn('addAccount_(){chrome.send("signOutAndRestart")}', out1)
        self.assertIn('nameOnlyMatches[1].toLowerCase()+"@titaniumos.local"', out1)
        self.assertIn("this.cancel(!this.localAccountMode)", out1)
        self.assertIn("https://titaniumos.org/docs", out1)
        self.assertNotIn("support.google.com/chromebook", out1)
        # Strict 2-pass idempotency
        out2, ch2 = MOD.rebrand_webui_bundle_text(out1)
        self.assertFalse(ch2)
        self.assertEqual(out2, out1)
        # Importmap HTML must never be touched
        im_html = '<script type="importmap">{}</script>showAiPageMenuItem_=loadTimeData.getBoolean("showAiPage")&&pageVisibility.ai'
        im_out, im_ch = MOD.rebrand_webui_bundle_text(im_html)
        self.assertFalse(im_ch)
        self.assertEqual(im_out, im_html)

    def test_manifest_and_credits_rebranding(self) -> None:
        m_in = '{"manifest_version": 3, "name": "Chrome OS XKB", "description": "Google ChromeOS keyboard"}'
        m_out, changed = MOD.rebrand_manifest_json_text(m_in)
        self.assertTrue(changed)
        self.assertIn('"TitaniumOS XKB"', m_out)
        self.assertNotIn("Chrome OS", m_out)
        self.assertNotIn("Google", m_out)
        m_out2, changed2 = MOD.rebrand_manifest_json_text(m_out)
        self.assertFalse(changed2)
        self.assertEqual(m_out2, m_out)

        m_in_g = '{"manifest_version": 3, "name": "Gemini in Chrome"}'
        m_out_g, ch_g = MOD.rebrand_manifest_json_text(m_in_g)
        self.assertTrue(ch_g)
        self.assertIn('"AI Assistant (Disabled)"', m_out_g)

        c_in = "<html><body><h2>List of Packages used in Google ChromeOS</h2><p>pkg</p></body></html>"
        c_out, c_ch = MOD.rebrand_credits_html(c_in)
        self.assertTrue(c_ch)
        self.assertIn("List of Open-Source Packages used in TitaniumOS", c_out)
        self.assertIn("Chromium", c_out)
        self.assertIn("Google LLC", c_out)
        self.assertNotIn("List of Packages used in Google ChromeOS", c_out)
        c_out2, c_ch2 = MOD.rebrand_credits_html(c_out)
        self.assertFalse(c_ch2)
        self.assertEqual(c_out2, c_out)

    def test_rebrand_en_gb_pak(self) -> None:
        zstd_blob = b"\x28\xb5\x2f\xfd\x01\x02Google Chrome"
        items = [
            (10, b"About Google Chrome OS"),
            (11, b"Powered by Chromium and Google LLC"),
            (12, zstd_blob),
        ]
        pak = MOD.build_datapack_v5(MOD.UTF8_ENCODING, items, [])
        with tempfile.TemporaryDirectory() as td:
            gb_pak = Path(td) / "en-GB.pak"
            gb_pak.write_bytes(gzip.compress(pak, mtime=0))

            changed = MOD.rebrand_en_us_pak(gb_pak)
            self.assertEqual(changed, 2)

            _, out_items, _ = MOD.parse_datapack_v5(gzip.decompress(gb_pak.read_bytes()))
            out_map = dict(out_items)
            self.assertEqual(out_map[10], b"About TitaniumOS")
            self.assertEqual(out_map[11], b"Powered by Browser and Google LLC")
            self.assertEqual(out_map[12], zstd_blob)
            self.assertEqual(MOD.rebrand_en_us_pak(gb_pak), 0)

    def _stage_synthetic_assets(self, assets_dir: Path) -> None:
        from PIL import Image

        logos_dir = assets_dir / "logos"
        logos_dir.mkdir(parents=True, exist_ok=True)
        for map_obj in (MOD.CHROME_100_PNG_MAP, MOD.CHROME_200_PNG_MAP, MOD.RESOURCES_PNG_MAP):
            for fname, size in map_obj.values():
                buf = io.BytesIO()
                Image.new("RGBA", size, (25, 65, 110, 255)).save(buf, format="PNG")
                (logos_dir / fname).write_bytes(buf.getvalue())
        for sname, _marker in MOD.RESOURCES_SVG_MAP.values():
            svg_bytes = (
                f'<svg id="{sname[:-4]}" xmlns="http://www.w3.org/2000/svg" '
                f'width="32" height="32"><rect width="32" height="32" fill="#1f4e79"/></svg>'
            ).encode("utf-8")
            (logos_dir / sname).write_bytes(svg_bytes)

    def _build_percent_pak(self, png_map: dict[int, tuple[str, tuple[int, int]]], extra: bool = True) -> bytes:
        from PIL import Image

        items: list[tuple[int, bytes]] = []
        for rid, (_fname, size) in png_map.items():
            buf = io.BytesIO()
            Image.new("RGBA", size, (1, 2, 3, 255)).save(buf, format="PNG")
            items.append((rid, buf.getvalue()))
        if extra:
            buf = io.BytesIO()
            Image.new("RGBA", (8, 8), (9, 9, 9, 255)).save(buf, format="PNG")
            items.append((65000, buf.getvalue()))
        return MOD.build_datapack_v5(MOD.UTF8_ENCODING, items, [])

    @unittest.skipUnless(HAS_PIL, "requires Pillow")
    def test_rebrand_percent_pak_100_and_200_and_errors(self) -> None:
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets_dir = root / "assets"
            self._stage_synthetic_assets(assets_dir)

            for pak_name, png_map in (
                ("chrome_100_percent.pak", MOD.CHROME_100_PNG_MAP),
                ("chrome_200_percent.pak", MOD.CHROME_200_PNG_MAP),
            ):
                pak_path = root / pak_name
                pak_path.write_bytes(self._build_percent_pak(png_map))
                replaced = MOD.rebrand_percent_pak(pak_path, png_map, assets_dir)
                self.assertEqual(replaced, len(png_map))
                _, out_items, _ = MOD.parse_datapack_v5(pak_path.read_bytes())
                out_map = dict(out_items)
                self.assertIn(65000, out_map)
                for rid, (fname, expected_size) in png_map.items():
                    self.assertEqual(out_map[rid], (assets_dir / "logos" / fname).read_bytes())
                    self.assertEqual(Image.open(io.BytesIO(out_map[rid])).size, expected_size)

            # Error path: missing resource id
            missing_pak = root / "missing.pak"
            missing_pak.write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, [(1, b"x")], []))
            with self.assertRaises(KeyError):
                MOD.rebrand_percent_pak(missing_pak, MOD.CHROME_100_PNG_MAP, assets_dir)

            # Error path: non-PNG payload
            bad_magic_items = [(rid, b"NOTPNG00") for rid in MOD.CHROME_100_PNG_MAP]
            bad_magic_pak = root / "bad_magic.pak"
            bad_magic_pak.write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, bad_magic_items, []))
            with self.assertRaises(ValueError):
                MOD.rebrand_percent_pak(bad_magic_pak, MOD.CHROME_100_PNG_MAP, assets_dir)

            # Error path: source PNG size mismatch
            wrong_size_buf = io.BytesIO()
            Image.new("RGBA", (4, 4), (0, 0, 0, 255)).save(wrong_size_buf, format="PNG")
            wrong_items = [(rid, wrong_size_buf.getvalue()) for rid in MOD.CHROME_100_PNG_MAP]
            wrong_pak = root / "wrong_size.pak"
            wrong_pak.write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, wrong_items, []))
            with self.assertRaises(ValueError):
                MOD.rebrand_percent_pak(wrong_pak, MOD.CHROME_100_PNG_MAP, assets_dir)

            # Error path: replacement asset PNG size mismatch
            bad_assets = root / "bad_assets"
            self._stage_synthetic_assets(bad_assets)
            (bad_assets / "logos" / "icon_16.png").write_bytes(wrong_size_buf.getvalue())
            valid_100 = root / "valid_100.pak"
            valid_100.write_bytes(self._build_percent_pak(MOD.CHROME_100_PNG_MAP))
            with self.assertRaises(ValueError):
                MOD.rebrand_percent_pak(valid_100, MOD.CHROME_100_PNG_MAP, bad_assets)

    @unittest.skipUnless(HAS_PIL and shutil.which("zstd"), "requires Pillow and zstd CLI")
    def test_main_cli_end_to_end(self) -> None:
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            chrome_dir = root / "chrome"
            locales_dir = chrome_dir / "locales"
            locales_dir.mkdir(parents=True)
            assets_dir = root / "assets"
            self._stage_synthetic_assets(assets_dir)

            en_us_pak = MOD.build_datapack_v5(MOD.UTF8_ENCODING, [(1, b"Google Chrome")], [])
            en_gb_pak = MOD.build_datapack_v5(MOD.UTF8_ENCODING, [(1, b"Google Chrome OS")], [])
            (locales_dir / "en-US.pak").write_bytes(gzip.compress(en_us_pak, mtime=0))
            (locales_dir / "en-GB.pak").write_bytes(gzip.compress(en_gb_pak, mtime=0))
            (chrome_dir / "chrome_100_percent.pak").write_bytes(self._build_percent_pak(MOD.CHROME_100_PNG_MAP))
            (chrome_dir / "chrome_200_percent.pak").write_bytes(self._build_percent_pak(MOD.CHROME_200_PNG_MAP))

            res_items: list[tuple[int, bytes]] = []
            for rid, (_fname, size) in MOD.RESOURCES_PNG_MAP.items():
                buf = io.BytesIO()
                Image.new("RGBA", size, (5, 5, 5, 255)).save(buf, format="PNG")
                res_items.append((rid, buf.getvalue()))
            for rid in MOD.RESOURCES_SVG_MAP:
                orig_svg = b'<svg xmlns="http://www.w3.org/2000/svg"><g id="card_chrome_product"/></svg>'
                res_items.append((rid, MOD.zstd_compress_chrome_frame(orig_svg)))
            iconset_orig = (
                b'<iron-iconset-svg name="multidevice-setup-icons-32"><svg><defs>'
                b'<g id="google-g"><path d="M0 0h10v10z"/></g></defs></svg></iron-iconset-svg>'
            )
            res_items.append((MOD.MULTIDEVICE_GOOGLE_G_RID, MOD.zstd_compress_chrome_frame(iconset_orig)))
            (chrome_dir / "resources.pak").write_bytes(MOD.build_datapack_v5(MOD.UTF8_ENCODING, res_items, []))

            stdout_buf = io.StringIO()
            with mock.patch.object(
                sys,
                "argv",
                ["rebrand_chrome_paks.py", "--chrome-dir", str(chrome_dir), "--assets-dir", str(assets_dir)],
            ), contextlib.redirect_stdout(stdout_buf):
                rc = MOD.main()
            self.assertEqual(rc, 0)
            out = stdout_buf.getvalue()
            self.assertIn("en-US=1 strings", out)
            self.assertIn("en-GB=1 strings", out)
            self.assertIn(f"100%={len(MOD.CHROME_100_PNG_MAP)} PNGs", out)
            self.assertIn(f"200%={len(MOD.CHROME_200_PNG_MAP)} PNGs", out)

            # Remove en-GB.pak and test actual subprocess CLI invocation
            (locales_dir / "en-GB.pak").unlink()
            proc = subprocess.run(
                [sys.executable, str(REBRAND_PATH), "--chrome-dir", str(chrome_dir), "--assets-dir", str(assets_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("en-US=0 strings, en-GB=0 strings", proc.stdout)


if __name__ == "__main__":
    unittest.main()
