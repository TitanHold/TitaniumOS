#!/usr/bin/env python3
"""Unit tests for TitaniumOS policies, mouse config, and asset generation."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BRANDING_FILES = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files"
POLICY_FILES = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files"
HARDENING_FILES = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files"

try:
    from PIL import Image as _RealImage  # noqa: F401

    HAS_PIL = True
except ImportError:
    HAS_PIL = False


class PoliciesAndBrandingTests(unittest.TestCase):
    def test_branding_and_hardening_policies_consistent(self) -> None:
        branding = json.loads((BRANDING_FILES / "titaniumos-branding.json").read_text(encoding="utf-8"))
        hardening = json.loads((POLICY_FILES / "titaniumos-hardening.json").read_text(encoding="utf-8"))

        # Zero overlapping keys between the two drop-in Chrome policy files
        overlap = set(branding.keys()) & set(hardening.keys())
        self.assertEqual(overlap, set(), f"Duplicate policy keys across JSON files: {overlap}")

        self.assertIs(branding.get("DefaultSearchProviderEnabled"), True)
        self.assertEqual(branding.get("DefaultSearchProviderName"), "DuckDuckGo")
        self.assertEqual(branding.get("DefaultSearchProviderKeyword"), "ddg")
        self.assertEqual(
            branding.get("DefaultSearchProviderSearchURL"),
            "https://duckduckgo.com/?q={searchTerms}",
        )
        self.assertTrue(str(branding.get("NewTabPageLocation", "")).startswith("file:///usr/share/chromeos-assets/titaniumos/"))
        self.assertTrue(str(branding.get("HomepageLocation", "")).startswith("file:///usr/share/chromeos-assets/titaniumos/"))

        expected_sys_features = [
            "camera",
            "canvas",
            "crosh",
            "explore",
            "gallery",
            "gmail",
            "google_calendar",
            "google_chat",
            "google_docs",
            "google_drive",
            "google_keep",
            "google_maps",
            "google_sheets",
            "google_slides",
            "print_jobs",
            "recorder",
            "scanning",
            "terminal",
            "vids",
            "web_store",
            "youtube",
        ]
        expected_degoogle = {
            "DriveDisabled": True,
            "ArcEnabled": False,
            "GoogleSearchSidePanelEnabled": False,
            "LensOverlaySettings": 1,
            "GenAiDefaultSettings": 2,
            "HelpMeWriteSettings": 2,
            "HighEfficiencyModeEnabled": False,
            "PromotionsEnabled": False,
            "PromotionalTabsEnabled": False,
            "ShoppingListEnabled": False,
            "SystemFeaturesDisableMode": "hidden",
            "SystemFeaturesDisableList": expected_sys_features,
            "HideWebStoreIcon": True,
            "ProjectorEnabled": False,
            "ProjectorDogfoodForFamilyLinkEnabled": False,
            "PinnedLauncherApps": [
                "mgndgikekgjfcpckkfioiadnlibdjbkf",
                "fkiggjmkendpmbegkagpmagjepfkpmeb",
            ],
            "SearchContentSharingSettings": 1,
            "LensRegionSearchEnabled": False,
            "LensDesktopNTPSearchEnabled": False,
            "LensOnGalleryEnabled": False,
            "ContextualGoogleIntegrationsEnabled": False,
            "ContextualGoogleIntegrationsConfiguration": [],
            "GoogleLocationServicesEnabled": 0,
            "WallpaperGooglePhotosIntegrationEnabled": False,
            "EssentialSearchEnabled": False,
            "UserFeedbackAllowed": False,
            "UserFeedbackWithLowLevelDebugDataAllowed": False,
            "FeedbackSurveysEnabled": False,
            "SecondaryGoogleAccountSigninAllowed": False,
            "SecondaryGoogleAccountUsage": "primary_account_signin",
            "DriveFileSyncAvailable": False,
            "QuickAnswersEnabled": False,
            "QuickAnswersDefinitionEnabled": False,
            "QuickAnswersTranslationEnabled": False,
            "QuickAnswersUnitConversionEnabled": False,
            "VoiceInteractionContextEnabled": False,
            "VoiceInteractionHotwordEnabled": False,
            "VoiceInteractionQuickAnswersEnabled": False,
            "AssistantWebEnabled": False,
            "AssistantVoiceMatchEnabledDuringOobe": False,
            "SuggestedContentEnabled": False,
            "ComponentUpdatesEnabled": False,
            "ChromeVariations": 2,
            "LiveCaptionEnabled": False,
            "AccessibilityImageLabelsEnabled": False,
            "RecoveryFactorBehavior": "not_allowed",
            "GeminiSettings": 1,
            "AIModeSettings": 1,
            "GenAILocalFoundationalModelSettings": 1,
            "GeminiActOnWebSettings": 1,
            "GeminiSparkSettings": 1,
            "GeminiChromeFileUploadSettings": 1,
            "GenAIVcBackgroundSettings": 2,
            "GenAIPhotoEditingSettings": 2,
            "GenAISmartGroupingSettings": 2,
            "GenAIInlineImageSettings": 2,
            "CreateThemesSettings": 2,
            "HistorySearchSettings": 2,
            "TabCompareSettings": 2,
            "TabOrganizerSettings": 2,
            "AutofillPredictionSettings": 2,
            "OrcaEnabled": False,
            "FocusModeSoundsEnabled": "disabled",
            "GenAIWallpaperSettings": 2,
            "GenAiChromeOsSmartActionsSettings": 2,
            "HelpMeReadSettings": 2,
            "AutofillGenAiSettings": 2,
            "DevToolsGenAiSettings": 2,
            "DevToolsGoogleDeveloperProgramProfileAvailability": 2,
            "CrostiniAllowed": False,
            "CrostiniExportImportUIAllowed": False,
            "CrostiniPortForwardingAllowed": False,
            "CrostiniRootAccessAllowed": False,
            "CrostiniArcAdbSideloadingAllowed": False,
            "VirtualMachinesAllowed": False,
            "SystemTerminalSshAllowed": False,
            "PhoneHubCameraRollAllowed": False,
            "PhoneHubNotificationsAllowed": False,
            "PhoneHubTaskContinuationAllowed": False,
            "WifiSyncAndroidAllowed": False,
            "EcheAllowed": False,
            "FastPairEnabled": False,
        }
        for k, v in expected_degoogle.items():
            self.assertEqual(hardening.get(k), v, f"Unexpected value for {k}")

        disabled_sys_features = hardening.get("SystemFeaturesDisableList", [])
        for hidden_app in expected_sys_features:
            self.assertIn(
                hidden_app,
                disabled_sys_features,
                f"SystemFeaturesDisableList must hide {hidden_app!r}",
            )

    def test_chrome_dev_conf_disable_features(self) -> None:
        chrome_dev = (POLICY_FILES / "chrome_dev.conf").read_text(encoding="utf-8")
        lines = [line.strip() for line in chrome_dev.splitlines() if line.strip() and not line.strip().startswith("#")]
        for flag in ("--disable-default-apps", "--disable-sync", "--disable-gaia-services"):
            self.assertIn(flag, lines, f"Missing {flag!r} in chrome_dev.conf")
        disable_line = next(
            (line for line in lines if line.startswith("--disable-features=")),
            None,
        )
        self.assertIsNotNone(disable_line, "Missing --disable-features= line in chrome_dev.conf")
        features = disable_line.split("=", 1)[1].split(",")
        for feature in (
            "Mall",
            "Projector",
            "LensOverlay",
            "ProjectorV2",
            "ProjectorRedirectToPwa",
            "HelpAppAppsGamesBannerV2",
            "HelpAppAppMall",
            "Orca",
            "Mahi",
            "SeaPen",
            "Glic",
            "MediaAppHandlesPdfInGallery",
            "RecorderApp",
            "Crostini",
            "PhoneHubCameraRoll",
            "EcheSWA",
            "QuickStart",
            "CrossDevice",
        ):
            self.assertIn(feature, features, f"Missing {feature!r} in chrome_dev.conf --disable-features=")

    def test_hyperv_mouse_conf_invariants(self) -> None:
        text = (HARDENING_FILES / "50-hyperv-mouse.conf").read_text(encoding="utf-8")
        self.assertIn('MatchProduct    "Microsoft Vmbus Relative Mouse"', text)
        self.assertIn('MatchIsPointer  "on"', text)
        self.assertIn('Option          "Use Custom Mouse Pointer Accel Curve" "1"', text)
        m = re.search(r'Option\s+"Mouse CPI"\s+"([^"]+)"', text)
        self.assertIsNotNone(m, "Missing Mouse CPI option")
        cpi_val = m.group(1)
        self.assertTrue(cpi_val.isdigit(), f"Mouse CPI must be an integer for ChromiumOS gesturedb, got {cpi_val!r}")
        self.assertGreater(int(cpi_val), 0)

    def test_splash_svg_builder_well_formed(self) -> None:
        if HAS_PIL:
            spec = importlib.util.spec_from_file_location("generate_assets", str(BRANDING_FILES / "generate_assets.py"))
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(mod)
            for frame in range(1, 14):
                svg_text = mod.build_splash_svg(frame)
                root = ET.fromstring(svg_text)
                self.assertEqual(root.attrib.get("width"), "322")
                self.assertEqual(root.attrib.get("height"), "83")
                self.assertIn("TitaniumOS", svg_text)
                self.assertIn("#0d1015", svg_text)

    @unittest.skipUnless(HAS_PIL and shutil.which("rsvg-convert"), "requires Pillow and rsvg-convert")
    def test_generate_assets_full_outputs(self) -> None:
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "generated"
            subprocess.run(
                [
                    sys.executable,
                    str(BRANDING_FILES / "generate_assets.py"),
                    "--mark-svg",
                    str(BRANDING_FILES / "titanium-mark.svg"),
                    "--favicon-svg",
                    str(BRANDING_FILES / "favicon.svg"),
                    "--out",
                    str(out_dir),
                ],
                check=True,
            )

            for pct, expected_sz in [("100_percent", (322, 83)), ("200_percent", (644, 166))]:
                for frame in range(1, 14):
                    fp = out_dir / "splash" / pct / f"boot_splash_frame{frame:02d}.png"
                    self.assertTrue(fp.is_file(), f"Missing {fp}")
                    with Image.open(fp) as im:
                        self.assertEqual(im.mode, "RGB")
                        self.assertEqual(im.size, expected_sz)

            with Image.open(out_dir / "logos" / "avatar_384.png") as av:
                self.assertEqual(av.mode, "RGBA")
                self.assertEqual(av.size, (384, 384))

            for svg_name in (
                "google_g_32.svg",
                "cloud_drive_16.svg",
                "ntp_logo_272x92.svg",
                "chrome_logo_dark.svg",
                "card_chrome_product.svg",
                "product_logo_256.svg",
            ):
                svg_path = out_dir / "logos" / svg_name
                self.assertTrue(svg_path.is_file(), f"Missing {svg_path}")
                ET.fromstring(svg_path.read_text(encoding="utf-8"))

    def test_start_page_chrome_urls_and_no_broken_links(self) -> None:
        html = (BRANDING_FILES / "start/index.html").read_text(encoding="utf-8")
        self.assertNotIn('href="chrome://', html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIsNone(re.search(r"<code\b[^>]*>[^<]*chrome://", html, re.IGNORECASE))
        self.assertNotIn("<code>", html)
        self.assertIn('class="copy-btn"', html)
        self.assertIn(">Copy address</button>", html)
        for addr in ("chrome://os-settings", "about:settings", "about:version"):
            self.assertIn(f'data-copy="{addr}"', html)


if __name__ == "__main__":
    unittest.main()
