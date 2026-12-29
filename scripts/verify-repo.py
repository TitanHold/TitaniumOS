#!/usr/bin/env python3
"""Automated compliance and configuration verifier for the TitaniumOS repository."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_APP_ID = "{717A4105-A3D6-46E2-9E41-717A41050001}"
REQUIRED_AUSERVER = "https://offutt.ca/service/update2"


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)


def check_json_policies(errors: list[str]) -> None:
    browser_policy_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/titaniumos-hardening.json"
    )
    try:
        policy = json.loads(browser_policy_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"Invalid JSON in {browser_policy_path}: {exc}")
        return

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
    expected_policy = {
        "BrowserSignin": 0,
        "SyncDisabled": True,
        "MetricsReportingEnabled": False,
        "UrlKeyedAnonymizedDataCollectionEnabled": False,
        "CloudReportingEnabled": False,
        "DeviceMetricsReportingEnabled": False,
        "SafeBrowsingExtendedReportingEnabled": False,
        "SitePerProcess": True,
        "DefaultJavaScriptJitSetting": 2,
        "HttpsOnlyMode": "force_enabled",
        "DnsOverHttpsMode": "secure",
        "BlockThirdPartyCookies": True,
        "WebRtcIPHandling": "disable_non_proxied_udp",
        "DefaultWebBluetoothGuardSetting": 2,
        "DefaultWebUsbGuardSetting": 2,
        "DefaultSerialGuardSetting": 2,
        "DefaultGeolocationSetting": 2,
        "DefaultSensorsSetting": 2,
        "PrivacySandboxPromptEnabled": False,
        "ExtensionInstallBlocklist": ["*"],
        "PrintingEnabled": False,
        "VideoCaptureAllowed": False,
        "AudioCaptureAllowed": False,
        "ExternalStorageDisabled": True,
        "NearbyShareAllowed": False,
        "AllowScreenLock": True,
        "ChromeOsLockOnIdleSuspend": True,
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
        "UserFeedbackWithLowLevelDebugDataAllowed": [],
        "FeedbackSurveysEnabled": False,
        "SecondaryGoogleAccountSigninAllowed": False,
        "SecondaryGoogleAccountUsage": "primary_account_signin",
        "DriveFileSyncAvailable": "disabled",
        "MicrosoftOfficeCloudUpload": "disallowed",
        "MicrosoftOneDriveMount": "disallowed",
        "GoogleWorkspaceCloudUpload": "disallowed",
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
        "RecoveryFactorBehavior": False,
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
        "CrostiniArcAdbSideloadingAllowed": 0,
        "VirtualMachinesAllowed": False,
        "SystemTerminalSshAllowed": False,
        "PhoneHubCameraRollAllowed": False,
        "PhoneHubNotificationsAllowed": False,
        "PhoneHubTaskContinuationAllowed": False,
        "WifiSyncAndroidAllowed": False,
        "EcheAllowed": False,
        "FastPairEnabled": False,
    }
    for key, expected_val in expected_policy.items():
        if policy.get(key) != expected_val:
            errors.append(
                f"Browser policy '{key}' expected {expected_val!r}, got {policy.get(key)!r}"
            )

    disabled_sys_features = policy.get("SystemFeaturesDisableList", [])
    if isinstance(disabled_sys_features, list):
        for hidden_app in expected_sys_features:
            if hidden_app not in disabled_sys_features:
                errors.append(f"SystemFeaturesDisableList must include '{hidden_app}'")

    chrome_dev_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/chrome_dev.conf"
    )
    chrome_dev_text = chrome_dev_path.read_text(encoding="utf-8")
    chrome_dev_lines = [
        ln.strip()
        for ln in chrome_dev_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    chrome_dev_args = [
        ln
        for ln in chrome_dev_lines
        if not ln.startswith("--enable-features=") and not ln.startswith("--disable-features=")
    ]
    for required_arg in ("--disable-default-apps", "--disable-sync", "--disable-gaia-services"):
        if required_arg not in chrome_dev_args:
            errors.append(f"chrome_dev.conf missing '{required_arg}'")

    disable_line = next(
        (line for line in chrome_dev_lines if line.startswith("--disable-features=")),
        None,
    )
    disabled_features: list[str] = []
    if disable_line is None:
        errors.append("chrome_dev.conf missing --disable-features= line")
    else:
        disabled_features = disable_line.split("=", 1)[1].split(",")
        for feature in (
            "Mall",
            "Projector",
            "ProjectorV2",
            "ProjectorRedirectToPwa",
            "LensOverlay",
            "HelpAppAppsGamesBannerV2",
            "HelpAppAppMall",
            "AllowCrossDeviceFeatureSuite",
            "OnDeviceAppControls",
            "Graduation",
            "OobeSoftwareUpdate",
            "AiSettingsPageForceAvailable",
            "OnDeviceModelAdvancedSettings",
        ):
            if feature not in disabled_features:
                errors.append(f"chrome_dev.conf --disable-features= missing '{feature}'")

    patch0008_path = REPO_ROOT / "patches/chromiumos/0008-titaniumos-autologin-session.patch"
    patch0008_text = patch0008_path.read_text(encoding="utf-8")
    args_m = re.search(
        r"kTitaniumOsArgs\[\]\s*=\s*\{(.*?)\};", patch0008_text, re.DOTALL
    )
    feats_m = re.search(
        r"kTitaniumOsDisabledFeatures\[\]\s*=\s*\{(.*?)\};", patch0008_text, re.DOTALL
    )
    if args_m is None:
        errors.append("0008-titaniumos-autologin-session.patch missing kTitaniumOsArgs[]")
    else:
        patch_args = re.findall(r'^\+\s*"([^"]+)",', args_m.group(1), re.MULTILINE)
        for required_arg in ("--disable-default-apps", "--disable-sync", "--disable-gaia-services"):
            if required_arg not in patch_args:
                errors.append(
                    f"0008-titaniumos-autologin-session.patch kTitaniumOsArgs[] missing '{required_arg}'"
                )
        if set(chrome_dev_args) != set(patch_args):
            errors.append(
                f"chrome_dev.conf and 0008 kTitaniumOsArgs[] drift: "
                f"only_conf={sorted(set(chrome_dev_args) - set(patch_args))}, "
                f"only_patch={sorted(set(patch_args) - set(chrome_dev_args))}"
            )
    if feats_m is None:
        errors.append("0008-titaniumos-autologin-session.patch missing kTitaniumOsDisabledFeatures[]")
    else:
        patch_features = re.findall(r'^\+\s*"([^"]+)",', feats_m.group(1), re.MULTILINE)
        for feature in (
            "Mall",
            "Projector",
            "ProjectorV2",
            "ProjectorRedirectToPwa",
            "LensOverlay",
            "HelpAppAppsGamesBannerV2",
            "HelpAppAppMall",
            "AllowCrossDeviceFeatureSuite",
            "OnDeviceAppControls",
            "Graduation",
            "OobeSoftwareUpdate",
            "AiSettingsPageForceAvailable",
            "OnDeviceModelAdvancedSettings",
        ):
            if feature not in patch_features:
                errors.append(
                    f"0008-titaniumos-autologin-session.patch kTitaniumOsDisabledFeatures[] missing '{feature}'"
                )
        if disabled_features and set(disabled_features) != set(patch_features):
            errors.append(
                f"chrome_dev.conf --disable-features= and 0008 kTitaniumOsDisabledFeatures[] drift: "
                f"only_conf={sorted(set(disabled_features) - set(patch_features))}, "
                f"only_patch={sorted(set(patch_features) - set(disabled_features))}"
            )

    autologin_path = (
        REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-autologin/files/autologin-prepare"
    )
    autologin_text = autologin_path.read_text(encoding="utf-8")
    for token in (
        '"system_features_disable_list": [1, 4, 5, 6, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 27]',
        '"system_features_disable_mode": "hidden"',
        ".hide_web_store_icon = true",
        '"mall_app_pin_rolls": ["v1"]',
        '"allow_by_policy": false',
        ".policy_pinned_launcher_apps",
        "mgndgikekgjfcpckkfioiadnlibdjbkf",
        "fkiggjmkendpmbegkagpmagjepfkpmeb",
    ):
        if token not in autologin_text:
            errors.append(f"autologin-prepare missing required policy/pref seed token: {token}")

    patch0004_path = REPO_ROOT / "patches/chromiumos/0004-chromium-vanadium-hardening.patch"
    patch0004_text = patch0004_path.read_text(encoding="utf-8")
    for token in (
        "diff --git a/chrome/browser/policy/chrome_browser_policy_connector.cc",
        "chrome::DIR_POLICY_FILES",
        "diff --git a/chrome/browser/ash/system_web_apps/apps/mall_system_web_app_info.cc",
        "MallSystemAppDelegate::IsAppEnabled",
        "diff --git a/chrome/browser/ui/ash/projector/projector_utils.cc",
        "IsProjectorAppEnabled",
    ):
        if token not in patch0004_text:
            errors.append(f"0004-chromium-vanadium-hardening.patch missing required hunk/token: {token}")

    patch0013_path = REPO_ROOT / "patches/chromiumos/0013-chromium-local-oobe-identity.patch"
    if patch0013_path.is_file():
        patch0013_text = patch0013_path.read_text(encoding="utf-8")
        for token in (
            "@titaniumos.local",
            "HandleCompleteLocalAccountSetup",
            "kTitaniumLocalMinPasswordLen = 12",
            "AddPinFactor",
        ):
            if token not in patch0013_text:
                errors.append(
                    f"0013-chromium-local-oobe-identity.patch missing required token: {token}"
                )

    if "/usr/libexec/titaniumos/autologin-prepare" not in patch0008_text or "base::PathExists" not in patch0008_text:
        errors.append(
            "0008-titaniumos-autologin-session.patch missing StartAutologinSession() autologin-prepare PathExists gate"
        )

    vm_policy_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-net-vm-isolation/files/vm-hardening.json"
    )
    try:
        vm = json.loads(vm_policy_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"Invalid JSON in {vm_policy_path}: {exc}")
        return

    crosvm = vm.get("crosvm", {})
    if crosvm.get("sandbox_enabled") is not True:
        errors.append("vm-hardening.json: crosvm.sandbox_enabled must be true")
    if crosvm.get("enable_gpu_virgl") is not False:
        errors.append("vm-hardening.json: crosvm.enable_gpu_virgl must be false by default")
    if crosvm.get("enable_usb_passthrough") is not False:
        errors.append("vm-hardening.json: crosvm.enable_usb_passthrough must be false by default")


def check_gn_args(errors: list[str]) -> None:
    gn_path = REPO_ROOT / "gn/chromium-titanium.args"
    text = gn_path.read_text(encoding="utf-8")
    gn_values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped:
            k, v = [part.strip() for part in stripped.split("=", 1)]
            gn_values[k] = v

    expected_gn = {
        "is_cfi": "true",
        "use_partition_alloc_as_malloc": "true",
        "enable_backup_ref_ptr_support": "true",
        "use_official_google_api_keys": "false",
        "enable_reporting": "false",
        "enable_rlz": "false",
        "enable_widevine": "false",
        "proprietary_codecs": "false",
        "pdf_enable_v8": "false",
        "pdf_enable_xfa": "false",
        "use_kerberos": "false",
        "use_seccomp_bpf": "true",
    }
    for key, val in expected_gn.items():
        if gn_values.get(key) != val:
            errors.append(f"chromium-titanium.args '{key}' expected {val!r}, got {gn_values.get(key)!r}")


def check_manifest(errors: list[str]) -> None:
    manifest_path = REPO_ROOT / "manifests/local_manifest.xml"
    try:
        tree = ET.parse(manifest_path)
    except Exception as exc:
        errors.append(f"Invalid XML in {manifest_path}: {exc}")
        return

    root = tree.getroot()
    if root.tag != "manifest":
        errors.append(f"local_manifest.xml root tag must be 'manifest', got '{root.tag}'")

    projects = {p.attrib.get("name"): p.attrib for p in root.findall("project")}
    if "TitaniumOS" not in projects:
        errors.append("local_manifest.xml must include TitaniumOS project")
    if "hardened_malloc" not in projects:
        errors.append("local_manifest.xml must include GrapheneOS hardened_malloc project")
    else:
        hm_rev = projects["hardened_malloc"].get("revision", "")
        if not re.match(r"^[0-9a-f]{40}$", hm_rev):
            errors.append(
                f"local_manifest.xml hardened_malloc must be pinned to a full 40-char commit SHA (got {hm_rev!r})"
            )


def check_kernel_config(errors: list[str]) -> None:
    kconfig_path = REPO_ROOT / "kernel/configs/titaniumos-amd64-hardening.config"
    lines = kconfig_path.read_text(encoding="utf-8").splitlines()
    states: dict[str, str] = {}

    set_re = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
    unset_re = re.compile(r"^# (CONFIG_[A-Z0-9_]+) is not set$")

    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        if m := set_re.match(line):
            key, val = m.group(1), m.group(2)
        elif m := unset_re.match(line):
            key, val = m.group(1), "n"
        elif line.startswith("#"):
            continue
        else:
            errors.append(f"Unrecognized line {lineno} in kconfig: {line}")
            continue

        if key in states:
            errors.append(f"Duplicate/contradictory kconfig key '{key}' at line {lineno}")
        states[key] = val

    mandatory_yes = [
        "CONFIG_CFI_CLANG",
        "CONFIG_STACKPROTECTOR_STRONG",
        "CONFIG_FORTIFY_SOURCE",
        "CONFIG_HARDENED_USERCOPY",
        "CONFIG_STRICT_KERNEL_RWX",
        "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
        "CONFIG_INIT_ON_FREE_DEFAULT_ON",
        "CONFIG_SLAB_FREELIST_RANDOM",
        "CONFIG_SLAB_FREELIST_HARDENED",
        "CONFIG_SHUFFLE_PAGE_ALLOCATOR",
        "CONFIG_USER_NS",
        "CONFIG_SECCOMP",
        "CONFIG_SECCOMP_FILTER",
        "CONFIG_SECURITY_LOCKDOWN_LSM",
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
        "CONFIG_MODULE_SIG_FORCE",
        "CONFIG_DM_VERITY",
        "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG",
        "CONFIG_INTEL_IOMMU_DEFAULT_ON",
        "CONFIG_AMD_IOMMU",
        "CONFIG_LEGACY_VSYSCALL_NONE",
        "CONFIG_NF_TABLES",
        "CONFIG_NF_TABLES_INET",
        "CONFIG_NFT_CT",
        "CONFIG_NFT_REJECT",
        "CONFIG_NFT_REJECT_INET",
        "CONFIG_NFT_REJECT_IPV4",
        "CONFIG_NFT_REJECT_IPV6",
        "CONFIG_NFT_LIMIT",
        "CONFIG_NF_TABLES_IPV4",
        "CONFIG_NF_TABLES_IPV6",
    ]
    for key in mandatory_yes:
        if states.get(key) != "y":
            errors.append(f"Kernel config '{key}' must be '=y' (got {states.get(key)!r})")

    mandatory_disabled = [
        "CONFIG_CFI_PERMISSIVE",
        "CONFIG_HARDENED_USERCOPY_FALLBACK",
        "CONFIG_DEVMEM",
        "CONFIG_DEVKMEM",
        "CONFIG_KEXEC",
        "CONFIG_KEXEC_FILE",
        "CONFIG_HIBERNATION",
        "CONFIG_IO_URING",
        "CONFIG_USERFAULTFD",
        "CONFIG_MODIFY_LDT_SYSCALL",
        "CONFIG_LEGACY_VSYSCALL_EMULATE",
        "CONFIG_IA32_EMULATION",
        "CONFIG_COMPAT",
        "CONFIG_STAGING",
        "CONFIG_DEBUG_FS",
        "CONFIG_KPROBES",
        "CONFIG_FTRACE",
        "CONFIG_X86_MSR",
        "CONFIG_NTFS3_FS",
        "CONFIG_CIFS",
        "CONFIG_BT",
        "CONFIG_USB4",
        "CONFIG_USB_VIDEO_CLASS",
    ]
    for key in mandatory_disabled:
        if states.get(key) != "n":
            errors.append(f"Kernel config '{key}' must be explicitly disabled ('is not set')")


def check_package_masks_and_profiles(errors: list[str]) -> None:
    mask_path = REPO_ROOT / "overlay-amd64-titanium/profiles/base/package.mask"
    mask_entries = {
        line.strip()
        for line in mask_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    required_masks = [
        "chromeos-base/crash-reporter",
        "chromeos-base/google-breakpad",
        "chromeos-base/rlz",
        "chromeos-base/feedback",
        "chromeos-base/missive",
        "chromeos-base/private_computing",
        "chromeos-base/drivefs",
        "chromeos-base/authpolicyd",
        "chromeos-base/smbprovider",
        "chromeos-base/smbfs",
        "chromeos-base/hiberman",
        "chromeos-base/p2p",
        "net-dns/avahi",
        "net-wireless/bluez",
        "net-print/cups",
        "chromeos-base/cros-camera",
        "net-misc/tlsdate",
        "chromeos-base/crosvm",
        "chromeos-base/vm_host_tools",
        "chromeos-base/chunnel",
        "chromeos-base/seneschal",
        "chromeos-base/termina-dlc",
    ]
    for pkg in required_masks:
        if pkg not in mask_entries:
            errors.append(f"profiles/base/package.mask missing required masked package '{pkg}'")

    featured_dir = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/featured"
    featured_ebuilds = sorted(featured_dir.glob("featured-*.ebuild"))
    if not featured_ebuilds:
        errors.append("Missing library-only override ebuild under overlay-amd64-titanium/chromeos-base/featured/")
    else:
        feat_lines = [
            line for line in featured_ebuilds[0].read_text(encoding="utf-8").splitlines()
            if not line.strip().startswith("#")
        ]
        feat_text = "\n".join(feat_lines)
        if "libfeatures.so" not in feat_text:
            errors.append(f"{featured_ebuilds[0].name} must install libfeatures.so ABI")
        for forbidden_daemon in ('dosbin "${OUT}"/featured', "featured.conf", "platform-features.json"):
            if forbidden_daemon in feat_text:
                errors.append(f"{featured_ebuilds[0].name} must strip Finch daemon artifact '{forbidden_daemon}'")

    appliance_dir = REPO_ROOT / "overlay-amd64-titanium/profiles/appliance"
    for fname in ("parent", "make.defaults", "package.mask"):
        if not (appliance_dir / fname).is_file():
            errors.append(f"Missing Browser-Appliance profile file: profiles/appliance/{fname}")
    appliance_defaults = (appliance_dir / "make.defaults").read_text(encoding="utf-8")
    for tok in ("-containers", "-crosvm_strict_isolation"):
        if tok not in appliance_defaults:
            errors.append(f"profiles/appliance/make.defaults missing required flag '{tok}'")

    base_defaults = (REPO_ROOT / "overlay-amd64-titanium/profiles/base/make.defaults").read_text(encoding="utf-8")
    for tok in ("-network_time", "-usb_bouncer"):
        if tok not in base_defaults:
            errors.append(f"profiles/base/make.defaults missing required flag '{tok}'")
    use_tokens: list[str] = []
    for ln in base_defaults.splitlines():
        s = ln.strip()
        if s.startswith("USE="):
            rhs = s.split("=", 1)[1].strip().strip('"').strip("'")
            use_tokens.extend(t for t in rhs.split() if t != "${USE}")
    for forbidden_pos in ("tpm_insecure_fallback", "titaniumos_autologin"):
        if forbidden_pos in use_tokens:
            errors.append(f"profiles/base/make.defaults must not enable '{forbidden_pos}' in production profile")

    dev_dir = REPO_ROOT / "overlay-amd64-titanium/profiles/dev-autologin"
    for fname in ("parent", "make.defaults"):
        if not (dev_dir / fname).is_file():
            errors.append(f"Missing dev-autologin profile file: profiles/dev-autologin/{fname}")
    if (dev_dir / "make.defaults").is_file():
        dev_defaults = (dev_dir / "make.defaults").read_text(encoding="utf-8")
        for tok in ("titaniumos_autologin", "tpm_insecure_fallback"):
            if tok not in dev_defaults:
                errors.append(f"profiles/dev-autologin/make.defaults missing required flag '{tok}'")

    tbase_ebuilds = sorted((REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-base").glob("titaniumos-base-*.ebuild"))
    if not tbase_ebuilds:
        errors.append("Missing titaniumos-base ebuild")
    else:
        tbase_text = tbase_ebuilds[-1].read_text(encoding="utf-8")
        if "titaniumos_autologin? ( chromeos-base/titaniumos-autologin )" not in tbase_text:
            errors.append(f"{tbase_ebuilds[-1].name} must gate titaniumos-autologin behind titaniumos_autologin USE flag")
        if "chromeos-base/titaniumos-net-vm-isolation" not in tbase_text:
            errors.append(f"{tbase_ebuilds[-1].name} must include chromeos-base/titaniumos-net-vm-isolation unconditionally")

    chronyd_unit = REPO_ROOT / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files/chronyd.conf"
    if not chronyd_unit.is_file():
        errors.append("Missing chronyd Upstart job: titaniumos-hardening/files/chronyd.conf")


def check_shell_scripts(errors: list[str]) -> None:
    strict = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"
    if strict and shutil.which("shellcheck") is None:
        errors.append("Missing required strict-mode tool: shellcheck")
    sh_files = sorted(REPO_ROOT.rglob("*.sh")) + [
        REPO_ROOT
        / "overlay-amd64-titanium/sys-libs/hardened_malloc/files/with-hardened-malloc",
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-autologin/files/autologin-prepare",
    ]
    for script in sh_files:
        if not script.exists():
            errors.append(f"Missing script {script}")
            continue
        interp = "sh" if script.name in ("with-hardened-malloc", "autologin-prepare") else "bash"
        interp_path = shutil.which(interp)
        if interp_path is None:
            if strict:
                errors.append(f"Missing required strict-mode shell interpreter '{interp}' for {script.relative_to(REPO_ROOT).as_posix()}")
            continue
        rel_script = script.relative_to(REPO_ROOT).as_posix()
        res = subprocess.run([interp_path, "-n", rel_script], cwd=REPO_ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"Syntax error in {script}: {res.stderr.strip()}")


def check_upstart_scripts(errors: list[str]) -> None:
    sh_bin = shutil.which("dash") or shutil.which("sh")
    if sh_bin is None:
        return
    start_re = re.compile(
        r"^\s*(?:(?:pre-start|post-start|pre-stop|post-stop)\s+)?script\s*(?:#.*)?$"
    )
    end_re = re.compile(r"^\s*end\s+script\s*(?:#.*)?$")
    overlay_root = REPO_ROOT / "overlay-amd64-titanium"
    unit_files = sorted(list(overlay_root.rglob("*.conf")) + list(overlay_root.rglob("*.override")))
    for unit_path in unit_files:
        lines = unit_path.read_text(encoding="utf-8").splitlines()
        in_block = False
        block_start = 0
        block_lines: list[str] = []
        for lineno, line in enumerate(lines, start=1):
            if not in_block:
                if start_re.match(line):
                    in_block = True
                    block_start = lineno
                    block_lines = []
            else:
                if end_re.match(line):
                    block_text = "\n".join(block_lines) + "\n"
                    res = subprocess.run(
                        [sh_bin, "-n"],
                        input=block_text,
                        text=True,
                        capture_output=True,
                    )
                    if res.returncode != 0:
                        rel = unit_path.relative_to(REPO_ROOT).as_posix()
                        errors.append(
                            f"Upstart script syntax error in {rel} (script at line {block_start}): "
                            f"{res.stderr.strip()}"
                        )
                    in_block = False
                    block_lines = []
                else:
                    block_lines.append(line)
        if in_block:
            rel = unit_path.relative_to(REPO_ROOT).as_posix()
            errors.append(f"Unclosed Upstart script block in {rel} starting at line {block_start}")


def check_offutt_and_degoogling(errors: list[str]) -> None:
    lsb_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-offutt-config/files/lsb-release.template"
    )
    lsb_text = lsb_path.read_text(encoding="utf-8")
    if f"CHROMEOS_AUSERVER={REQUIRED_AUSERVER}" not in lsb_text:
        errors.append(f"lsb-release.template missing CHROMEOS_AUSERVER={REQUIRED_AUSERVER}")
    if f"CHROMEOS_RELEASE_APPID={REQUIRED_APP_ID}" not in lsb_text:
        errors.append(f"lsb-release.template missing CHROMEOS_RELEASE_APPID={REQUIRED_APP_ID}")
    if "CHROMEOS_RELEASE_BOARD=amd64-titanium" not in lsb_text:
        errors.append("lsb-release.template missing CHROMEOS_RELEASE_BOARD=amd64-titanium")

    forbidden_domains = [
        "tools.google.com",
        "clients2.google.com",
        "clients3.google.com",
        "clients4.google.com",
        "safebrowsing.googleapis.com",
        "time.google.com",
        "gstatic.com",
    ]
    overlay_root = REPO_ROOT / "overlay-amd64-titanium"
    for path in overlay_root.rglob("*"):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        for dom in forbidden_domains:
            if dom in content:
                errors.append(
                    f"Forbidden upstream Google endpoint '{dom}' found in {path.relative_to(REPO_ROOT)}"
                )


def check_firewall(errors: list[str]) -> None:
    nft_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-net-vm-isolation/files/titaniumos-firewall.nft"
    )
    nft = nft_path.read_text(encoding="utf-8")
    if "type filter hook input priority 0; policy drop;" not in nft:
        errors.append("titaniumos-firewall.nft input chain must use 'priority 0; policy drop'")
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"):
        if cidr not in nft:
            errors.append(f"titaniumos-firewall.nft missing guest isolation range {cidr}")


def check_required_files(errors: list[str]) -> None:
    required = [
        "LICENSE",
        "README.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "docs/ARCHITECTURE.md",
        "docs/THREAT_MODEL.md",
        "docs/HARDENING.md",
        "docs/BUILDING.md",
        "docs/EXCLUSIONS.md",
        "docs/PQC.md",
        "docs/UPDATES_AND_PATCHING.md",
        "docs/ENTERPRISE_ARCHITECTURE.md",
        "crates/titanium-entd/Cargo.toml",
        "overlay-amd64-titanium/chromeos-base/titaniumos-entd/files/titanium-entd.conf",
        "overlay-amd64-titanium/chromeos-base/titaniumos-entd/files/titanium-entd-seccomp.policy",
        "patches/chromiumos/SERIES",
        "patches/chromiumos/0001-oobe-local-offline-accounts.patch",
        "patches/chromiumos/0002-update-engine-offutt-pinning.patch",
        "patches/chromiumos/0003-disable-telemetry-metrics-rlz.patch",
        "patches/chromiumos/0004-chromium-vanadium-hardening.patch",
        "patches/chromiumos/0005-degoogle-captive-portal-and-time.patch",
        "patches/chromiumos/0008-titaniumos-autologin-session.patch",
        "patches/chromiumos/0009-cros-disks-optional-smbfs-helper.patch",
        "patches/chromiumos/0010-vm-tools-concierge-hardening.patch",
        "patches/chromiumos/0013-chromium-local-oobe-identity.patch",
        "overlay-amd64-titanium/scripts/board_specific_setup.sh",
        "overlay-amd64-titanium/chromeos-base/titaniumos-autologin/files/autologin-prepare",
        "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files/rebrand_chrome_paks.py",
        "overlay-amd64-titanium/chromeos-base/titaniumos-branding/files/rebrand_rootfs.sh",
        "gn/chromium-titanium.args",
    ]
    for rel in required:
        if not (REPO_ROOT / rel).is_file():
            errors.append(f"Missing required repository file: {rel}")


def check_pqc_defenses(errors: list[str]) -> None:
    pqc_doc = REPO_ROOT / "docs" / "PQC.md"
    if pqc_doc.is_file():
        doc_text = pqc_doc.read_text(encoding="utf-8")
        for token in ("ML-DSA-87", "X25519MLKEM768", "SHA-512"):
            if token not in doc_text:
                errors.append(f"docs/PQC.md missing required token '{token}'")

    policy_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/titaniumos-hardening.json"
    )
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    if policy.get("PostQuantumKeyAgreementEnabled") is not True:
        errors.append("titaniumos-hardening.json must set PostQuantumKeyAgreementEnabled=true")
    if policy.get("SSLVersionMin") != "tls1.2":
        errors.append("titaniumos-hardening.json must set SSLVersionMin='tls1.2'")

    chrome_dev = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/chrome_dev.conf"
    ).read_text(encoding="utf-8")
    if "--enable-features=EncryptedClientHello" not in chrome_dev:
        errors.append("chrome_dev.conf must enable EncryptedClientHello")

    kconfig_text = (
        REPO_ROOT / "kernel/configs/titaniumos-amd64-hardening.config"
    ).read_text(encoding="utf-8")
    for line in (
        "CONFIG_CRYPTO_SHA512=y",
        "CONFIG_CRYPTO_SHA3=y",
        "CONFIG_CRYPTO_AES=y",
        "CONFIG_CRYPTO_XTS=y",
        "CONFIG_CRYPTO_CHACHA20POLY1305=y",
        "# CONFIG_CRYPTO_MD4 is not set",
        "# CONFIG_CRYPTO_DES is not set",
        "# CONFIG_CRYPTO_DES3_EDE_X86_64 is not set",
        "# CONFIG_CRYPTO_BLOWFISH is not set",
        "# CONFIG_CRYPTO_CAST5 is not set",
        "# CONFIG_CRYPTO_CAST6 is not set",
        "# CONFIG_CRYPTO_ARC4 is not set",
    ):
        if line not in kconfig_text:
            errors.append(f"Kernel hardening config missing PQC hygiene line: {line}")

    ue_conf = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-offutt-config/files/update_engine.conf"
    ).read_text(encoding="utf-8")
    for line in (
        "OFFUTT_MLDSA87_PUBKEY_PATH=/usr/share/update_engine/offutt-mldsa87.pub",
        "REQUIRE_PQC_HYBRID_SIG=true",
    ):
        if line not in ue_conf:
            errors.append(f"update_engine.conf missing PQC setting: {line}")

    patch_text = (
        REPO_ROOT / "patches/chromiumos/0002-update-engine-offutt-pinning.patch"
    ).read_text(encoding="utf-8")
    for token in (
        "kOffuttCatalogMlDsa87KeyPath",
        "require_pqc_hybrid_sig_",
        "VerifyOffuttPayloadDownloadUrls",
        'EVP_PKEY_is_a(ed_pkey.get(), "ED25519") == 1',
        'EVP_PKEY_is_a(ml_pkey.get(), "ML-DSA-87") == 1',
        "std::string(root_prefix) + kTitaniumOsUpdateEngineConf",
        # Gap list F6: the device checks the payload's SHA-512 against the Offutt-signed value.
        "offutt_sha512_calculator_.Update(buffer_.data(), buffer_.size());",
        "offutt_sha512_calculator_.raw_hash() == payload_->offutt_sha512",
        "kPrefsUpdateStateOffuttSHA512Context",
        "response_.packages.size() != 1",
        "response_.packages[0].app_id != params->GetAppId()",
        "!app.packages.empty() || app.postinstall_action.has_value()",
        "platform_app_count != 1",
        'u.rfind("https://offutt.ca/", 0) == 0',
        "kEnterpriseMirrorConfPath",
        "OFFUTT_MIRROR_EXPIRES_EPOCH",
        "ENTERPRISE_MIRROR_VERIFIED",
    ):
        if token not in patch_text:
            errors.append(f"0002-update-engine-offutt-pinning.patch missing {token}")


def check_signing_key_strength(errors: list[str]) -> None:
    gen_keys = (REPO_ROOT / "scripts" / "generate-keys.sh").read_text(encoding="utf-8")
    for required in (
        'RSA_BITS="4096"',
        'VBOOT_ROOT_BITS="8192"',
        "futility create --hash_alg 3",
        "ssh-keygen -q -t ecdsa -b 521",
        "allowed_signers",
    ):
        if required not in gen_keys:
            errors.append(f"generate-keys.sh missing strong signing setting: {required}")
    if 'RSA_BITS}" != "2048"' in gen_keys or "<2048|4096>" in gen_keys:
        errors.append("generate-keys.sh must prohibit 2048-bit RSA keys")

    enc_keys_path = REPO_ROOT / "scripts" / "encrypt-keys.sh"
    if not enc_keys_path.is_file():
        errors.append("Missing scripts/encrypt-keys.sh for scrypt/AES-256 key protection at rest")
    else:
        enc_text = enc_keys_path.read_text(encoding="utf-8")
        for token in ("-scrypt", "/dev/shm"):
            if token not in enc_text:
                errors.append(f"encrypt-keys.sh missing required safeguard: {token}")

    build_img = (REPO_ROOT / "scripts" / "build-image.sh").read_text(encoding="utf-8")
    for required in (
        '-lt 4096',
        "ecdsa-sha2-nistp521",
        "ssh-keygen -Y sign",
        "ssh-keygen -Y verify",
        "sbsign",
        "sbverify",
        "futility vbutil_kernel",
    ):
        if required not in build_img:
            errors.append(f"build-image.sh missing strong signing check: {required}")
    if "${SIGNING_STAGE_DIR}/update-payload-key.pem" in build_img:
        errors.append("build-image.sh must not stage private update-payload-key.pem in .cache")

    ci_path = REPO_ROOT / ".github/workflows/ci.yml"
    if ci_path.is_file():
        ci_text = ci_path.read_text(encoding="utf-8")
        if "--bits 2048" in ci_text:
            errors.append(".github/workflows/ci.yml must not pass --bits 2048 to generate-keys.sh")
        if "--bits 4096" not in ci_text:
            errors.append(".github/workflows/ci.yml must invoke generate-keys.sh with --bits 4096")

    cmdline_path = REPO_ROOT / "kernel/cmdline-hardening.txt"
    if cmdline_path.is_file():
        cmdline_lines = {
            ln.strip()
            for ln in cmdline_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        for req_karg in (
            "dm_verity.error_behavior=eio",
            "random.trust_cpu=off",
            "random.trust_bootloader=off",
            "module.sig_enforce=1",
            "l1d_flush=on",
            "kvm-intel.nested=0",
            "kvm-amd.nested=0",
            "kvm-intel.vmentry_l1d_flush=always",
            "kvm.mitigate_smt_rsb=1",
        ):
            if req_karg not in cmdline_lines:
                errors.append(f"kernel/cmdline-hardening.txt missing required hardening arg: {req_karg}")

    sysctl_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files/99-titaniumos-kspp.conf"
    )
    if sysctl_path.is_file():
        sysctl_text = sysctl_path.read_text(encoding="utf-8")
        for req_sysctl in (
            "vm.mmap_min_addr = 65536",
            "kernel.randomize_va_space = 2",
            "kernel.oops_limit = 100",
            "kernel.warn_limit = 100",
            "net.ipv4.tcp_timestamps = 0",
            "net.ipv4.conf.all.arp_filter = 1",
            "net.ipv4.conf.all.arp_ignore = 2",
            "net.ipv4.conf.all.drop_gratuitous_arp = 1",
            "net.ipv4.conf.all.shared_media = 0",
            "net.ipv6.conf.all.use_tempaddr = 2",
            "-net.mptcp.enabled = 0",
        ):
            if req_sysctl not in sysctl_text:
                errors.append(f"99-titaniumos-kspp.conf missing required sysctl: {req_sysctl}")

    chrony_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files/chrony-nts.conf"
    )
    if chrony_path.is_file():
        chrony_lines = [
            ln.strip()
            for ln in chrony_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        nts_servers = [ln for ln in chrony_lines if ln.startswith("server ") and ln.endswith(" nts")]
        if len(nts_servers) < 5:
            errors.append(f"chrony-nts.conf must configure at least 5 NTS servers (found {len(nts_servers)})")
        for req_chrony in ("minsources 3", "authselectmode require", "noclientlog", "rtconutc"):
            if req_chrony not in chrony_lines:
                errors.append(f"chrony-nts.conf missing required directive: {req_chrony}")

    kconfig_text = (
        REPO_ROOT / "kernel/configs/titaniumos-amd64-hardening.config"
    ).read_text(encoding="utf-8")
    for line in ("CONFIG_MODULE_SIG_SHA512=y", "CONFIG_MODULE_SIG_FORCE=y"):
        if line not in kconfig_text:
            errors.append(f"Kernel config missing module signing hardening: {line}")


def check_patch_series_docs(errors: list[str]) -> None:
    """Keep patches/chromiumos/SERIES, the patch files, and the docs in sync."""
    import re

    patch_dir = REPO_ROOT / "patches" / "chromiumos"
    series_path = patch_dir / "SERIES"
    if not series_path.is_file():
        errors.append("Missing patches/chromiumos/SERIES")
        return
    series_pairs: list[tuple[str, str]] = []
    series: list[str] = []
    for lineno, raw in enumerate(series_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[1].endswith(".patch"):
            errors.append(f"SERIES line {lineno} must be '<repo-path> <patch-file>': {raw!r}")
            continue
        series_pairs.append((parts[0], parts[1]))
        series.append(parts[1])
    on_disk = sorted(p.name for p in patch_dir.glob("*.patch"))
    for name in series:
        if not (patch_dir / name).is_file():
            errors.append(f"SERIES lists missing patch file: {name}")
    for name in on_disk:
        if name not in series:
            errors.append(f"Patch file not listed in SERIES: {name}")
    numbers: list[int] = []
    for n in series:
        if not re.match(r"^\d{4}-", n):
            errors.append(f"SERIES patch filename must begin with a 4-digit prefix ('NNNN-'): {n}")
        else:
            numbers.append(int(n[:4]))
    numbers.sort()
    if numbers != list(range(1, len(numbers) + 1)):
        errors.append(f"SERIES patch numbers must be contiguous from 0001 (got {numbers})")
    if not numbers:
        return
    count = len(series)
    last = f"{numbers[-1]:04d}"

    docs = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]
    range_re = re.compile(r"`?0001`?\s*[\u2013-]\s*`?(\d{4})`?")
    count_re = re.compile(r"\b(\d+)(?:-patch| ordered patches)\b")
    name_re = re.compile(r"\b(\d{4}-[A-Za-z0-9._-]+\.patch)\b")
    for doc in docs:
        if not doc.is_file():
            continue
        rel = doc.relative_to(REPO_ROOT)
        text = doc.read_text(encoding="utf-8")
        for m in range_re.finditer(text):
            if m.group(1) != last:
                errors.append(f"{rel}: patch range 0001-{m.group(1)} does not match SERIES (0001-{last})")
        for m in count_re.finditer(text):
            if int(m.group(1)) != count:
                errors.append(f"{rel}: '{m.group(0)}' does not match SERIES ({count} patches)")
        for m in name_re.finditer(text):
            if m.group(1) not in series:
                errors.append(f"{rel}: references unknown patch {m.group(1)}")

    expected_pairs = set(series_pairs)
    mapping_re = re.compile(r"^\s*-\s*`([^`]+)`:\s*(.+)$")
    for doc_rel in ("docs/ARCHITECTURE.md", "docs/UPDATES_AND_PATCHING.md"):
        doc_path = REPO_ROOT / doc_rel
        if not doc_path.is_file():
            errors.append(f"Missing required patch doc: {doc_rel}")
            continue
        doc_text = doc_path.read_text(encoding="utf-8")
        doc_pairs: set[tuple[str, str]] = set()
        for line in doc_text.splitlines():
            m = mapping_re.match(line)
            if not m:
                continue
            repo_path, rest = m.group(1), m.group(2)
            for pname in name_re.findall(rest):
                doc_pairs.add((repo_path, pname))
        missing_pairs = sorted(expected_pairs - doc_pairs)
        extra_pairs = sorted(doc_pairs - expected_pairs)
        for repo_path, pname in missing_pairs:
            errors.append(f"{doc_rel} missing SERIES mapping: {repo_path} -> {pname}")
        for repo_path, pname in extra_pairs:
            errors.append(f"{doc_rel} has extra/mismapped SERIES entry: {repo_path} -> {pname}")


def check_overlay_ebuilds(errors: list[str]) -> None:
    """Enforce single revision, Apache-2.0 alignment, and FILESDIR references for titaniumos-* ebuilds."""
    base_dir = REPO_ROOT / "overlay-amd64-titanium" / "chromeos-base"
    if not base_dir.is_dir():
        errors.append("Missing overlay-amd64-titanium/chromeos-base directory")
        return
    filesdir_ref_re = re.compile(r"\$\{FILESDIR\}/([A-Za-z0-9._/\-]+)")
    for pkg_dir in sorted(p for p in base_dir.iterdir() if p.is_dir() and p.name.startswith("titaniumos-")):
        ebuilds = sorted(pkg_dir.glob("*.ebuild"))
        if len(ebuilds) != 1:
            errors.append(
                f"{pkg_dir.relative_to(REPO_ROOT).as_posix()}: expected exactly 1 ebuild, found {[e.name for e in ebuilds]}"
            )
            continue
        ebuild = ebuilds[0]
        rel = ebuild.relative_to(REPO_ROOT).as_posix()
        text = ebuild.read_text(encoding="utf-8")
        if pkg_dir.name == "titaniumos-base":
            if 'LICENSE="metapackage"' not in text:
                errors.append(f"{rel}: metapackage must declare LICENSE=\"metapackage\"")
            if "MIT License" in text:
                errors.append(f"{rel}: stale MIT license header found; align to Apache-2.0")
        else:
            if 'LICENSE="Apache-2.0"' not in text:
                errors.append(f"{rel}: must declare LICENSE=\"Apache-2.0\"")
            if 'LICENSE="MIT"' in text or "MIT License" in text:
                errors.append(f"{rel}: stale MIT license declaration found; align to Apache-2.0")
        files_dir = pkg_dir / "files"
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if not any(
                tok in stripped for tok in ("doins ", "newins ", "doexe ", "newexe ", "dosbin ", "newsbin ", "cp ")
            ):
                continue
            for m in filesdir_ref_re.finditer(stripped):
                ref = m.group(1).rstrip("/")
                if ref.endswith("*"):
                    continue
                target = files_dir / ref
                if not target.exists():
                    errors.append(f"{rel}: references missing FILESDIR path '{ref}'")


def check_ci_workflows(errors: list[str]) -> None:
    """Enforce explicit permissions and full 40-char commit SHA pinning in GitHub Actions."""
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        errors.append("Missing .github/workflows directory")
        return
    uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
    sha_pin_re = re.compile(r"@([0-9a-f]{40}|[0-9a-f]{64})$")
    wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    for wf in wf_files:
        rel = wf.relative_to(REPO_ROOT).as_posix()
        text = wf.read_text(encoding="utf-8")
        if not re.search(r"^permissions:", text, re.MULTILINE):
            errors.append(f"{rel}: missing top-level 'permissions:' declaration")
        if re.search(r"^\s*permissions:\s*['\"]?write-all['\"]?\s*(?:#.*)?$", text, re.MULTILINE | re.IGNORECASE):
            errors.append(f"{rel}: forbidden broad 'permissions: write-all' declaration")
        for lineno, line in enumerate(text.splitlines(), 1):
            m = uses_re.match(line)
            if not m:
                continue
            ref = m.group(1).strip("\"'")
            if ref.startswith("./"):
                continue
            if not sha_pin_re.search(ref):
                errors.append(
                    f"{rel}:{lineno}: action/workflow '{ref}' must be pinned to a full commit SHA (40 or 64 lowercase hex chars)"
                )


def check_titanium_entd_sandbox(errors: list[str]) -> None:
    """Verify titanium-entd minijail0 sandbox flags and seccomp-bpf parity."""
    conf_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-entd/files/titanium-entd.conf"
    )
    seccomp_path = (
        REPO_ROOT
        / "overlay-amd64-titanium/chromeos-base/titaniumos-entd/files/titanium-entd-seccomp.policy"
    )
    if not conf_path.is_file() or not seccomp_path.is_file():
        return
    conf = conf_path.read_text(encoding="utf-8")
    for token in (
        "/var/lib/titaniumos-ent/enrolled.json",
        "-u titanium-ent -g titanium-ent",
        "-c 0",
        "-n",
        "--uts",
        "-S /usr/share/policy/titanium-entd-seccomp.policy",
    ):
        if token not in conf:
            errors.append(f"titanium-entd.conf missing required sandbox token: {token}")
    if "/bin/sh" in conf:
        errors.append("titanium-entd.conf must not reference /bin/sh")

    sec = seccomp_path.read_text(encoding="utf-8")
    for line in (
        "mmap: arg2 in ~PROT_EXEC || arg2 in ~PROT_WRITE",
        "mprotect: arg2 in ~PROT_EXEC || arg2 in ~PROT_WRITE",
        "socket: arg0 == AF_INET || arg0 == AF_INET6 || arg0 == AF_UNIX || arg0 == AF_NETLINK && arg2 == 0",
        "io_uring_setup: return EPERM",
        "io_uring_enter: return EPERM",
        "io_uring_register: return EPERM",
        "bpf: return EPERM",
        "ptrace: return EPERM",
        "kexec_load: return EPERM",
        "kexec_file_load: return EPERM",
        "mount: return EPERM",
        "setuid: return EPERM",
        "capset: return EPERM",
        "execve: return EPERM",
        "execveat: return EPERM",
        "fork: return EPERM",
        "vfork: return EPERM",
    ):
        if line not in sec:
            errors.append(f"titanium-entd-seccomp.policy missing required rule: {line}")


def check_no_ota_test_overrides(errors: list[str]) -> None:
    """The dev-only OTA test CA and offutt.ca hosts override must never be committed to the overlay
    (docs/OTA-E2E-TEST-DESIGN.md section 2). The harness generates both at build time."""
    overlay = REPO_ROOT / "overlay-amd64-titanium"
    marker = b"TitaniumOS OTA Test CA"
    hosts_override = re.compile(rb"^\s*[0-9A-Fa-f:.]+\s+(?:\S+\s+)*(?:[\w.-]+\.)?offutt\.ca\.?(?:\s|$)", re.MULTILINE)
    for path in sorted(overlay.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        if "ota-test-ca" in path.name.lower():
            errors.append(f"{rel}: OTA test CA files must not be committed to the overlay")
            continue
        data = path.read_bytes()
        decoded = b""
        if b"-----BEGIN" in data and b"CERTIFICATE-----" in data:
            for block in re.findall(rb"-----BEGIN [A-Z ]*CERTIFICATE-----(.+?)-----END", data, re.DOTALL):
                try:
                    decoded += base64.b64decode(b"".join(block.split()), validate=True)
                except (binascii.Error, ValueError):
                    pass
        if marker in data or marker in decoded:
            errors.append(f"{rel}: contains the OTA test CA name; it must only exist in the dev test harness")
        if hosts_override.search(data):
            errors.append(f"{rel}: maps offutt.ca in a hosts-style line; update pinning must resolve the real host")


def check_no_private_identifiers(errors: list[str]) -> None:
    """Public repo must not leak private internal project/repo identifiers."""
    terms = (
        "guap" + "-ai",
        "ph" + "oebe",
        "mnemo" + "syne",
        "tar" + "tarus",
    )
    forbidden_re = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in terms) + r")\b", re.IGNORECASE)
    scan_roots = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "docs",
        REPO_ROOT / "scripts",
        REPO_ROOT / "overlay-amd64-titanium",
        REPO_ROOT / "patches",
        REPO_ROOT / "crates",
        REPO_ROOT / ".github",
    ]
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".hypothesis", "target", "node_modules"}
    binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".bin", ".der", ".crt", ".pyc"}

    def _scan_file(path: Path) -> None:
        if path.suffix.lower() in binary_exts or path.is_symlink():
            return
        rel = path.relative_to(REPO_ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return
        for lineno, line in enumerate(text.splitlines(), 1):
            m = forbidden_re.search(line)
            if m:
                errors.append(f"{rel}:{lineno}: forbidden private identifier '{m.group(0)}'")

    for root in scan_roots:
        if root.is_file():
            _scan_file(root)
        elif root.is_dir():
            for path in sorted(root.rglob("*")):
                if any(part in skip_dirs for part in path.parts):
                    continue
                if path.is_file():
                    _scan_file(path)


def main() -> int:
    errors: list[str] = []
    check_required_files(errors)
    check_json_policies(errors)
    check_gn_args(errors)
    check_manifest(errors)
    check_kernel_config(errors)
    check_package_masks_and_profiles(errors)
    check_shell_scripts(errors)
    check_upstart_scripts(errors)
    check_offutt_and_degoogling(errors)
    check_firewall(errors)
    check_pqc_defenses(errors)
    check_signing_key_strength(errors)
    check_patch_series_docs(errors)
    check_overlay_ebuilds(errors)
    check_ci_workflows(errors)
    check_titanium_entd_sandbox(errors)
    check_no_ota_test_overrides(errors)
    check_no_private_identifiers(errors)

    if errors:
        for err in errors:
            fail(err)
        print(f"Verification failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print("[OK] TitaniumOS repository verification passed (JSON policies, GN args, XML manifest, Kconfig, masks/profiles, scripts, Offutt pinning, firewall, PQC, signing key strength, patch SERIES/docs parity, overlay ebuilds, CI workflows, entd sandbox, no OTA test overrides).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
