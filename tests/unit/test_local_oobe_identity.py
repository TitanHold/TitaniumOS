#!/usr/bin/env python3
"""Unit tests for Wave 1 (PATCH-IDENT-ASH) local OOBE identity & autologin isolation."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PATCH_0008 = REPO_ROOT / "patches/chromiumos/0008-titaniumos-autologin-session.patch"
PATCH_0013 = REPO_ROOT / "patches/chromiumos/0013-chromium-local-oobe-identity.patch"
SERIES = REPO_ROOT / "patches/chromiumos/SERIES"
BUILD_IMAGE = REPO_ROOT / "scripts/build-image.sh"
BASE_DEFAULTS = REPO_ROOT / "overlay-amd64-titanium/profiles/base/make.defaults"
AUDIT_CONF = (
    REPO_ROOT
    / "overlay-amd64-titanium/chromeos-base/titaniumos-hardening/files/titaniumos-hardening-audit.conf"
)

LOCAL_USERNAME_RE = re.compile(r"^[a-z0-9._-]{1,32}$")


def normalize_local_email(raw: str) -> str:
    """Reference mirror of NormalizeTitaniumLocalEmail in patch 0013."""
    user = raw.strip().lower()
    if user.endswith("@titaniumos.local"):
        user = user[: -len("@titaniumos.local")]
    if not LOCAL_USERNAME_RE.match(user):
        raise ValueError(f"invalid local username: {raw!r}")
    if ".." in user or "/" in user or "\\" in user:
        raise ValueError(f"path traversal rejected: {raw!r}")
    return f"{user}@titaniumos.local"


class TestLocalOobeIdentityPatches(unittest.TestCase):
    def test_patch_files_exist_and_are_lf_bom_free(self) -> None:
        for path in (PATCH_0008, PATCH_0013):
            self.assertTrue(path.is_file(), f"Missing patch: {path}")
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            self.assertNotIn(b"\r", raw, f"CRLF detected in {path}")

    def test_patch_0013_security_tokens(self) -> None:
        text = PATCH_0013.read_text(encoding="utf-8")
        for token in (
            "@titaniumos.local",
            "HandleCompleteLocalAccountSetup",
            "kTitaniumLocalMinPasswordLen = 12",
            "kCryptohomeLocalPasswordKeyLabel",
            "SetPasswordFactor",
            "AddPinFactor",
            "AUTH_FLOW_OFFLINE",
            "IsEnterpriseManaged",
            "switches::kDisableGaiaServices",
            '"disable-speech-synthesis-api"',
            "chromevox_hint_detector_",
        ):
            self.assertIn(token, text, f"0013 missing required token: {token}")
        added_code = "\n".join(
            ln[1:]
            for ln in text.splitlines()
            if ln.startswith("+") and not ln.startswith("+++") and not ln[1:].lstrip().startswith("//")
        )
        self.assertNotIn("AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY", added_code)
        self.assertNotIn("AddRecoveryFactor", added_code)

    def test_patch_0008_gates_autologin_on_helper(self) -> None:
        text = PATCH_0008.read_text(encoding="utf-8")
        self.assertIn("/usr/libexec/titaniumos/autologin-prepare", text)
        self.assertIn("base::PathExists", text)

    def test_series_lists_0001_to_0013_in_order(self) -> None:
        entries = [
            ln.strip()
            for ln in SERIES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(entries), 13, f"Expected 13 entries in SERIES, got {len(entries)}")
        self.assertIn("src/third_party/chromium/src 0013-chromium-local-oobe-identity.patch", entries)
        self.assertIn("src/platform2 0008-titaniumos-autologin-session.patch", entries)
        idx_0004 = entries.index("src/third_party/chromium/src 0004-chromium-vanadium-hardening.patch")
        idx_0013 = entries.index("src/third_party/chromium/src 0013-chromium-local-oobe-identity.patch")
        self.assertLess(idx_0004, idx_0013)

    def test_build_image_discovers_all_chromium_patches_from_series(self) -> None:
        text = BUILD_IMAGE.read_text(encoding="utf-8")
        self.assertIn("CHROME_PATCHES=()", text)
        self.assertIn('p_target}" == "src/third_party/chromium/src"', text)
        self.assertIn('chrome_hash_inputs=("${CHROME_PATCHES[@]}")', text)

    def test_base_profile_excludes_autologin_and_insecure_tpm(self) -> None:
        text = BASE_DEFAULTS.read_text(encoding="utf-8")
        tokens: list[str] = []
        for ln in text.splitlines():
            s = ln.strip()
            if s.startswith("USE="):
                rhs = s.split("=", 1)[1].strip().strip('"').strip("'")
                tokens.extend(t for t in rhs.split() if t != "${USE}")
        self.assertNotIn("titaniumos_autologin", tokens)
        self.assertNotIn("tpm_insecure_fallback", tokens)
        self.assertIn("-titaniumos_autologin", tokens)
        self.assertIn("-tpm_insecure_fallback", tokens)

    def test_audit_conf_checks_autologin_owner_key_and_sockets(self) -> None:
        text = AUDIT_CONF.read_text(encoding="utf-8")
        for token in (
            "AUDIT autologin_prepare=",
            "AUDIT owner_key_present=",
            "AUDIT outbound_sockets=",
            "/var/lib/devicesettings/owner.key",
            "ss -Htun 2>/dev/null | awk '$2 ~ /^(ESTAB|SYN-SENT)$/ && $6 !~ /^(127\\.|\\[::1\\]|::1)/",
        ):
            self.assertIn(token, text, f"titaniumos-hardening-audit.conf missing {token}")

    def test_local_username_normalization_contract(self) -> None:
        self.assertEqual(normalize_local_email("Owner"), "owner@titaniumos.local")
        self.assertEqual(
            normalize_local_email("  alice.smith_1-test@titaniumos.local "),
            "alice.smith_1-test@titaniumos.local",
        )
        for bad in (
            "",
            "   ",
            "../root",
            "a/b",
            "a\\b",
            "user..name",
            "user@example.com",
            "user name",
            "a" * 33,
            "root;rm -rf /",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                normalize_local_email(bad)


if __name__ == "__main__":
    unittest.main()
