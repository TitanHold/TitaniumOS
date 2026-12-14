#!/usr/bin/env python3
"""Unit tests for scripts/gcp/ota_e2e_stage.py (v2 PQC message builder and CLI guards)."""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE_PY = REPO_ROOT / "scripts/gcp/ota_e2e_stage.py"
VERIFY_KVM_PY = REPO_ROOT / "scripts/gcp/verify-kvm.py"


def _load_stage():
    spec = importlib.util.spec_from_file_location("ota_e2e_stage", str(STAGE_PY))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OtaE2eStageTests(unittest.TestCase):
    def test_build_offutt_v2_pqc_message_layout_and_normalization(self) -> None:
        mod = _load_stage()
        sha256 = hashlib.sha256(b"payload").digest()
        sha512 = hashlib.sha512(b"payload").digest()
        msg = mod.build_offutt_v2_pqc_message(
            sha256,
            sha512,
            123456,
            "{717a4105-a3d6-46e2-9e41-717a41050001}",
            "AMD64-TITANIUM",
            "STABLE",
            "2026.12.14.1",
            "",
        )
        prefix = b"offutt-payload-pqc-v2:"
        self.assertTrue(msg.startswith(prefix))
        off = len(prefix)
        self.assertEqual(msg[off : off + 32], sha256)
        off += 32
        self.assertEqual(msg[off : off + 64], sha512)
        off += 64
        self.assertEqual(struct.unpack("<Q", msg[off : off + 8])[0], 123456)
        off += 8

        expected_fields = [
            b"{717A4105-A3D6-46E2-9E41-717A41050001}",
            b"amd64-titanium",
            b"stable",
            b"2026.12.14.1",
            b"",
        ]
        for exp in expected_fields:
            flen = struct.unpack("<H", msg[off : off + 2])[0]
            off += 2
            self.assertEqual(msg[off : off + flen], exp)
            off += flen
        self.assertEqual(off, len(msg))

    def test_verify_kvm_ota_e2e_rejects_non_dev_profile(self) -> None:
        src = VERIFY_KVM_PY.read_text(encoding="utf-8")
        self.assertIn('if args.profile != "dev-autologin":', src)
        self.assertIn("SECURITY ERROR: --ota-e2e is restricted to --profile dev-autologin.", src)


if __name__ == "__main__":
    unittest.main()
