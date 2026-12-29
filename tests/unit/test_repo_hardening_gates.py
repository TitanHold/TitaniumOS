"""Regression tests for tightened verify-repo.py invariants (SERIES, ebuilds, CI, masks, entd sandbox)."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def _load_verify_repo():
    spec = importlib.util.spec_from_file_location("verify_repo", REPO_ROOT / "scripts/verify-repo.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RepoHardeningGateTests(unittest.TestCase):
    def test_current_repo_passes_all_tightened_gates(self) -> None:
        vr = _load_verify_repo()
        errors: list[str] = []
        vr.check_patch_series_docs(errors)
        vr.check_overlay_ebuilds(errors)
        vr.check_ci_workflows(errors)
        vr.check_titanium_entd_sandbox(errors)
        vr.check_package_masks_and_profiles(errors)
        vr.check_no_private_identifiers(errors)
        self.assertEqual(errors, [])

    def test_private_identifier_gate_detects_leaks(self) -> None:
        vr = _load_verify_repo()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "scripts").mkdir(parents=True)
            (root / "scripts/helper.ps1").write_text('$Project = "guap-ai"\n', encoding="utf-8")
            orig = vr.REPO_ROOT
            try:
                vr.REPO_ROOT = root
                errors: list[str] = []
                vr.check_no_private_identifiers(errors)
                self.assertTrue(any("guap-ai" in e for e in errors))
            finally:
                vr.REPO_ROOT = orig

    def test_series_doc_drift_is_detected(self) -> None:
        vr = _load_verify_repo()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "patches/chromiumos").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "patches/chromiumos/SERIES").write_text(
                "src/platform2 0001-foo.patch\n", encoding="utf-8"
            )
            (root / "patches/chromiumos/0001-foo.patch").write_text("diff\n", encoding="utf-8")
            (root / "docs/ARCHITECTURE.md").write_text(
                "- `src/wrong-repo`: `0001-foo.patch`\n", encoding="utf-8"
            )
            (root / "docs/UPDATES_AND_PATCHING.md").write_text(
                "- `src/platform2`: `0001-foo.patch`\n", encoding="utf-8"
            )
            orig = vr.REPO_ROOT
            try:
                vr.REPO_ROOT = root
                errors: list[str] = []
                vr.check_patch_series_docs(errors)
                self.assertTrue(any("ARCHITECTURE.md" in e and "0001-foo.patch" in e for e in errors))
            finally:
                vr.REPO_ROOT = orig

    def test_overlay_ebuild_gate_rejects_duplicates_and_mit(self) -> None:
        vr = _load_verify_repo()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pkg = root / "overlay-amd64-titanium/chromeos-base/titaniumos-sample"
            pkg.mkdir(parents=True)
            (pkg / "titaniumos-sample-0.1.0-r1.ebuild").write_text('LICENSE="MIT"\n', encoding="utf-8")
            (pkg / "titaniumos-sample-0.1.0-r2.ebuild").write_text('LICENSE="Apache-2.0"\n', encoding="utf-8")
            orig = vr.REPO_ROOT
            try:
                vr.REPO_ROOT = root
                errors: list[str] = []
                vr.check_overlay_ebuilds(errors)
                self.assertTrue(any("expected exactly 1 ebuild" in e for e in errors))
                (pkg / "titaniumos-sample-0.1.0-r2.ebuild").unlink()
                errors.clear()
                vr.check_overlay_ebuilds(errors)
                self.assertTrue(any("Apache-2.0" in e for e in errors))
            finally:
                vr.REPO_ROOT = orig

    def test_ci_workflow_gate_rejects_unpinned_action_and_missing_permissions(self) -> None:
        vr = _load_verify_repo()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "name: bad\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            orig = vr.REPO_ROOT
            try:
                vr.REPO_ROOT = root
                errors: list[str] = []
                vr.check_ci_workflows(errors)
                self.assertTrue(any("permissions:" in e for e in errors))
                self.assertTrue(any("actions/checkout@v4" in e for e in errors))
            finally:
                vr.REPO_ROOT = orig


if __name__ == "__main__":
    unittest.main()
