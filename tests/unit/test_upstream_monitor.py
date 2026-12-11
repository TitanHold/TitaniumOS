#!/usr/bin/env python3
"""Unit tests for TitaniumOS upstream fork registry, hardware baseline, and CVE monitor (WS-2.4)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import textwrap
import unittest
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:  # pragma: no cover - optional on non-CI developer workstations
    yaml = None  # type: ignore[assignment]

STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
UPSTREAM_SOURCES_JSON = REPO_ROOT / "scripts/upstream-sources.json"
HARDWARE_BASELINE_JSON = REPO_ROOT / "scripts/hardware-baseline.json"
UPSTREAM_MONITOR_YML = REPO_ROOT / ".github/workflows/upstream-monitor.yml"
CI_YML = REPO_ROOT / ".github/workflows/ci.yml"
FUZZ_NIGHTLY_YML = REPO_ROOT / ".github/workflows/fuzz-nightly.yml"


def triage_kernel_cve_records(
    cve_records: list[dict],
    excluded_prefixes: tuple[str, ...],
    enabled_driver_prefixes: tuple[str, ...] = (),
) -> tuple[int, list[str]]:
    """Mirror .github/workflows/upstream-monitor.yml vulns.git programFiles triage rules."""
    skipped_count = 0
    hits: list[str] = []
    for idx, data in enumerate(cve_records):
        cid = data.get("cveMetadata", {}).get("cveId", f"CVE-TEST-{idx}")
        affected = data.get("containers", {}).get("cna", {}).get("affected", [])
        pfiles = [pf for aff in affected for pf in aff.get("programFiles", [])]
        if pfiles and all(pf.startswith(excluded_prefixes) for pf in pfiles):
            skipped_count += 1
            continue
        hw_tag = ""
        if enabled_driver_prefixes and any(pf.startswith(enabled_driver_prefixes) for pf in pfiles):
            hw_tag = "[HW-BASELINE] "
        hits.append(f"{hw_tag}{cid} ({', '.join(pfiles[:3]) or 'no-programFiles'})")
    return skipped_count, hits


def parse_feed_titles(raw: bytes, limit: int = 5) -> list[str]:
    """Mirror Atom/RSS title parser in upstream-monitor.yml."""
    root = ET.fromstring(raw)
    titles: list[str] = []
    for tag in ("{http://www.w3.org/2005/Atom}entry", "item"):
        for node in root.findall(f".//{tag}"):
            tnode = node.find("{http://www.w3.org/2005/Atom}title")
            if tnode is None:
                tnode = node.find("title")
            if tnode is not None and tnode.text:
                titles.append(tnode.text.strip())
            if len(titles) >= limit:
                return titles
    return titles


class UpstreamMonitorTests(unittest.TestCase):
    def test_upstream_sources_registry_schema_and_archived_flags(self) -> None:
        self.assertTrue(UPSTREAM_SOURCES_JSON.is_file(), "Missing scripts/upstream-sources.json")
        raw_bytes = UPSTREAM_SOURCES_JSON.read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM prohibited")
        self.assertNotIn(b"\r\n", raw_bytes, "CRLF prohibited")

        reg = json.loads(raw_bytes.decode("utf-8"))
        self.assertEqual(reg.get("schema_version"), 1)

        upstreams = reg.get("upstreams", [])
        cvefeeds = reg.get("cvefeeds", [])
        excluded = reg.get("excluded_kernel_prefixes", [])
        self.assertIsInstance(upstreams, list)
        self.assertIsInstance(cvefeeds, list)
        self.assertIsInstance(excluded, list)

        upstream_ids = [u["id"] for u in upstreams]
        self.assertEqual(len(upstream_ids), len(set(upstream_ids)), "Duplicate upstream IDs")
        by_upstream = {u["id"]: u for u in upstreams}

        required_active = {
            "overlay-reven",
            "openFyde",
            "Brunch",
            "ThoriumOS",
            "JemaOS",
            "linux-surface",
            "chromebook-linux-audio",
        }
        required_archived = {"eupnea-project", "WayneOS"}
        self.assertTrue(required_active.issubset(by_upstream))
        self.assertTrue(required_archived.issubset(by_upstream))

        for uid in required_active:
            self.assertIs(by_upstream[uid].get("poll"), True, f"{uid} must be actively polled")
        for aid in required_archived:
            self.assertIs(by_upstream[aid].get("poll"), False, f"Archived {aid} must have poll=false")
            self.assertEqual(by_upstream[aid].get("status"), "archived")

        feed_ids = [f["id"] for f in cvefeeds]
        self.assertEqual(len(feed_ids), len(set(feed_ids)), "Duplicate cvefeed IDs")
        by_feed = {f["id"]: f for f in cvefeeds}
        required_feeds = {
            "chromeos-chromiumdash",
            "chrome-releases-atom",
            "linux-cna-vulns-git",
            "linux-cve-announce-atom",
            "linux-firmware-atom",
            "linux-firmware-osv",
            "intel-microcode-atom",
            "cvelistv5-hardware-cnas",
            "cisa-kev",
            "mesa-releases-atom",
            "gentoo-glsa-rss",
            "vanadium-releases-atom",
            "hardened-malloc-releases-atom",
            "github-advisory-db",
        }
        self.assertTrue(required_feeds.issubset(by_feed))
        self.assertEqual(by_feed["linux-firmware-osv"].get("type"), "osv-querybatch")
        self.assertTrue(
            {"intel", "amd", "nvidia", "realtek", "mediatek", "qualcomm", "broadcom"}.issubset(
                set(by_feed["cvelistv5-hardware-cnas"].get("cnas", []))
            )
        )

        for entry in upstreams + cvefeeds:
            for url_key in ("url", "feed_url", "repo_url"):
                if url_key in entry:
                    self.assertTrue(
                        entry[url_key].startswith("https://"),
                        f"{entry['id']} {url_key} must use https://: {entry[url_key]}",
                    )

        for must_exclude in (
            "fs/io_uring/",
            "mm/userfaultfd.c",
            "net/bluetooth/",
            "drivers/bluetooth/",
            "drivers/thunderbolt/",
            "drivers/usb/usb4/",
            "drivers/media/usb/uvc/",
            "drivers/staging/",
            "fs/debugfs/",
        ):
            self.assertIn(must_exclude, excluded)

    def test_hardware_baseline_structure_and_exclusions(self) -> None:
        self.assertTrue(
            HARDWARE_BASELINE_JSON.is_file(),
            "Missing scripts/hardware-baseline.json (generated from ROOT-A in WS-2.5)",
        )
        raw_bytes = HARDWARE_BASELINE_JSON.read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM prohibited")
        self.assertNotIn(b"\r\n", raw_bytes, "CRLF prohibited")

        hb = json.loads(raw_bytes.decode("utf-8"))
        self.assertEqual(hb.get("schema_version"), 1)
        self.assertEqual(hb.get("board"), "amd64-titanium")
        self.assertTrue(hb.get("release_version"))

        kernel = hb.get("kernel", {})
        self.assertEqual(kernel.get("package"), "sys-kernel/chromeos-kernel-6_6")
        self.assertTrue(kernel.get("version"))
        self.assertIs(kernel.get("module_sig_force"), True)
        self.assertEqual(kernel.get("module_sig_hash"), "sha512")

        ucode = hb.get("microcode", {})
        self.assertIs(ucode.get("builtin_intel_ucode"), True)
        self.assertIs(ucode.get("builtin_amd_ucode"), True)
        self.assertGreater(ucode.get("intel_ucode_files_count", 0), 0)
        self.assertGreater(len(ucode.get("amd_ucode_files", [])), 0)

        gfx = hb.get("graphics", {})
        self.assertEqual(gfx.get("mesa_package"), "media-libs/mesa-reven")
        for card in ("amdgpu", "intel", "iris", "llvmpipe", "nouveau", "radeon", "virgl", "vmware"):
            self.assertIn(card, gfx.get("video_cards", []))

        audio = hb.get("audio", {})
        self.assertEqual(audio.get("alsa_ucm_package"), "media-libs/alsa-ucm-conf")
        self.assertIs(audio.get("upstream_ucm2"), True)

        kmods = hb.get("kernel_modules", {})
        mod_list = kmods.get("modules", [])
        self.assertIsInstance(mod_list, list)
        self.assertGreater(len(mod_list), 10)
        self.assertEqual(kmods.get("total_count"), len(mod_list))
        self.assertEqual(kmods.get("unsigned_count"), 0)

        # Tier 2 exclusions: zero Bluetooth, Thunderbolt/USB4, or UVC camera modules in ROOT-A
        forbidden_mod_substrings = ("/bluetooth/", "btusb", "/thunderbolt/", "uvcvideo")
        for mpath in mod_list:
            for bad in forbidden_mod_substrings:
                self.assertNotIn(bad, mpath, f"Excluded Tier 2 module shipped in ROOT-A: {mpath}")

        fw = hb.get("firmware", {})
        fw_files = fw.get("files", [])
        self.assertIsInstance(fw_files, list)
        self.assertGreater(len(fw_files), 20)
        self.assertEqual(fw.get("total_files"), len(fw_files))
        for fpath in fw_files:
            self.assertFalse(
                fpath.startswith(("rtl_bt/", "intel/ibt-", "intel/ipu/")),
                f"Excluded Tier 2 Bluetooth/IPU camera firmware shipped in ROOT-A: {fpath}",
            )

        drv_prefixes = hb.get("enabled_driver_prefixes", [])
        excl_prefixes = tuple(hb.get("excluded_kernel_prefixes", []))
        self.assertGreater(len(drv_prefixes), 10)
        for dp in drv_prefixes:
            self.assertFalse(
                dp.startswith(excl_prefixes),
                f"enabled_driver_prefixes entry '{dp}' conflicts with excluded_kernel_prefixes",
            )

    def test_vulns_git_program_files_filtering_and_hw_baseline_tagging(self) -> None:
        reg = json.loads(UPSTREAM_SOURCES_JSON.read_text(encoding="utf-8"))
        excl = tuple(reg["excluded_kernel_prefixes"])
        enabled = (
            "drivers/net/wireless/intel/iwlwifi/",
            "drivers/gpu/drm/amd/amdgpu/",
            "sound/soc/sof/",
            "drivers/hv/",
        )

        synthetic_cves = [
            # 1. Purely excluded subsystem (io_uring) -> skipped
            {
                "cveMetadata": {"cveId": "CVE-2026-10001"},
                "containers": {
                    "cna": {
                        "affected": [
                            {"programFiles": ["io_uring/io_uring.c", "fs/io_uring/rw.c"]}
                        ]
                    }
                },
            },
            # 2. Purely excluded Tier 2 subsystem (Bluetooth + UVC) -> skipped
            {
                "cveMetadata": {"cveId": "CVE-2026-10002"},
                "containers": {
                    "cna": {
                        "affected": [
                            {
                                "programFiles": [
                                    "drivers/bluetooth/btusb.c",
                                    "net/bluetooth/hci_core.c",
                                    "drivers/media/usb/uvc/uvc_driver.c",
                                ]
                            }
                        ]
                    }
                },
            },
            # 3. Mixed excluded + core kernel mm/ -> MUST NOT be skipped
            {
                "cveMetadata": {"cveId": "CVE-2026-10003"},
                "containers": {
                    "cna": {
                        "affected": [
                            {"programFiles": ["fs/debugfs/file.c", "mm/page_alloc.c"]}
                        ]
                    }
                },
            },
            # 4. Enabled hardware driver prefix -> retained AND tagged [HW-BASELINE]
            {
                "cveMetadata": {"cveId": "CVE-2026-10004"},
                "containers": {
                    "cna": {
                        "affected": [
                            {
                                "programFiles": [
                                    "drivers/net/wireless/intel/iwlwifi/mvm/mac80211.c"
                                ]
                            }
                        ]
                    }
                },
            },
            # 5. Empty programFiles -> conservatively retained (never silently dropped)
            {
                "cveMetadata": {"cveId": "CVE-2026-10005"},
                "containers": {"cna": {"affected": [{"programFiles": []}]}},
            },
        ]

        skipped, hits = triage_kernel_cve_records(synthetic_cves, excl, enabled)
        self.assertEqual(skipped, 2)
        self.assertEqual(len(hits), 3)
        self.assertTrue(any("CVE-2026-10003" in h and not h.startswith("[HW-BASELINE]") for h in hits))
        self.assertTrue(any(h.startswith("[HW-BASELINE] CVE-2026-10004") for h in hits))
        self.assertTrue(any("CVE-2026-10005 (no-programFiles)" in h for h in hits))

    def test_upstream_monitor_workflow_contract_and_embedded_python(self) -> None:
        if yaml is None:
            if STRICT:
                self.fail("PyYAML missing under TITANIUMOS_TEST_STRICT=1")
            self.skipTest("PyYAML not installed")
        self.assertTrue(UPSTREAM_MONITOR_YML.is_file())
        raw_txt = UPSTREAM_MONITOR_YML.read_text(encoding="utf-8")
        wf = yaml.safe_load(raw_txt)

        self.assertEqual(wf.get("permissions"), {"contents": "read"})
        triggers = wf.get("on") or wf.get(True) or {}
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)

        monitor_job = wf["jobs"]["monitor"]
        self.assertLessEqual(monitor_job["timeout-minutes"], 15)

        run_blocks = [s["run"] for s in monitor_job["steps"] if "run" in s]
        self.assertTrue(run_blocks, "Expected run step in upstream-monitor.yml")
        m = re.search(r"python3 - <<'PY'\n(.*?)\n\s*PY\s*$", run_blocks[0], re.S)
        self.assertIsNotNone(m, "Embedded Python heredoc not found in upstream-monitor.yml")
        py_src = textwrap.dedent(m.group(1))
        compile(py_src, str(UPSTREAM_MONITOR_YML), "exec")

        atom_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom">'
            b"<entry><title>hardened_malloc 14</title></entry>"
            b"<entry><title>hardened_malloc 13</title></entry>"
            b"</feed>"
        )
        rss_xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b"<rss version='2.0'><channel>"
            b"<item><title>GLSA-202612-01: Mesa</title></item>"
            b"</channel></rss>"
        )
        self.assertEqual(parse_feed_titles(atom_xml, limit=1), ["hardened_malloc 14"])
        self.assertEqual(parse_feed_titles(rss_xml, limit=2), ["GLSA-202612-01: Mesa"])

    def test_ci_and_fuzz_workflows_install_pyyaml_and_declare_permissions(self) -> None:
        if yaml is None:
            if STRICT:
                self.fail("PyYAML missing under TITANIUMOS_TEST_STRICT=1")
            self.skipTest("PyYAML not installed")
        for wf_path in (CI_YML, FUZZ_NIGHTLY_YML):
            self.assertTrue(wf_path.is_file(), f"Missing workflow file: {wf_path}")
            raw_bytes = wf_path.read_bytes()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM prohibited in {wf_path}")
            self.assertNotIn(b"\r\n", raw_bytes, f"CRLF prohibited in {wf_path}")

            wf = yaml.safe_load(raw_bytes.decode("utf-8"))
            self.assertEqual(wf.get("permissions"), {"contents": "read"}, f"{wf_path} must declare top-level contents: read")

            jobs = wf.get("jobs", {})
            self.assertTrue(jobs, f"{wf_path} must define jobs")
            pip_runs = [
                step.get("run", "")
                for job in jobs.values()
                for step in job.get("steps", [])
                if "pip install" in step.get("run", "")
            ]
            self.assertTrue(pip_runs, f"{wf_path} missing pip install step")
            self.assertTrue(
                any("pyyaml" in run_cmd for run_cmd in pip_runs),
                f"{wf_path} pip install step must install pyyaml",
            )


if __name__ == "__main__":
    unittest.main()
