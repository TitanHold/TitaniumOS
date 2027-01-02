#!/usr/bin/env python3
"""Unit tests for GCP ephemeral builder guards (bootstrap-gcp.sh and titaniumos-gcp.ps1)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_SH = REPO_ROOT / "scripts/bootstrap-gcp.sh"
GCP_PS1 = REPO_ROOT / "scripts/gcp/titaniumos-gcp.ps1"


def _have_host_bash() -> bool:
    if not shutil.which("bash"):
        return False
    return (
        subprocess.run(
            ["bash", "-c", 'test -f "$1"', "_", __file__], capture_output=True
        ).returncode
        == 0
    )


class GcpEphemeralGuardsTests(unittest.TestCase):
    def test_bootstrap_watchdog_contract_and_usage(self) -> None:
        text = BOOTSTRAP_SH.read_text(encoding="utf-8")
        self.assertIn("--idle-shutdown-minutes <N>", text)
        for token in (
            r"\bcros_sdk\b",
            r"\bemerge\b",
            r"\bsync_chrome\b",
            r"\bgclient\b",
            r"\boffutt-ctl\b",
            r"\bsftp-server\b",
            r"refresh-dev-catalog\.sh",
            r"ota_e2e_stage\.py",
            r"(^|[[:space:]/])repo([[:space:]]|$)",
            "who 2>/dev/null | grep -qE '[[:space:]]pts/'",
            r"^[1-9][0-9]*$",
        ):
            self.assertIn(token, text, f"Missing expected watchdog guard: {token}")

        if _have_host_bash():
            subprocess.run(["bash", "-n", str(BOOTSTRAP_SH)], check=True)
            help_res = subprocess.run(
                ["bash", str(BOOTSTRAP_SH), "--help"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("--idle-shutdown-minutes <N>", help_res.stdout)
            for bad in ("0", "-5", "abc", "10081", "999999"):
                bad_res = subprocess.run(
                    ["bash", str(BOOTSTRAP_SH), "--idle-shutdown-minutes", bad],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(bad_res.returncode, 2, f"Expected exit 2 for {bad!r}")

    def test_titaniumos_gcp_ps1_helpers_in_ps51(self) -> None:
        ps_exe = shutil.which("powershell.exe") or shutil.which("powershell")
        if not ps_exe:
            self.skipTest("powershell.exe not available on this host")

        ps_driver = rf"""
$ErrorActionPreference = 'Stop'
$path = '{str(GCP_PS1).replace("'", "''")}'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) {{ throw "AST errors: $($errors.Count)" }}

$wanted = @('Get-DiskMonthlyRateUsdPerGb', 'Test-GcloudNotFoundError', 'Resolve-ExtraDiskNames', 'Write-DiskBillingWarning')
$funcs = $ast.FindAll({{
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name
}}, $true)
if ($funcs.Count -ne $wanted.Count) {{ throw "Expected $($wanted.Count) functions, got $($funcs.Count)" }}

function Assert-ProjectConfigured {{}}
$Project = 'test-proj'
foreach ($f in $funcs) {{ . ([ScriptBlock]::Create($f.Extent.Text)) }}

# 1. Not-found matching must reject 403/500 even if project ID contains '404'
if (-not (Test-GcloudNotFoundError "ERROR: (gcloud.compute.instances.describe) Could not fetch resource: - The resource 'projects/p/zones/z/instances/vm' was not found")) {{ throw 'Expected 404 match' }}
if (-not (Test-GcloudNotFoundError "HTTPError 404: Resource not found")) {{ throw 'Expected HTTPError 404 match' }}
if (Test-GcloudNotFoundError "HTTPError 403: Permission denied on projects/proj-404/instances/vm") {{ throw 'False positive on 403 containing 404' }}
if (Test-GcloudNotFoundError "HTTPError 500: Internal error on projects/proj-404/instances/vm") {{ throw 'False positive on 500 containing 404' }}

# 2. ExtraDiskNames splitting, dedup, and GCE regex validation
$resolved = Resolve-ExtraDiskNames @('disk-alpha, disk-beta', 'disk-alpha', '  ')
if (($resolved -join ',') -ne 'disk-alpha,disk-beta') {{ throw "Unexpected resolved disks: $($resolved -join ',')" }}
$rejected = $false
try {{ $null = Resolve-ExtraDiskNames @('../bad-disk') }} catch {{ $rejected = $true }}
if (-not $rejected) {{ throw 'Expected invalid GCE disk name to throw' }}

# 3. Write-DiskBillingWarning across empty, [], whitespace [\n], 1 disk, 2 disks, malformed JSON
$global:MockJson = ''
$global:MockRc = 0
function gcloud.cmd {{
    $global:LASTEXITCODE = $global:MockRc
    return $global:MockJson
}}

foreach ($emptyCase in @('', '[]', "[`n  `n]")) {{
    $global:MockJson = $emptyCase
    $out = (Write-DiskBillingWarning 6>&1 | Out-String)
    if ($out -notmatch 'PERSISTENT_DISKS_NONE') {{ throw "Expected PERSISTENT_DISKS_NONE for empty case, got: $out" }}
}}

$global:MockJson = '[{{"name":"d1","sizeGb":"400","type":"zones/z/diskTypes/pd-ssd","zone":"zones/northamerica-northeast1-b"}}]'
$o1 = (Write-DiskBillingWarning 3>&1 6>&1 | Out-String)
if ($o1 -notmatch 'd1.*400 GB pd-ssd' -or $o1 -notmatch '1 disk\(s\), 400 GB') {{ throw "Single-disk mismatch: $o1" }}

$global:MockJson = '[{{"name":"d1","sizeGb":"400","type":"zones/z/diskTypes/pd-ssd","zone":"zones/northamerica-northeast1-b"}},{{"name":"d2","sizeGb":"100","type":"zones/z/diskTypes/pd-balanced","zone":"zones/northamerica-northeast1-b"}}]'
$o2 = (Write-DiskBillingWarning 3>&1 6>&1 | Out-String)
if ($o2 -notmatch 'd1.*400 GB pd-ssd' -or $o2 -notmatch 'd2.*100 GB pd-balanced' -or $o2 -notmatch '2 disk\(s\), 500 GB') {{
    throw "Multi-disk mismatch: $o2"
}}

$global:MockJson = '{{not valid json'
$oBad = (Write-DiskBillingWarning 3>&1 6>&1 | Out-String)
if ($oBad -notmatch 'Could not parse') {{ throw "Expected parse warning, got: $oBad" }}

Write-Output 'PS51_HELPERS_OK'
"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ps1", encoding="utf-8", delete=False
        ) as tf:
            tf.write(ps_driver)
            driver_path = Path(tf.name)
        try:
            res = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(driver_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("PS51_HELPERS_OK", res.stdout)
        finally:
            driver_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
