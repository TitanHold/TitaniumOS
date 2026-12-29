#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Consolidated elevated pre-flight Alpha Gate harness for TitaniumOS Hyper-V Gen 2 and optional USB media.
.DESCRIPTION
    Tracked copy under scripts/hyperv/. PowerShell 5.1-compatible, idempotent helper that checks Hyper-V
    tooling, verifies VM helper scripts, optionally hashes a raw USB image file, and emits a structured
    JSON receipt for release verification. Use -WhatIf for a read-only preview without writing a receipt file.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$VmDir = '',
    [string]$ImagePath = '',
    [string]$ExpectedSha256 = '',
    [string]$ReceiptDir = ''
)

$ErrorActionPreference = 'Stop'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $VmDir) {
    $repoParentVm = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $scriptDir))) 'vm'
    $VmDir = if (Test-Path -LiteralPath $repoParentVm) { $repoParentVm } else { $scriptDir }
}
if (-not $ReceiptDir) {
    $ReceiptDir = $VmDir
}

$utf8NoBom = New-Object System.Text.UTF8Encoding $false
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$checks = New-Object System.Collections.Generic.List[object]

function Add-Check([string]$Name, [bool]$Passed, [string]$Detail) {
    $checks.Add([ordered]@{
        name   = $Name
        passed = $Passed
        detail = $Detail
    })
}

# 1. Hyper-V PowerShell module & service check
$hvModule = Get-Module -ListAvailable -Name Hyper-V | Select-Object -First 1
Add-Check -Name 'hyperv_module' -Passed ($null -ne $hvModule) -Detail $(if ($hvModule) { "version=$($hvModule.Version)" } else { 'Hyper-V module missing' })

$vmms = Get-Service -Name vmms -ErrorAction SilentlyContinue
Add-Check -Name 'hyperv_vmms_service' -Passed ($null -ne $vmms -and $vmms.Status -eq 'Running') -Detail $(if ($vmms) { "status=$($vmms.Status)" } else { 'vmms service not found' })

# 2. VM helper scripts presence & AST check (check VmDir first, fall back to scriptDir)
foreach ($scriptName in @('Setup-TitaniumOS-HyperV.ps1', 'Capture-HyperV-Serial.ps1')) {
    $sp = Join-Path $VmDir $scriptName
    if (-not (Test-Path -LiteralPath $sp)) {
        $sp = Join-Path $scriptDir $scriptName
    }
    if (Test-Path -LiteralPath $sp) {
        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($sp, [ref]$null, [ref]$errs)
        $ok = ($errs.Count -eq 0)
        Add-Check -Name "script_$scriptName" -Passed $ok -Detail "path=$sp parse_errors=$($errs.Count)"
    } else {
        Add-Check -Name "script_$scriptName" -Passed $false -Detail "missing in $VmDir and $scriptDir"
    }
}

# 3. Optional raw image SHA-256 verification
$imageInfo = $null
if ($ImagePath) {
    if (Test-Path -LiteralPath $ImagePath) {
        $actualHash = (Get-FileHash -LiteralPath $ImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $match = if ($ExpectedSha256) { $actualHash -eq $ExpectedSha256.Trim().ToLowerInvariant() } else { $null }
        $checkPassed = if ($null -eq $match) { $true } else { [bool]$match }
        Add-Check -Name 'image_sha256' -Passed $checkPassed -Detail "sha256=$actualHash"
        $imageInfo = [ordered]@{
            path            = $ImagePath
            actual_sha256   = $actualHash
            expected_sha256 = $ExpectedSha256
            matched         = $match
        }
    } else {
        Add-Check -Name 'image_sha256' -Passed $false -Detail "image not found at $ImagePath"
    }
}

$allPassed = (@($checks | Where-Object { -not $_.passed }).Count -eq 0)
$receipt = [ordered]@{
    schema       = 'titaniumos-alpha-gate-v1'
    generated_at = (Get-Date).ToUniversalTime().ToString('o')
    host         = $env:COMPUTERNAME
    all_passed   = $allPassed
    checks       = $checks
    image        = $imageInfo
}

$receiptJson = $receipt | ConvertTo-Json -Depth 6
Write-Output $receiptJson

$receiptPath = Join-Path $ReceiptDir "alpha-gate-receipt-$timestamp.json"
if ($PSCmdlet.ShouldProcess($receiptPath, 'Write TitaniumOS Alpha Gate JSON receipt')) {
    New-Item -ItemType Directory -Force -Path $ReceiptDir | Out-Null
    [IO.File]::WriteAllText($receiptPath, $receiptJson + "`n", $utf8NoBom)
    Write-Output "Receipt written: $receiptPath"
}

if (-not $allPassed) {
    exit 1
}
exit 0
