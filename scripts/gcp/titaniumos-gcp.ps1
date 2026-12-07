<#
.SYNOPSIS
Manages the GCP TitaniumOS builder VM (titaniumos-builder-1), runs builds and KVM verification,
pulls VHDX images over IAP, and archives builds/logs/screenshots into Google Drive.

.DESCRIPTION
Windows PowerShell 5.1 compatible wrapper using gcloud.cmd (avoiding gcloud.ps1 ExecutionPolicy blocks).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "down", "status", "ssh", "sync", "build", "verify", "pull-vhdx", "archive")]
    [string]$Action = "status",
    [string]$Version = "",
    [string]$Project = "guap-ai",
    [string]$Zone = "northamerica-northeast1-b",
    [string]$VmName = "titaniumos-builder-1",
    [string]$DriveRoot = "G:\My Drive\TitaniumOS",
    [string]$BuildLog = "",
    [string]$VerifyDir = "",
    [switch]$WithDebug = $true,
    [switch]$Hyperv = $true,
    [int]$Jobs = 16,
    [switch]$LogsOnly,
    [switch]$DevAutologin = $true
)

$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptDir) -and $MyInvocation.MyCommand.Path) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$vmOutDir = Join-Path (Split-Path -Parent $repoRoot) "vm"

function Invoke-Gcloud {
    param([string[]]$ArgsList)
    & gcloud.cmd @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "gcloud.cmd failed with exit code $LASTEXITCODE"
    }
}

function Ensure-VmRunning {
    $st = (& gcloud.cmd compute instances describe $VmName --project=$Project --zone=$Zone --format="value(status)").Trim()
    if ($st -ne "RUNNING") {
        Write-Host "Starting $VmName ($Project / $Zone)..."
        Invoke-Gcloud @("compute", "instances", "start", $VmName, "--project=$Project", "--zone=$Zone")
        for ($i = 0; $i -lt 15; $i++) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            & gcloud.cmd compute ssh --quiet $VmName --project=$Project --zone=$Zone --tunnel-through-iap --command="true" 2>&1 | Out-Null
            $rc = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($rc -eq 0) { break }
            Start-Sleep -Seconds 3
        }
    }
}

function Invoke-VmSshScript {
    param([string]$ScriptText)
    $id = [Guid]::NewGuid().ToString("N").Substring(0, 10)
    $localSh = Join-Path $env:TEMP "tios-ssh-$id.sh"
    $remoteSh = "/tmp/tios-ssh-$id.sh"
    $wrapped = "#!/usr/bin/env bash`ntrap 'rm -f $remoteSh' EXIT`n" + ($ScriptText -replace "`r`n", "`n").TrimEnd() + "`n"
    [IO.File]::WriteAllText($localSh, $wrapped, (New-Object System.Text.UTF8Encoding $false))
    try {
        & gcloud.cmd compute scp --quiet $localSh "${VmName}:$remoteSh" --project=$Project --zone=$Zone --tunnel-through-iap
        if ($LASTEXITCODE -ne 0) {
            throw "gcloud.cmd scp script failed with exit code $LASTEXITCODE"
        }
        & gcloud.cmd compute ssh --quiet $VmName --project=$Project --zone=$Zone --tunnel-through-iap --command="bash $remoteSh"
        if ($LASTEXITCODE -ne 0) {
            throw "gcloud.cmd ssh failed with exit code $LASTEXITCODE"
        }
    } finally {
        Remove-Item -LiteralPath $localSh -Force -ErrorAction SilentlyContinue
    }
}

switch ($Action) {
    "up" {
        Invoke-Gcloud @("compute", "instances", "start", $VmName, "--project=$Project", "--zone=$Zone")
    }
    "down" {
        Invoke-Gcloud @("compute", "instances", "stop", $VmName, "--project=$Project", "--zone=$Zone")
    }
    "status" {
        Invoke-Gcloud @("compute", "instances", "describe", $VmName, "--project=$Project", "--zone=$Zone", "--format=table(name,status,machineType.basename(),zone.basename(),disks[].source.basename())")
    }
    "ssh" {
        Invoke-Gcloud @("compute", "ssh", $VmName, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
    }
    "sync" {
        Ensure-VmRunning
        $tmpTgz = Join-Path $env:TEMP "titaniumos-sync.tgz"
        if (Test-Path -LiteralPath $tmpTgz) { Remove-Item -LiteralPath $tmpTgz -Force }
        & tar.exe -czf $tmpTgz --exclude=".git" -C $repoRoot .
        if ($LASTEXITCODE -ne 0) { throw "tar.exe failed creating archive" }
        Invoke-Gcloud @("compute", "scp", $tmpTgz, "${VmName}:/tmp/titaniumos-sync.tgz", "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
        Invoke-VmSshScript @"
set -euo pipefail
rm -rf /tmp/tios-unpack
mkdir -p /tmp/tios-unpack
tar -xzf /tmp/titaniumos-sync.tgz -C /tmp/tios-unpack
sudo -u builder mkdir -p /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo
sudo -u builder rsync -a --delete --exclude='.git' /tmp/tios-unpack/ /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/
sudo -u builder chmod +x /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/*.sh /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/*.py /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/*.sh /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/*.py
rm -rf /tmp/tios-unpack /tmp/titaniumos-sync.tgz
"@
        Remove-Item -LiteralPath $tmpTgz -Force
        Write-Host "Synced TitaniumOS working tree to $VmName."
    }
    "build" {
        if ([string]::IsNullOrWhiteSpace($Version)) {
            $Version = (Get-Date).ToUniversalTime().ToString("yyyy.MM.dd") + ".0"
        }
        Ensure-VmRunning
        $dbgFlag = if ($WithDebug) { "--withdebug" } else { "" }
        $hvFlag = if ($Hyperv) { "--hyperv" } else { "" }
        $profileFlag = if ($DevAutologin) { "--dev-autologin" } else { "--profile base" }
        $logPath = "/opt/titaniumos-build/build_${Version}.log"
        Invoke-VmSshScript @"
sudo -u builder bash -lc 'set -euo pipefail; export PATH=/opt/titaniumos-build/depot_tools:/home/builder/.cargo/bin:`$PATH; cd /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo; bash scripts/build-image.sh --cros-root /opt/titaniumos-build/chromiumos --keys-dir /opt/titaniumos-build/keys-dev --version $Version --channel stable $profileFlag $dbgFlag $hvFlag --jobs $Jobs --offutt-ctl /opt/titaniumos-build/offutt/target/release/offutt-ctl --catalog /opt/titaniumos-build/offutt-out/catalog.json --storage-dir /opt/titaniumos-build/offutt-out/payloads 2>&1 | tee $logPath; /opt/titaniumos-build/offutt/target/release/offutt-ctl verify-catalog --catalog /opt/titaniumos-build/offutt-out/catalog.json --pubkey /opt/titaniumos-build/keys-dev/offutt/offutt-ed25519.pub --mldsa87-pubkey /opt/titaniumos-build/keys-dev/offutt/offutt-mldsa87.pub'
"@
    }
    "verify" {
        Ensure-VmRunning
        $imgArg = if (-not [string]::IsNullOrWhiteSpace($Version)) { "--image /opt/titaniumos-build/chromiumos/src/build/images/amd64-titanium/latest/titaniumos-${Version}-amd64-titanium.bin" } else { "" }
        $outArg = if (-not [string]::IsNullOrWhiteSpace($VerifyDir)) { "--out-dir $VerifyDir" } else { "--out-dir /tmp/titaniumos-kvm-verify" }
        Invoke-VmSshScript "sudo -u builder python3 /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/verify-kvm.py --keys-dir /opt/titaniumos-build/keys-dev $imgArg $outArg"
    }
    "pull-vhdx" {
        if ([string]::IsNullOrWhiteSpace($Version)) { throw "-Version is required for pull-vhdx" }
        Ensure-VmRunning
        if (-not (Test-Path -LiteralPath $vmOutDir)) { New-Item -ItemType Directory -Path $vmOutDir -Force | Out-Null }
        $remoteZst = "/tmp/titaniumos-${Version}-amd64-titanium.vhdx.zst"
        $localZst = Join-Path $vmOutDir "titaniumos-${Version}-amd64-titanium.vhdx.zst"
        Invoke-VmSshScript @"
set -euo pipefail
RAW=/opt/titaniumos-build/chromiumos/src/build/images/amd64-titanium/latest/titaniumos-${Version}-amd64-titanium.bin
V=/tmp/tios-${Version}.vhdx
qemu-img convert -f raw -O vhdx -o subformat=dynamic "`$RAW" "`$V"
qemu-img check "`$V"
zstd -T0 -3 -f -q "`$V" -o "$remoteZst"
rm -f "`$V"
"@
        Invoke-Gcloud @("compute", "scp", "${VmName}:$remoteZst", $localZst, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
        Invoke-VmSshScript "rm -f '$remoteZst'"
        Write-Host "Downloaded compressed VHDX to $localZst"
    }
    "archive" {
        if ([string]::IsNullOrWhiteSpace($Version)) { throw "-Version is required for archive" }
        if (-not (Test-Path -LiteralPath $DriveRoot)) { throw "Google Drive archive folder not found: $DriveRoot" }
        Ensure-VmRunning
        $withVhdxFlag = if ($LogsOnly) { "" } else { "--with-vhdx" }
        $logArg = if (-not [string]::IsNullOrWhiteSpace($BuildLog)) { "--log $BuildLog" } else { "--log /opt/titaniumos-build/build_${Version}.log" }
        $vArg = if (-not [string]::IsNullOrWhiteSpace($VerifyDir)) { "--verify-dir $VerifyDir" } else { "--verify-dir /tmp/titaniumos-kvm-verify" }
        $remoteStage = "/tmp/titaniumos-archive-${Version}"
        Invoke-VmSshScript "bash /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/package-build-archive.sh --version $Version $logArg $vArg $withVhdxFlag --out-dir $remoteStage"

        $localStage = Join-Path $env:TEMP "tios-archive-$Version"
        if (Test-Path -LiteralPath $localStage) { Remove-Item -LiteralPath $localStage -Recurse -Force }
        Invoke-Gcloud @("compute", "scp", "--quiet", "--recurse", "${VmName}:$remoteStage", $localStage, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
        Invoke-VmSshScript "rm -rf '$remoteStage'"
        $stagePayload = if (Test-Path -LiteralPath (Join-Path $localStage "builds")) { $localStage } else { Join-Path $localStage "titaniumos-archive-$Version" }

        $tag = "${Version}-gcp-hyperv"
        foreach ($sub in @("builds", "logs", "verification")) {
            $dst = Join-Path (Join-Path $DriveRoot $sub) $tag
            if (-not (Test-Path -LiteralPath $dst)) { New-Item -ItemType Directory -Path $dst -Force | Out-Null }
            $srcSub = Join-Path $stagePayload $sub
            if (Test-Path -LiteralPath $srcSub) {
                Copy-Item -Path (Join-Path $srcSub "*") -Destination $dst -Force -ErrorAction SilentlyContinue
            }
        }
        Remove-Item -LiteralPath $localStage -Recurse -Force
        $indexFile = Join-Path $DriveRoot "INDEX.md"
        if (Test-Path -LiteralPath $indexFile) {
            $shaLine = ""
            $manifestFile = Join-Path (Join-Path (Join-Path $DriveRoot "builds") $tag) "build-manifest.json"
            $gitSha = "unknown"
            if (Test-Path -LiteralPath $manifestFile) {
                try {
                    $mObj = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
                    if ($mObj.git_commit) { $gitSha = ($mObj.git_commit).Substring(0, [Math]::Min(12, $mObj.git_commit.Length)) }
                } catch {}
            }
            $utcDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
            $row = "| ``$tag`` | GCP ``$VmName`` | $utcDate | ``$gitSha`` | - | KVM verified | Archived via titaniumos-gcp.ps1 |"
            $existingIdx = Get-Content -LiteralPath $indexFile -Raw -Encoding UTF8
            $lines = @($existingIdx -split "`r?`n" | Where-Object { $_ -notmatch ("^\|\s*``" + [Regex]::Escape($tag) + "``\s*\|") })
            $updatedIdx = (($lines -join "`n").TrimEnd() + "`n" + $row + "`n")
            [IO.File]::WriteAllText($indexFile, $updatedIdx, (New-Object System.Text.UTF8Encoding $false))
        }
        Write-Host "Archived $tag into $DriveRoot"
    }
}
