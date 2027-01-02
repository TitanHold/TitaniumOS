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
    [ValidateSet("up", "down", "status", "ssh", "sync", "build", "verify", "pull-vhdx", "archive", "destroy")]
    [string]$Action = "status",
    [string]$Version = "",
    [string]$Project = $(if ($env:TITANIUMOS_GCP_PROJECT) { $env:TITANIUMOS_GCP_PROJECT } else { "" }),
    [string]$Zone = "northamerica-northeast1-b",
    [string]$VmName = "titaniumos-builder-1",
    [string]$DriveRoot = "G:\My Drive\TitaniumOS",
    [string]$BuildLog = "",
    [string]$VerifyDir = "",
    [ValidateSet("base", "appliance", "dev-autologin")]
    [string]$Profile = "dev-autologin",
    [ValidateSet("", "base", "appliance", "dev-autologin")]
    [string]$VerifyProfile = "",
    [switch]$NoDebug,
    [switch]$Hyperv = $true,
    [int]$Jobs = 8,
    [switch]$LogsOnly,
    [switch]$TestVerityTamper,
    [switch]$Swtpm,
    [switch]$Extract,
    [int]$KeepVersions = 0,
    [switch]$AutoShutdown,
    [switch]$ConfirmDestroy,
    [string[]]$ExtraDiskNames = @()
)

$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptDir) -and $MyInvocation.MyCommand.Path) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$vmOutDir = Join-Path (Split-Path -Parent $repoRoot) "vm"

function ConvertTo-PosixSingleQuoted {
    param([string]$Value)
    return "'" + $Value.Replace("'", "'`"`'`"`'") + "'"
}

function Assert-SafeVersion {
    param([string]$Ver)
    if ([string]::IsNullOrWhiteSpace($Ver) -or $Ver -notmatch '^[A-Za-z0-9._-]+$' -or $Ver.Contains('..')) {
        throw "Invalid -Version '$Ver': must match ^[A-Za-z0-9._-]+$ without '..'."
    }
}

function Assert-ProjectConfigured {
    if ([string]::IsNullOrWhiteSpace($Project)) {
        throw "Missing GCP project ID. Pass -Project <GCP_PROJECT_ID> or set `$env:TITANIUMOS_GCP_PROJECT."
    }
}

function Invoke-Gcloud {
    param([string[]]$ArgsList)
    Assert-ProjectConfigured
    $finalArgs = @($ArgsList)
    if ($finalArgs -notcontains "--quiet") {
        $finalArgs += "--quiet"
    }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & gcloud.cmd @finalArgs
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) {
        throw "gcloud.cmd failed with exit code $rc"
    }
}

function Start-VmIfStopped {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-ProjectConfigured
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $descOut = (& gcloud.cmd compute instances describe $VmName --project=$Project --zone=$Zone --format="value(status)" --quiet 2>&1)
        $descRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($descRc -ne 0) {
        $descMsg = ($descOut | Out-String).Trim()
        throw "gcloud.cmd describe failed for $VmName ($Project / $Zone) with exit code ${descRc}: $descMsg"
    }
    $st = ($descOut | Out-String).Trim()
    if ($st -ne "RUNNING") {
        if (-not $PSCmdlet.ShouldProcess("$VmName ($Project / $Zone)", "Start Compute Engine VM")) {
            return
        }
        Write-Host "Starting $VmName ($Project / $Zone)..."
        Invoke-Gcloud @("compute", "instances", "start", $VmName, "--project=$Project", "--zone=$Zone", "--quiet")
        $sshReady = $false
        for ($i = 0; $i -lt 15; $i++) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            & gcloud.cmd compute ssh --quiet $VmName --project=$Project --zone=$Zone --tunnel-through-iap --command="true" 2>&1 | Out-Null
            $rc = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($rc -eq 0) {
                $sshReady = $true
                break
            }
            Start-Sleep -Seconds 3
        }
        if (-not $sshReady) {
            throw "Timed out waiting for SSH readiness on $VmName ($Project / $Zone) after 15 attempts."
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
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & gcloud.cmd compute scp --quiet $localSh "${VmName}:$remoteSh" --project=$Project --zone=$Zone --tunnel-through-iap
            $scpRc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($scpRc -ne 0) {
            throw "gcloud.cmd scp script failed with exit code $scpRc"
        }
        $remoteCmd = "bash " + (ConvertTo-PosixSingleQuoted $remoteSh)
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & gcloud.cmd compute ssh --quiet $VmName --project=$Project --zone=$Zone --tunnel-through-iap --command=$remoteCmd
            $sshRc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($sshRc -ne 0) {
            throw "gcloud.cmd ssh failed with exit code $sshRc"
        }
    } finally {
        Remove-Item -LiteralPath $localSh -Force -ErrorAction SilentlyContinue
    }
}

function Expand-ZstdVhdx {
    param(
        [string]$SourceZst,
        [string]$DestinationVhdx
    )
    $dllCandidates = @(
        "C:\Program Files\Git\ucrt64\bin\libzstd.dll",
        (Join-Path $env:ProgramFiles "Git\ucrt64\bin\libzstd.dll")
    )
    $dllPath = $dllCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if (-not $dllPath) {
        $cmdZstd = Get-Command "libzstd.dll" -ErrorAction SilentlyContinue
        if ($cmdZstd) { $dllPath = $cmdZstd.Source }
    }
    if (-not $dllPath) {
        throw "libzstd.dll not found (expected C:\Program Files\Git\ucrt64\bin\libzstd.dll) for -Extract."
    }

    if (-not ([System.Management.Automation.PSTypeName]"TitaniumOsZstd").Type) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class TitaniumOsZstd {
    [StructLayout(LayoutKind.Sequential)]
    public struct InBuffer {
        public IntPtr src;
        public UIntPtr size;
        public UIntPtr pos;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct OutBuffer {
        public IntPtr dst;
        public UIntPtr size;
        public UIntPtr pos;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibrary(string lpFileName);

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ZSTD_createDCtx();

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern UIntPtr ZSTD_freeDCtx(IntPtr dctx);

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern UIntPtr ZSTD_DStreamInSize();

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern UIntPtr ZSTD_DStreamOutSize();

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern UIntPtr ZSTD_decompressStream(IntPtr zds, ref OutBuffer output, ref InBuffer input);

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern uint ZSTD_isError(UIntPtr code);

    [DllImport("libzstd.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ZSTD_getErrorName(UIntPtr code);

    public static void DecompressFile(string dllPath, string srcPath, string dstPath) {
        if (LoadLibrary(dllPath) == IntPtr.Zero) {
            throw new DllNotFoundException("Failed to load libzstd.dll from: " + dllPath);
        }
        int inCap = checked((int)ZSTD_DStreamInSize().ToUInt64());
        int outCap = checked((int)ZSTD_DStreamOutSize().ToUInt64());
        byte[] inBytes = new byte[inCap];
        byte[] outBytes = new byte[outCap];
        IntPtr dctx = ZSTD_createDCtx();
        if (dctx == IntPtr.Zero) {
            throw new InvalidOperationException("ZSTD_createDCtx failed");
        }
        GCHandle inHandle = GCHandle.Alloc(inBytes, GCHandleType.Pinned);
        GCHandle outHandle = GCHandle.Alloc(outBytes, GCHandleType.Pinned);
        try {
            using (FileStream fsIn = File.OpenRead(srcPath))
            using (FileStream fsOut = File.Create(dstPath)) {
                UIntPtr lastRet = UIntPtr.Zero;
                int bytesRead;
                while ((bytesRead = fsIn.Read(inBytes, 0, inCap)) > 0) {
                    InBuffer inBuf = new InBuffer {
                        src = inHandle.AddrOfPinnedObject(),
                        size = (UIntPtr)(ulong)bytesRead,
                        pos = UIntPtr.Zero
                    };
                    while (inBuf.pos.ToUInt64() < inBuf.size.ToUInt64()) {
                        OutBuffer outBuf = new OutBuffer {
                            dst = outHandle.AddrOfPinnedObject(),
                            size = (UIntPtr)(ulong)outCap,
                            pos = UIntPtr.Zero
                        };
                        lastRet = ZSTD_decompressStream(dctx, ref outBuf, ref inBuf);
                        if (ZSTD_isError(lastRet) != 0) {
                            string err = Marshal.PtrToStringAnsi(ZSTD_getErrorName(lastRet));
                            throw new InvalidDataException("libzstd decompression error: " + err);
                        }
                        int produced = checked((int)outBuf.pos.ToUInt64());
                        if (produced > 0) {
                            fsOut.Write(outBytes, 0, produced);
                        }
                    }
                }
                if (lastRet != UIntPtr.Zero) {
                    throw new InvalidDataException("Truncated zstd stream in: " + srcPath);
                }
            }
        } finally {
            if (inHandle.IsAllocated) inHandle.Free();
            if (outHandle.IsAllocated) outHandle.Free();
            ZSTD_freeDCtx(dctx);
        }
    }
}
"@
    }

    $tmpVhdx = "$DestinationVhdx.tmp"
    if (Test-Path -LiteralPath $tmpVhdx) { Remove-Item -LiteralPath $tmpVhdx -Force }
    try {
        [TitaniumOsZstd]::DecompressFile($dllPath, $SourceZst, $tmpVhdx)
        $hdr = New-Object byte[] 8
        $fs = [IO.File]::OpenRead($tmpVhdx)
        try {
            $readCount = $fs.Read($hdr, 0, 8)
        } finally {
            $fs.Dispose()
        }
        $magic = [Text.Encoding]::ASCII.GetString($hdr, 0, $readCount)
        if ($readCount -ne 8 -or $magic -ne "vhdxfile") {
            throw "Extracted VHDX header verification failed for '$tmpVhdx' (got '$magic', expected 'vhdxfile')."
        }
        if (Test-Path -LiteralPath $DestinationVhdx) { Remove-Item -LiteralPath $DestinationVhdx -Force }
        Move-Item -LiteralPath $tmpVhdx -Destination $DestinationVhdx -Force
    } finally {
        if (Test-Path -LiteralPath $tmpVhdx) { Remove-Item -LiteralPath $tmpVhdx -Force -ErrorAction SilentlyContinue }
    }
}

function Get-DiskMonthlyRateUsdPerGb {
    param([string]$DiskType)
    switch -Regex ($DiskType) {
        "pd-extreme" { return 0.125 }
        "pd-ssd" { return 0.187 }
        "pd-balanced" { return 0.11 }
        "pd-standard" { return 0.044 }
        "hyperdisk-balanced" { return 0.08 }
        "hyperdisk-throughput" { return 0.04 }
        default { return 0.10 }
    }
}

function Test-GcloudNotFoundError {
    param([string]$Message)
    if ([string]::IsNullOrWhiteSpace($Message)) { return $false }
    if ($Message -match '(?i)(?:HTTPError\s+(?:401|403|429|5\d\d)\b|PERMISSION_DENIED|UNAUTHENTICATED|INTERNAL)') {
        return $false
    }
    return ($Message -match '(?i)(?:was not found|HTTPError\s+404\b|code["'']?\s*[:=]\s*404\b|\bNOT_FOUND\b)')
}

function Resolve-ExtraDiskNames {
    param([string[]]$Names)
    $resolved = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($rawEntry in @($Names)) {
        if ($null -eq $rawEntry) { continue }
        foreach ($piece in ($rawEntry -split ',')) {
            $name = $piece.Trim()
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            if ($name -notmatch '^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$') {
                throw "Invalid GCE disk name '$name' in -ExtraDiskNames (expected ^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$)."
            }
            if ($seen.Add($name)) {
                $resolved.Add($name)
            }
        }
    }
    return ,$resolved.ToArray()
}

function Write-DiskBillingWarning {
    Assert-ProjectConfigured
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $stdoutLines = @()
    try {
        $raw = & gcloud.cmd compute disks list --project=$Project --limit=100 --format=json --quiet 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) {
        Write-Warning "Could not inspect persistent disks in ${Project} (exit code $rc)."
        return
    }
    foreach ($item in @($raw)) {
        if (-not ($item -is [System.Management.Automation.ErrorRecord]) -and $null -ne $item) {
            $stdoutLines += [string]$item
        }
    }
    $jsonText = ($stdoutLines -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($jsonText)) {
        Write-Host "PERSISTENT_DISKS_NONE: Zero persistent disks remain in $Project (`$0/mo disk storage)."
        return
    }
    try {
        $parsed = $jsonText | ConvertFrom-Json
    } catch {
        Write-Warning "Could not parse persistent disk JSON in ${Project}: $_"
        return
    }
    # Explicitly unroll ConvertFrom-Json output: in Windows PowerShell 5.1, @($json | ConvertFrom-Json)
    # wraps a JSON array as a single outer element, breaking iteration when 2+ disks exist.
    $disks = @()
    if ($null -ne $parsed) {
        foreach ($entry in $parsed) {
            if ($null -ne $entry) {
                $disks += $entry
            }
        }
    }
    if ($disks.Count -eq 0) {
        Write-Host "PERSISTENT_DISKS_NONE: Zero persistent disks remain in $Project (`$0/mo disk storage)."
        return
    }
    $totalGb = 0.0
    $totalUsd = 0.0
    Write-Host "=== PERSISTENT DISKS IN $Project (billed 24/7 even when VM is TERMINATED) ==="
    foreach ($d in $disks) {
        $dName = [string]$d.name
        $dZone = if ($d.zone) { ($d.zone -split "/")[-1] } elseif ($d.region) { ($d.region -split "/")[-1] } else { "unknown" }
        $dType = if ($d.type) { ($d.type -split "/")[-1] } else { "unknown" }
        $dGb = [double]$d.sizeGb
        $rate = Get-DiskMonthlyRateUsdPerGb -DiskType $dType
        $est = [math]::Round($dGb * $rate, 2)
        $totalGb += $dGb
        $totalUsd += $est
        Write-Host ("  - {0} ({1}, {2} GB {3}, ~`${4:N2}/mo)" -f $dName, $dZone, $dGb, $dType, $est)
    }
    if ($disks.Count -ge 100) {
        Write-Warning "Persistent disk query reached --limit=100 in $Project; additional disks may exist."
    }
    Write-Warning ("Persistent disk billing active in {0}: {1} disk(s), {2} GB total (~`${3:N2}/mo). After archiving, run '-Action destroy -ConfirmDestroy' to delete the VM and all attached disks." -f $Project, $disks.Count, $totalGb, $totalUsd)
}

function Remove-OldVhdxVersions {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$Dir,
        [int]$Keep,
        [string]$ProtectedVersion
    )
    if ($Keep -le 0 -or -not (Test-Path -LiteralPath $Dir)) { return }
    $items = Get-ChildItem -LiteralPath $Dir -File | Where-Object {
        $_.Name -match '^titaniumos-(.+)-amd64-titanium\.vhdx(?:\.zst)?$'
    }
    $byVer = @{}
    foreach ($it in $items) {
        if ($it.Name -match '^titaniumos-(.+)-amd64-titanium\.vhdx(?:\.zst)?$') {
            $v = $Matches[1]
            if (-not $byVer.ContainsKey($v)) {
                $byVer[$v] = [PSCustomObject]@{
                    Version = $v
                    Latest  = $it.LastWriteTimeUtc
                    Files   = New-Object System.Collections.Generic.List[object]
                }
            }
            $byVer[$v].Files.Add($it)
            if ($it.LastWriteTimeUtc -gt $byVer[$v].Latest) {
                $byVer[$v].Latest = $it.LastWriteTimeUtc
            }
        }
    }
    $ordered = $byVer.Values | Sort-Object -Property @{
        Expression = { if ($_.Version -eq $ProtectedVersion) { 1 } else { 0 } }
    }, @{
        Expression = { $_.Latest }
    } -Descending
    $toRemove = $ordered | Select-Object -Skip $Keep
    foreach ($entry in $toRemove) {
        if ($entry.Version -eq $ProtectedVersion) { continue }
        foreach ($f in $entry.Files) {
            if ($PSCmdlet.ShouldProcess($f.FullName, "Remove old VHDX artifact")) {
                Remove-Item -LiteralPath $f.FullName -Force
                Write-Host "Pruned old VHDX artifact: $($f.Name)"
            }
        }
    }
}

try {
    switch ($Action) {
        "up" {
            Invoke-Gcloud @("compute", "instances", "start", $VmName, "--project=$Project", "--zone=$Zone", "--quiet")
        }
        "down" {
            Invoke-Gcloud @("compute", "instances", "stop", $VmName, "--project=$Project", "--zone=$Zone", "--quiet")
            Write-Host "NOTE: Stopping $VmName halts compute billing only; attached persistent disks still bill 24/7."
            Write-DiskBillingWarning
        }
        "status" {
            Assert-ProjectConfigured
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $statusRaw = & gcloud.cmd compute instances describe $VmName --project=$Project --zone=$Zone --quiet --format="table(name,status,machineType.basename(),zone.basename(),disks[].source.basename())" 2>&1
                $statusRc = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($statusRc -eq 0) {
                $statusRaw | ForEach-Object { Write-Host $_ }
            } else {
                $statusMsg = ($statusRaw | Out-String).Trim()
                if (Test-GcloudNotFoundError -Message $statusMsg) {
                    Write-Host "VM $VmName absent in $Project / $Zone."
                } else {
                    throw "Failed describing $VmName (rc=${statusRc}): $statusMsg"
                }
            }
            Write-DiskBillingWarning
        }
        "destroy" {
            Assert-ProjectConfigured
            if (-not $ConfirmDestroy) {
                throw "Refusing to delete $VmName and its persistent disks without -ConfirmDestroy. Archive unique artifacts first, then re-run with -ConfirmDestroy."
            }
            $extraDisks = Resolve-ExtraDiskNames -Names $ExtraDiskNames
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $descRaw = & gcloud.cmd compute instances describe $VmName --project=$Project --zone=$Zone --format="value(name)" --quiet 2>&1
                $descRc = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($descRc -eq 0) {
                Write-Host "Deleting VM $VmName ($Project / $Zone) and ALL attached disks..."
                Invoke-Gcloud @("compute", "instances", "delete", $VmName, "--project=$Project", "--zone=$Zone", "--delete-disks=all", "--quiet")
            } else {
                $descMsg = ($descRaw | Out-String).Trim()
                if (Test-GcloudNotFoundError -Message $descMsg) {
                    Write-Host "VM $VmName already absent in $Project / $Zone."
                } else {
                    throw "Failed describing $VmName before destroy (rc=${descRc}): $descMsg"
                }
            }
            foreach ($diskName in $extraDisks) {
                Write-Host "Deleting extra persistent disk $diskName ($Project / $Zone)..."
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $delRaw = & gcloud.cmd compute disks delete $diskName --project=$Project --zone=$Zone --quiet 2>&1
                    $delRc = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap
                }
                if ($delRc -ne 0) {
                    $delMsg = ($delRaw | Out-String).Trim()
                    if (Test-GcloudNotFoundError -Message $delMsg) {
                        Write-Host "Extra persistent disk $diskName already absent in $Project / $Zone."
                    } else {
                        throw "Failed deleting extra persistent disk $diskName (rc=${delRc}): $delMsg"
                    }
                }
            }
            Write-DiskBillingWarning
        }
        "ssh" {
            Invoke-Gcloud @("compute", "ssh", "--quiet", $VmName, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
        }
        "sync" {
            Start-VmIfStopped
            $localGitHead = (& git -C $repoRoot rev-parse HEAD 2>$null | Out-String).Trim()
            if ($LASTEXITCODE -ne 0 -or $localGitHead -notmatch '^[0-9a-fA-F]{7,64}$') {
                $localGitHead = "unknown"
            }
            $tmpTgz = Join-Path $env:TEMP ("titaniumos-sync-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".tgz")
            try {
                if (Test-Path -LiteralPath $tmpTgz) { Remove-Item -LiteralPath $tmpTgz -Force }
                & tar.exe -czf $tmpTgz --exclude=".git" --exclude="__pycache__" --exclude="*.pyc" --exclude="tests/fuzz/crash-*" -C $repoRoot .
                if ($LASTEXITCODE -ne 0) { throw "tar.exe failed creating archive" }
                Invoke-Gcloud @("compute", "scp", "--quiet", $tmpTgz, "${VmName}:/tmp/titaniumos-sync.tgz", "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
                $qGitHead = ConvertTo-PosixSingleQuoted $localGitHead
                Invoke-VmSshScript @"
set -euo pipefail
rm -rf /tmp/tios-unpack
mkdir -p /tmp/tios-unpack
tar -xzf /tmp/titaniumos-sync.tgz -C /tmp/tios-unpack
sudo -u builder mkdir -p /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo
sudo -u builder rsync -a --delete --exclude='.git' --exclude='__pycache__' --exclude='*.pyc' --exclude='tests/fuzz/crash-*' /tmp/tios-unpack/ /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/
printf '%s\n' $qGitHead | sudo -u builder tee /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/.titaniumos-git-head >/dev/null
sudo -u builder chmod +x /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/*.sh /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/*.py /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/*.sh /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/*.py
rm -rf /tmp/tios-unpack /tmp/titaniumos-sync.tgz
"@
            } finally {
                Remove-Item -LiteralPath $tmpTgz -Force -ErrorAction SilentlyContinue
            }
            Write-Host "Synced TitaniumOS working tree to $VmName (HEAD=$localGitHead)."
        }
        "build" {
            if ([string]::IsNullOrWhiteSpace($Version)) {
                $Version = (Get-Date).ToUniversalTime().ToString("yyyy.MM.dd") + ".0"
            }
            Assert-SafeVersion $Version
            Start-VmIfStopped
            $dbgFlag = if ($NoDebug) { "" } else { "--withdebug" }
            $hvFlag = if ($Hyperv) { "--hyperv" } else { "" }
            $profileFlag = "--profile $Profile"
            Invoke-VmSshScript @"
sudo -u builder bash -lc 'set -euo pipefail; export PATH=/opt/titaniumos-build/depot_tools:/home/builder/.cargo/bin:`$PATH; cd /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo; bash scripts/build-image.sh --cros-root /opt/titaniumos-build/chromiumos --keys-dir /opt/titaniumos-build/keys-dev --version $Version --channel stable $profileFlag $dbgFlag $hvFlag --jobs $Jobs --offutt-ctl /opt/titaniumos-build/offutt/target/release/offutt-ctl --catalog /opt/titaniumos-build/offutt-out/catalog.json --storage-dir /opt/titaniumos-build/offutt-out/payloads 2>&1 | tee /opt/titaniumos-build/build_${Version}.log; /opt/titaniumos-build/offutt/target/release/offutt-ctl verify-catalog --catalog /opt/titaniumos-build/offutt-out/catalog.json --pubkey /opt/titaniumos-build/keys-dev/offutt/offutt-ed25519.pub --mldsa87-pubkey /opt/titaniumos-build/keys-dev/offutt/offutt-mldsa87.pub'
"@
        }
        "verify" {
            Start-VmIfStopped
            $verifyArgs = @("--keys-dir", "/opt/titaniumos-build/keys-dev")
            if (-not [string]::IsNullOrWhiteSpace($Version)) {
                Assert-SafeVersion $Version
                $verifyArgs += @("--image", (ConvertTo-PosixSingleQuoted "/opt/titaniumos-build/chromiumos/src/build/images/amd64-titanium/latest/titaniumos-${Version}-amd64-titanium.bin"))
            }
            if (-not [string]::IsNullOrWhiteSpace($VerifyDir)) {
                $verifyArgs += @("--out-dir", (ConvertTo-PosixSingleQuoted $VerifyDir))
            } else {
                $verifyArgs += @("--out-dir", "/tmp/titaniumos-kvm-verify")
            }
            if (-not [string]::IsNullOrWhiteSpace($VerifyProfile)) {
                $verifyArgs += @("--profile", (ConvertTo-PosixSingleQuoted $VerifyProfile))
            }
            if ($TestVerityTamper) {
                $verifyArgs += "--test-verity-tamper"
            }
            if ($Swtpm) {
                $verifyArgs += "--swtpm"
            }
            $verifyArgStr = $verifyArgs -join " "
            Invoke-VmSshScript "sudo -u builder python3 /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/verify-kvm.py $verifyArgStr"
        }
        "pull-vhdx" {
            Assert-SafeVersion $Version
            Start-VmIfStopped
            if (-not (Test-Path -LiteralPath $vmOutDir)) { New-Item -ItemType Directory -Path $vmOutDir -Force | Out-Null }
            $remoteZst = "/tmp/titaniumos-${Version}-amd64-titanium.vhdx.zst"
            $qRemoteZst = ConvertTo-PosixSingleQuoted $remoteZst
            $localZst = Join-Path $vmOutDir "titaniumos-${Version}-amd64-titanium.vhdx.zst"
            $localVhdx = Join-Path $vmOutDir "titaniumos-${Version}-amd64-titanium.vhdx"
            Invoke-VmSshScript @"
set -euo pipefail
RAW=/opt/titaniumos-build/chromiumos/src/build/images/amd64-titanium/latest/titaniumos-${Version}-amd64-titanium.bin
V=/tmp/tios-${Version}.vhdx
qemu-img convert -f raw -O vhdx -o subformat=dynamic "`$RAW" "`$V"
qemu-img check "`$V"
zstd -T0 -3 -f -q "`$V" -o $qRemoteZst
rm -f "`$V"
"@
            Invoke-Gcloud @("compute", "scp", "--quiet", "${VmName}:$remoteZst", $localZst, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
            Invoke-VmSshScript "rm -f $qRemoteZst"
            Write-Host "Downloaded compressed VHDX to $localZst"
            if ($Extract) {
                Expand-ZstdVhdx -SourceZst $localZst -DestinationVhdx $localVhdx
                Write-Host "Extracted and verified VHDX header ('vhdxfile') at $localVhdx"
            }
            if ($KeepVersions -gt 0) {
                Remove-OldVhdxVersions -Dir $vmOutDir -Keep $KeepVersions -ProtectedVersion $Version
            }
        }
        "archive" {
            Assert-SafeVersion $Version
            if (-not (Test-Path -LiteralPath $DriveRoot)) { throw "Google Drive archive folder not found: $DriveRoot" }
            Start-VmIfStopped
            $withVhdxFlag = if ($LogsOnly) { "" } else { "--with-vhdx" }
            $qLogArg = if (-not [string]::IsNullOrWhiteSpace($BuildLog)) { "--log " + (ConvertTo-PosixSingleQuoted $BuildLog) } else { "--log " + (ConvertTo-PosixSingleQuoted "/opt/titaniumos-build/build_${Version}.log") }
            $qVArg = if (-not [string]::IsNullOrWhiteSpace($VerifyDir)) { "--verify-dir " + (ConvertTo-PosixSingleQuoted $VerifyDir) } else { "--verify-dir /tmp/titaniumos-kvm-verify" }
            $remoteStage = "/tmp/titaniumos-archive-${Version}"
            $qRemoteStage = ConvertTo-PosixSingleQuoted $remoteStage
            $qVersion = ConvertTo-PosixSingleQuoted $Version
            Invoke-VmSshScript "bash /opt/titaniumos-build/chromiumos/src/overlays/overlay-amd64-titanium-repo/scripts/gcp/package-build-archive.sh --version $qVersion $qLogArg $qVArg $withVhdxFlag --out-dir $qRemoteStage"

            $localStage = Join-Path $env:TEMP ("tios-archive-$Version-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
            try {
                if (Test-Path -LiteralPath $localStage) { Remove-Item -LiteralPath $localStage -Recurse -Force }
                Invoke-Gcloud @("compute", "scp", "--quiet", "--recurse", "${VmName}:$remoteStage", $localStage, "--project=$Project", "--zone=$Zone", "--tunnel-through-iap")
                Invoke-VmSshScript "rm -rf $qRemoteStage"
                $stagePayload = if (Test-Path -LiteralPath (Join-Path $localStage "builds")) { $localStage } else { Join-Path $localStage "titaniumos-archive-$Version" }

                $tag = "${Version}-gcp-hyperv"
                foreach ($sub in @("builds", "logs", "verification")) {
                    $dst = Join-Path (Join-Path $DriveRoot $sub) $tag
                    if (-not (Test-Path -LiteralPath $dst)) { New-Item -ItemType Directory -Path $dst -Force | Out-Null }
                    $srcSub = Join-Path $stagePayload $sub
                    if (Test-Path -LiteralPath $srcSub) {
                        $subItems = @(Get-ChildItem -LiteralPath $srcSub -Force)
                        foreach ($item in $subItems) {
                            Copy-Item -LiteralPath $item.FullName -Destination $dst -Recurse -Force
                        }
                    }
                }

                $stagedSums = Join-Path $stagePayload "SHA512SUMS.txt"
                if (-not (Test-Path -LiteralPath $stagedSums)) {
                    $stagedSums = Join-Path (Join-Path $stagePayload "builds") "SHA512SUMS.txt"
                }
                if (Test-Path -LiteralPath $stagedSums) {
                    $alignedLines = New-Object System.Collections.Generic.List[string]
                    foreach ($line in (Get-Content -LiteralPath $stagedSums -Encoding UTF8)) {
                        if ($line -match '^([0-9a-fA-F]+\s+\*?)(builds|logs|verification)/(.+)$') {
                            $alignedLines.Add("$($Matches[1])$($Matches[2])/$tag/$($Matches[3])")
                        } elseif (-not [string]::IsNullOrWhiteSpace($line)) {
                            $alignedLines.Add($line)
                        }
                    }
                    $dstSums = Join-Path (Join-Path (Join-Path $DriveRoot "builds") $tag) "SHA512SUMS.txt"
                    [IO.File]::WriteAllText($dstSums, (($alignedLines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding $false))
                }
            } finally {
                Remove-Item -LiteralPath $localStage -Recurse -Force -ErrorAction SilentlyContinue
            }

            $indexFile = Join-Path $DriveRoot "INDEX.md"
            if (Test-Path -LiteralPath $indexFile) {
                $buildsTagDir = Join-Path (Join-Path $DriveRoot "builds") $tag
                $manifestFile = Join-Path $buildsTagDir "build-manifest.json"
                $gitSha = "unknown"
                if (Test-Path -LiteralPath $manifestFile) {
                    try {
                        $mObj = Get-Content -LiteralPath $manifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
                        if ($mObj.git_commit) { $gitSha = ($mObj.git_commit).Substring(0, [Math]::Min(12, $mObj.git_commit.Length)) }
                    } catch {
                        Write-Verbose "Ignoring malformed build-manifest.json at ${manifestFile}: $_"
                    }
                }

                $offuttEpoch = "-"
                $catalogFile = Join-Path $buildsTagDir "catalog.json"
                if (Test-Path -LiteralPath $catalogFile) {
                    try {
                        $catObj = Get-Content -LiteralPath $catalogFile -Raw -Encoding UTF8 | ConvertFrom-Json
                        if ($null -ne $catObj.epoch) {
                            $offuttEpoch = [string]$catObj.epoch
                        } elseif ($catObj.catalog_json) {
                            $innerCat = $catObj.catalog_json | ConvertFrom-Json
                            if ($null -ne $innerCat.epoch) {
                                $offuttEpoch = [string]$innerCat.epoch
                            }
                        }
                    } catch {
                        Write-Verbose "Ignoring malformed catalog.json at ${catalogFile}: $_"
                    }
                }

                $verStatus = "Unverified"
                $auditFile = Join-Path (Join-Path (Join-Path $DriveRoot "logs") $tag) "encstateful-audit.txt"
                if (Test-Path -LiteralPath $auditFile) {
                    $auditText = Get-Content -LiteralPath $auditFile -Raw -Encoding UTF8
                    if ($auditText -match '(?m)^(KVM_ALL_GATES_PASS|KVM_LOCAL_OOBE_ALL_GATES_PASS)\s*$') {
                        $verStatus = "KVM verified"
                    }
                }

                $utcDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
                $row = "| ``$tag`` | GCP ``$VmName`` | $utcDate | ``$gitSha`` | $offuttEpoch | $verStatus | Archived via titaniumos-gcp.ps1 |"
                $existingIdx = Get-Content -LiteralPath $indexFile -Raw -Encoding UTF8
                $lines = @($existingIdx -split "`r?`n" | Where-Object { $_ -notmatch ("^\|\s*``" + [Regex]::Escape($tag) + "``\s*\|") })
                $updatedIdx = (($lines -join "`n").TrimEnd() + "`n" + $row + "`n")
                [IO.File]::WriteAllText($indexFile, $updatedIdx, (New-Object System.Text.UTF8Encoding $false))
            }
            Write-Host "Archived $tag into $DriveRoot"
        }
    }
} finally {
    if ($AutoShutdown -and $Action -in @("sync", "build", "verify", "pull-vhdx", "archive")) {
        Write-Host "AutoShutdown: stopping $VmName ($Project / $Zone)..."
        try {
            Invoke-Gcloud @("compute", "instances", "stop", $VmName, "--project=$Project", "--zone=$Zone", "--quiet")
        } catch {
            Write-Warning "AutoShutdown failed to stop ${VmName}: $_"
        }
        try {
            Write-DiskBillingWarning
        } catch {
            Write-Warning "AutoShutdown stopped ${VmName}, but disk billing inspection failed: $_"
        }
    }
}
