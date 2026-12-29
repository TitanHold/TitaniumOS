#Requires -Version 5.1
<#
.SYNOPSIS
Creates (or recreates) and launches a Generation 2 Hyper-V VM for TitaniumOS.

.DESCRIPTION
Must be run from an elevated (Administrator) Windows PowerShell 5.1+ prompt.
Supports direct VHDX boot or streaming decompression of .vhdx.zst images via
Git for Windows libzstd.dll (verifying the 8-byte 'vhdxfile' header), optional
virtual TPM 2.0 provisioning, required virtual switch validation, COM1 named
pipe wiring, and Secure Boot / custom UEFI PK/KEK/db enrollment configuration.
#>
[CmdletBinding()]
param(
    [string]$VmName = "TitaniumOS-2026.12.08.5",
    [string]$VhdxPath = "",
    [string]$VhdxZstPath = "",
    [int]$ProcessorCount = 4,
    [int64]$MemoryMB = 4096,
    [string]$SwitchName = "Default Switch",
    [switch]$RequireNetwork,
    [string]$Com1PipeName = "titaniumos-com1",
    [switch]$EnableTpm,
    [switch]$NoStart,
    [string]$SecureBootTemplate = "",
    [Alias("PkAuthPath")]
    [string]$UefiPkAuthPath = "",
    [Alias("KekAuthPath")]
    [string]$UefiKekAuthPath = "",
    [Alias("DbAuthPath")]
    [string]$UefiDbAuthPath = "",
    [switch]$EnableSecureBoot,
    [switch]$ForceRecreate,
    [string]$VmDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($VmName) -or $VmName -match '[\*\?\[\]]') {
    throw "Invalid -VmName '$VmName': must be non-empty and must not contain wildcard characters (*, ?, [, ])."
}

function Test-VhdxHeader {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "VHDX image not found: $Path"
    }
    $fs = [IO.File]::OpenRead($Path)
    try {
        $hdr = New-Object byte[] 8
        $read = $fs.Read($hdr, 0, 8)
        if ($read -ne 8) {
            throw "VHDX file '$Path' is truncated ($read bytes)."
        }
        $magic = [Text.Encoding]::ASCII.GetString($hdr)
        if ($magic -ne "vhdxfile") {
            throw "Invalid VHDX header in '$Path': expected 'vhdxfile', got '$magic'."
        }
    } finally {
        $fs.Dispose()
    }
}

function Expand-VhdxZst {
    param(
        [Parameter(Mandatory = $true)][string]$SourceZstPath,
        [Parameter(Mandatory = $true)][string]$DestinationVhdxPath,
        [string]$LibZstdPath = "C:\Program Files\Git\ucrt64\bin\libzstd.dll"
    )

    if (-not (Test-Path -LiteralPath $SourceZstPath)) {
        throw "Compressed VHDX archive not found: $SourceZstPath"
    }
    if (-not (Test-Path -LiteralPath $LibZstdPath)) {
        throw "libzstd.dll not found at '$LibZstdPath'. Install Git for Windows or decompress '$SourceZstPath' manually."
    }

    if (-not ("TitaniumOS.ZstdNative" -as [type])) {
        $escapedDll = $LibZstdPath.Replace('\', '\\').Replace('"', '\"')
        $zstdCs = @"
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace TitaniumOS {
    public static class ZstdNative {
        private const string DllPath = "$escapedDll";

        [StructLayout(LayoutKind.Sequential)]
        private struct ZSTD_inBuffer {
            public IntPtr src;
            public UIntPtr size;
            public UIntPtr pos;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ZSTD_outBuffer {
            public IntPtr dst;
            public UIntPtr size;
            public UIntPtr pos;
        }

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr ZSTD_createDStream();

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern UIntPtr ZSTD_freeDStream(IntPtr zds);

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern UIntPtr ZSTD_initDStream(IntPtr zds);

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern UIntPtr ZSTD_decompressStream(IntPtr zds, ref ZSTD_outBuffer output, ref ZSTD_inBuffer input);

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern UIntPtr ZSTD_DStreamInSize();

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern UIntPtr ZSTD_DStreamOutSize();

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern uint ZSTD_isError(UIntPtr code);

        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr ZSTD_getErrorName(UIntPtr code);

        public static void DecompressFile(string srcPath, string dstPath) {
            int inSize = checked((int)ZSTD_DStreamInSize().ToUInt32());
            int outSize = checked((int)ZSTD_DStreamOutSize().ToUInt32());
            byte[] inBuf = new byte[inSize];
            byte[] outBuf = new byte[outSize];

            IntPtr dctx = ZSTD_createDStream();
            if (dctx == IntPtr.Zero) {
                throw new InvalidOperationException("ZSTD_createDStream() returned null.");
            }

            GCHandle hIn = GCHandle.Alloc(inBuf, GCHandleType.Pinned);
            GCHandle hOut = GCHandle.Alloc(outBuf, GCHandleType.Pinned);
            try {
                UIntPtr initRc = ZSTD_initDStream(dctx);
                if (ZSTD_isError(initRc) != 0) {
                    throw new InvalidOperationException("ZSTD_initDStream failed: " + Marshal.PtrToStringAnsi(ZSTD_getErrorName(initRc)));
                }

                using (FileStream inFs = File.OpenRead(srcPath))
                using (FileStream outFs = File.Create(dstPath)) {
                    ZSTD_inBuffer zi = new ZSTD_inBuffer { src = hIn.AddrOfPinnedObject() };
                    ZSTD_outBuffer zo = new ZSTD_outBuffer { dst = hOut.AddrOfPinnedObject() };
                    ulong lastRet = 0;
                    int readBytes;
                    while ((readBytes = inFs.Read(inBuf, 0, inBuf.Length)) > 0) {
                        zi.size = (UIntPtr)(ulong)readBytes;
                        zi.pos = UIntPtr.Zero;
                        do {
                            zo.size = (UIntPtr)(ulong)outBuf.Length;
                            zo.pos = UIntPtr.Zero;
                            UIntPtr rc = ZSTD_decompressStream(dctx, ref zo, ref zi);
                            if (ZSTD_isError(rc) != 0) {
                                throw new InvalidDataException("libzstd decompression failed: " + Marshal.PtrToStringAnsi(ZSTD_getErrorName(rc)));
                            }
                            lastRet = rc.ToUInt64();
                            int written = checked((int)zo.pos.ToUInt64());
                            if (written > 0) {
                                outFs.Write(outBuf, 0, written);
                            }
                        } while (zi.pos.ToUInt64() < zi.size.ToUInt64() || (lastRet != 0 && zo.pos.ToUInt64() == zo.size.ToUInt64()));
                    }
                    if (lastRet != 0) {
                        throw new InvalidDataException("Truncated zstd stream in '" + srcPath + "' (remaining frame hint: " + lastRet + ").");
                    }
                    outFs.Flush();
                }
            } finally {
                if (hIn.IsAllocated) { hIn.Free(); }
                if (hOut.IsAllocated) { hOut.Free(); }
                ZSTD_freeDStream(dctx);
            }
        }
    }
}
"@
        Add-Type -TypeDefinition $zstdCs
    }

    $destDir = Split-Path -Parent $DestinationVhdxPath
    if (-not [string]::IsNullOrWhiteSpace($destDir) -and -not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }

    $tempPath = "$DestinationVhdxPath.tmp.$PID"
    if (Test-Path -LiteralPath $tempPath) {
        Remove-Item -LiteralPath $tempPath -Force
    }

    Write-Host "Streaming decompression: '$SourceZstPath' -> '$DestinationVhdxPath'..."
    try {
        [TitaniumOS.ZstdNative]::DecompressFile($SourceZstPath, $tempPath)
        Test-VhdxHeader -Path $tempPath
        Move-Item -LiteralPath $tempPath -Destination $DestinationVhdxPath -Force
        Write-Host "Decompressed and verified VHDX header ('vhdxfile'): $DestinationVhdxPath"
    } finally {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must be run from an elevated (Administrator) PowerShell prompt."
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
# Tracked under <repo>/scripts/hyperv/; VM images and logs live in the workspace sibling vm/ directory
# (<workspace>/vm, next to the TitaniumOS checkout) unless -VmDir is given.
if ([string]::IsNullOrWhiteSpace($VmDir)) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
    $VmDir = Join-Path (Split-Path -Parent $repoRoot) "vm"
}

if ([string]::IsNullOrWhiteSpace($VhdxPath)) {
    if (-not [string]::IsNullOrWhiteSpace($VhdxZstPath)) {
        if ($VhdxZstPath -match '\.zst$') {
            $VhdxPath = $VhdxZstPath -replace '\.zst$', ''
        } else {
            $VhdxPath = "$VhdxZstPath.vhdx"
        }
    } else {
        $defaultVer = if ($VmName -match '(\d{4}\.\d{2}\.\d{2}\.\d+)') { $Matches[1] } else { "2026.12.08.5" }
        $VhdxPath = Join-Path $VmDir "titaniumos-$defaultVer-amd64-titanium.vhdx"
    }
}

if (-not [string]::IsNullOrWhiteSpace($VhdxZstPath)) {
    Expand-VhdxZst -SourceZstPath $VhdxZstPath -DestinationVhdxPath $VhdxPath
} elseif (-not (Test-Path -LiteralPath $VhdxPath) -and (Test-Path -LiteralPath "$VhdxPath.zst")) {
    Expand-VhdxZst -SourceZstPath "$VhdxPath.zst" -DestinationVhdxPath $VhdxPath
} else {
    Test-VhdxHeader -Path $VhdxPath
}

$customAuthInputs = @(
    @{ Name = "PK"; Path = $UefiPkAuthPath },
    @{ Name = "KEK"; Path = $UefiKekAuthPath },
    @{ Name = "db"; Path = $UefiDbAuthPath }
) | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Path) }

foreach ($auth in $customAuthInputs) {
    if (-not (Test-Path -LiteralPath $auth.Path)) {
        throw "UEFI Secure Boot $($auth.Name) .auth payload not found: $($auth.Path)"
    }
    $item = Get-Item -LiteralPath $auth.Path
    if ($item.Length -le 0) {
        throw "UEFI Secure Boot $($auth.Name) .auth payload is empty: $($auth.Path)"
    }
    $hash = (Get-FileHash -LiteralPath $auth.Path -Algorithm SHA256).Hash
    Write-Host "Verified UEFI $($auth.Name) payload: $($auth.Path) (SHA-256: $hash)"
}

if ($customAuthInputs.Count -gt 0 -and $customAuthInputs.Count -lt 3) {
    Write-Warning "Partial custom UEFI key set supplied ($($customAuthInputs.Count)/3 of PK, KEK, db); full Secure Boot enrollment requires all three .auth payloads."
}

Import-Module Hyper-V -ErrorAction Stop

$existing = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if ($existing) {
    if ($ForceRecreate) {
        if ($existing.State -ne "Off") {
            Stop-VM -Name $VmName -TurnOff -Force
        }
        Remove-VM -Name $VmName -Force
    } else {
        throw "Hyper-V VM '$VmName' already exists. Pass -ForceRecreate or specify a different -VmName."
    }
}

$sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
$newVmParams = @{
    Name               = $VmName
    Generation         = 2
    MemoryStartupBytes = ($MemoryMB * 1MB)
    NoVHD              = $true
}
if ($sw) {
    $newVmParams.SwitchName = $SwitchName
} elseif ($RequireNetwork) {
    throw "Required Hyper-V virtual switch '$SwitchName' not found (-RequireNetwork specified)."
} else {
    Write-Warning "Virtual switch '$SwitchName' not found; creating VM without a network adapter."
}

New-VM @newVmParams | Out-Null

Set-VM -Name $VmName `
    -ProcessorCount $ProcessorCount `
    -StaticMemory `
    -AutomaticCheckpointsEnabled $false

if ($EnableTpm) {
    Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
    Enable-VMTPM -VMName $VmName
    Write-Host "Provisioned local key protector and enabled vTPM 2.0 on '$VmName'."
}

if (-not [string]::IsNullOrWhiteSpace($Com1PipeName)) {
    $com1PipePath = if ($Com1PipeName.StartsWith("\\.\pipe\")) { $Com1PipeName } else { "\\.\pipe\$Com1PipeName" }
    Set-VMComPort -VMName $VmName -Number 1 -Path $com1PipePath
    Write-Host "Configured COM1 serial pipe on '$VmName' -> $com1PipePath"
}

# TitaniumOS signs bootx64.efi with its own custom db.crt rather than Microsoft UEFI CA,
# so Hyper-V defaults to Secure Boot Off unless -SecureBootTemplate or custom PK/KEK/db
# enrollment with -EnableSecureBoot is explicitly configured.
if (-not [string]::IsNullOrWhiteSpace($SecureBootTemplate)) {
    Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate $SecureBootTemplate
    Write-Host "Enabled Secure Boot on '$VmName' with template '$SecureBootTemplate'."
} elseif ($EnableSecureBoot) {
    if ($customAuthInputs.Count -eq 0) {
        Write-Warning "-EnableSecureBoot set without -SecureBootTemplate or custom PK/KEK/db paths; Hyper-V default template will apply."
    } else {
        Write-Host "Custom UEFI PK/KEK/db .auth payloads validated. Note: Hyper-V Gen2 does not support host-side WMI NVRAM injection; enroll PK/KEK/db inside UEFI firmware before enforcement."
    }
    Set-VMFirmware -VMName $VmName -EnableSecureBoot On
} else {
    if ($customAuthInputs.Count -gt 0) {
        Write-Host "Custom UEFI PK/KEK/db .auth payloads validated. Leaving Secure Boot Off until PK/KEK/db are enrolled in UEFI firmware (re-run or toggle -EnableSecureBoot after enrollment)."
    }
    Set-VMFirmware -VMName $VmName -EnableSecureBoot Off
}

Add-VMHardDiskDrive -VMName $VmName -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Path $VhdxPath
$vhd = Get-VMHardDiskDrive -VMName $VmName | Select-Object -First 1
if ($vhd) {
    Set-VMFirmware -VMName $VmName -FirstBootDevice $vhd
}

if (-not $NoStart) {
    Start-VM -Name $VmName
    Write-Host "Started Hyper-V Gen2 VM '$VmName' ($ProcessorCount vCPUs, $MemoryMB MB RAM) booting '$VhdxPath'."

    $vmConnect = Join-Path $env:SystemRoot "System32\vmconnect.exe"
    if (Test-Path -LiteralPath $vmConnect) {
        Start-Process -FilePath $vmConnect -ArgumentList @("localhost", $VmName)
    }
} else {
    Write-Host "Configured Hyper-V Gen2 VM '$VmName' ($ProcessorCount vCPUs, $MemoryMB MB RAM) with VHDX '$VhdxPath' (-NoStart specified)."
}
