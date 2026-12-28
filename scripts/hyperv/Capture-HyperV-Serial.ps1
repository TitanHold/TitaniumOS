#Requires -Version 5.1
<#
.SYNOPSIS
Configures COM1 named pipe serial logging on the Hyper-V VM and captures live boot/kernel logs.

.DESCRIPTION
Must be run from an elevated (Administrator) Windows PowerShell 5.1+ prompt.
Attempts graceful Stop-VM -Force (with bounded timeout) before falling back to
Stop-VM -TurnOff -Force, binds COM1 to \\.\pipe\titaniumos-com1, starts the VM,
launches vmconnect.exe (unless -NoVmConnect is specified), writes a version and
timestamp metadata header, and records COM1 output to hyperv-com1.log with optional
-ExitOnPattern early-stop, UTF-8 decoder EOF flush, and clean readTask cancellation.
#>
[CmdletBinding()]
param(
    [string]$VmName = "TitaniumOS-2026.12.08.5",
    [string]$PipeName = "titaniumos-com1",
    [string]$LogPath = "",
    [int]$CaptureSeconds = 90,
    [int]$StopTimeoutSeconds = 15,
    [string]$ExitOnPattern = "",
    [string]$Version = "",
    [switch]$NoVmConnect,
    [string]$VmDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($VmName) -or $VmName -match '[\*\?\[\]]') {
    throw "Invalid -VmName '$VmName': must be non-empty and must not contain wildcard characters (*, ?, [, ])."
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
if ([string]::IsNullOrWhiteSpace($LogPath)) {
    $LogPath = Join-Path $VmDir "hyperv-com1.log"
}

$logDir = Split-Path -Parent $LogPath
if (-not [string]::IsNullOrWhiteSpace($logDir) -and -not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    if ($VmName -match '(\d{4}\.\d{2}\.\d{2}\.\d+)') {
        $Version = $Matches[1]
    } else {
        $Version = "unknown"
    }
}

Import-Module Hyper-V -ErrorAction Stop

$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if (-not $vm) {
    throw "Hyper-V VM '$VmName' not found. Run Setup-TitaniumOS-HyperV.ps1 first or pass -VmName."
}

if ($vm.State -ne "Off") {
    Write-Host "Attempting graceful shutdown of VM '$VmName' (current state: $($vm.State), timeout: ${StopTimeoutSeconds}s)..."
    $stopJob = $null
    try {
        $stopJob = Stop-VM -Name $VmName -Force -AsJob -ErrorAction Stop
        $null = Wait-Job -Job $stopJob -Timeout $StopTimeoutSeconds
    } catch {
        Write-Warning "Graceful Stop-VM failed: $($_.Exception.Message)"
    } finally {
        if ($stopJob) {
            Remove-Job -Job $stopJob -Force -ErrorAction SilentlyContinue
        }
    }

    $vmAfterStop = Get-VM -Name $VmName -ErrorAction SilentlyContinue
    if ($vmAfterStop -and $vmAfterStop.State -ne "Off") {
        Write-Warning "VM '$VmName' remained '$($vmAfterStop.State)' after ${StopTimeoutSeconds}s; forcing Stop-VM -TurnOff -Force..."
        Stop-VM -Name $VmName -TurnOff -Force
    }
}

$pipeBareName = if ($PipeName.StartsWith("\\.\pipe\")) { $PipeName.Substring(9) } else { $PipeName }
$pipeFullPath = "\\.\pipe\$pipeBareName"
Write-Host "Configuring COM1 on '$VmName' -> $pipeFullPath"
Set-VMComPort -VMName $VmName -Number 1 -Path $pipeFullPath

Write-Host "Starting VM '$VmName'..."
Start-VM -Name $VmName

if (-not $NoVmConnect) {
    $vmConnect = Join-Path $env:SystemRoot "System32\vmconnect.exe"
    if (Test-Path -LiteralPath $vmConnect) {
        Start-Process -FilePath $vmConnect -ArgumentList @("localhost", $VmName)
    } else {
        Write-Warning "vmconnect.exe not found at $vmConnect"
    }
}

$pipe = $null
$writer = $null
$cts = $null
$readTask = $null
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
$highlightRegex = '(?i)(hyperv|drm|hid|mouse|input|cursor|keyboard|evdev|usbguard|session_manager|chrome|error|warn|fail|avc)'
$totalBytes = 0
$totalLines = 0
$exitPatternMatched = $false

try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(
        ".",
        $pipeBareName,
        [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::Asynchronous
    )

    $connected = $false
    $connectDeadline = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $connectDeadline) {
        try {
            $pipe.Connect(1000)
            $connected = $true
            break
        } catch [System.TimeoutException] {
            Start-Sleep -Milliseconds 250
        } catch [System.IO.IOException] {
            Start-Sleep -Milliseconds 250
        }
    }

    if (-not $connected -or -not $pipe.IsConnected) {
        throw "Timed out waiting for Hyper-V COM1 named pipe '$pipeFullPath'."
    }

    $writer = New-Object System.IO.StreamWriter($LogPath, $false, $utf8NoBom)
    $startedUtc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $writer.WriteLine("# TitaniumOS Hyper-V COM1 Serial Capture")
    $writer.WriteLine("# VMName: $VmName")
    $writer.WriteLine("# Version: $Version")
    $writer.WriteLine("# Pipe: $pipeFullPath")
    $writer.WriteLine("# StartedUtc: $startedUtc")
    $writer.WriteLine("# CaptureSeconds: $CaptureSeconds")
    if (-not [string]::IsNullOrEmpty($ExitOnPattern)) {
        $writer.WriteLine("# ExitOnPattern: $ExitOnPattern")
    }
    $writer.WriteLine("# ---")
    $writer.Flush()

    $decoder = $utf8NoBom.GetDecoder()
    $buffer = New-Object byte[] 4096
    $lineBuffer = New-Object System.Text.StringBuilder
    $cts = New-Object System.Threading.CancellationTokenSource
    $deadline = [DateTime]::UtcNow.AddSeconds($CaptureSeconds)

    Write-Host "Capturing COM1 serial output to '$LogPath' for up to $CaptureSeconds seconds (press Ctrl+C to stop early)..."

    $readTask = $pipe.ReadAsync($buffer, 0, $buffer.Length, $cts.Token)
    while ([DateTime]::UtcNow -lt $deadline) {
        $waitDone = $readTask.AsyncWaitHandle.WaitOne(200)
        if (-not $waitDone) {
            continue
        }

        $bytesRead = 0
        try {
            $bytesRead = $readTask.GetAwaiter().GetResult()
        } catch [System.OperationCanceledException] {
            break
        } catch [System.IO.IOException] {
            break
        }

        if ($bytesRead -le 0) {
            break
        }

        $totalBytes += $bytesRead
        $charCount = $decoder.GetCharCount($buffer, 0, $bytesRead, $false)
        if ($charCount -gt 0) {
            $chars = New-Object char[] $charCount
            $decodedChars = $decoder.GetChars($buffer, 0, $bytesRead, $chars, 0, $false)
            $chunkText = New-Object string($chars, 0, $decodedChars)
            $writer.Write($chunkText)
            $writer.Flush()

            for ($i = 0; $i -lt $decodedChars; $i++) {
                $ch = $chars[$i]
                if ($ch -eq "`n") {
                    $lineText = $lineBuffer.ToString().TrimEnd("`r")
                    $lineBuffer.Length = 0
                    $totalLines++
                    if ($lineText -match $highlightRegex) {
                        Write-Host "[COM1] $lineText"
                    }
                    if (-not [string]::IsNullOrEmpty($ExitOnPattern) -and ($lineText -match $ExitOnPattern)) {
                        Write-Host "[COM1] Matched ExitOnPattern '$ExitOnPattern'; stopping capture early."
                        $exitPatternMatched = $true
                        break
                    }
                } else {
                    [void]$lineBuffer.Append($ch)
                }
            }

            if ($exitPatternMatched) {
                break
            }
            if (-not [string]::IsNullOrEmpty($ExitOnPattern) -and $lineBuffer.Length -gt 0) {
                $partialLine = $lineBuffer.ToString().TrimEnd("`r")
                if ($partialLine -match $ExitOnPattern) {
                    Write-Host "[COM1] Matched ExitOnPattern '$ExitOnPattern' in partial line; stopping capture early."
                    $exitPatternMatched = $true
                    break
                }
            }
        }

        if (-not $pipe.IsConnected) {
            break
        }
        $readTask = $pipe.ReadAsync($buffer, 0, $buffer.Length, $cts.Token)
    }

    $emptyBytes = New-Object byte[] 0
    $flushCount = $decoder.GetCharCount($emptyBytes, 0, 0, $true)
    if ($flushCount -gt 0) {
        $flushChars = New-Object char[] $flushCount
        $flushed = $decoder.GetChars($emptyBytes, 0, 0, $flushChars, 0, $true)
        if ($flushed -gt 0) {
            $flushText = New-Object string($flushChars, 0, $flushed)
            $writer.Write($flushText)
            $writer.Flush()
            for ($i = 0; $i -lt $flushed; $i++) {
                $ch = $flushChars[$i]
                if ($ch -eq "`n") {
                    $lineText = $lineBuffer.ToString().TrimEnd("`r")
                    $lineBuffer.Length = 0
                    $totalLines++
                    if ($lineText -match $highlightRegex) {
                        Write-Host "[COM1] $lineText"
                    }
                } else {
                    [void]$lineBuffer.Append($ch)
                }
            }
        }
    }

    if ($lineBuffer.Length -gt 0) {
        $tailLine = $lineBuffer.ToString().TrimEnd("`r")
        $totalLines++
        if ($tailLine -match $highlightRegex) {
            Write-Host "[COM1] $tailLine"
        }
    }
} finally {
    if ($cts) {
        try {
            $cts.Cancel()
        } catch {
        }
    }
    if ($readTask -and -not $readTask.IsCompleted) {
        try {
            $null = $readTask.Wait(250)
        } catch {
        }
    }
    if ($pipe) {
        try {
            $pipe.Dispose()
        } catch {
        }
    }
    if ($readTask) {
        try {
            if (-not $readTask.IsCompleted) {
                $null = $readTask.Wait(1000)
            }
            if ($readTask.IsFaulted) {
                $null = $readTask.Exception
            }
        } catch {
        }
    }
    if ($cts) {
        try {
            $cts.Dispose()
        } catch {
        }
    }
    if ($writer) {
        try {
            $writer.Flush()
            $writer.Dispose()
        } catch {
        }
    }
}

$fileLen = 0
if (Test-Path -LiteralPath $LogPath) {
    $fileLen = (Get-Item -LiteralPath $LogPath).Length
}
Write-Host ""
Write-Host "COM1 capture complete."
Write-Host "Log file : $LogPath"
Write-Host "Bytes    : $fileLen (received $totalBytes raw bytes)"
Write-Host "Lines    : $totalLines"
Write-Host "Matched  : $exitPatternMatched"
