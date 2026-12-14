<#
.SYNOPSIS
    Noirlycan in-guest analysis script for Windows Sandbox runs.

.DESCRIPTION
    Executed by the .wsb LogonCommand inside a throwaway Windows Sandbox.
    Steps: enable auditing, install Sysmon (if staged), snapshot watched
    folders, execute the sample for -RunSeconds, take screenshots, export
    event channels (.evtx), diff dropped files, and write
    guest_report.json + done.flag for the host orchestrator.

    Staged layout (mapped folders):
      C:\NoirlycanSandbox\in\   read-only : sample, this script, Sysmon
      C:\NoirlycanSandbox\out\  writable  : all collected artefacts

    Every step degrades gracefully and records into $report.errors so a
    non-elevated or partially broken guest still produces a report.
#>
[CmdletBinding()]
param(
    [string]$InDir = 'C:\NoirlycanSandbox\in',
    [string]$OutDir = 'C:\NoirlycanSandbox\out',
    [Parameter(Mandatory = $true)][string]$SampleName,
    [string]$SampleArgs = '',
    [string]$DllExport = '',
    [int]$RunSeconds = 90,
    [string]$SysmonExe = 'Sysmon64.exe',
    [string]$SysmonConfig = 'sysmon-noirlycan.xml',
    [int]$MaxDroppedMB = 64
)

$ErrorActionPreference = 'Continue'
$statusPath = Join-Path $OutDir 'status.json'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
try { Start-Transcript -Path (Join-Path $OutDir 'guest_transcript.txt') -Force | Out-Null } catch {}

$report = [ordered]@{
    sample            = $SampleName
    started_utc       = (Get-Date).ToUniversalTime().ToString('o')
    elevated          = $false
    executed          = $false
    run_as            = ''
    pid               = $null
    exit_code         = $null
    run_seconds       = $RunSeconds
    sysmon_installed  = $false
    defender_hits     = $null
    evtx              = @()
    dropped           = @()
    screenshots       = @()
    errors            = @()
}

function Set-Phase([string]$phase) {
    @{ phase = $phase; utc = (Get-Date).ToUniversalTime().ToString('o') } |
        ConvertTo-Json -Compress | Set-Content $statusPath -Encoding UTF8
}
function Add-Err([string]$where, [object]$err) {
    $script:report.errors += "$where : $err"
    Write-Host "[!] $where : $err"
}

Set-Phase 'boot'
Write-Host "=== noirlycan wsb guest === sample=$SampleName run=${RunSeconds}s"

# --- context ------------------------------------------------------------------
$report.elevated = [bool](whoami /groups 2>$null | Select-String 'S-1-16-12288')
Write-Host "[*] elevated=$($report.elevated)"

# --- auditing ------------------------------------------------------------------
Set-Phase 'auditpol'
try {
    auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
} catch { Add-Err 'auditpol' $_ }

# --- Sysmon (optional) ----------------------------------------------------------
Set-Phase 'sysmon'
$sysmonPath = Join-Path $InDir $SysmonExe
$sysmonConf = Join-Path $InDir $SysmonConfig
if (Test-Path $sysmonPath) {
    try {
        $argList = @('-accepteula','-i')
        if (Test-Path $sysmonConf) { $argList += $sysmonConf }
        & $sysmonPath @argList 2>&1 | Out-Null
        Start-Sleep -Seconds 2
        $report.sysmon_installed = [bool](Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue)
    } catch { Add-Err 'sysmon_install' $_ }
} else {
    Write-Host "[*] no Sysmon binary staged - kernel telemetry skipped"
}

# --- folder baseline ------------------------------------------------------------
Set-Phase 'baseline'
$watchRoots = @(
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Downloads",
    "$env:TEMP",
    'C:\Users\Public',
    'C:\ProgramData',
    'C:\Windows\Temp'
) | Where-Object { Test-Path $_ }

function Get-Tree([string[]]$roots) {
    $map = @{}
    foreach ($r in $roots) {
        Get-ChildItem -Path $r -Recurse -File -Force -ErrorAction SilentlyContinue |
            ForEach-Object { $map[$_.FullName] = "$($_.Length):$($_.LastWriteTimeUtc.Ticks)" }
    }
    return $map
}
$before = Get-Tree $watchRoots

# --- defender baseline -----------------------------------------------------------
try {
    $report['defender_before'] = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116,1117
        } -ErrorAction Stop
    ).Count
} catch { $report['defender_before'] = $null }

# --- screenshot helper -------------------------------------------------------------
function Save-Screenshot([string]$path) {
    try {
        Add-Type -AssemblyName System.Windows.Forms,System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
        $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        $script:report.screenshots += (Split-Path $path -Leaf)
    } catch { Add-Err 'screenshot' $_ }
}

# --- execute sample -------------------------------------------------------------------
Set-Phase 'execute'
$sample = Join-Path $InDir $SampleName
$ext = [IO.Path]::GetExtension($sample).ToLowerInvariant()
$proc = $null
$launch = switch ($ext) {
    { $_ -in '.exe', '.com', '.scr' } { @{ f = $sample; a = $SampleArgs } }
    { $_ -in '.bat', '.cmd' }         { @{ f = 'cmd.exe'; a = "/c `"$sample`" $SampleArgs" } }
    '.ps1'                            { @{ f = 'powershell.exe'; a = "-NoProfile -ExecutionPolicy Bypass -File `"$sample`" $SampleArgs" } }
    { $_ -in '.vbs', '.vbe', '.js', '.jse' } { @{ f = 'cscript.exe'; a = "//nologo `"$sample`" $SampleArgs" } }
    '.hta'                            { @{ f = 'mshta.exe'; a = "`"$sample`" $SampleArgs" } }
    '.dll' {
        if ($DllExport) { @{ f = 'rundll32.exe'; a = "`"$sample`",$DllExport $SampleArgs" } }
        else            { $null }
    }
    default { $null }
}

if (-not (Test-Path $sample)) {
    Add-Err 'execute' "sample missing in sandbox: $sample"
} elseif ($null -eq $launch) {
    $report.run_as = 'not_executed'
    Write-Host "[*] $ext has no executor mapping - static/telemetry only (use -DllExport for .dll)"
} else {
    try {
        $proc = Start-Process -FilePath $launch.f -ArgumentList $launch.a -PassThru `
            -WorkingDirectory $InDir -ErrorAction Stop
        $report.executed = $true
        $report.pid = $proc.Id
        $report.run_as = "$($launch.f) $($launch.a)".Trim()
        Write-Host "[*] spawned pid=$($proc.Id) : $($report.run_as)"
    } catch { Add-Err 'execute' $_ }
}

# --- watch window --------------------------------------------------------------------
Set-Phase 'watch'
$deadline = (Get-Date).AddSeconds($RunSeconds)
$midAt = (Get-Date).AddSeconds([math]::Max(2, $RunSeconds * 0.4))
$shotMid = $false
while ((Get-Date) -lt $deadline) {
    if ($proc -and $proc.HasExited) { break }
    if (-not $shotMid -and (Get-Date) -ge $midAt) {
        Save-Screenshot (Join-Path $OutDir 'screenshot_mid.png'); $shotMid = $true
    }
    Start-Sleep -Milliseconds 500
}
if (-not $shotMid) { Save-Screenshot (Join-Path $OutDir 'screenshot_mid.png') }
Save-Screenshot (Join-Path $OutDir 'screenshot_end.png')

if ($proc) {
    $report.exit_code = $null
    try { if ($proc.HasExited) { $report.exit_code = $proc.ExitCode } } catch {}
    if (-not $proc.HasExited) {
        try { taskkill /PID $proc.Id /T /F 2>&1 | Out-Null } catch { Add-Err 'taskkill' $_ }
    }
}
Start-Sleep -Seconds 4   # let ETW/event services flush

# --- dropped files ----------------------------------------------------------------------
Set-Phase 'dropped'
try {
    $after = Get-Tree $watchRoots
    $dropDir = Join-Path $OutDir 'dropped'
    foreach ($path in $after.Keys) {
        if ($before.ContainsKey($path) -and $before[$path] -eq $after[$path]) { continue }
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $item -or $item.Length -gt ($MaxDroppedMB * 1MB)) {
            $report.dropped += @{ path = $path; copied = $false }
            continue
        }
        New-Item -ItemType Directory -Force -Path $dropDir | Out-Null
        $flat = ($path -replace ':', '') -replace '\\', '__'
        try {
            Copy-Item -LiteralPath $path -Destination (Join-Path $dropDir $flat) -Force -ErrorAction Stop
            $report.dropped += @{ path = $path; copied = $true; size = $item.Length }
        } catch {
            $report.dropped += @{ path = $path; copied = $false; error = "$_" }
        }
    }
} catch { Add-Err 'dropped' $_ }

# --- snapshots ----------------------------------------------------------------------------
Set-Phase 'snapshots'
try { netstat -ano | Out-File (Join-Path $OutDir 'netstat.txt') -Encoding UTF8 } catch { Add-Err 'netstat' $_ }
try { tasklist /v /fo csv | Out-File (Join-Path $OutDir 'tasklist.csv') -Encoding UTF8 } catch { Add-Err 'tasklist' $_ }

# --- defender after -------------------------------------------------------------------------
try {
    $report['defender_after'] = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116,1117
        } -ErrorAction Stop
    ).Count
} catch { $report['defender_after'] = $null }
if ($null -ne $report.defender_before -and $null -ne $report.defender_after) {
    $report.defender_hits = $report.defender_after - $report.defender_before
}

# --- export event channels ----------------------------------------------------------------------
Set-Phase 'evtx_export'
$evtxDir = Join-Path $OutDir 'evtx'
New-Item -ItemType Directory -Force -Path $evtxDir | Out-Null
$channels = @(
    @{ name = 'sysmon';    channel = 'Microsoft-Windows-Sysmon/Operational' },
    @{ name = 'security';  channel = 'Security' },
    @{ name = 'powershell'; channel = 'Microsoft-Windows-PowerShell/Operational' },
    @{ name = 'defender';  channel = 'Microsoft-Windows-Windows Defender/Operational' }
)
foreach ($c in $channels) {
    $dst = Join-Path $evtxDir "$($c.name).evtx"
    try {
        $out = wevtutil epl $c.channel $dst /ow:true 2>&1
        if (Test-Path $dst) { $report.evtx += "$($c.name).evtx" }
        elseif ($out -notmatch 'does not exist|cannot find') { Add-Err "evtx:$($c.name)" "$out" }
    } catch { Add-Err "evtx:$($c.name)" $_ }
}

# --- finish ----------------------------------------------------------------------------------------
$report.finished_utc = (Get-Date).ToUniversalTime().ToString('o')
$report | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir 'guest_report.json') -Encoding UTF8
Set-Phase 'done'
New-Item -ItemType File -Force -Path (Join-Path $OutDir 'done.flag') | Out-Null
try { Stop-Transcript | Out-Null } catch {}
Write-Host "=== guest done ==="
