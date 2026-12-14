<#
.SYNOPSIS
    Detonate the edu_beacon_lab injection variants in Windows Sandbox.

.DESCRIPTION
    Loops the self-contained variant folders produced by edu_beacon_lab's
    run_benchmark.ps1 / build_variant_exes.ps1 (variants\<name>\lab_loader.exe)
    and runs `noirlycan-agent sandbox` on each: lab_loader.exe is executed in
    the guest with `--variant <name>`, companion payloads are staged next to
    it, and guest .evtx logs are replayed through the detector.

    Exes built by build_variant_exes.ps1 already embed their REAL payload
    AES-encrypted in .rsrc (RELUCTANT_FLOOZIE.bin / CONFUSED_DOUBTER.dll /
    SURPRISED_TIMER.exe) and run their baked variant with no args.

    Requires Windows Sandbox enabled:
      Enable-WindowsOptionalFeature -FeatureName Containers-DisposableClientVM -All -Online

    With -Local the detonation happens on the host under Frida instead
    (no isolation — the payload runs on this machine).

.PARAMETER LabRoot
    Path to the edu_beacon_lab repo.

.PARAMETER Variant
    Run a single variant instead of all 11.

.PARAMETER GenerateOnly
    Stage + write run.wsb without launching the sandbox.

.PARAMETER RealPayloads
    For OLD benign builds (<10 MB, payload not embedded): pass the real
    samples from ext\ as external payload flags. Embedded builds already
    carry their payload, so this is a no-op for them.
    WARNING: detonates real malware — injected code beacons to its live
    C2 if networking is up. Lab use only.

.EXAMPLE
    .\sandbox-edu-variants.ps1 -Local    # host detonation of per-case exes
    .\sandbox-edu-variants.ps1           # benign stub, WSB guest
#>
param(
    [string]$LabRoot = 'D:\Loader\Beacon_loader_01\Beacon_loader_01\edu_beacon_lab',
    [string]$Variant = '',
    [int]$Timeout = 90,
    [switch]$GenerateOnly,
    [switch]$Network,
    [switch]$Local,
    [switch]$RealPayloads,
    [switch]$Pcap,
    [string]$RunsRoot = ''
)

$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { $py = 'python' }

$variants = @(
    'section_hijack','crt_shellcode','crt_dll','earlybird_apc','apc_alertable',
    'thread_hijack','self_inject','entrypoint_patch','hook_dll','hollow','txf_doppel'
)
if ($Variant) { $variants = @($Variant) }
$payloads = @('lab_msgbox.dll','lab_payload.exe','lab_victim.exe')

# variant -> real payload override (flag + file under ext\); only needed
# when the variant exe was built WITHOUT an embedded payload (<10 MB)
$payloadMap = @{
    'crt_dll'    = @{ flag = '--payload-dll'; file = 'CONFUSED_DOUBTER.dll' }
    'hook_dll'   = @{ flag = '--payload-dll'; file = 'CONFUSED_DOUBTER.dll' }
    'hollow'     = @{ flag = '--payload-exe'; file = 'SURPRISED_TIMER.exe' }
    'txf_doppel' = @{ flag = '--payload-exe'; file = 'SURPRISED_TIMER.exe' }
}
$guestIn = 'C:\NoirlycanSandbox\in'

foreach ($v in $variants) {
    $dir = Join-Path $LabRoot "variants\$v"
    $exe = Join-Path $dir 'lab_loader.exe'
    if (-not (Test-Path $exe)) {
        Write-Host "[skip] $v - $exe missing (run edu_beacon_lab run_benchmark.ps1 first)" -ForegroundColor Yellow
        continue
    }

    $extra = "--variant $v"
    $stage = @()
    $embedded = (Get-Item $exe).Length -gt 10MB
    if ($RealPayloads -and -not $embedded) {
        $spec = if ($payloadMap.ContainsKey($v)) { $payloadMap[$v] }
                else { @{ flag = '--payload'; file = 'RELUCTANT_FLOOZIE.bin' } }
        $hostPath = Join-Path $LabRoot "ext\$($spec.file)"
        if (-not (Test-Path $hostPath)) {
            Write-Host "[skip] $v - payload $($spec.file) missing under ext\" -ForegroundColor Yellow
            continue
        }
        # guest sees staged files under $guestIn; local runs use the host path
        $argPath = if ($Local) { $hostPath } else { "$guestIn\$($spec.file)" }
        $extra += " $($spec.flag) `"$argPath`""
        $stage += $hostPath
    }
    foreach ($p in $payloads) {
        $pp = Join-Path $dir $p
        if (Test-Path $pp) { $stage += $pp }
    }

    $cliArgs = @('-m','noirlycan_agent.cli','sandbox', $exe,
                 '--args', $extra, '--timeout', "$Timeout", '--tag', $v)
    foreach ($s in $stage) { $cliArgs += @('--stage', $s) }
    if ($GenerateOnly) { $cliArgs += '--generate-only' }
    if ($Network)      { $cliArgs += '--network' }
    if ($Local)        { $cliArgs += '--local' }
    if ($Pcap)         { $cliArgs += '--pcap' }
    if ($RunsRoot)     { $cliArgs += @('--runs-root', $RunsRoot) }

    Write-Host "=== [$v] ===" -ForegroundColor Cyan
    & $py @cliArgs
}
