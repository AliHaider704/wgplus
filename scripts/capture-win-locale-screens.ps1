<#
.SYNOPSIS
  Capture 2x HiDPI v2.2.1 Windows Desktop localized UI screenshots via top-level Chrome Start-Process.
.DESCRIPTION
  Starts scripts/capture-win-locale-screens.py --serve on an ephemeral localhost port serving the real
  desktop-win/frontend/dist/ bundle with RFC 5737 mock state, drives headless Chrome via Start-Process
  with a write-probed profile directory under %LOCALAPPDATA%\wgplus_visual_tmp, and converts 2800x1880
  PNGs into docs/assets/screens/win-{ru,fa,zh-cn,zh-tw}{,-light}-v221.webp (Q93, method=6).
#>
param(
    [switch]$SingleTest,
    [string]$Only = "",
    [string]$Group = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PyScript = Join-Path $PSScriptRoot "capture-win-locale-screens.py"
$ChromeExe = "C:\Program Files\Google\Chrome\Application\chrome.exe"

if (-not (Test-Path $ChromeExe)) {
    throw "Chrome executable not found: $ChromeExe"
}

$WorkRoot = Join-Path $env:LOCALAPPDATA "wgplus_visual_tmp"
if ($WorkRoot -match '\s') {
    $WorkRoot = Join-Path $RepoRoot ".tmp-visual-render"
}
New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null

function Remove-DirWithRetry {
    param([string]$TargetPath)
    for ($i = 0; $i -lt 3; $i++) {
        Start-Sleep -Milliseconds 400
        try {
            if (Test-Path $TargetPath) {
                Remove-Item -Path $TargetPath -Recurse -Force -ErrorAction Stop
            }
            return
        } catch {
            if ($i -eq 2) {
                Remove-Item -Path $TargetPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

$targetOnly = ""
if ($SingleTest) {
    $targetOnly = "win-ru-v221"
} elseif ($Only) {
    $targetOnly = $Only
}

$manifestArgs = @("-B", $PyScript, "--manifest")
if ($targetOnly) {
    $manifestArgs += @("--only", $targetOnly)
}
if ($Group) {
    $manifestArgs += @("--group", $Group)
}
$manifestJson = & python @manifestArgs
if ($LASTEXITCODE -ne 0) {
    throw "Manifest generation failed with exit code $LASTEXITCODE"
}
$manifest = ($manifestJson -join "`n") | ConvertFrom-Json

$runTag = [guid]::NewGuid().ToString("N").Substring(0, 8)
$runDir = Join-Path $WorkRoot ("winloc_" + $runTag)
$rawDir = Join-Path $runDir "raw"
$portFile = Join-Path $runDir "port.txt"
$stopFile = Join-Path $runDir "stop.flag"
$srvOut = Join-Path $runDir "server.out.txt"
$srvErr = Join-Path $runDir "server.err.txt"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null

$serverProc = $null
try {
    $serverArgs = @("-B", $PyScript, "--serve", "--port-file", $portFile, "--stop-file", $stopFile)
    $serverProc = Start-Process -FilePath "python" -ArgumentList $serverArgs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $srvOut -RedirectStandardError $srvErr

    $port = 0
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ($serverProc.HasExited) {
            $err = if (Test-Path $srvErr) { Get-Content -Path $srvErr -Raw } else { "" }
            throw "Python server exited early (code=$($serverProc.ExitCode)): $err"
        }
        if (Test-Path $portFile) {
            $rawPort = (Get-Content -Path $portFile -Raw -Encoding UTF8).Trim()
            if ($rawPort -match '^\d+$') {
                $port = [int]$rawPort
                break
            }
        }
        Start-Sleep -Milliseconds 100
    }
    if ($port -le 0) {
        throw "Timed out waiting for local HTTP server port."
    }
    Write-Host "[server] Listening on http://127.0.0.1:$port/"

    foreach ($shot in $manifest.shots) {
        $jobWork = Join-Path $WorkRoot ("p_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
        $profileDir = Join-Path $jobWork "profile"
        New-Item -ItemType Directory -Force -Path $profileDir | Out-Null

        # Pre-launch write probe (fail fast before touching Chrome)
        $probeFile = Join-Path $profileDir ".write_probe"
        Set-Content -Path $probeFile -Value "ok" -NoNewline -Encoding UTF8
        if ((Get-Content -Path $probeFile -Raw -Encoding UTF8) -ne "ok") {
            throw "Chrome profile directory is not writable: $profileDir"
        }
        Remove-Item -Path $probeFile -Force

        $rawPng = Join-Path $rawDir ($shot.name + ".png")
        if (Test-Path $rawPng) { Remove-Item -Path $rawPng -Force }

        $stdoutLog = Join-Path $jobWork "out.txt"
        $stderrLog = Join-Path $jobWork "err.txt"
        $queryParts = @("lang=$($shot.lang)", "theme=$($shot.theme)")
        if ($shot.diag) { $queryParts += "diag=1" }
        if ($shot.anim) { $queryParts += "anim=1" }
        $url = "http://127.0.0.1:$port/?" + ($queryParts -join "&")
        $winW = if ($shot.width) { $shot.width } else { 1400 }
        $winH = if ($shot.height) { $shot.height } else { 940 }
        $scale = if ($shot.scale) { $shot.scale } else { 2 }

        # Clean unquoted arguments (never wrap --user-data-dir or --screenshot in extra quotes)
        $chromeArgs = @(
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-crash-reporter",
            "--hide-scrollbars",
            "--allow-file-access-from-files",
            "--virtual-time-budget=2500",
            "--user-data-dir=$profileDir",
            "--force-device-scale-factor=$scale",
            "--window-size=$winW,$winH",
            "--screenshot=$rawPng",
            $url
        )

        try {
            $proc = Start-Process -FilePath $ChromeExe -ArgumentList $chromeArgs -Wait -PassThru `
                -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
            if ($proc.ExitCode -ne 0 -or -not (Test-Path $rawPng) -or (Get-Item $rawPng).Length -eq 0) {
                $errTxt = ""
                if (Test-Path $stderrLog) {
                    $errTxt = (Get-Content -Path $stderrLog -ErrorAction SilentlyContinue | Select-Object -First 15) -join "`n"
                }
                throw "Chrome failed for '$($shot.name)' (exit=$($proc.ExitCode)): $errTxt"
            }
            $len = (Get-Item $rawPng).Length
            Write-Host "[chrome] OK $($shot.name) (exit=$($proc.ExitCode), $len bytes)"
        } finally {
            Remove-DirWithRetry -TargetPath $jobWork
        }
    }

    $convArgs = @("-B", $PyScript, "--convert", "--raw-dir", $rawDir)
    if ($targetOnly) {
        $convArgs += @("--only", $targetOnly)
    }
    if ($Group) {
        $convArgs += @("--group", $Group)
    }
    & python @convArgs
    if ($LASTEXITCODE -ne 0) {
        throw "WebP conversion step failed with exit code $LASTEXITCODE"
    }
} finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        Set-Content -Path $stopFile -Value "stop" -NoNewline -Encoding UTF8 -ErrorAction SilentlyContinue
        if (-not $serverProc.WaitForExit(5000)) {
            Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-DirWithRetry -TargetPath $runDir
}
