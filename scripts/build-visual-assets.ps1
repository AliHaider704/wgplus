<#
.SYNOPSIS
  Rebuild WireGuard Plus editorial visual assets via top-level PowerShell Chrome rendering.
.DESCRIPTION
  Runs scripts/build-visual-assets.py --prepare to emit tokens, SVGs, and HTML wrappers,
  captures each job via top-level Start-Process (Chrome 159 reliable on Windows), verifies
  profile writeability with a probe file before launching Chrome, and runs --finalize.
#>
param(
    [switch]$SingleTest,
    [string]$QaDir = "",
    [string]$FrameIn = "",
    [string]$FrameOut = "",
    [string]$Title = "WireGuard Plus",
    [string]$Subtitle = "",
    [ValidateSet("dark", "light")]
    [string]$Theme = "dark",
    [int]$Width = 1440,
    [string]$GifDir = "",
    [string]$GifOut = "",
    [int]$Fps = 12,
    [int]$MaxWidth = 960,
    [int]$MaxKb = 2048
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PyScript = Join-Path $PSScriptRoot "build-visual-assets.py"
$ChromeExe = "C:\Program Files\Google\Chrome\Application\chrome.exe"

# Pure-Pillow GIF / animated WebP mode (zero Chrome)
if ($GifDir -and $GifOut) {
    python -B $PyScript --gif $GifDir $GifOut --fps $Fps --max-width $MaxWidth --max-kb $MaxKb
    exit $LASTEXITCODE
}

if (-not (Test-Path $ChromeExe)) {
    throw "Chrome executable not found: $ChromeExe"
}

$WorkRoot = Join-Path $env:LOCALAPPDATA "wgplus_visual_tmp"
if ($WorkRoot -match '\s') {
    $WorkRoot = Join-Path $RepoRoot ".tmp-visual-render"
}
New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null

$ManifestPath = Join-Path $WorkRoot ("manifest_" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".json")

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

$prepArgs = @("-B", $PyScript, "--prepare", $ManifestPath)
if ($SingleTest) {
    $prepArgs += "--single-test"
}
if ($QaDir) {
    $prepArgs += @("--qa-dir", $QaDir)
}
if ($FrameIn -and $FrameOut) {
    $prepArgs += @("--frame", $FrameIn, $FrameOut, "--title", $Title, "--subtitle", $Subtitle, "--theme", $Theme, "--width", [string]$Width)
}

try {
    & python @prepArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Prepare step failed with exit code $LASTEXITCODE"
    }

    $manifest = Get-Content -Path $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($job in $manifest.jobs) {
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

        $rawPng = [string]$job.raw_png
        $rawParent = Split-Path -Path $rawPng -Parent
        New-Item -ItemType Directory -Force -Path $rawParent | Out-Null
        if (Test-Path $rawPng) { Remove-Item -Path $rawPng -Force }

        $stdoutLog = Join-Path $jobWork "out.txt"
        $stderrLog = Join-Path $jobWork "err.txt"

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
            "--user-data-dir=$profileDir",
            "--force-device-scale-factor=$($job.scale)",
            "--window-size=$($job.width),$($job.height)",
            "--screenshot=$rawPng",
            [string]$job.url
        )

        try {
            $proc = Start-Process -FilePath $ChromeExe -ArgumentList $chromeArgs -Wait -PassThru `
                -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
            if (-not (Test-Path $rawPng) -or (Get-Item $rawPng).Length -eq 0) {
                $errTxt = ""
                if (Test-Path $stderrLog) {
                    $errTxt = (Get-Content -Path $stderrLog -ErrorAction SilentlyContinue | Select-Object -First 15) -join "`n"
                }
                throw "Chrome failed for job '$($job.name)' (exit=$($proc.ExitCode)): $errTxt"
            }
            $len = (Get-Item $rawPng).Length
            Write-Host "[chrome] OK $($job.name) ($len bytes)"
        } finally {
            Remove-DirWithRetry -TargetPath $jobWork
        }
    }

    & python -B $PyScript --finalize $ManifestPath
    if ($LASTEXITCODE -ne 0) {
        throw "Finalize step failed with exit code $LASTEXITCODE"
    }
} finally {
    if (Test-Path $ManifestPath) {
        Remove-Item -Path $ManifestPath -Force -ErrorAction SilentlyContinue
    }
}
