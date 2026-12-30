<#
.SYNOPSIS
  Render 16 v2.2.1 Android locale screenshots (ru, fa, zh-CN, zh-TW; dark + light) via Chrome.
.DESCRIPTION
  Uses scripts/render-android-locale-screens.py --prepare to emit HTML wrappers parsed
  verbatim from WgLocale*.java, WgLocale.java, and WgTheme.java, drives Chrome ONLY via
  top-level Start-Process (matching scripts/build-visual-assets.ps1), and runs --finalize
  to save WebP (quality=93, method=6) and verify exact dimensions.
#>
param(
    [switch]$SingleTest,
    [string]$Only = "",
    [string]$QaDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PyScript = Join-Path $PSScriptRoot "render-android-locale-screens.py"
$ChromeExe = "C:\Program Files\Google\Chrome\Application\chrome.exe"

if (-not (Test-Path $ChromeExe)) {
    throw "Chrome executable not found: $ChromeExe"
}

$WorkRoot = Join-Path $env:LOCALAPPDATA "wgplus_visual_tmp"
if ($WorkRoot -match '\s') {
    $WorkRoot = Join-Path $RepoRoot ".tmp-visual-render"
}
New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null

$ManifestPath = Join-Path $WorkRoot ("android_locale_manifest_" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".json")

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
if ($Only) {
    $prepArgs += @("--only", $Only)
}
if ($QaDir) {
    $prepArgs += @("--qa-dir", $QaDir)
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

        # Pre-launch write probe (fail fast before launching Chrome)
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
