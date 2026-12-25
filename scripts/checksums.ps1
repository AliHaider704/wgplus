param(
    [switch]$Sign
)

# Emits SHA-256 sums (including SHA256SUMS-android.txt), optionally signs with offline key,
# and verifies all present offline Ed25519 .sig files against .offline_keys/*.pub.
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist"

$metaPath = Join-Path $DistDir "android-build-meta.json"
$androidSumsPath = Join-Path $DistDir "SHA256SUMS-android.txt"
$androidLines = @()
if (Test-Path $metaPath) {
    $meta = Get-Content -Raw $metaPath | ConvertFrom-Json
    $distFull = [System.IO.Path]::GetFullPath($DistDir)
    if (-not $distFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) { $distFull += [System.IO.Path]::DirectorySeparatorChar }
    foreach ($art in $meta.artifacts) {
        if ([string]::IsNullOrWhiteSpace($art.file) -or $art.file.Contains("..") -or $art.file.Contains("/") -or $art.file.Contains("\")) {
            throw "Unsafe artifact filename in android-build-meta.json: $($art.file)"
        }
        $fp = [System.IO.Path]::GetFullPath((Join-Path $DistDir $art.file))
        if (-not $fp.StartsWith($distFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Artifact path escapes dist directory: $($art.file)"
        }
        if (Test-Path $fp) {
            $hash = (Get-FileHash $fp -Algorithm SHA256).Hash.ToLowerInvariant()
            $androidLines += ("{0}  {1}" -f $hash, $art.file)
        }
    }
    if ($androidLines.Count -gt 0) {
        [System.IO.File]::WriteAllText($androidSumsPath, (($androidLines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
        $androidLines | ForEach-Object { Write-Output $_ }
    }
}

$targets = @()
$targets += Get-ChildItem $DistDir -Filter *.apk -ErrorAction SilentlyContinue | Sort-Object Name
$targets += Get-ChildItem $DistDir -Filter "WireGuardPlus-Windows-x64*" -ErrorAction SilentlyContinue | Sort-Object Name
foreach ($item in $targets) {
    if ($item.Name -like "WireGuardPlus-Windows-x64*" -or -not (Test-Path $metaPath)) {
        "{0}  {1}" -f (Get-FileHash $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $item.Name
    }
}

$goExe = (Get-Command go -ErrorAction SilentlyContinue).Source
if (-not $goExe) {
    $candidate = Join-Path $env:LOCALAPPDATA "Programs\Go\bin\go.exe"
    if (Test-Path $candidate) { $goExe = $candidate }
}
$signTool = Join-Path $RepoRoot "scripts\sign-windows-sums.go"
$primaryKey = Join-Path $RepoRoot ".offline_keys\updater_ed25519_primary.key"
$manifestPath = Join-Path $DistDir "update-manifest.json"

if ($Sign) {
    if (-not $goExe -or -not (Test-Path $signTool)) {
        throw "Go toolchain or sign-windows-sums.go missing for -Sign"
    }
    if (-not (Test-Path $primaryKey) -and [string]::IsNullOrWhiteSpace($env:WGPLUS_UPDATER_ED25519_PRIV_HEX)) {
        throw "Offline Ed25519 primary key missing for -Sign"
    }
    foreach ($toSign in @($androidSumsPath, $manifestPath)) {
        if (Test-Path $toSign) {
            $sigOut = "$toSign.sig"
            if (Test-Path $primaryKey) {
                & $goExe run $signTool -sign -key $primaryKey -in $toSign -out $sigOut
            } else {
                & $goExe run $signTool -sign -in $toSign -out $sigOut
            }
            if ($LASTEXITCODE -ne 0) { throw "Ed25519 signing failed for $toSign" }
        }
    }
}

$pubs = @()
$primaryPub = Join-Path $RepoRoot ".offline_keys\updater_ed25519_primary.pub"
$backupPub = Join-Path $RepoRoot ".offline_keys\updater_ed25519_backup.pub"
if (Test-Path $primaryPub) { $pubs += (Get-Content -Raw $primaryPub).Trim() }
if (Test-Path $backupPub) { $pubs += (Get-Content -Raw $backupPub).Trim() }

$verifyPairs = @(
    @{ Data = (Join-Path $DistDir "SHA256SUMS-windows.txt"); Sig = (Join-Path $DistDir "SHA256SUMS-windows.txt.sig") },
    @{ Data = $androidSumsPath; Sig = "$androidSumsPath.sig" },
    @{ Data = $manifestPath; Sig = "$manifestPath.sig" }
)

foreach ($pair in $verifyPairs) {
    if ((Test-Path $pair.Data) -and (Test-Path $pair.Sig)) {
        if (($pubs.Count -gt 0) -and (Test-Path $signTool)) {
            if ($goExe) {
                & $goExe run $signTool -verify -pub ($pubs -join ",") -in $pair.Data -sig $pair.Sig
                if ($LASTEXITCODE -ne 0) { throw "Ed25519 signature verification failed for $($pair.Sig)" }
            } else {
                Write-Warning "Go toolchain not found; skipped Ed25519 signature verification for $($pair.Sig)."
            }
        }
    }
}
