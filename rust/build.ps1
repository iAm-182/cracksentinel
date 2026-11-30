# CrackSentinel Rust Workspace Build & Test Script
# Keeps CARGO_HOME and CARGO_TARGET_DIR strictly inside this directory (never bloats C:\).
param(
    [switch]$SkipTests,
    [switch]$DebugBuild,
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$RustRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:CARGO_HOME = Join-Path $RustRoot ".cargo-home"
$env:CARGO_TARGET_DIR = Join-Path $RustRoot "target"
$env:CS_BUILD_DATE = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
if (-not [string]::IsNullOrWhiteSpace($Version)) {
    $env:CS_VERSION = $Version.TrimStart('v', 'V')
}

Push-Location $RustRoot
try {
    if (-not $SkipTests) {
        Write-Host "[1/2] Running workspace tests..." -ForegroundColor Cyan
        cargo test --workspace
        if ($LASTEXITCODE -ne 0) {
            throw "cargo test failed with exit code $LASTEXITCODE"
        }
    }

    $profile = if ($DebugBuild) { "debug" } else { "release" }
    Write-Host "[2/2] Building all 5 CrackSentinel binaries ($profile)..." -ForegroundColor Cyan
    if ($DebugBuild) {
        cargo build --workspace
    } else {
        cargo build --workspace --release
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }

    $outDir = Join-Path $RustRoot "target\$profile"
    $bins = @(
        "scanner.exe",
        "CrackSentinel.exe",
        "scanner-batch.exe",
        "scanner-label.exe",
        "scanner-calibrate.exe"
    )
    Write-Host "`nBuilt binaries in ${outDir}:" -ForegroundColor Green
    foreach ($b in $bins) {
        $p = Join-Path $outDir $b
        if (Test-Path $p) {
            $fi = Get-Item $p
            $hash = (Get-FileHash -Algorithm SHA256 $p).Hash.ToLowerInvariant()
            $mb = [math]::Round($fi.Length / 1MB, 2)
            Write-Host ("  {0,-24} {1,6} MB   sha256={2}" -f $b, $mb, $hash)
        }
    }
} finally {
    Pop-Location
}
