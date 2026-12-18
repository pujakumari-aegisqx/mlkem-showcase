# Build and install a pinned liboqs as a shared library on Windows (PowerShell).
#
#   powershell -ExecutionPolicy Bypass -File scripts\install_liboqs.ps1
#
# Needs: Git, and Build Tools for Visual Studio with the
# "Desktop development with C++" workload (MSVC + Windows SDK + CMake).
# The script enters the Visual Studio developer environment by itself, so a
# normal PowerShell window is fine.
#
# Optional parameters:
#   -Version  0.16.0             liboqs git tag
#   -Prefix   $HOME\_oqs         install location (no admin rights needed)
#   -Full                        build every algorithm, not just ML-KEM

param(
    [string]$Version = "0.16.0",
    [string]$Prefix = (Join-Path $HOME "_oqs"),
    [switch]$Full
)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Src = Join-Path $Root "build\liboqs-$Version"
$Bld = Join-Path $Src "build"

# 1. Enter the MSVC developer environment (puts cl.exe and cmake on PATH).
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) {
        throw "Visual Studio Build Tools not found. Install them with the 'Desktop development with C++' workload (docs/SETUP.md)."
    }
    $vsPath = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vsPath) {
        throw "Visual Studio found, but without the C++ tools. Add the 'Desktop development with C++' workload."
    }
    Import-Module (Join-Path $vsPath "Common7\Tools\Microsoft.VisualStudio.DevShell.dll")
    Enter-VsDevShell -VsInstallPath $vsPath -SkipAutomaticLocation -DevCmdArguments "-arch=x64 -host_arch=x64"
}
foreach ($tool in "git", "cmake", "cl") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found on PATH" }
}

# 2. Fetch the pinned source.
if (-not (Test-Path $Src)) {
    git clone --depth 1 --branch $Version https://github.com/open-quantum-safe/liboqs.git $Src
    if ($LASTEXITCODE) { throw "git clone failed" }
}

# 3. Configure. OpenSSL is switched off on Windows so no OpenSSL install is
#    needed; liboqs then uses its own SHA-3 / AES code.
$cfg = @(
    "-S", $Src, "-B", $Bld,
    "-DBUILD_SHARED_LIBS=ON",
    "-DOQS_BUILD_ONLY_LIB=ON",
    "-DOQS_DIST_BUILD=ON",
    "-DOQS_USE_OPENSSL=OFF",
    "-DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE",
    "-DCMAKE_INSTALL_PREFIX=$Prefix"
)
if (-not $Full) { $cfg += "-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" }
cmake @cfg
if ($LASTEXITCODE) { throw "cmake configure failed" }

# 4. Build and install (Visual Studio generators are multi-config: pass --config).
cmake --build $Bld --parallel --config Release
if ($LASTEXITCODE) { throw "build failed" }
cmake --build $Bld --target install --config Release
if ($LASTEXITCODE) { throw "install failed" }

$bin = Join-Path $Prefix "bin"
if (-not (Test-Path (Join-Path $bin "oqs.dll"))) { Write-Warning "oqs.dll not found in $bin" }

Write-Host ""
Write-Host "liboqs $Version installed to $Prefix"
Write-Host "Set these in every PowerShell session that runs the project:"
Write-Host ""
Write-Host "  `$env:OQS_INSTALL_PATH = `"$Prefix`""
Write-Host "  `$env:PATH = `"$bin;`$env:PATH`""
