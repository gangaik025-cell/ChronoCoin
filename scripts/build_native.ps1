$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$NativeDir = Join-Path $RootDir "localchain\native"
$BuildTmp = Join-Path $env:TEMP ("chronocoin_native_" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force -Path $BuildTmp | Out-Null
    New-Item -ItemType Directory -Force -Path $NativeDir | Out-Null

    Write-Host "==> Creating Python virtual environment and installing pinned dependencies"
    python -m venv (Join-Path $RootDir ".venv")
    $VenvPy = Join-Path $RootDir ".venv\Scripts\python.exe"
    & $VenvPy -m pip install --upgrade pip
    & $VenvPy -m pip install -r (Join-Path $RootDir "requirements.txt")

    $CmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($CmakeCmd) {
        $CmakeBin = $CmakeCmd.Source
    } else {
        Write-Host "==> Installing cmake into .venv"
        & $VenvPy -m pip install "cmake==4.5.1"
        $CmakeBin = Join-Path $RootDir ".venv\Scripts\cmake.exe"
    }

    Write-Host "==> Building RandomX (Windows)"
    $RxSrc = Join-Path $BuildTmp "RandomX"
    $RxBuild = Join-Path $RxSrc "build"
    git clone --depth 1 https://github.com/tevador/RandomX.git $RxSrc
    New-Item -ItemType Directory -Force -Path $RxBuild | Out-Null
    Push-Location $RxBuild
    & $CmakeBin -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release ..
    & $CmakeBin --build . --config Release --parallel
    $RxDll = Get-ChildItem -Path $RxBuild -Recurse -Filter "*randomx*.dll" | Select-Object -First 1
    if (-not $RxDll) { throw "Failed to locate compiled randomx.dll" }
    Copy-Item $RxDll.FullName (Join-Path $NativeDir "randomx.dll") -Force
    Pop-Location

    Write-Host "==> Building liboqs with ML-DSA-65 (Windows)"
    $OqsSrc = Join-Path $BuildTmp "liboqs"
    $OqsBuild = Join-Path $OqsSrc "build"
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git $OqsSrc
    New-Item -ItemType Directory -Force -Path $OqsBuild | Out-Null
    Push-Location $OqsBuild
    & $CmakeBin -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release `
        -DOQS_MINIMAL_BUILD="SIG_ml_dsa_65" -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF ..
    & $CmakeBin --build . --config Release --parallel
    $OqsDll = Get-ChildItem -Path $OqsBuild -Recurse -Filter "*oqs*.dll" | Select-Object -First 1
    if (-not $OqsDll) { throw "Failed to locate compiled oqs.dll" }
    Copy-Item $OqsDll.FullName (Join-Path $NativeDir "oqs.dll") -Force
    Pop-Location

    Write-Host "==> Done. Native DLLs installed in $NativeDir"
    Get-ChildItem $NativeDir
}
finally {
    if (Test-Path $BuildTmp) {
        Remove-Item -Recurse -Force $BuildTmp
    }
}
