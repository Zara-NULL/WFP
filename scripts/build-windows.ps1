param(
    [string]$BuildType = "Release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildDir = Join-Path $RepoRoot "build\windows"
$DistRoot = Join-Path $RepoRoot "dist"
$DistDyn = Join-Path $DistRoot "dynamic"
$DistStat = Join-Path $DistRoot "static"

$NeedVcvars = -not (Get-Command cl.exe -ErrorAction SilentlyContinue)
if ($NeedVcvars) {
    $Vcvars = "D:\VS2026\VS2026\VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path $Vcvars)) {
        throw "MSVC cl.exe not in PATH and vcvars64.bat not found at $Vcvars"
    }
    cmd /c "`"$Vcvars`" > nul && cmake -S `"$RepoRoot`" -B `"$BuildDir`" -G Ninja -DCMAKE_BUILD_TYPE=$BuildType && cmake --build `"$BuildDir`""
} else {
    cmake -S $RepoRoot -B $BuildDir -G Ninja -DCMAKE_BUILD_TYPE=$BuildType
    cmake --build $BuildDir
}
if ($LASTEXITCODE -ne 0) {
    throw "Windows build failed with exit code $LASTEXITCODE"
}

if (Test-Path $DistRoot) {
    Remove-Item -Recurse -Force $DistRoot
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Stage-CommonSdk {
    param([string]$TargetRoot, [bool]$IncludeCppHeaders)

    New-Item -ItemType Directory -Force -Path `
        (Join-Path $TargetRoot "lib\windows-x64"), `
        (Join-Path $TargetRoot "lib\linux-x64"), `
        (Join-Path $TargetRoot "include\wfp"), `
        (Join-Path $TargetRoot "bindings"), `
        (Join-Path $TargetRoot "cmake"), `
        (Join-Path $TargetRoot "pkgconfig") | Out-Null

    Copy-Item -Force (Join-Path $RepoRoot "include\wfp\wfp_c.h") (Join-Path $TargetRoot "include\wfp\")
    if ($IncludeCppHeaders) {
        Get-ChildItem (Join-Path $RepoRoot "include\wfp\*.hpp") | ForEach-Object {
            Copy-Item -Force $_.FullName (Join-Path $TargetRoot "include\wfp\")
        }
    }
    Copy-Item -Recurse -Force (Join-Path $RepoRoot "bindings\*") (Join-Path $TargetRoot "bindings\")
}

# 1. Stage Dynamic Library Distribution (dist/dynamic/)
Stage-CommonSdk -TargetRoot $DistDyn -IncludeCppHeaders $false
Copy-Item -Force (Join-Path $BuildDir "wfp.dll") (Join-Path $DistDyn "lib\windows-x64\")
Copy-Item -Force (Join-Path $BuildDir "wfp.lib") (Join-Path $DistDyn "lib\windows-x64\")
Copy-Item -Force (Join-Path $RepoRoot "src\core\wfp.def") (Join-Path $DistDyn "lib\windows-x64\")

$DynLinuxNote = @"
Linux shared library (`libwfp.so`) is built natively on Linux (or downloaded from CI `dist-linux-dynamic`):
  bash scripts/build-linux.sh
It produces: libwfp.so, libwfp.so.1, libwfp.so.0.7.0 in this folder.
"@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistDyn "lib\linux-x64\README.txt"), $DynLinuxNote, $Utf8NoBom)

$DynCmake = @'
get_filename_component(_WFP_PREFIX "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
if(NOT TARGET wfp::dynamic)
    add_library(wfp::dynamic SHARED IMPORTED)
    if(WIN32)
        set_target_properties(wfp::dynamic PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/windows-x64/wfp.dll"
            IMPORTED_IMPLIB   "${_WFP_PREFIX}/lib/windows-x64/wfp.lib"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include")
    else()
        set_target_properties(wfp::dynamic PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/linux-x64/libwfp.so"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include")
    endif()
endif()
'@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistDyn "cmake\wfpDynamicConfig.cmake"), $DynCmake, $Utf8NoBom)

$DynPc = @"
prefix=`${pcfiledir}/..
libdir=`${prefix}/lib/linux-x64
includedir=`${prefix}/include

Name: wfp
Description: Weave Flow Protocol shared C ABI library (Dynamic)
Version: 0.7.0
Libs: -L`${libdir} -lwfp
Cflags: -I`${includedir}
"@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistDyn "pkgconfig\wfp.pc"), $DynPc, $Utf8NoBom)

# 2. Stage Full Static Library Distribution (dist/static/)
Stage-CommonSdk -TargetRoot $DistStat -IncludeCppHeaders $true
Copy-Item -Force (Join-Path $BuildDir "wfp_static.lib") (Join-Path $DistStat "lib\windows-x64\")

$StatLinuxNote = @"
Linux full static archive (`libwfp_static.a`) is built natively on Linux (or downloaded from CI `dist-linux-static`):
  bash scripts/build-linux.sh
Link with: -lwfp_static -lstdc++ -lpthread
"@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistStat "lib\linux-x64\README.txt"), $StatLinuxNote, $Utf8NoBom)

$StatCmake = @'
get_filename_component(_WFP_PREFIX "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
if(NOT TARGET wfp::static)
    add_library(wfp::static STATIC IMPORTED)
    if(WIN32)
        set_target_properties(wfp::static PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/windows-x64/wfp_static.lib"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include"
            INTERFACE_COMPILE_DEFINITIONS "NOMINMAX;WIN32_LEAN_AND_MEAN"
            INTERFACE_LINK_LIBRARIES "ws2_32;bcrypt")
    else()
        find_package(Threads REQUIRED)
        set_target_properties(wfp::static PROPERTIES
            IMPORTED_LOCATION "${_WFP_PREFIX}/lib/linux-x64/libwfp_static.a"
            INTERFACE_INCLUDE_DIRECTORIES "${_WFP_PREFIX}/include"
            INTERFACE_LINK_LIBRARIES "Threads::Threads")
    endif()
endif()
'@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistStat "cmake\wfpStaticConfig.cmake"), $StatCmake, $Utf8NoBom)

$StatPc = @"
prefix=`${pcfiledir}/..
libdir=`${prefix}/lib/linux-x64
includedir=`${prefix}/include

Name: wfp-static
Description: Weave Flow Protocol full static C/C++20 library
Version: 0.7.0
Libs: -L`${libdir} -lwfp_static -lstdc++ -lpthread
Cflags: -I`${includedir}
"@.Replace("`r`n", "`n")
[System.IO.File]::WriteAllText((Join-Path $DistStat "pkgconfig\wfp-static.pc"), $StatPc, $Utf8NoBom)

# Verify zero executables inside dist/
$ExeCheck = Get-ChildItem -Path $DistRoot -Recurse -File -Filter "*.exe"
if ($ExeCheck) {
    throw "Unexpected .exe inside dist/: $($ExeCheck.FullName)"
}

$Sums = Get-ChildItem -Path $DistRoot -Recurse -File -Include "*.dll","*.lib","*.def","*.so","*.a" | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant()
    $rel = $_.FullName.Substring($DistRoot.Length + 1).Replace('\', '/')
    "$h  $rel"
}
$Sums | Set-Content -Encoding ASCII (Join-Path $DistRoot "SHA256SUMS.txt")
Write-Host "Library-only dist/dynamic and dist/static build and staging completed."
