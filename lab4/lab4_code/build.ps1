param(
    [switch]$NoTest,
    [switch]$Benchmark
)

$ErrorActionPreference = "Stop"
$projectRoot = $PSScriptRoot
$buildDir = Join-Path $projectRoot "build"
$gcc = (Get-Command gcc -ErrorAction Stop).Source

New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

$commonArgs = @(
    "-O3",
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-Werror",
    "-I$projectRoot/include",
    "-I$projectRoot/src"
)
$sources = @(
    "$projectRoot/src/sm3.c",
    "$projectRoot/src/sm3_dispatch.c",
    "$projectRoot/src/sm3_neon.c",
    "$projectRoot/src/sm3_avx2.c",
    "$projectRoot/src/sm3_avx512.c"
)

& $gcc @commonArgs -o "$buildDir/test_sm3.exe" `
    "$projectRoot/test/test_sm3.c" @sources
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $gcc @commonArgs -o "$buildDir/bench_sm3.exe" `
    "$projectRoot/benchmark/bench_sm3.c" @sources
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if (-not $NoTest) {
    & "$buildDir/test_sm3.exe"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

if ($Benchmark) {
    & "$buildDir/bench_sm3.exe"
    exit $LASTEXITCODE
}
