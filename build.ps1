# build.ps1 — 编译 esp32_ota_lab（ESP32 A/B OTA 实验台）
#
# 用法:
#   powershell -ExecutionPolicy Bypass -File .\build.ps1
#   powershell -ExecutionPolicy Bypass -File .\build.ps1 -Version "1.1.0-B"
#   powershell -ExecutionPolicy Bypass -File .\build.ps1 -Version "9.9.9-bad" -ExtraFlags "-DOTA_TEST_NEVER_CONFIRM" -BuildDir "D:\Arduino IDE\ArduinoBuilds\esp32_ota_lab_bad"
#
# ⚠ 为什么要写死这些路径（见 说明.md §7 环境与备注）：
#   arduino-cli 的**数据目录**与 **build 输出路径**必须纯 ASCII，
#   否则 xtensa 链接器报 cannot find -lxtensa / cannot open output file ...elf。

param(
    [string]$Version = "",       # 覆盖 FW_VERSION
    [string]$ExtraFlags = "",    # 额外编译宏，如 -DOTA_TEST_NEVER_CONFIRM
    [string]$BuildDir = ""       # 覆盖输出目录（做变体时避免互相覆盖）
)

$ErrorActionPreference = 'Stop'

$data   = 'D:\Arduino IDE\Arduino15'                       # 纯 ASCII，必需
$user   = 'D:\Arduino IDE\sketchbook'                      # 纯 ASCII
$sketch = 'D:\Arduino IDE\sketchbook\esp32_ota_lab'
$build  = if ($BuildDir) { $BuildDir } else { 'D:\Arduino IDE\ArduinoBuilds\esp32_ota_lab' }
$fqbn   = 'esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,FlashMode=qio,CPUFreq=240,PartitionScheme=app3M_fat9M_16MB,UploadSpeed=921600'

$candidates = @(
    'C:\Program Files\Arduino CLI\arduino-cli.exe',
    'D:\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe',
    'C:\Program Files\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe'
)
$cli = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cli) {
    Write-Host "[build] 找不到 arduino-cli，尝试过：" -ForegroundColor Red
    $candidates | ForEach-Object { Write-Host "        $_" }
    exit 1
}

$env:ARDUINO_DIRECTORIES_DATA = $data
$env:ARDUINO_DIRECTORIES_USER = $user

New-Item -ItemType Directory -Force -Path $build | Out-Null

# 组装额外编译宏
#
# ⚠ 这里用 PS 单引号注入 C 的双引号，最终拼成 -DFW_VERSION="1.1.0-B"。
# 早期写法是 "-DFW_VERSION=\`"$Version\`""，反引号产生的 \" 会被 arduino-cli
# 原样交给编译器，报 "stray '\' in program" + "missing terminating \""。
# 用单引号包一层就不会出现反斜杠。
$flags = @()
if ($Version)    { $flags += '-DFW_VERSION="' + $Version + '"' }
if ($ExtraFlags) { $flags += $ExtraFlags }
$propertyArgs = @()
if ($flags.Count -gt 0) {
    $joined = ($flags -join ' ')
    $propertyArgs = @('--build-property', "compiler.cpp.extra_flags=$joined")
}

Write-Host "[build] cli   : $cli"  -ForegroundColor Cyan
Write-Host "[build] build : $build" -ForegroundColor Cyan
if ($flags.Count -gt 0) { Write-Host "[build] flags : $($flags -join ' ')" -ForegroundColor Cyan }

$callArgs = @('compile', $sketch, '--fqbn', $fqbn, '--build-path', $build, '--warnings', 'default') + $propertyArgs
& $cli @callArgs

if ($LASTEXITCODE -eq 0) {
    Write-Host "[build] OK" -ForegroundColor Green
    $bin = Join-Path $build 'esp32_ota_lab.ino.bin'
    if (Test-Path $bin) {
        $len = (Get-Item $bin).Length
        $sha = (Get-FileHash $bin -Algorithm SHA256).Hash.ToLower()
        $md5 = (Get-FileHash $bin -Algorithm MD5).Hash.ToLower()
        Write-Host "[build] bin   : $bin" -ForegroundColor Green
        Write-Host "[build] size  : $len B" -ForegroundColor Green
        Write-Host "[build] sha256: $sha" -ForegroundColor Green
        Write-Host "[build] md5   : $md5" -ForegroundColor Green
    }
} else {
    Write-Host "[build] FAILED (exit $LASTEXITCODE)" -ForegroundColor Red
}
exit $LASTEXITCODE