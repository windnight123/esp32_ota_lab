# upload.ps1 — 烧录 esp32_ota_lab
#
# 用法:
#   powershell -ExecutionPolicy Bypass -File .\upload.ps1
#   powershell -ExecutionPolicy Bypass -File .\upload.ps1 -Port COM4
#   powershell -ExecutionPolicy Bypass -File .\upload.ps1 -BuildDir "D:\Arduino IDE\ArduinoBuilds\esp32_ota_lab_bad"
#
# ⚠ upload 必须显式带 --build-path，否则会回落到
#   C:\Users\<你>\AppData\Local\arduino\sketches\<hash>（含中文）并报
#   "Compiled sketch not found in ..."。

param(
    [string]$Port = 'COM4',
    [string]$BuildDir = ""
)

$ErrorActionPreference = 'Stop'

$data  = 'D:\Arduino IDE\Arduino15'
$user  = 'D:\Arduino IDE\sketchbook'
$build = if ($BuildDir) { $BuildDir } else { 'D:\Arduino IDE\ArduinoBuilds\esp32_ota_lab' }
$fqbn  = 'esp32:esp32:esp32s3:FlashSize=16M,PSRAM=opi,FlashMode=qio,CPUFreq=240,PartitionScheme=app3M_fat9M_16MB,UploadSpeed=921600'

$candidates = @(
    'C:\Program Files\Arduino CLI\arduino-cli.exe',
    'D:\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe',
    'C:\Program Files\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe'
)
$cli = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cli) { Write-Host "[upload] 找不到 arduino-cli" -ForegroundColor Red; exit 1 }

$env:ARDUINO_DIRECTORIES_DATA = $data
$env:ARDUINO_DIRECTORIES_USER = $user

if (-not (Test-Path (Join-Path $build 'esp32_ota_lab.ino.bin'))) {
    Write-Host "[upload] 找不到 $build\esp32_ota_lab.ino.bin，请先 build.ps1" -ForegroundColor Red
    exit 1
}

Write-Host "[upload] port  : $Port"  -ForegroundColor Cyan
Write-Host "[upload] build : $build" -ForegroundColor Cyan

& $cli upload --port $Port --build-path $build --fqbn $fqbn

if ($LASTEXITCODE -eq 0) {
    Write-Host "[upload] OK — 板子已复位；用 .\monitor.ps1 -Port $Port 看串口" -ForegroundColor Green
} else {
    Write-Host "[upload] FAILED (exit $LASTEXITCODE)" -ForegroundColor Red
}
exit $LASTEXITCODE