# monitor.ps1 — 串口监视（115200 8N1）
#
# 用法: powershell -ExecutionPolicy Bypass -File .\monitor.ps1 -Port COM4
# 退出: Ctrl+C
#
# 注意：串口同一时刻只能被一个程序打开。
#   Arduino IDE 的串口监视器也占串口 —— 请先关掉它，否则这里会报 Access denied。

param([string]$Port = 'COM4')

$ErrorActionPreference = 'Stop'

$data = 'D:\Arduino IDE\Arduino15'
$user = 'D:\Arduino IDE\sketchbook'

$candidates = @(
    'C:\Program Files\Arduino CLI\arduino-cli.exe',
    'D:\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe',
    'C:\Program Files\Arduino IDE\resources\app\lib\backend\resources\arduino-cli.exe'
)
$cli = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cli) { Write-Host "[monitor] 找不到 arduino-cli" -ForegroundColor Red; exit 1 }

$env:ARDUINO_DIRECTORIES_DATA = $data
$env:ARDUINO_DIRECTORIES_USER = $user

Write-Host "[monitor] $Port @ 115200  (Ctrl+C 退出)" -ForegroundColor Cyan

& $cli monitor -p $Port -c baudrate=115200