# Python 版本服务器启动脚本 (PowerShell)
# 在 python_version/ 目录下执行：
#   .\start_server.ps1

$ROOT = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "启动 Kerberos 服务器 (Python 版)..." -ForegroundColor Cyan

$as_proc  = Start-Process python -ArgumentList "$ROOT\nodes\as_server.py",  "$ROOT\system.cfg" -PassThru -WindowStyle Normal
$tgs_proc = Start-Process python -ArgumentList "$ROOT\nodes\tgs_server.py", "$ROOT\system.cfg" -PassThru -WindowStyle Normal
$v_proc   = Start-Process python -ArgumentList "$ROOT\nodes\v_server.py",   "$ROOT\system.cfg" -PassThru -WindowStyle Normal

Write-Host "AS  PID: $($as_proc.Id)"  -ForegroundColor Green
Write-Host "TGS PID: $($tgs_proc.Id)" -ForegroundColor Green
Write-Host "V   PID: $($v_proc.Id)"   -ForegroundColor Green
Write-Host "服务器已启动，按 Ctrl+C 停止..." -ForegroundColor Yellow

try {
    Wait-Process $as_proc.Id, $tgs_proc.Id, $v_proc.Id
} finally {
    Stop-Process $as_proc.Id,  $tgs_proc.Id,  $v_proc.Id -ErrorAction SilentlyContinue
}
