# ============================================================
# 角色：纯客户端（只运行 client_ui GUI）
# 使用方法：在本目录下右键 → 用 PowerShell 运行
#
# 前提：
#   1. 将 system_multihost.cfg 中 AS/TGS/V 的 IP 改为服务器的局域网 IP
#   2. 服务器那台电脑已运行 start_server.ps1
# ============================================================

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin  = "$root\build\bin\Release"
$cfg  = "$root\system_multihost.cfg"

# ---- 检查配置文件 ----
if (-not (Test-Path $cfg)) {
    Write-Host "[错误] 找不到 system_multihost.cfg" -ForegroundColor Red
    Read-Host "按回车退出"
    exit 1
}

# ---- 检查可执行文件 ----
if (-not (Test-Path "$bin\client_ui.exe")) {
    Write-Host "[错误] 找不到 client_ui.exe，请先编译项目。" -ForegroundColor Red
    Read-Host "按回车退出"
    exit 1
}

# ---- 读取并显示当前服务器 IP ----
$serverIP = (Select-String -Path $cfg -Pattern "^AS\s+AS\s+(\S+)" |
             ForEach-Object { $_.Matches[0].Groups[1].Value } |
             Select-Object -First 1)

Write-Host ""
Write-Host "========================================" -ForegroundColor Magenta
Write-Host "  角色：客户端" -ForegroundColor Magenta
Write-Host "  连接服务器：$serverIP" -ForegroundColor Magenta
Write-Host "========================================" -ForegroundColor Magenta
Write-Host ""

if ($serverIP -eq "172.27.9.50" -or $serverIP -eq "127.0.0.1") {
    Write-Host "提示：若服务器 IP 有误，请编辑 system_multihost.cfg 中" -ForegroundColor DarkYellow
    Write-Host "      [nodes] 下 AS/TGS/V 三行的 IP 地址后重新运行。" -ForegroundColor DarkYellow
    Write-Host ""
}

# ---- 启动客户端 GUI，传入多机配置文件路径 ----
# client_ui.exe 启动后默认读取的配置路径在界面"配置文件"输入框中
# 这里把 system_multihost.cfg 的路径作为标准输入写入剪贴板，方便粘贴
Set-Clipboard -Value $cfg
Write-Host "[OK] client_ui 已启动" -ForegroundColor White
Write-Host "     配置文件路径已复制到剪贴板，粘贴到界面「配置文件」输入框即可。" -ForegroundColor Gray
Write-Host ""

Start-Process "$bin\client_ui.exe"
