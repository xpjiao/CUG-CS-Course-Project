# ============================================================
# MinGW build 服务端启动脚本
# 启动 AS + TGS + V，并可选启动 Qt 客户端
# 用法: Set-Location <project_root>; .\start_server_mingw.ps1
# ============================================================
param(
    [switch]$WithClient   # 加此参数同时启动 Qt 客户端
)

$root   = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin    = "C:\build\KerbBank\bin"
$dbPath = "C:\build\KerbBank\db\bank.db"
$cfg    = "$root\keys\nodes.conf"

# MinGW 运行时 DLL 路径
$mingwBin = "C:\Qt\Tools\mingw1310_64\bin"
$qtBin    = "C:\Qt\6.8.2\mingw_64\bin"

# ---- 检查 exe ----
foreach ($exe in @("as_server","tgs_server","v_server")) {
    if (-not (Test-Path "$bin\$exe.exe")) {
        Write-Host "[ERROR] 找不到 $bin\$exe.exe，请先编译项目。" -ForegroundColor Red
        exit 1
    }
}
if (-not (Test-Path $cfg)) {
    Write-Host "[ERROR] 找不到配置文件: $cfg" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $dbPath)) {
    Write-Host "[WARN] bank.db 未找到: $dbPath" -ForegroundColor Yellow
    Write-Host "       请先运行 migrate.exe 初始化数据库。" -ForegroundColor Yellow
}

# ---- 停止旧进程 ----
Stop-Process -Name "as_server","tgs_server","v_server","client_qt" `
             -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Kerberos Bank — MinGW 服务端启动" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  BIN : $bin"
Write-Host "  CFG : $cfg"
Write-Host "  DB  : $dbPath"
Write-Host ""

$envBlock = "`$env:PATH = '$mingwBin;$qtBin;' + `$env:PATH"

# ---- AS ----
Start-Process powershell -ArgumentList "-NoExit","-Command",
    "$envBlock; `$host.UI.RawUI.WindowTitle='[AS] :8801';
     Set-Location '$root';
     Write-Host '[AS] starting...' -ForegroundColor Cyan;
     & '$bin\as_server.exe' '$cfg'" -WindowStyle Normal
Write-Host "[OK] AS  → 端口 8801" -ForegroundColor Cyan
Start-Sleep -Milliseconds 400

# ---- TGS ----
Start-Process powershell -ArgumentList "-NoExit","-Command",
    "$envBlock; `$host.UI.RawUI.WindowTitle='[TGS] :8802';
     Set-Location '$root';
     Write-Host '[TGS] starting...' -ForegroundColor Green;
     & '$bin\tgs_server.exe' '$cfg'" -WindowStyle Normal
Write-Host "[OK] TGS → 端口 8802" -ForegroundColor Green
Start-Sleep -Milliseconds 400

# ---- V ----
Start-Process powershell -ArgumentList "-NoExit","-Command",
    "$envBlock; `$host.UI.RawUI.WindowTitle='[V] :8803';
     Set-Location '$root';
     Write-Host '[V] starting...' -ForegroundColor Yellow;
     & '$bin\v_server.exe' '$cfg'" -WindowStyle Normal
Write-Host "[OK] V   → 端口 8803" -ForegroundColor Yellow
Start-Sleep -Milliseconds 600

# ---- Qt 客户端（可选）----
if ($WithClient) {
    Start-Process powershell -ArgumentList "-NoExit","-Command",
        "$envBlock; `$host.UI.RawUI.WindowTitle='[Qt Client]';
         Set-Location '$bin';
         Write-Host '[Qt] starting...' -ForegroundColor Magenta;
         & '.\client_qt.exe' '$dbPath'" -WindowStyle Normal
    Write-Host "[OK] Qt 客户端已启动" -ForegroundColor Magenta
}

Write-Host ""
Write-Host "所有服务已启动。按 Ctrl+C 本窗口不影响服务进程。" -ForegroundColor White
Write-Host "手动启动客户端：" -ForegroundColor White
Write-Host "  Set-Location '$bin'; .\client_qt.exe '$dbPath'" -ForegroundColor Gray
