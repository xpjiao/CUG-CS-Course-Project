# ============================================================
# Role: server side bootstrap (AS + TGS + V + optional client_ui)
# Usage: run this script from the project root in PowerShell
# ============================================================

param(
    [switch]$ServerOnly
)

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin  = "$root\build\bin\Release"
$cfg  = "$root\system.cfg"   # localhost config for single-machine demo

# ---- check executables ----
foreach ($exe in @("as_server","tgs_server","v_server","client_ui")) {
    if (-not (Test-Path "$bin\$exe.exe")) {
        Write-Host "[ERROR] Missing $exe.exe. Build the project first." -ForegroundColor Red
        Read-Host "Press Enter to exit"
        exit 1
    }
}

# ---- stop old processes ----
Stop-Process -Name "as_server","tgs_server","v_server","client_ui" `
             -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# ---- runtime data reset (optional) ----
if (Test-Path "$root\keys\accounts.json") {
    # Keep current balances by default.
    # Uncomment below to reset balances.
    # @"
    # ACC_A001:100000.00
    # ACC_B001:50000.00
    # ACC_C001:200000.00
    # ACC_D001:80000.00
    # "@ | Set-Content "$root\keys\accounts.json" -Encoding UTF8 -NoNewline
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Role: Server (AS + TGS + V + optional client)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Mode: visible console windows for verification" -ForegroundColor Cyan
Write-Host ""

# ---- start AS in a dedicated visible console ----
Start-Process powershell `
    -ArgumentList "-NoExit","-Command",
        "`$host.UI.RawUI.WindowTitle='[AS] Auth Service :8801';
         Set-Location '$root';
         Write-Host '[AS] starting...' -ForegroundColor Cyan;
         & '$bin\as_server.exe' '$cfg'" `
    -WindowStyle Normal
Write-Host "[OK] AS started on port 8801" -ForegroundColor Cyan
Start-Sleep -Milliseconds 400

# ---- start TGS in a dedicated visible console ----
Start-Process powershell `
    -ArgumentList "-NoExit","-Command",
        "`$host.UI.RawUI.WindowTitle='[TGS] Ticket Service :8802';
         Set-Location '$root';
         Write-Host '[TGS] starting...' -ForegroundColor Green;
         & '$bin\tgs_server.exe' '$cfg'" `
    -WindowStyle Normal
Write-Host "[OK] TGS started on port 8802" -ForegroundColor Green
Start-Sleep -Milliseconds 400

# ---- start V in a dedicated visible console ----
Start-Process powershell `
    -ArgumentList "-NoExit","-Command",
        "`$host.UI.RawUI.WindowTitle='[V] Business Service :8803';
         Set-Location '$root';
         Write-Host '[V] starting...' -ForegroundColor Yellow;
         & '$bin\v_server.exe' '$cfg'" `
    -WindowStyle Normal
Write-Host "[OK] V started on port 8803" -ForegroundColor Yellow
Start-Sleep -Milliseconds 600

# ---- optional client GUI ----
if (-not $ServerOnly) {
    Start-Process "$bin\client_ui.exe"
    Write-Host "[OK] client_ui started" -ForegroundColor White
    Write-Host ""
} else {
    Write-Host "[OK] ServerOnly mode: only AS/TGS/V started" -ForegroundColor White
    Write-Host ""
}
Write-Host "Hint: allow inbound TCP 8801/8802/8803 in firewall" -ForegroundColor DarkYellow
Write-Host ""
