@echo off
:: ================================================================
:: 工银·网络银行  ——  一键启动脚本
:: 启动 AS + TGS + V 服务端，然后启动 Qt 客户端
:: 双击此批处理文件即可运行（无需 PowerShell 执行策略设置）
:: ================================================================

SET ROOT=%~dp0
SET ROOT=%ROOT:~0,-1%
SET BIN=C:\build\KerbBank\bin
SET DB=%ROOT%\db\bank.db
SET CFG=%ROOT%\keys\nodes.conf
SET MINGW=C:\Qt\Tools\mingw1310_64\bin

:: 检查 exe 是否存在
IF NOT EXIST "%BIN%\as_server.exe"  ECHO [ERROR] 请先编译项目（as_server.exe 缺失）& PAUSE & EXIT /B
IF NOT EXIST "%BIN%\client_qt.exe"  ECHO [ERROR] 请先编译项目（client_qt.exe 缺失）& PAUSE & EXIT /B
IF NOT EXIST "%DB%"                 ECHO [WARN] bank.db 未找到，请先运行 migrate.exe

:: 终止旧进程
TASKKILL /F /IM as_server.exe  /T >nul 2>&1
TASKKILL /F /IM tgs_server.exe /T >nul 2>&1
TASKKILL /F /IM v_server.exe   /T >nul 2>&1
TASKKILL /F /IM client_qt.exe  /T >nul 2>&1
TIMEOUT /T 1 /NOBREAK >nul

ECHO.
ECHO ========================================
ECHO   Kerberos Bank -- 启动中...
ECHO ========================================
ECHO.

:: 启动 AS
START "AS :8001" /D "%ROOT%" "%MINGW%\cmd.exe" /K "SET PATH=%MINGW%;%PATH% && %BIN%\as_server.exe %CFG%"
TIMEOUT /T 1 /NOBREAK >nul

:: 启动 TGS
START "TGS :8002" /D "%ROOT%" "%MINGW%\cmd.exe" /K "SET PATH=%MINGW%;%PATH% && %BIN%\tgs_server.exe %CFG%"
TIMEOUT /T 1 /NOBREAK >nul

:: 启动 V
START "V :8003" /D "%ROOT%" "%MINGW%\cmd.exe" /K "SET PATH=%MINGW%;%PATH% && %BIN%\v_server.exe %CFG%"
TIMEOUT /T 2 /NOBREAK >nul

:: 启动 Qt 客户端
ECHO 正在启动 Qt 客户端...
SET PATH=%MINGW%;C:\Qt\6.8.2\mingw_64\bin;%PATH%
START "" "%BIN%\client_qt.exe" "%DB%"

ECHO.
ECHO 所有服务已启动。
ECHO 登录账号: ACC_A001  密码: a001123
ECHO.
