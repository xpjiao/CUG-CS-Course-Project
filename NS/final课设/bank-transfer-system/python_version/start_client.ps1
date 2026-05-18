# Python 版本客户端启动脚本
$ROOT = Split-Path -Parent $MyInvocation.MyCommand.Path
python "$ROOT\ui_qt\main.py"
