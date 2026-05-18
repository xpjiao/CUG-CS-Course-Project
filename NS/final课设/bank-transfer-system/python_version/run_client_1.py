"""启动一个 Python 客户端实例。"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def _pick_gui_python() -> str:
    executable = Path(sys.executable)
    if executable.name.lower() == "python.exe":
        pythonw = executable.with_name("pythonw.exe")
        if pythonw.exists():
            return str(pythonw)
    return str(executable)


PYTHON = _pick_gui_python()


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="启动单个 Python 客户端")
    parser.add_argument("--username", help="可选：自动登录用户名")
    parser.add_argument("--password", help="可选：自动登录密码")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    cmd = [PYTHON, "ui_qt/main.py"]
    if args.username or args.password:
        if not (args.username and args.password):
            raise SystemExit("必须同时提供 --username 和 --password")
        cmd.extend(["--username", args.username, "--password", args.password])

    proc = subprocess.Popen(cmd, cwd=ROOT)
    print(f"客户端已启动，PID={proc.pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())