"""一键启动四个独立的 Python 客户端，模拟四台本机客户端。"""

from __future__ import annotations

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

DEMO_USERS = [
    ("ACC_A001", "a001123"),
    ("ACC_B001", "b001123"),
    ("ACC_C001", "c001123"),
    ("ACC_D001", "d001123"),
]


def _spawn(username: str, password: str) -> subprocess.Popen:
    return subprocess.Popen(
        [
            PYTHON,
            "ui_qt/main.py",
            "--username", username,
            "--password", password,
        ],
        cwd=ROOT,
    )


def main() -> int:
    for username, password in DEMO_USERS:
        proc = _spawn(username, password)
        print(f"{username} 客户端已启动，PID={proc.pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
