"""一键启动三个 Python 服务器节点。"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PYTHON = sys.executable
CREATE_NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)


def _spawn(script: str) -> subprocess.Popen:
    return subprocess.Popen(
        [PYTHON, script, "system.cfg"],
        cwd=ROOT,
        creationflags=CREATE_NEW_CONSOLE,
    )


def main() -> int:
    targets = {
        "AS": "nodes/as_server.py",
        "TGS": "nodes/tgs_server.py",
        "V": "nodes/v_server.py",
    }
    for name, script in targets.items():
        proc = _spawn(script)
        print(f"{name} 已启动，PID={proc.pid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
