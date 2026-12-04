"""单实例锁：第二个网关进程因锁退出。"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from tests.conftest import agent_workspace, write_config_tree


def test_second_process_exits_due_to_lock(tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    config_dir = write_config_tree(tree)
    ws = agent_workspace(tmp_path)
    # 关闭设备，避免运行循环向 192.0.2.10 发起连接。
    devices_yaml = (config_dir / "devices.yaml").read_text(encoding="utf-8")
    (config_dir / "devices.yaml").write_text(
        devices_yaml.replace("enabled: true", "enabled: false"), encoding="utf-8"
    )
    py = sys.executable
    argv = [py, "-m", "gateway", "--config-dir", str(config_dir), "--workspace-root", str(ws)]
    first = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(tmp_path),
    )
    lock = tree / "data" / "gateway.lock"
    deadline = time.time() + 8
    try:
        while time.time() < deadline:
            if first.poll() is not None:
                err = first.stderr.read().decode("utf-8", errors="replace") if first.stderr else ""
                raise AssertionError(f"第一个进程提前退出：{first.returncode} {err}")
            if lock.is_file() and lock.stat().st_size > 0:
                break
            time.sleep(0.05)
        else:
            raise AssertionError("第一个进程未写入锁文件")
        second = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
        )
        assert second.returncode != 0
        err = second.stderr.decode("utf-8", errors="replace")
        assert f"pid={first.pid}" in err
        assert "token" not in err.casefold()
    finally:
        if first.stdin:
            first.stdin.close()
        first.wait(timeout=8)
