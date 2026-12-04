"""过期扫描循环：异常写入 gateway.log，循环不退出。"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from gateway.approval import run_expiry_loop
from gateway.runtime_log import RuntimeLog


class _FlakyExpiryService:
    def __init__(self) -> None:
        self.calls = 0

    async def expire_due(self) -> list[dict]:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("token=SECRET command=motion speed 10")
        return []


@pytest.mark.asyncio
async def test_expiry_loop_logs_expire_due_error_and_keeps_running(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    runtime_log = RuntimeLog(data_dir, retain_days=7, now_ts=1_700_000_000)
    service = _FlakyExpiryService()
    stop = asyncio.Event()
    task = asyncio.create_task(
        run_expiry_loop(service, stop, interval=0.05, runtime_log=runtime_log)
    )
    try:
        for _ in range(80):
            if service.calls >= 2:
                break
            await asyncio.sleep(0.05)
        assert service.calls >= 2
        assert not task.done()
        text = (data_dir / "gateway.log").read_text(encoding="utf-8")
        assert "expiry scan failed" in text
        assert "RuntimeError" in text
        lower = text.casefold()
        assert "secret" not in lower
        assert "token=" not in lower
        assert "motion speed" not in text
        assert "command=" not in text
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=1)
        assert task.exception() is None
