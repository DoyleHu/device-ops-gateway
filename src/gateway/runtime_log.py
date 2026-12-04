"""运行日志 gateway.log（规格第 11.2、12 节）。

按天轮转，保留期与审计相同。出口经过同一脱敏函数。
不写密钥、令牌和 identity_file。
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway.redact import redact_text


class RuntimeLog:
    """``data_dir/gateway.log``，UTC 日期轮转。"""

    def __init__(self, data_dir: Path, *, retain_days: int, now_ts: int | None = None) -> None:
        self.data_dir = data_dir
        self.retain_days = retain_days
        self._now_ts = now_ts
        self._current: str | None = None

    def now(self) -> int:
        return self._now_ts if self._now_ts is not None else int(datetime.now(timezone.utc).timestamp())

    def path_for(self, date: str) -> Path:
        if date == datetime.fromtimestamp(self.now(), tz=timezone.utc).strftime("%Y%m%d"):
            return self.data_dir / "gateway.log"
        return self.data_dir / f"gateway-{date}.log"

    def write(self, message: str) -> None:
        today = datetime.fromtimestamp(self.now(), tz=timezone.utc).strftime("%Y%m%d")
        path = self.data_dir / "gateway.log"
        if self._current and self._current != today and path.exists():
            archived = self.data_dir / f"gateway-{self._current}.log"
            path.replace(archived)
            if os.name == "posix" and archived.exists():
                os.chmod(archived, 0o600)
        self._current = today
        line = redact_text(message.rstrip("\n")) + "\n"
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)
        if os.name == "posix":
            os.chmod(path, 0o600)
        self._prune(today)

    def prune_expired(self) -> None:
        today = datetime.fromtimestamp(self.now(), tz=timezone.utc).strftime("%Y%m%d")
        self._prune(today)

    def _prune(self, today: str) -> None:
        cutoff = datetime.strptime(today, "%Y%m%d").date() - timedelta(days=self.retain_days)
        for item in self.data_dir.glob("gateway-*.log"):
            stamp = item.name[len("gateway-") : -len(".log")]
            if len(stamp) == 8 and stamp.isdigit():
                if datetime.strptime(stamp, "%Y%m%d").date() <= cutoff:
                    item.unlink(missing_ok=True)
