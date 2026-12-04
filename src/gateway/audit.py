"""审计日文件链与 index.jsonl（规格第 14 节）。

日文件内部是哈希链，prev_sha256 是上一行原始字节的 SHA-256。
索引自身也成链，且不按保留期删除。退役记录在删除整天文件时追加。
成功轮询不逐条写审计。审计出口不写密钥、令牌和 identity_file。
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from gateway.errors import AuditError, ConfigError, VerifyResult
from gateway.redact import drop_forbidden_audit_fields, redact_value

GENESIS = hashlib.sha256(b"").hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_date_str(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y%m%d")


def _dumps(obj: Mapping[str, Any]) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _chmod_file(path: Path) -> None:
    if os.name == "posix" and path.exists():
        os.chmod(path, 0o600)


def _ensure_dir(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)


def split_complete_and_tail(data: bytes) -> tuple[bytes, bytes]:
    """拆出以换行结束的完整前缀，以及可能存在的无换行半行。"""

    nl = data.rfind(b"\n")
    if nl < 0:
        return b"", data
    return data[: nl + 1], data[nl + 1 :]


def iter_lines(data: bytes) -> Iterable[bytes]:
    start = 0
    while True:
        nl = data.find(b"\n", start)
        if nl < 0:
            return
        yield data[start : nl + 1]
        start = nl + 1


def last_line_digest(complete: bytes) -> str:
    last = None
    for line in iter_lines(complete):
        last = line
    if last is None:
        return GENESIS
    return sha256_bytes(last)


def verify_line_chain(complete: bytes, *, first_prev: str = GENESIS) -> tuple[bool, str]:
    """检查完整行的内部哈希链。成功时返回最后一行摘要（无行则为 first_prev）。"""

    prev = first_prev
    last_digest = first_prev
    for line in iter_lines(complete):
        try:
            obj = json.loads(line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False, "invalid_json"
        if not isinstance(obj, dict) or obj.get("prev_sha256") != prev:
            return False, "chain_break"
        last_digest = sha256_bytes(line)
        prev = last_digest
    return True, last_digest


def _read(path: Path) -> bytes:
    if not path.exists():
        return b""
    return path.read_bytes()


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    _chmod_file(tmp)
    tmp.replace(path)
    _chmod_file(path)


@dataclass
class IndexRecord:
    kind: str
    date: str
    length: int
    content_sha256: str
    last_line_digest: str
    prev_sha256: str
    raw: bytes

    def to_obj(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "date": self.date,
            "length": self.length,
            "content_sha256": self.content_sha256,
            "last_line_digest": self.last_line_digest,
            "prev_sha256": self.prev_sha256,
        }


def parse_index(data: bytes) -> tuple[list[IndexRecord], bytes]:
    complete, tail = split_complete_and_tail(data)
    records: list[IndexRecord] = []
    for line in iter_lines(complete):
        try:
            obj = json.loads(line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise AuditError("审计索引无法解析") from exc
        records.append(
            IndexRecord(
                kind=str(obj.get("kind", "checkpoint")),
                date=str(obj.get("date", "")),
                length=int(obj.get("length", 0)),
                content_sha256=str(obj.get("content_sha256", "")),
                last_line_digest=str(obj.get("last_line_digest", "")),
                prev_sha256=str(obj.get("prev_sha256", "")),
                raw=line,
            )
        )
    return records, tail


class AuditLog:
    """一个 data_dir 下的审计日志。"""

    def __init__(self, data_dir: Path, *, retain_days: int, now_ts: int | None = None) -> None:
        self.data_dir = data_dir
        self.audit_dir = data_dir / "audit"
        self.retain_days = retain_days
        self._now_ts = now_ts
        self._current_date: str | None = None

    def now(self) -> int:
        if self._now_ts is not None:
            return self._now_ts
        return int(datetime.now(timezone.utc).timestamp())

    def set_now(self, ts: int) -> None:
        self._now_ts = ts

    def index_path(self) -> Path:
        return self.audit_dir / "index.jsonl"

    def day_path(self, date: str) -> Path:
        return self.audit_dir / f"audit-{date}.jsonl"

    def open_and_recover(self) -> None:
        """启动时恢复或拒绝。必须在拿到单实例锁之后调用。"""

        _ensure_dir(self.audit_dir)
        today = utc_date_str(self.now())
        self._recover_day_file(today, append_recovered=True)
        self._checkpoint_uncovered_previous(today)
        self._apply_retention()
        self._current_date = today

    def _recover_day_file(self, date: str, *, append_recovered: bool) -> None:
        path = self.day_path(date)
        if not path.exists():
            return
        data = _read(path)
        complete, tail = split_complete_and_tail(data)
        discarded = tail
        truncated = False
        if discarded:
            _atomic_write(path, complete)
            truncated = True
        data = _read(path) if truncated else data
        complete, _ = split_complete_and_tail(data)
        ok, info = verify_line_chain(complete)
        if not ok:
            raise ConfigError("审计日文件完整行哈希不符，拒绝启动")
        self._check_tail_against_index(date, complete)
        if truncated and append_recovered:
            start = len(complete)
            payload = {
                "event": "recovered_tail",
                "ts": self.now(),
                "half_line_start": start,
                "discarded_bytes": len(discarded),
                "discarded_sha256": sha256_bytes(discarded),
            }
            self._append_event_to(path, payload)

    def _check_tail_against_index(self, date: str, complete: bytes) -> None:
        records, index_tail = parse_index(_read(self.index_path()))
        if index_tail:
            # 索引半行在启动时截掉，不补成记录。
            complete_index, _ = split_complete_and_tail(_read(self.index_path()))
            _atomic_write(self.index_path(), complete_index)
            records, _ = parse_index(complete_index)
        checkpoints = [r for r in records if r.kind == "checkpoint" and r.date == date]
        if not checkpoints:
            ok, _ = verify_line_chain(complete, first_prev=GENESIS)
            if not ok:
                raise ConfigError("审计日文件完整行哈希不符，拒绝启动")
            return
        last = max(checkpoints, key=lambda r: r.length)
        if len(complete) < last.length:
            raise ConfigError("审计日文件短于最后一条索引记录，拒绝启动")
        if len(complete) == last.length:
            if sha256_bytes(complete) != last.content_sha256:
                raise ConfigError("审计日文件与索引检查点不符，拒绝启动")
            return
        prefix = complete[: last.length]
        if sha256_bytes(prefix) != last.content_sha256:
            raise ConfigError("审计日文件与索引检查点不符，拒绝启动")
        extra = complete[last.length :]
        ok, _ = verify_line_chain(extra, first_prev=last.last_line_digest)
        if not ok:
            raise ConfigError("审计日文件在检查点之后的完整行无法成链，拒绝启动")

    def _checkpoint_uncovered_previous(self, today: str) -> None:
        yesterday_dt = datetime.strptime(today, "%Y%m%d").replace(tzinfo=timezone.utc) - timedelta(days=1)
        yesterday = yesterday_dt.strftime("%Y%m%d")
        path = self.day_path(yesterday)
        if not path.exists():
            return
        self._recover_day_file(yesterday, append_recovered=True)
        if not self._has_covering_checkpoint(yesterday):
            self.write_checkpoint(yesterday)

    def _has_covering_checkpoint(self, date: str) -> bool:
        records, _ = parse_index(_read(self.index_path()))
        checkpoints = [r for r in records if r.kind == "checkpoint" and r.date == date]
        if not checkpoints:
            return False
        last = max(checkpoints, key=lambda r: r.length)
        complete, _ = split_complete_and_tail(_read(self.day_path(date)))
        return last.length == len(complete) and sha256_bytes(complete) == last.content_sha256

    def _append_event_to(self, path: Path, payload: Mapping[str, Any]) -> bytes:
        data = _read(path)
        complete, tail = split_complete_and_tail(data)
        if tail:
            raise AuditError("审计日文件存在半行，拒绝追加")
        prev = last_line_digest(complete)
        body = drop_forbidden_audit_fields(dict(payload))
        if "event" in body and body["event"] != "recovered_tail":
            body = redact_value(body)
            # command_text 允许进入审计，脱敏函数若把它当字符串处理
            # 只会按文本规则处理，不会删掉该字段。
        if "command_text" in payload:
            body["command_text"] = payload["command_text"]
        body["prev_sha256"] = prev
        line = _dumps(body)
        with path.open("ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        _chmod_file(path)
        return line

    def append(self, event: str, **fields: Any) -> None:
        """追加一条审计事件。成功轮询不要调用。"""

        self._rollover_if_needed()
        date = utc_date_str(self.now())
        path = self.day_path(date)
        if not path.exists():
            path.write_bytes(b"")
            _chmod_file(path)
        payload = {"event": event, "ts": self.now(), **fields}
        self._append_event_to(path, payload)
        self._current_date = date

    def _rollover_if_needed(self) -> None:
        today = utc_date_str(self.now())
        if self._current_date and self._current_date != today:
            if self.day_path(self._current_date).exists():
                self.write_checkpoint(self._current_date)
        self._current_date = today

    def write_checkpoint(self, date: str | None = None) -> None:
        date = date or utc_date_str(self.now())
        path = self.day_path(date)
        data = _read(path)
        complete, tail = split_complete_and_tail(data)
        if tail:
            # 正常退出前不应有半行；若有，不把半行计入检查点。
            complete, _ = split_complete_and_tail(data)
        length = len(complete)
        record = {
            "kind": "checkpoint",
            "date": date,
            "length": length,
            "content_sha256": sha256_bytes(complete),
            "last_line_digest": last_line_digest(complete),
        }
        self._append_index(record)

    def _append_index(self, record: Mapping[str, Any]) -> None:
        path = self.index_path()
        data = _read(path)
        complete, tail = split_complete_and_tail(data)
        if tail:
            _atomic_write(path, complete)
            data = complete
            complete, _ = split_complete_and_tail(data)
        prev = last_line_digest(complete) if complete else GENESIS
        body = dict(record)
        body["prev_sha256"] = prev
        line = _dumps(body)
        with path.open("ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        _chmod_file(path)

    def retire_date(self, date: str) -> None:
        path = self.day_path(date)
        if path.exists() and not self._has_covering_checkpoint(date):
            self.write_checkpoint(date)
        records, _ = parse_index(_read(self.index_path()))
        checkpoints = [r for r in records if r.kind == "checkpoint" and r.date == date]
        if checkpoints:
            last = max(checkpoints, key=lambda r: r.length)
            length, digest, line_digest = last.length, last.content_sha256, last.last_line_digest
        else:
            complete, _ = split_complete_and_tail(_read(path) if path.exists() else b"")
            length, digest, line_digest = len(complete), sha256_bytes(complete), last_line_digest(complete)
        self._append_index(
            {
                "kind": "retirement",
                "date": date,
                "length": length,
                "content_sha256": digest,
                "last_line_digest": line_digest,
            }
        )
        if path.exists():
            path.unlink()

    def _apply_retention(self) -> None:
        if self.retain_days < 1:
            return
        today = datetime.fromtimestamp(self.now(), tz=timezone.utc).date()
        cutoff = today - timedelta(days=self.retain_days)
        if not self.audit_dir.exists():
            return
        for path in sorted(self.audit_dir.glob("audit-*.jsonl")):
            name = path.name
            if not name.startswith("audit-") or not name.endswith(".jsonl"):
                continue
            date = name[len("audit-") : -len(".jsonl")]
            if len(date) != 8 or not date.isdigit():
                continue
            file_date = datetime.strptime(date, "%Y%m%d").date()
            if file_date <= cutoff:
                self.retire_date(date)

    def close(self) -> None:
        """正常退出：为当天文件追加一条检查点。"""

        date = utc_date_str(self.now())
        if self.day_path(date).exists() or (self._current_date and self.day_path(self._current_date).exists()):
            self.write_checkpoint(self._current_date or date)


def verify_audit(loaded: Any = None, *, data_dir: Path | None = None, retain_days: int | None = None, now_ts: int | None = None) -> VerifyResult:
    """按第 14 节检查审计链。只读。"""

    if data_dir is None:
        data_dir = Path(loaded.gateway.data_dir)
    if retain_days is None:
        retain_days = loaded.gateway.audit_retain_days
    now_ts = now_ts if now_ts is not None else int(datetime.now(timezone.utc).timestamp())
    audit_dir = data_dir / "audit"
    index_path = audit_dir / "index.jsonl"
    incomplete_tail = False

    index_data = _read(index_path)
    try:
        records, index_tail = parse_index(index_data)
    except AuditError as exc:
        return VerifyResult(False, str(exc))
    if index_tail:
        incomplete_tail = True
    complete_index, _ = split_complete_and_tail(index_data)
    ok, info = verify_line_chain(complete_index)
    if not ok:
        return VerifyResult(False, "审计索引断链")

    checkpoints_by_date: dict[str, list[IndexRecord]] = {}
    retired: set[str] = set()
    for rec in records:
        if rec.kind == "retirement":
            retired.add(rec.date)
        elif rec.kind == "checkpoint":
            checkpoints_by_date.setdefault(rec.date, []).append(rec)
        else:
            return VerifyResult(False, "审计索引含有未知记录类型")

    for date, cps in checkpoints_by_date.items():
        ordered = sorted(cps, key=lambda r: r.length)
        lengths = [r.length for r in ordered]
        if len(lengths) != len(set(lengths)) or any(b <= a for a, b in zip(lengths, lengths[1:])):
            return VerifyResult(False, f"审计检查点长度必须递增")
        path = audit_dir / f"audit-{date}.jsonl"
        if not path.exists():
            if date in retired:
                continue
            return VerifyResult(False, f"审计日文件缺失且没有退役记录")
        data = _read(path)
        complete, tail = split_complete_and_tail(data)
        if tail:
            incomplete_tail = True
        for rec in ordered:
            if rec.length > len(complete):
                return VerifyResult(False, "检查点长度超过日文件完整前缀")
            prefix = complete[: rec.length]
            if sha256_bytes(prefix) != rec.content_sha256:
                return VerifyResult(False, "检查点前缀哈希与文件不符")
            ok, last = verify_line_chain(prefix)
            if not ok:
                return VerifyResult(False, "检查点前缀内部断链")
            if last != rec.last_line_digest:
                return VerifyResult(False, "检查点最后一行摘要不符")
        last = ordered[-1]
        extra = complete[last.length :]
        ok, _ = verify_line_chain(extra, first_prev=last.last_line_digest)
        if not ok:
            return VerifyResult(False, "日文件尾部接不上最后一条检查点")

    # 有日文件但没有检查点：整文件视为未入索引的尾部，必须从 genesis 成链。
    if audit_dir.exists():
        for path in audit_dir.glob("audit-*.jsonl"):
            date = path.name[len("audit-") : -len(".jsonl")]
            if date in checkpoints_by_date or date in retired:
                continue
            complete, tail = split_complete_and_tail(_read(path))
            if tail:
                incomplete_tail = True
            ok, _ = verify_line_chain(complete)
            if not ok:
                return VerifyResult(False, "日文件内部断链")

    # 只检查索引里出现过检查点的日期（见上循环）。从未生成过检查点的日期不算缺口。

    message = "未完成尾部" if incomplete_tail else ""
    return VerifyResult(True, message, incomplete_tail=incomplete_tail)


def _complete(data: bytes) -> bytes:
    complete, _ = split_complete_and_tail(data)
    return complete
