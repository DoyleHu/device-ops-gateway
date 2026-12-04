"""状态历史分段后极值仍在（规格第 10.3、18 节）。"""

from __future__ import annotations

from gateway.store import HistoryPoint, downsample_history


def _pts(pairs: list[tuple[int, int]]) -> list[HistoryPoint]:
    return [HistoryPoint(ts, {"temp": value}) for ts, value in pairs]


def test_single_segment_keeps_earliest_latest_min_max() -> None:
    # history_max_points=4, F=1, 每段 4 个点，段数 = 1。
    points = _pts([(1, 10), (2, 1), (3, 5), (4, 20), (5, 3), (6, 8)])
    result = downsample_history(points, 4)
    values = {(p.collected_at, p.snapshot["temp"]) for p in result.points}
    assert (1, 10) in values
    assert (6, 8) in values
    assert (2, 1) in values
    assert (4, 20) in values
    assert result.total_points == 6
    assert result.returned_points == 4
    assert result.downsampled is True
    assert result.truncated is False


def test_final_trim_keeps_latest_when_over_budget() -> None:
    points = _pts([(1, 10), (2, 1), (3, 5), (4, 20), (5, 3), (6, 8)])
    result = downsample_history(points, 3)
    assert result.returned_points == 3
    assert result.truncated is True
    assert result.points[-1].collected_at == 6
    assert all(earlier.collected_at <= later.collected_at for earlier, later in zip(result.points, result.points[1:]))


def test_zero_numeric_fields_keeps_earliest_and_latest_per_segment() -> None:
    points = [HistoryPoint(i, {"status": "ok"}) for i in range(1, 7)]
    result = downsample_history(points, 4)
    # F=0，每段 2 个点，段数 = floor(4/2)=2
    times = [p.collected_at for p in result.points]
    assert times[0] == 1
    assert times[-1] == 6
    assert result.downsampled is True
    assert 1 in times and 6 in times
