"""Interpretation of dates, time zones and daylight saving time."""

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from radware_cloud_mcp.errors import ParameterError
from radware_cloud_mcp.periods import Period, create_period, local_date

ROME = ZoneInfo("Europe/Rome")
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def make_period(start: str, end: str, days: int = 90) -> Period:
    return create_period(start, end, ROME, days, now=NOW)


def test_end_date_is_included() -> None:
    p = make_period("2026-03-01", "2026-03-01")
    assert p.start == datetime(2026, 2, 28, 23, tzinfo=UTC)
    assert p.last_ms - p.first_ms == 86_400_000 - 1


def test_consecutive_periods_do_not_overlap() -> None:
    assert (
        make_period("2026-03-01", "2026-03-02").last_ms + 1
        == make_period("2026-03-03", "2026-03-04").first_ms
    )


def test_daylight_saving_time() -> None:
    assert make_period("2026-03-29", "2026-03-29").days == pytest.approx(23 / 24)
    assert make_period("2026-10-25", "2026-10-25", days=1).days == pytest.approx(25 / 24)


def test_explicit_timezone() -> None:
    p = make_period("2026-03-01T10:00Z", "2026-03-01T12:00+01:00")
    assert (p.end - p.start).total_seconds() == 3600


def test_future_end_is_shortened() -> None:
    p = make_period("2026-11-30", "2026-12-05")
    assert p.end == NOW
    assert "note" in p.describe()


@pytest.mark.parametrize(
    ("start", "end"),
    [
        ("yesterday", "2026-03-01"),
        ("2026-02-30", "2026-03-01"),
        ("20260301", "2026-03-02"),
        ("2026-03-02", "2026-03-01"),
        ("2026-12-02", "2026-12-03"),
        ("2026-01-01", "2026-11-01"),
        ("2026-01-01", "9999-12-31"),
    ],
)
def test_invalid_periods(start: str, end: str) -> None:
    with pytest.raises(ParameterError):
        make_period(start, end)


def test_local_date() -> None:
    assert local_date(0, ROME) == "1970-01-01T01:00:00+01:00"
    assert local_date(None, ROME) is None
    assert local_date(10**18, ROME) is None
