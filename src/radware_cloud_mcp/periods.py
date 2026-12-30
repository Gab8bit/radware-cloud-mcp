"""Explicit, time zone aware date ranges."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from radware_cloud_mcp.errors import ParameterError

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class Period:
    """Range that includes ``start`` and excludes ``end``, both in UTC."""

    start: datetime
    end: datetime
    timezone: ZoneInfo
    shortened: bool = False

    @property
    def first_ms(self) -> int:
        """First millisecond included."""
        return _milliseconds(self.start)

    @property
    def last_ms(self) -> int:
        """Last millisecond included."""
        return _milliseconds(self.end) - 1

    @property
    def days(self) -> float:
        """Duration in 24-hour days."""
        return (self.end - self.start) / timedelta(days=1)

    def describe(self) -> dict[str, Any]:
        """Readable representation, to be included in the results."""
        data: dict[str, Any] = {
            "start_inclusive": self.start.astimezone(self.timezone).isoformat(),
            "end_exclusive": self.end.astimezone(self.timezone).isoformat(),
            "timezone": self.timezone.key,
            "duration_days": round(self.days, 2),
        }
        if self.shortened:
            data["note"] = "The requested end is in the future: the period stops at the present."
        return data


def _milliseconds(instant: datetime) -> int:
    return (instant - _EPOCH) // timedelta(milliseconds=1)


def _instant(text: str, name: str, timezone: ZoneInfo, *, is_end: bool) -> datetime:
    """Convert a date, or a date with time, to a UTC instant.

    As the end of a period, a date without time includes the whole day.
    """
    text = text.strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            day = date.fromisoformat(text) + timedelta(days=1 if is_end else 0)
            value = datetime.combine(day, time.min, tzinfo=timezone)
        elif re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", text):
            value = datetime.fromisoformat(text)
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone)
        else:
            raise ValueError
        return value.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ParameterError(
            f"'{name}' is not a valid date: use YYYY-MM-DD or YYYY-MM-DDTHH:MM."
        ) from None


def create_period(
    start: str,
    end: str,
    timezone: ZoneInfo,
    max_days: int,
    *,
    now: datetime | None = None,
) -> Period:
    """Validate two dates and create the period.

    Args:
        start: ``YYYY-MM-DD`` date or ISO 8601 date with time.
        end: Same as ``start``; a date without time includes the whole day.
        timezone: Time zone used for dates that do not specify one.
        max_days: Maximum duration allowed.
        now: Current instant, replaceable in tests.

    Raises:
        ParameterError: If the dates are not valid or the period is too long.
    """
    now = (now or datetime.now(UTC)).astimezone(UTC)
    first = _instant(start, "start", timezone, is_end=False)
    last = _instant(end, "end", timezone, is_end=True)
    if last <= first:
        raise ParameterError("The end of the period must be after its start.")
    if first >= now:
        raise ParameterError("The start of the period is in the future.")
    # One hour of tolerance for periods that include the end of daylight saving time.
    if last - first > timedelta(days=max_days, hours=1):
        raise ParameterError(
            f"The period exceeds {max_days} days: shorten it or change RADWARE_MAX_DAYS."
        )
    return Period(first, min(last, now), timezone, shortened=last > now)


def local_date(milliseconds: int | None, timezone: ZoneInfo) -> str | None:
    """Convert milliseconds since 1970 to an ISO 8601 date in the given time zone."""
    if milliseconds is None:
        return None
    try:
        instant = _EPOCH + timedelta(milliseconds=milliseconds)
        return instant.astimezone(timezone).isoformat(timespec="seconds")
    except (OverflowError, ValueError):
        return None
