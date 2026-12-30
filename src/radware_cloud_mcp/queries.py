"""Request bodies, based on the examples in the Radware specification."""

from __future__ import annotations

from typing import Any

from radware_cloud_mcp.periods import Period

GROUP_FIELDS = {
    "applicationId": "enrichmentContainer.applicationId",
    "countryCode": "enrichmentContainer.geoLocation.countryCode",
    "targetModule": "targetModule",
}
"""Fields that can be grouped. The specification documents the country; the other two
were verified with the real API, which rejects action, violation type and two-level
grouping."""


def _time_filter(period: Period) -> dict[str, Any]:
    return {
        "type": "timeFilter",
        "field": "receivedTimeStamp",
        "includeLower": True,
        "includeUpper": True,
        "lower": period.first_ms,
        "upper": period.last_ms,
    }


def event_list(period: Period, page: int, size: int) -> dict[str, Any]:
    """Page of WAF events or Web DDoS attacks, newest first. The first page is 0."""
    return {
        "criteria": [_time_filter(period)],
        "pagination": {"page": page, "size": size},
        "order": [
            {
                "type": "Order",
                "order": "DESC",
                "field": "receivedTimeStamp",
                "sortingType": "STRING",
            }
        ],
    }


def _daily(period: Period, name: str, field: str) -> dict[str, Any]:
    return {
        "order": [{"type": "Order", "order": "ASC", "field": "date"}],
        "aggregation": {
            "type": "dateHistogram",
            "aggName": "date",
            "aggField": "receivedTimeStamp",
            "criteria": [_time_filter(period)],
            "aggregation": {
                "type": "groupBy",
                "aggName": name,
                "aggField": field,
                "aggregation": {"type": "calculation", "metrices": [{"type": "count"}]},
            },
            "timeInterval": {"dateFraction": "DAY", "amount": 1},
        },
    }


def daily_severity(period: Period) -> dict[str, Any]:
    """Count of WAF events by day and severity."""
    return _daily(period, "severity", "severity")


def daily_applications(period: Period) -> dict[str, Any]:
    """Count of WAF events by day and application."""
    return _daily(period, "applicationId", GROUP_FIELDS["applicationId"])


def events_by(period: Period, name: str) -> dict[str, Any]:
    """Count of WAF events grouped by an entry of ``GROUP_FIELDS``."""
    return {
        "aggregation": {
            "type": "groupBy",
            "aggName": name,
            "aggField": GROUP_FIELDS[name],
            "size": 0,
            "criteria": [_time_filter(period)],
            "aggregation": {"type": "count", "aggName": "count", "size": 0},
        }
    }


def transactions(period: Period) -> dict[str, Any]:
    """Sum of blocked, passive and clean HTTP transactions, every 12 hours."""
    fields = ("blockedHttpTransactions", "passiveHttpTransactions", "cleanHttpTransactions")
    return {
        "order": [{"type": "Order", "order": "ASC", "field": "date", "sortingType": "STRING"}],
        "aggregation": {
            "type": "dateHistogram",
            "aggName": "date",
            "aggField": "receivedTimeStamp",
            "criteria": [_time_filter(period)],
            "aggregation": {
                "type": "calculation",
                "metrices": [
                    {"type": "sumMetric", "aggName": name, "aggField": name} for name in fields
                ],
            },
            "timeInterval": {"dateFraction": "HOUR", "amount": 12},
        },
    }


def bot_events(period: Period, application_ids: list[str], page: int, size: int) -> dict[str, Any]:
    """Page of Bot Manager events. Here the first page is 1."""
    return {
        "applicationIds": [{"applicationId": value} for value in application_ids],
        "requestParameters": {
            "sort_order": "desc",
            "page_size": size,
            "page": page,
            "starttime": period.first_ms,
            "endtime": period.last_ms,
        },
    }
