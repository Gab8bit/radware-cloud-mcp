"""Deterministic calculations: totals, comparisons and findings.

This module does not access the network. The numbers in the reports are produced
here, not by the language model.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from radware_cloud_mcp.models import NOT_SPECIFIED, Application, Certificate, Event

BLOCKED_ACTION = "blocked"
ENDED_STATUS = "terminated"
CERTIFICATE_WARNING_DAYS = 30
_LEVEL_ORDER = {"high": 0, "medium": 1}


def count(values: Iterable[str | None], limit: int | None = None) -> dict[str, int]:
    """Count values, most frequent first; ties are in alphabetical order.

    Beyond ``limit`` entries, the rest is summed in ``(others)``, so the counts always
    add up to the total.
    """
    counts = Counter(value or NOT_SPECIFIED for value in values)
    items = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    result = dict(items[:limit])
    if len(items) > len(result):
        result["(others)"] = sum(number for _, number in items[len(result) :])
    return result


def outcomes(events: Iterable[Event]) -> dict[str, Any]:
    """Separate blocked events from all the others.

    ``Blocked`` is the only documented value: the others are reported by name, without
    assigning them a meaning.
    """
    events = list(events)
    blocked = sum((e.action or "").casefold() == BLOCKED_ACTION for e in events)
    unspecified = sum(e.action is None for e in events)
    return {
        "blocked": blocked,
        "other_action": len(events) - blocked - unspecified,
        "action_not_specified": unspecified,
        "by_action": count(e.action for e in events),
    }


def summarize_events(events: list[Event]) -> dict[str, Any]:
    """Compute the totals of a list of events."""
    durations = [e.duration_seconds for e in events if e.duration_seconds is not None]
    return {
        "events": len(events),
        "outcomes": outcomes(events),
        "by_severity": count(e.severity for e in events),
        "by_type": count((e.type for e in events), 20),
        "by_application": count((e.application or e.application_id for e in events), 50),
        "by_status": count(e.status for e in events),
        "duration_seconds": {
            "events_with_duration": len(durations),
            "maximum": max(durations, default=None),
            "average": round(sum(durations) / len(durations), 1) if durations else None,
        },
    }


def compare(previous: Mapping[str, int], recent: Mapping[str, int]) -> dict[str, Any]:
    """Compare two groups of counts, entry by entry.

    The percentage change is ``None`` when the starting value is zero.
    """
    result = {}
    for name in sorted({*previous, *recent}):
        before, after = previous.get(name, 0), recent.get(name, 0)
        result[name] = {
            "previous": before,
            "recent": after,
            "difference": after - before,
            "percent_change": round((after - before) * 100 / before, 1) if before else None,
        }
    return result


def _finding(level: str, rule: str, description: str, **details: object) -> dict[str, Any]:
    return {"level": level, "rule": rule, "description": description, **details}


def attack_findings(attacks: Iterable[Event]) -> list[dict[str, Any]]:
    """Report Web DDoS attacks not blocked or not ended, by application."""
    not_blocked: Counter[str] = Counter()
    not_ended: Counter[str] = Counter()
    for attack in attacks:
        name = attack.application or attack.application_id or NOT_SPECIFIED
        if (attack.action or "").casefold() != BLOCKED_ACTION:
            not_blocked[name] += 1
        if (attack.status or "").casefold() != ENDED_STATUS:
            not_ended[name] += 1
    return [
        _finding(
            "high",
            "web_ddos_not_blocked",
            "Web DDoS attacks whose action is not Blocked, or is not specified",
            application=name,
            quantity=number,
        )
        for name, number in sorted(not_blocked.items())
    ] + [
        _finding(
            "medium",
            "web_ddos_not_ended",
            "Web DDoS attacks whose status is not Terminated, or is not specified",
            application=name,
            quantity=number,
        )
        for name, number in sorted(not_ended.items())
    ]


def application_findings(applications: Iterable[Application]) -> list[dict[str, Any]]:
    """Report inactive protections and obsolete TLS protocols."""
    result = []
    for app in applications:
        by_status: dict[str, list[str]] = {}
        for protection, status in sorted(app.protections.items()):
            by_status.setdefault(status.upper(), []).append(protection)
        disabled = by_status.get("DISABLE", []) + by_status.get("DISABLED", [])
        for level, rule, description, items in (
            ("high", "protection_disabled", "Disabled protections", disabled),
            (
                "medium",
                "protection_passive",
                "Protections in passive mode",
                by_status.get("PASSIVE", []),
            ),
            (
                "medium",
                "obsolete_tls_protocol",
                "Obsolete SSL/TLS protocols enabled",
                app.obsolete_protocols,
            ),
        ):
            if items:
                result.append(
                    _finding(level, rule, description, application=app.label, items=items)
                )
    return result


def certificate_status(certificate: Certificate, now: datetime) -> str:
    """Classify a certificate by its expiry date."""
    if certificate.expires is None:
        return "expiry not available"
    if certificate.expires <= now:
        return "expired"
    if certificate.expires - now <= timedelta(days=CERTIFICATE_WARNING_DAYS):
        return "expiring"
    return "valid"


def certificate_findings(
    certificates: Iterable[Certificate], now: datetime
) -> list[dict[str, Any]]:
    """Report expired or expiring certificates."""
    levels = {"expired": "high", "expiring": "medium"}
    result = []
    for certificate in certificates:
        status = certificate_status(certificate, now)
        if status in levels and certificate.expires is not None:
            result.append(
                _finding(
                    levels[status],
                    f"certificate_{status}",
                    f"Certificate {status}",
                    domains=certificate.domains,
                    fingerprint=certificate.fingerprint,
                    expires=certificate.expires.isoformat(),
                )
            )
    return result


def sort_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort findings from the highest level, keeping the order within each level."""
    return sorted(findings, key=lambda finding: _LEVEL_ORDER.get(finding["level"], 9))
