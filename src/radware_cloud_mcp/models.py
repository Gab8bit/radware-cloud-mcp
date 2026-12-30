"""Parsing, cleaning and reduction of API responses.

Everything that comes from the API is treated as untrusted data: text is cleaned and
shortened, and only the fields useful for the analysis are kept.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from radware_cloud_mcp.errors import FormatError

MAX_TEXT = 300
API_WINDOW = 10_000
"""Maximum number of events readable per search, enforced by the API."""

NOT_SPECIFIED = "(not specified)"

EVENT_FIELDS = frozenset(
    {
        "_id",
        "id",
        "applicationName",
        "enrichmentContainer",
        "mainDomain",
        "host",
        "severity",
        "action",
        "violationType",
        "violationCategory",
        "title",
        "status",
        "source",
        "sourceIp",
        "method",
        "passive",
        "targetModule",
        "receivedTimeStamp",
        "attackEndTimeStamp",
        "accountName",
    }
)
"""Fields interpreted by the code: documented for Web DDoS or observed in WAF events."""

SENSITIVE_FIELDS = frozenset(
    {
        "request",
        "details",
        "example",
        "params",
        "parameterValue",
        "paramValue",
        "vulnData",
        "user",
    }
)
"""Fields never shown: they may contain cookies, passwords or data submitted by users."""


def clean(value: object, limit: int = MAX_TEXT) -> str | None:
    """Convert a simple value to safe, single-line text.

    Removes control and invisible characters, which can hide instructions in text,
    and shortens long values.
    """
    if value is None or isinstance(value, dict | list):
        return None
    raw = str(value)[: limit * 4]
    text = "".join(
        " " if c.isspace() else c
        for c in raw
        if c.isspace() or not unicodedata.category(c).startswith("C")
    )
    text = re.sub(r" +", " ", text).strip()
    if len(text) > limit:
        text = text[:limit] + "…"
    return text or None


def to_int(value: object) -> int | None:
    """Convert a number, even if received as text; ``None`` if not valid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"\s*-?[0-9]{1,18}\s*", value):
        return int(value)
    return None


def _object(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class Application:
    """Protected application, without origin servers or access rules."""

    id: str
    name: str | None
    domain: str | None
    status: str | None
    region: str | None
    protection_mode: str | None
    protections: dict[str, str]
    obsolete_protocols: list[str]

    @property
    def label(self) -> str:
        """Name, or ID if the name is missing."""
        return self.name or self.id

    def summary(self) -> dict[str, Any]:
        """Essential data of the application."""
        return {
            "id": self.id,
            "name": self.name,
            "domain": self.domain,
            "deployment_status": self.status,
            "region": self.region,
        }


def parse_applications(data: object) -> tuple[list[Application], bool]:
    """Parse the application list and tell whether it is complete.

    Raises:
        FormatError: If the ``content`` list is missing.
    """
    content = _object(data).get("content")
    if not isinstance(content, list):
        raise FormatError("The application list does not have the expected structure.")
    applications = []
    for element in content:
        item = _object(element)
        identifier = clean(item.get("id"))
        if identifier is None:
            raise FormatError("An application in the list has no identifier.")
        features = _object(item.get("featuresData"))
        # The specification says WAAPFeatureData, the real API returns wafFeatureData.
        waf = _object(features.get("wafFeatureData") or features.get("WAAPFeatureData"))
        protections = {
            clean(name, 80) or "?": clean(_object(value).get("protectionStatus"), 40)
            or "NOT SPECIFIED"
            for name, value in _object(waf.get("protectionConfiguration")).items()
        }
        protocols = _object(
            _object(item.get("applicationSecuritySettings")).get("securityProtocolSet")
        )
        applications.append(
            Application(
                id=identifier,
                name=clean(item.get("name")),
                domain=clean(_object(waf.get("mainDomain")).get("mainDomain")),
                status=clean(item.get("deploymentStatus")),
                region=clean(waf.get("region")),
                protection_mode=clean(_object(waf.get("securityPolicy")).get("protectionMode")),
                protections=protections,
                obsolete_protocols=[
                    name for name in ("ssl30", "tls10", "tls11") if protocols.get(name) is True
                ],
            )
        )
    return applications, to_int(_object(data).get("totalElements")) == len(applications)


@dataclass(frozen=True)
class Event:
    """WAF event or Web DDoS attack."""

    id: str | None
    application: str | None
    application_id: str | None
    domain: str | None
    severity: str | None
    action: str | None
    type: str | None
    status: str | None
    source: str | None
    module: str | None
    category: str | None
    title: str | None
    method: str | None
    country: str | None
    passive: bool | None
    start_ms: int | None
    end_ms: int | None
    other_fields: dict[str, str | None] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> int | None:
        """Duration of the attack, if both start and end are known."""
        if self.start_ms is None or self.end_ms is None or self.end_ms < self.start_ms:
            return None
        return (self.end_ms - self.start_ms) // 1000


def parse_event(row: dict[str, Any]) -> Event:
    """Interpret the known fields and list all the others separately."""
    enrichment = row.get("enrichmentContainer")
    if isinstance(enrichment, str):
        try:
            enrichment = json.loads(enrichment)
        except ValueError:
            enrichment = None
    location = _object(_object(enrichment).get("geoLocation"))
    return Event(
        # In WAF events "id" can be missing or repeated: only "_id" is unique.
        id=clean(row.get("_id")) or clean(row.get("id")),
        application=clean(row.get("applicationName")),
        application_id=clean(_object(enrichment).get("applicationId")),
        domain=clean(row.get("mainDomain")) or clean(row.get("host")),
        severity=clean(row.get("severity"), 40),
        action=clean(row.get("action"), 40),
        type=clean(row.get("violationType")),
        status=clean(row.get("status"), 40),
        source=clean(row.get("source")) or clean(row.get("sourceIp")),
        module=clean(row.get("targetModule")),
        category=clean(row.get("violationCategory")),
        title=clean(row.get("title")),
        method=clean(row.get("method"), 20),
        country=clean(location.get("countryCode"), 20),
        passive={"true": True, "false": False}.get(str(row.get("passive")).lower()),
        start_ms=to_int(row.get("receivedTimeStamp")),
        end_ms=to_int(row.get("attackEndTimeStamp")),
        other_fields={
            clean(name, 80) or "?": None if name in SENSITIVE_FIELDS else clean(value)
            for name, value in list(row.items())[:100]
            if name not in EVENT_FIELDS
        },
    )


def _row(element: object) -> dict[str, Any]:
    row = _object(element).get("row")
    if not isinstance(row, dict):
        raise FormatError("A report row does not have the expected structure.")
    return row


def parse_event_page(data: object) -> tuple[list[dict[str, Any]], int]:
    """Extract the rows of a page and the total declared by the API.

    Raises:
        FormatError: If ``data`` or ``metaData.totalHits`` is missing. An unknown
            format must never look like "no events".
    """
    rows = _object(data).get("data")
    total = to_int(_object(_object(data).get("metaData")).get("totalHits"))
    if not isinstance(rows, list) or total is None or total < 0:
        raise FormatError(
            "The event report does not have the expected structure (data, metaData.totalHits). "
            "See docs/LIMITATIONS.md."
        )
    return [_row(element) for element in rows], total


def _count(row: dict[str, Any], name: str) -> int:
    value = to_int(row.get(name))
    if value is None:
        raise FormatError(f"The report has no valid number for '{name}'.")
    return value


def _aggregated_rows(data: object) -> list[dict[str, Any]]:
    """Extract the rows of an aggregated report.

    The specification shows a plain list; the real API puts it in ``data`` and uses
    ``shardsFailed`` to tell whether part of the data was not counted.
    """
    if isinstance(data, dict):
        failed = _object(data.get("metaData")).get("shardsFailed", 0)
        if to_int(failed) != 0:
            raise FormatError("The API computed the totals on part of the data only: try again.")
        data = data.get("data")
    if not isinstance(data, list):
        raise FormatError("The aggregated report does not have the expected structure.")
    return [_row(element) for element in data]


def parse_series(data: object, name: str) -> list[tuple[int, str, int]]:
    """Parse the (instant, value of ``name``, count) rows of a trend."""
    return [
        (_count(row, "date"), clean(row.get(name)) or NOT_SPECIFIED, _count(row, "Count"))
        for row in _aggregated_rows(data)
    ]


def parse_groups(data: object, name: str) -> dict[str, int]:
    """Parse the counts grouped by ``name``, highest first."""
    counts: dict[str, int] = {}
    for row in _aggregated_rows(data):
        key = clean(row.get(name)) or NOT_SPECIFIED
        counts[key] = counts.get(key, 0) + _count(row, "Count")
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def parse_transactions(data: object) -> list[dict[str, int]]:
    """Parse the blocked, passive and clean transactions of each interval."""
    return [
        {
            "instant_ms": _count(row, "date"),
            "blocked": _count(row, "blockedHttpTransactions"),
            "passive": _count(row, "passiveHttpTransactions"),
            "clean": _count(row, "cleanHttpTransactions"),
        }
        for row in _aggregated_rows(data)
    ]


@dataclass(frozen=True)
class Certificate:
    """TLS certificate, without its chain or email address."""

    fingerprint: str | None
    domains: str | None
    issuer: str | None
    type: str | None
    expires: datetime | None
    applications: list[dict[str, str | None]]


def parse_certificates(data: object) -> list[Certificate]:
    """Parse the list of certificates of the account."""
    if not isinstance(data, list):
        raise FormatError("The certificate list does not have the expected structure.")
    certificates = []
    for element in data:
        item = _object(element)
        try:
            expires = datetime.fromisoformat(str(item.get("validTo")))
        except ValueError:
            expires = None
        if expires is not None and expires.tzinfo is None:
            expires = None
        linked = item.get("applications")
        certificates.append(
            Certificate(
                fingerprint=clean(item.get("fingerprint")),
                domains=clean(item.get("protectedDomains")),
                issuer=clean(item.get("issuer")),
                type=clean(item.get("certificateType")),
                expires=expires,
                applications=[
                    {
                        "name": clean(_object(a).get("applicationName")),
                        "id": clean(_object(a).get("applicationUUID")),
                    }
                    for a in (linked if isinstance(linked, list) else [])
                ],
            )
        )
    return certificates


def parse_bot_status(data: object) -> dict[str, Any]:
    """Parse the Bot Manager status of an application."""
    enabled = _object(data).get("antibotEnabled")
    if not isinstance(enabled, bool):
        raise FormatError("The Bot Manager status does not have the expected structure.")
    return {
        "enabled": enabled,
        "protection_status": clean(_object(data).get("protectionStatus"), 40),
    }


def reduce_unknown(value: object, depth: int = 6) -> Any:  # noqa: ANN401 - generic JSON
    """Clean a response of unknown structure, limiting its size."""
    if isinstance(value, dict | list) and depth == 0:
        return "(omitted)"
    if isinstance(value, dict):
        return {
            clean(name, 80) or "?": reduce_unknown(item, depth - 1)
            for name, item in list(value.items())[:50]
        }
    if isinstance(value, list):
        return [reduce_unknown(item, depth - 1) for item in value[:300]]
    if value is None or isinstance(value, bool | int | float):
        return value
    return clean(value)
