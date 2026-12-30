"""Simulated API: no test uses the network or the real .env file."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

import httpx
import pytest

from radware_cloud_mcp import config, server
from radware_cloud_mcp.client import RadwareClient
from radware_cloud_mcp.config import Settings
from radware_cloud_mcp.service import Service

KEY = "fake-key-for-tests"
CONTEXT = "fake-context-for-tests"
NOW = datetime(2026, 3, 31, 12, tzinfo=UTC)
APP_A = "aaaaaaaa-0000-0000-0000-000000000001"
APP_B = "bbbbbbbb-0000-0000-0000-000000000002"
REPORTS = "/mgmt/monitor/reporter/reports-ext"


def app(identifier: str, name: str, **protections: str) -> dict[str, Any]:
    return {
        "id": identifier,
        "name": name,
        "deploymentStatus": "LEARNING",
        "featuresData": {
            "wafFeatureData": {
                "mainDomain": {"mainDomain": f"www.{name}.example"},
                "region": "EU_TEST_1",
                "operationMode": {
                    "loadBalanceMode": {"serverAddresses": [{"address": "192.0.2.9"}]}
                },
                "protectionConfiguration": {
                    k: {"protectionStatus": v} for k, v in protections.items()
                },
            }
        },
        "applicationSecuritySettings": {
            "securityProtocolSet": {"ssl30": False, "tls10": name == "shop", "tls12": True}
        },
    }


def attack(count: int, **fields: Any) -> dict[str, Any]:
    start = 1_772_600_000_000 + count * 60_000
    row = {
        "id": f"attack-{count}",
        "applicationName": "shop",
        "enrichmentContainer": json.dumps({"applicationId": APP_A}),
        "severity": "High",
        "action": "Blocked",
        "violationType": "HTTP_Flood_Attack",
        "status": "Terminated",
        "receivedTimeStamp": str(start),
        "attackEndTimeStamp": str(start + 90_000),
    }
    return {k: v for k, v in (row | fields).items() if v is not None}


def enrichment(row: dict[str, Any]) -> dict[str, Any]:
    return json.loads(row["enrichmentContainer"])


def waf_event(count: int, app_id: str = APP_A, **fields: Any) -> dict[str, Any]:
    """Event with the fields observed in the real API: "id" is not unique, no name."""
    enrichment = {"applicationId": app_id, "geoLocation": {"countryCode": "IT"}}
    row = {
        "_id": f"unique-{count}",
        "id": "repeated",
        "enrichmentContainer": json.dumps(enrichment),
        "host": "www.shop.example",
        "severity": "High",
        "action": "Reported",
        "violationType": "URL Access Violation",
        "targetModule": "AllowList",
        "passive": "true",
        "sourceIp": "192.0.2.77",
        "request": "GET / Cookie: private-session",
        "receivedTimeStamp": str(1_772_600_000_000 + count * 1000),
    }
    return row | fields


def aggregated(rows: list[dict[str, Any]], failed: int = 0) -> dict[str, Any]:
    """Real structure of aggregated reports."""
    return {
        "metaData": {"totalHits": str(len(rows)), "shardsFailed": str(failed)},
        "data": [{"row": row} for row in rows],
    }


class FakeApi:
    """Simulate only the endpoints in use and record the requests received."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.waits: list[float] = []
        self.forced_responses: list[httpx.Response | Exception] = []
        self.by_path: dict[str, Callable[[Any], httpx.Response]] = {}
        self.applications = [
            app(APP_A, "shop", ddosProtection="ACTIVE", databaseProtection="DISABLE"),
            app(APP_B, "portal", ddosProtection="PASSIVE"),
        ]
        self.web_ddos: list[dict[str, Any]] = []
        self.waf: list[dict[str, Any]] = []
        self.transactions: list[dict[str, Any]] = []
        self.certificates: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.forced_responses:
            response = self.forced_responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        if path in self.by_path:
            return self.by_path[path](body)
        if path == "/v1/gms/applications/":
            return httpx.Response(
                200, json={"content": self.applications, "totalElements": len(self.applications)}
            )
        if path == "/v1/configuration/sslcertificates/":
            return httpx.Response(200, json=self.certificates)
        if path.endswith("/antibot/summary"):
            return httpx.Response(200, json={"antibotEnabled": True, "protectionStatus": "ACTIVE"})
        if path == f"{REPORTS}/L7_DDOS_ATTACK_REPORT":
            return self._page(self.web_ddos, body)
        if path == f"{REPORTS}/APPWALL_STATISTICS_REPORTS":
            return httpx.Response(200, json=aggregated(self.transactions))
        if path == f"{REPORTS}/APPWALL_REPORTS":
            if "aggregation" in body:
                return self._aggregated(body["aggregation"])
            return self._page(self.waf, body)
        if path.endswith("/iia-list"):
            return httpx.Response(201, json={"something": [{"text": "a\u202eb"}]})
        return httpx.Response(404)

    def _aggregated(self, body: dict[str, Any]) -> httpx.Response:
        """Group WAF events only by the fields that the real API accepts."""
        daily = body["type"] == "dateHistogram"
        group = body["aggregation"] if daily else body
        allowed = {
            "enrichmentContainer.applicationId": lambda e: enrichment(e)["applicationId"],
            "enrichmentContainer.geoLocation.countryCode": lambda e: enrichment(e)["geoLocation"][
                "countryCode"
            ],
            "targetModule": lambda e: e["targetModule"],
        }
        if daily:
            allowed["severity"] = lambda e: e["severity"]
        if group["aggField"] not in allowed or group["aggregation"]["type"] == "groupBy":
            return httpx.Response(500)
        time_filter = body["criteria"][0]
        counts: Counter[tuple[int, str]] = Counter()
        for e in self.waf:
            instant = int(e["receivedTimeStamp"])
            if time_filter["lower"] <= instant <= time_filter["upper"]:
                day = instant - instant % 86_400_000 if daily else 0
                counts[day, allowed[group["aggField"]](e)] += 1
        rows = [
            {group["aggName"]: value, "Count": str(count)} | ({"date": str(day)} if daily else {})
            for (day, value), count in counts.items()
        ]
        return httpx.Response(200, json=aggregated(rows))

    @staticmethod
    def _page(events: list[dict[str, Any]], body: dict[str, Any]) -> httpx.Response:
        """Apply time filter, order and pagination like the API."""
        time_filter = body["criteria"][0]
        found = sorted(
            (
                e
                for e in events
                if time_filter["lower"] <= int(e["receivedTimeStamp"]) <= time_filter["upper"]
            ),
            key=lambda e: -int(e["receivedTimeStamp"]),
        )
        page, size = body["pagination"]["page"], body["pagination"]["size"]
        if (page + 1) * size > 10_000:
            return httpx.Response(400, text="Result window is too large")
        rows = found[page * size : (page + 1) * size]
        return httpx.Response(
            200,
            json={
                "metaData": {"totalHits": str(min(len(found), 10_000))},
                "data": [{"row": r} for r in rows],
            },
        )


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: Any, **__: Any) -> None:
        raise AssertionError("a test tried to use the real network")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    monkeypatch.setattr(config, "ENV_FILE", None)


@pytest.fixture
def api() -> FakeApi:
    return FakeApi()


@pytest.fixture
def settings() -> Settings:
    return Settings(KEY, CONTEXT, timezone=ZoneInfo("Europe/Rome"), max_events=1000)


@pytest.fixture
def client(api: FakeApi, settings: Settings) -> RadwareClient:
    return RadwareClient(settings, transport=httpx.MockTransport(api), sleep=api.waits.append)


@pytest.fixture
def service(client: RadwareClient) -> Service:
    return Service(client, now=lambda: NOW)


@pytest.fixture
def fake_server(monkeypatch: pytest.MonkeyPatch, api: FakeApi, settings: Settings) -> FakeApi:
    """Connect the MCP tools to the simulated API."""
    monkeypatch.setattr(server, "load_settings", lambda: settings)
    monkeypatch.setattr(
        server,
        "RadwareClient",
        lambda c: RadwareClient(c, transport=httpx.MockTransport(api), sleep=api.waits.append),
    )
    return api
