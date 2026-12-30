"""Pagination, filters, comparisons and report with the simulated API."""

import json
from dataclasses import replace
from datetime import timedelta
from typing import Any

import httpx
import pytest

from conftest import APP_A, APP_B, NOW, REPORTS, FakeApi, aggregated, attack, waf_event
from radware_cloud_mcp.errors import AccessError, FormatError, ParameterError
from radware_cloud_mcp.periods import Period
from radware_cloud_mcp.service import Service


@pytest.fixture
def march(service: Service) -> Period:
    return service.period("2026-03-01", "2026-03-31")


def attack_b(count: int, **fields: Any) -> dict[str, Any]:
    enrichment = json.dumps({"applicationId": APP_B})
    base = {"applicationName": "portal", "enrichmentContainer": enrichment}
    return attack(count, **(base | fields))


def test_complete_pagination(
    service: Service, api: FakeApi, march: Period, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("radware_cloud_mcp.service.EVENTS_PER_PAGE", 100)
    api.web_ddos = [attack(n) for n in range(250)]
    r = service.web_ddos(march, max_details=5)
    assert r["collection"]["complete"] and r["totals"]["events"] == 250
    assert r["details_shown"] == 5 and r["details"][0]["id"] == "attack-249"
    assert [json.loads(x.content)["pagination"]["page"] for x in api.requests if x.content] == [
        0,
        1,
        2,
    ]


def test_maximum_limit_is_reported(service: Service, api: FakeApi, march: Period) -> None:
    api.web_ddos = [attack(n) for n in range(1200)]
    r = service.web_ddos(march)
    assert r["totals"]["events"] == 1000
    assert r["collection"]["total_declared_by_api"] == 1200
    assert not r["collection"]["complete"] and "PARTIAL" in r["collection"]["note"]


def test_page_smaller_than_requested(service: Service, api: FakeApi, march: Period) -> None:
    """If the API reduces the page size, all events are still read."""
    api.web_ddos = [attack(n) for n in range(60)]

    def smaller(body: dict[str, Any]) -> httpx.Response:
        body["pagination"]["size"] = 25
        return api._page(api.web_ddos, body)

    api.by_path[f"{REPORTS}/L7_DDOS_ATTACK_REPORT"] = smaller
    assert service.web_ddos(march)["collection"]["complete"]


def test_pagination_ignored_by_the_api(service: Service, api: FakeApi, march: Period) -> None:
    """If the API repeats the same page, the loop ends and the data is partial."""
    response = {"metaData": {"totalHits": "500"}, "data": [{"row": attack(1)}]}
    api.by_path[f"{REPORTS}/L7_DDOS_ATTACK_REPORT"] = lambda _: httpx.Response(200, json=response)
    r = service.web_ddos(march)
    assert sum(x.method == "POST" for x in api.requests) == 2
    assert not r["collection"]["complete"] and r["collection"]["duplicates_discarded"] == 1


@pytest.mark.parametrize("filter_value", [APP_B, "PORTAL", "www.portal.example"])
def test_filter_by_application(
    service: Service, api: FakeApi, march: Period, filter_value: str
) -> None:
    api.web_ddos = [attack(1), attack_b(2), attack_b(3, enrichmentContainer=None)]
    r = service.web_ddos(march, [filter_value])
    assert r["totals"]["by_application"] == {"portal": 2}


def test_unknown_application(service: Service, march: Period) -> None:
    with pytest.raises(ParameterError, match=r"sho'.*portal, shop"):
        service.web_ddos(march, ["sho"])


def test_cannot_filter_without_application(service: Service, api: FakeApi, march: Period) -> None:
    api.web_ddos = [attack(1, applicationName=None, enrichmentContainer=None)]
    with pytest.raises(FormatError, match="do not specify their application"):
        service.web_ddos(march, ["shop"])


def test_waf_repeated_ids_and_application_name(
    service: Service, api: FakeApi, march: Period
) -> None:
    """Regression: "id" repeats across different events, only "_id" is unique."""
    api.waf = [waf_event(n) for n in range(5)]
    sample = service.waf_events(march)["sample"]
    assert sample["collection"]["complete"]
    assert sample["counts"]["by_application"] == {"shop": 5}
    assert sample["counts"]["outcomes"]["by_action"] == {"Reported": 5}


def test_waf_exact_totals_beyond_the_sample(service: Service, api: FakeApi, march: Period) -> None:
    """Beyond 10000 events the list stops, the totals computed by the API do not."""
    api.waf = [waf_event(n) for n in range(10_500)] + [waf_event(20_000, APP_B)]
    r = service.waf_events(march)
    assert r["exact_totals"]["events"] == 10_501
    assert r["exact_totals"]["by_application"] == {"shop": 10_500, "portal": 1}
    assert r["sample"]["collection"]["total_declared_by_api"] == "at least 10000"
    assert not r["sample"]["collection"]["complete"]
    assert r["sample"]["counts"]["events"] == 1000
    assert service.waf_events(march, ["portal"])["exact_totals"]["events"] == 1


def test_waf_stays_within_the_api_window(service: Service, api: FakeApi, march: Period) -> None:
    service._settings = replace(service._settings, max_events=10_000)
    api.waf = [waf_event(n) for n in range(10_500)]
    r = service.waf_events(march)["sample"]
    assert r["counts"]["events"] == 10_000 and not r["collection"]["complete"]


def test_waf_sensitive_fields_never_shown(service: Service, api: FakeApi, march: Period) -> None:
    api.waf = [waf_event(1, uri="/page")]
    r = service.waf_events(march)
    assert r["sample"]["other_field_names"] == ["request", "uri"]
    assert "/page" not in json.dumps(r)
    r = service.waf_events(march, include_other_fields=True)
    assert r["sample"]["details"][0]["other_fields"] == {"uri": "/page"}
    assert "private-session" not in json.dumps(r)


def test_trends_and_countries(service: Service, api: FakeApi, march: Period) -> None:
    api.waf = [waf_event(1), waf_event(2, APP_B, severity="Low"), waf_event(100_000)]
    r = service.severity_trend(march)
    assert (r["total"], r["by_severity"], len(r["intervals"])) == (3, {"High": 2, "Low": 1}, 2)
    r = service.application_trend(march)
    assert r["by_application"] == {"shop": 2, "portal": 1}
    assert service.application_trend(march, ["portal"])["total"] == 1
    assert service.geography(march)["by_country"] == {"IT": 3}


@pytest.mark.parametrize("real", [True, False])
def test_transactions_in_both_formats(
    service: Service, api: FakeApi, march: Period, real: bool
) -> None:
    """Accept both the real structure and the one in the specification."""
    row = {
        "date": "1772600000000",
        "blockedHttpTransactions": "1",
        "passiveHttpTransactions": "1",
        "cleanHttpTransactions": "6",
    }
    response = aggregated([row]) if real else [{"row": row}]
    api.by_path[f"{REPORTS}/APPWALL_STATISTICS_REPORTS"] = lambda _: httpx.Response(
        200, json=response
    )
    assert service.transactions(march)["blocked_percent"] == 12.5


def test_totals_computed_on_incomplete_data(service: Service, api: FakeApi, march: Period) -> None:
    api.by_path[f"{REPORTS}/APPWALL_REPORTS"] = lambda _: httpx.Response(
        200, json=aggregated([], failed=1)
    )
    with pytest.raises(FormatError, match="part of the data"):
        service.severity_trend(march)


def test_protections_without_unneeded_data(service: Service) -> None:
    r = service.protections()
    assert [(v["level"], v["application"]) for v in r["findings"]] == [
        ("high", "shop"),
        ("medium", "shop"),
        ("medium", "portal"),
    ]
    assert "192.0.2.9" not in json.dumps(r)


def test_incomplete_application_list(service: Service, api: FakeApi) -> None:
    api.by_path["/v1/gms/applications/"] = lambda _: httpx.Response(
        200, json={"content": api.applications, "totalElements": 300}
    )
    assert service.applications()["list_complete"] is False
    r = service.report_data(service.period("2026-03-01", "2026-03-02"), topics=["protections"])
    assert any("incomplete" in limitation for limitation in r["limitations"])


def test_certificates(service: Service, api: FakeApi) -> None:
    def certificate(name: str, days: int | None, app: str) -> dict[str, Any]:
        return {
            "protectedDomains": name,
            "email": "person@example.com",
            "certificateChain": "CHAIN",
            "validTo": (NOW + timedelta(days=days)).isoformat() if days else "string",
            "applications": [{"applicationName": name, "applicationUUID": app}],
        }

    api.certificates = [
        certificate("unknown", None, APP_A),
        certificate("valid", 200, APP_A),
        certificate("expired", -1, APP_B),
        certificate("soon", 10, APP_A),
    ]
    r = service.certificates()
    assert [c["status"] for c in r["certificates"]] == [
        "expired",
        "expiring",
        "valid",
        "expiry not available",
    ]
    assert [c["level"] for c in r["findings"]] == ["high", "medium"]
    assert "person@" not in json.dumps(r) and "CHAIN" not in json.dumps(r)
    assert service.certificates(["portal"])["count"] == 1


def test_bot_manager_partial_error(service: Service, api: FakeApi) -> None:
    api.by_path[f"/v2/configuration/applications/{APP_B}/antibot/summary"] = lambda _: (
        httpx.Response(403)
    )
    r = service.bot_manager()
    assert (r["enabled"], r["not_enabled"], r["not_verified"]) == (1, 0, 1)


def test_comparison(service: Service, api: FakeApi) -> None:
    day = 86_400_000
    base = int(attack(0)["receivedTimeStamp"])  # 4 March 2026
    api.web_ddos = [
        attack(1),
        attack(2, receivedTimeStamp=str(base + 7 * day)),
        attack(3, receivedTimeStamp=str(base + 7 * day), action="Other"),
    ]
    r = service.compare_periods(
        service.period("2026-03-01", "2026-03-07"), service.period("2026-03-08", "2026-03-14")
    )
    assert r["data_complete"]
    assert r["comparison"]["web_ddos_total"]["attacks"]["percent_change"] == 100.0
    assert r["comparison"]["web_ddos_by_action"]["Other"]["difference"] == 1
    assert len(r["warnings"]) == 1


def test_comparison_warnings(service: Service, api: FakeApi) -> None:
    api.web_ddos = [attack(n) for n in range(1200)]
    r = service.compare_periods(
        service.period("2026-03-01", "2026-03-10"),
        service.period("2026-03-05", "2026-03-07"),
        ["shop"],
    )
    text = " ".join(r["warnings"])
    assert all(word in text for word in ("different lengths", "overlap", "PARTIAL"))
    assert "waf_transactions" not in r["comparison"]


def test_full_report(service: Service, api: FakeApi, march: Period) -> None:
    api.web_ddos = [attack(1), attack(2, action="Other")]
    api.waf = [waf_event(n) for n in range(1500)]
    r = service.report_data(march)
    assert r["sections"]["web_ddos"]["totals"]["outcomes"]["blocked"] == 1
    assert "inconsistency" not in r["sections"]["waf"]
    assert r["sections"]["waf"]["events"]["exact_totals"]["events"] == 1500
    assert any("sample" in limitation for limitation in r["limitations"])
    levels = [v["level"] for v in r["findings"]]
    assert levels == sorted(levels) and sum(r["findings_by_level"].values()) == len(levels)
    assert "Network DDoS" in r["limitations"][0]


def test_report_with_broken_section(service: Service, api: FakeApi, march: Period) -> None:
    api.by_path[f"{REPORTS}/APPWALL_STATISTICS_REPORTS"] = lambda _: httpx.Response(403)
    api.waf = [waf_event(1)]
    r = service.report_data(march, topics=["WAF"])
    assert list(r["sections"]) == ["waf"]
    assert "error" in r["sections"]["waf"]["transactions_account"]
    assert r["sections"]["waf"]["events"]["exact_totals"]["events"] == 1
    assert any("transactions_account" in limitation for limitation in r["limitations"])


def test_report_flags_inconsistent_totals() -> None:
    section: dict[str, Any] = {
        "events": {"exact_totals": {"events": 2}},
        "severity_trend_account": {"total": 3},
    }
    Service._check_totals(section, filtered=False)
    assert "2" in section["inconsistency"] and "3" in section["inconsistency"]


def test_report_stops_if_the_key_is_rejected(service: Service, api: FakeApi, march: Period) -> None:
    api.forced_responses = [httpx.Response(401)]
    with pytest.raises(AccessError):
        service.report_data(march)
    assert len(api.requests) == 1


def test_unknown_topic(service: Service, march: Period) -> None:
    with pytest.raises(ParameterError, match="Available topics"):
        service.report_data(march, topics=["network"])
