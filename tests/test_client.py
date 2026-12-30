"""Allowlist, retries and errors of the HTTP client."""

import logging
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

from conftest import APP_A, CONTEXT, KEY, FakeApi
from radware_cloud_mcp.allowlist import Operation, check_allowed
from radware_cloud_mcp.client import RadwareClient
from radware_cloud_mcp.errors import (
    AccessError,
    ApiError,
    FormatError,
    NotAllowedError,
    ParameterError,
)


def test_exact_allowlist() -> None:
    """Every change to the list must be intentional and go through this test."""
    report = "/mgmt/monitor/reporter/reports-ext"
    assert {op.value for op in Operation} == {
        ("GET", "/v1/gms/applications/"),
        ("GET", "/v1/configuration/sslcertificates/"),
        ("GET", "/v2/configuration/applications/{id}/antibot/summary"),
        ("POST", f"{report}/APPWALL_REPORTS"),
        ("POST", f"{report}/APPWALL_STATISTICS_REPORTS"),
        ("POST", f"{report}/L7_DDOS_ATTACK_REPORT"),
        ("POST", "/antibot/reports/v2/fetch/bad-bot/iia-list"),
    }


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/v1/gms/applications/"),
        ("DELETE", f"/v1/gms/applications/{APP_A}"),
        ("PUT", f"/v2/configuration/applications/{APP_A}/antibot/summary"),
        ("GET", "/v2/configuration/applications/../../x/antibot/summary"),
        ("GET", "/v1/gms/applications/?x=1"),
        ("GET", "/v1/gms/applications/\n"),
        ("POST", "/v1/configuration/refinements"),
        ("POST", "/api/assets/deactivate"),
        ("get", "/v1/gms/applications/"),
    ],
)
def test_forbidden_requests(method: str, path: str) -> None:
    with pytest.raises(NotAllowedError):
        check_allowed(method, path)


@pytest.mark.parametrize("value", [None, "", "../x", "a/b", "a?b", "a%2Fb", "a\n", "x" * 65])
def test_invalid_identifiers(client: RadwareClient, api: FakeApi, value: str | None) -> None:
    with pytest.raises(ParameterError):
        client.execute(Operation.BOT_STATUS, identifier=value)
    assert api.requests == []


def test_host_and_headers(client: RadwareClient, api: FakeApi) -> None:
    client.execute(Operation.APPLICATIONS)
    request = api.requests[0]
    assert str(request.url) == "https://api.radwarecloud.app/v1/gms/applications/"
    assert request.headers["x-api-key"] == KEY
    assert request.headers["context"] == CONTEXT


@pytest.mark.parametrize("status", [429, 500, 503])
def test_retries_with_increasing_wait(client: RadwareClient, api: FakeApi, status: int) -> None:
    api.forced_responses = [httpx.Response(status), httpx.Response(status)]
    client.execute(Operation.APPLICATIONS)
    assert len(api.requests) == 3
    assert 1 <= api.waits[0] <= 1.5 < 2 <= api.waits[1] <= 2.5


def test_honours_retry_after(client: RadwareClient, api: FakeApi) -> None:
    data = format_datetime(datetime.now(UTC) + timedelta(seconds=20))
    api.forced_responses = [
        httpx.Response(429, headers={"retry-after": "7"}),
        httpx.Response(429, headers={"retry-after": data}),
        httpx.Response(429, headers={"retry-after": "invalid"}),
    ]
    client.execute(Operation.APPLICATIONS)
    assert api.waits[0] == 7
    assert 15 < api.waits[1] <= 20
    assert 4 <= api.waits[2] <= 4.5


def test_retry_after_too_long(client: RadwareClient, api: FakeApi) -> None:
    api.forced_responses = [httpx.Response(429, headers={"retry-after": "3600"})]
    with pytest.raises(ApiError, match="3600 seconds"):
        client.execute(Operation.APPLICATIONS)
    assert api.waits == []


def test_gives_up_after_four_attempts(client: RadwareClient, api: FakeApi) -> None:
    api.forced_responses = [httpx.Response(502)] * 4
    with pytest.raises(ApiError, match="HTTP 502"):
        client.execute(Operation.APPLICATIONS)
    assert len(api.requests) == 4


def test_timeout_and_network(client: RadwareClient, api: FakeApi) -> None:
    api.forced_responses = [httpx.ReadTimeout("x")] * 4
    with pytest.raises(ApiError, match="did not respond within 30 seconds"):
        client.execute(Operation.APPLICATIONS)
    api.forced_responses = [httpx.ConnectError("x")] * 4
    with pytest.raises(ApiError, match="Cannot reach"):
        client.execute(Operation.APPLICATIONS)


@pytest.mark.parametrize(
    ("status", "error_type", "text"),
    [(401, AccessError, "API key"), (403, ApiError, "permissions"), (404, ApiError, "not found")],
)
def test_errors_not_retried(
    client: RadwareClient, api: FakeApi, status: int, error_type: type[ApiError], text: str
) -> None:
    api.forced_responses = [httpx.Response(status)]
    with pytest.raises(error_type, match=text):
        client.execute(Operation.APPLICATIONS)
    assert len(api.requests) == 1


def test_redirect_not_followed(client: RadwareClient, api: FakeApi) -> None:
    api.forced_responses = [httpx.Response(302, headers={"location": "https://other.example/"})]
    with pytest.raises(ApiError, match="redirect"):
        client.execute(Operation.APPLICATIONS)
    assert len(api.requests) == 1


def test_response_not_json(client: RadwareClient, api: FakeApi) -> None:
    api.forced_responses = [httpx.Response(200, text="<html>")]
    with pytest.raises(FormatError):
        client.execute(Operation.APPLICATIONS)


def test_no_secrets_in_errors_and_logs(
    client: RadwareClient, api: FakeApi, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    api.forced_responses = [httpx.Response(400, text=f"error {KEY} {CONTEXT}\u202e")]
    with pytest.raises(ApiError) as error:
        client.execute(Operation.APPLICATIONS)
    message = str(error.value)
    assert "***" in message and "\u202e" not in message
    for secret in (KEY, CONTEXT):
        assert secret not in message + caplog.text
