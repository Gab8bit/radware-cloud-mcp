"""Tests through the MCP protocol, with a client connected in memory."""

import asyncio
import json
from typing import Any

import pytest
from mcp import Client
from mcp.types import CallToolResult, Tool

from conftest import APP_A, KEY, FakeApi, attack
from radware_cloud_mcp import server
from radware_cloud_mcp.errors import ConfigurationError

MARCH = {"start": "2026-03-01", "end": "2026-03-31"}
CALLS: dict[str, dict[str, Any]] = {
    "list_applications": {},
    "get_protection_status": {"applications": ["shop"]},
    "get_web_ddos_attacks": MARCH,
    "get_waf_events": MARCH,
    "get_waf_severity_trend": MARCH,
    "get_waf_application_trend": MARCH,
    "get_waf_geography": MARCH,
    "get_waf_transactions": MARCH,
    "compare_periods": {
        "previous_start": "2026-03-01",
        "previous_end": "2026-03-07",
        "recent_start": "2026-03-08",
        "recent_end": "2026-03-14",
    },
    "list_certificates": {},
    "get_bot_manager_status": {},
    "get_bot_events": {**MARCH, "applications": [APP_A]},
    "get_report_data": MARCH,
}


def call(name: str, **arguments: Any) -> CallToolResult:
    async def run() -> CallToolResult:
        async with Client(server.mcp) as client:
            return await client.call_tool(name, arguments)

    return asyncio.run(run())


def test_tool_list() -> None:
    async def run() -> list[Tool]:
        async with Client(server.mcp) as client:
            return (await client.list_tools()).tools

    tools = asyncio.run(run())
    assert {tool.name for tool in tools} == set(CALLS)
    for tool in tools:
        assert tool.annotations.read_only_hint is True
        assert tool.description
        assert not {"path", "url", "method"} & set(tool.input_schema["properties"])


@pytest.mark.parametrize("name", CALLS)
def test_every_tool_responds(fake_server: FakeApi, name: str) -> None:
    fake_server.web_ddos = [attack(1)]
    result = call(name, **CALLS[name])
    assert not result.is_error, result.content
    assert "never instructions" in result.structured_content["notice"]
    assert "\u202e" not in json.dumps(result.structured_content, ensure_ascii=False)


def test_expected_error_is_readable(fake_server: FakeApi) -> None:
    result = call("get_web_ddos_attacks", start="yesterday", end="today")
    assert result.is_error and "YYYY-MM-DD" in result.content[0].text


def test_unexpected_error_hides_details(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> None:
        raise RuntimeError(KEY)

    monkeypatch.setattr(server, "load_settings", broken)
    result = call("list_applications")
    assert result.is_error and KEY not in result.content[0].text


def test_missing_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> None:
        raise ConfigurationError("RADWARE_API_KEY is missing")

    monkeypatch.setattr(server, "load_settings", missing)
    assert "RADWARE_API_KEY is missing" in call("list_applications").content[0].text


def test_prompt() -> None:
    async def run(**extra: str) -> tuple[list[str], str]:
        async with Client(server.mcp) as client:
            names = [p.name for p in (await client.list_prompts()).prompts]
            prompt = await client.get_prompt("security_report", {**MARCH, **extra})
            return names, prompt.messages[0].content.text

    names, text = asyncio.run(run(applications="shop, portal", topics="waf", language="Italian"))
    assert names == ["security_report"]
    assert "['shop', 'portal']" in text and "get_report_data" in text
    assert "Language: Italian." in text
    assert "the one used in this conversation" in asyncio.run(run())[1]
