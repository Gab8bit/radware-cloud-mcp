"""Response parsing and deterministic calculations."""

import json
from typing import Any

import pytest

from conftest import APP_A, attack
from radware_cloud_mcp import analysis, models
from radware_cloud_mcp.errors import FormatError


def make_event(count: int = 1, **fields: Any) -> models.Event:
    return models.parse_event(attack(count, **fields))


def test_count_preserves_the_total() -> None:
    counts = analysis.count(["a", "a", "b", "c", None], 2)
    assert counts == {"a": 2, "(not specified)": 1, "(others)": 2}


def test_outcomes_do_not_interpret_unknown_actions() -> None:
    events = [make_event(action=a) for a in ("Blocked", "BLOCKED", "New_Action", None)]
    outcomes = analysis.outcomes(events)
    assert (outcomes["blocked"], outcomes["other_action"], outcomes["action_not_specified"]) == (
        2,
        1,
        1,
    )
    assert outcomes["by_action"]["New_Action"] == 1


def test_compare_starting_from_zero() -> None:
    r = analysis.compare({"High": 4}, {"High": 6, "Low": 2})
    assert r["High"]["percent_change"] == 50.0
    assert r["Low"] == {
        "previous": 0,
        "recent": 2,
        "difference": 2,
        "percent_change": None,
    }


def test_attack_findings() -> None:
    items = analysis.attack_findings(
        [make_event(), make_event(action="Other"), make_event(status="Other")]
    )
    assert [(v["rule"], v["quantity"]) for v in items] == [
        ("web_ddos_not_blocked", 1),
        ("web_ddos_not_ended", 1),
    ]


def test_event_is_interpreted() -> None:
    e = make_event(newField="x")
    assert (e.application_id, e.duration_seconds, e.other_fields) == (APP_A, 90, {"newField": "x"})


@pytest.mark.parametrize("enrichment", ["not json", "[]", 5, None, {"applicationId": APP_A}])
def test_malformed_enrichment(enrichment: object) -> None:
    assert make_event(enrichmentContainer=enrichment).application_id in (None, APP_A)


def test_clean() -> None:
    assert models.clean("a\n\tb\u200b\u202e\x00  c") == "a b c"
    assert models.clean("x" * 1000, 10) == "x" * 10 + "…"
    assert models.clean({"a": 1}) is None


def test_to_int() -> None:
    assert [models.to_int(v) for v in ("12", 3, True, "1.5", "²", None)] == [
        12, 3, None, None, None, None,
    ]  # fmt: skip


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {},
        {"data": []},
        {"data": [], "metaData": {"totalHits": "many"}},
        {"data": [{"other": 1}], "metaData": {"totalHits": "1"}},
    ],
)
def test_unknown_format_never_becomes_zero(data: object) -> None:
    with pytest.raises(FormatError):
        models.parse_event_page(data)


def test_reduce_unknown_limits_depth_and_size() -> None:
    nested = json.loads("[" * 20 + "]" * 20)
    assert "(omitted)" in json.dumps(models.reduce_unknown(nested))
    assert len(models.reduce_unknown(list(range(1000)))) == 300
