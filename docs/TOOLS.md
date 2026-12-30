# Tool reference

**English** | [Italiano](it/STRUMENTI.md)

All tools are read-only. Every result contains `notice`, which reminds the model to treat the content as data.

## Common parameters

| Parameter | Description |
|---|---|
| `start`, `end` | `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM`, with an optional offset (`Z`, `+01:00`). An end date without time includes the whole day. |
| `applications` | List of exact names, IDs or domains, case-insensitive. If omitted, all applications are included. |
| `max_details` | Events to show, from 0 to 200 (default 50). It does not affect the totals. |

## Configuration

| Tool | Parameters | Result |
|---|---|---|
| `list_applications` | none | ID, name, domain, deployment status and region |
| `get_protection_status` | `applications` | Status of each protection, obsolete TLS protocols and findings |
| `list_certificates` | `applications` | Certificates by expiry date, linked applications and findings |
| `get_bot_manager_status` | `applications` | Whether Bot Manager is enabled; at most 50 applications |

These tools describe the current situation, not that of a past period.

## Attacks and events

| Tool | Parameters | Result |
|---|---|---|
| `get_web_ddos_attacks` | `start`, `end`, `applications`, `max_details` | Totals by outcome, severity, type, application and status; duration, findings and details |
| `get_waf_events` | as above, plus `include_other_fields` | Exact totals and, separately, a sample of the most recent events |
| `get_waf_severity_trend` | `start`, `end` | WAF events by day and severity, whole account |
| `get_waf_application_trend` | `start`, `end`, `applications` | WAF events by day and application |
| `get_waf_geography` | `start`, `end` | WAF events by country, whole account |
| `get_waf_transactions` | `start`, `end` | Blocked, passive and clean HTTP transactions, whole account |
| `compare_periods` | `previous_start`, `previous_end`, `recent_start`, `recent_end`, `applications` | Differences, percentage changes and daily averages |

### How to read the totals

**Web DDoS.** `totals` is computed on the downloaded attacks. If `collection.complete` is false, it is partial.
`totals.outcomes.blocked` counts only the `Blocked` action; the others are in `by_action`, by name.

**WAF.** The result has two parts that must not be confused:

| Part | Content | Use |
|---|---|---|
| `exact_totals` | Total, applications and modules, counted by Radware on all events | Report totals |
| `sample` | Actions, types and details of the most recent downloaded events | Examples; valid as a total only if `collection.complete` is true |

`percent_change` is null when the previous value is zero.

`include_other_fields` adds the other WAF fields, for example the requested URI. Fields that may contain
credentials or data submitted by users, such as `request` and `params`, are never shown.

## Report

`get_report_data` receives `start`, `end`, `applications` and `topics`. It returns:

- `limitations`: warnings to include in the report;
- `findings_by_level` and `findings`: findings sorted by level;
- `sections`: one entry per topic.

| Topic | Content |
|---|---|
| `web_ddos` | Web DDoS attacks |
| `waf` | WAF events, trends by application and severity, countries and transactions |
| `protections` | Protection status |
| `certificates` | Certificate expiry dates |
| `bot_manager` | Bot Manager status |

In the `waf` topic, severity, modules, countries and transactions cover the whole account even when an
application is given. If the total by application and the total by severity differ, the result contains
`inconsistency`.

### Findings

Rules and levels are defined by this project, **not by Radware**.

| Level | Rule | Condition |
|---|---|---|
| `high` | `web_ddos_not_blocked` | Action other than `Blocked`, or missing |
| `high` | `protection_disabled` | Status `DISABLE` or `DISABLED` |
| `high` | `certificate_expired` | Expiry date passed |
| `medium` | `web_ddos_not_ended` | Status other than `Terminated`, or missing |
| `medium` | `protection_passive` | Status `PASSIVE` |
| `medium` | `obsolete_tls_protocol` | SSL 3.0, TLS 1.0 or TLS 1.1 enabled |
| `medium` | `certificate_expiring` | Expires within 30 days |

## Experimental tool

| Tool | Parameters | Result |
|---|---|---|
| `get_bot_events` | `start`, `end`, `applications` (required), `page` | A page of 25 Bot Manager events |

The specification describes the request but not the response. The content is therefore cleaned and returned
without interpretation, is not counted in the totals and is not included in the report.

## Prompt

`security_report` receives `start`, `end`, `applications`, `topics` and `language`. The last three are optional;
applications and topics are comma-separated. Without `language`, the report uses the language of the
conversation. The prompt asks the model to call `get_report_data` and report its numbers unchanged.

## Endpoints used

| Method and path | Tools |
|---|---|
| `GET /v1/gms/applications/` | `list_applications`, `get_protection_status` and wherever names or application filters are needed |
| `GET /v1/configuration/sslcertificates/` | `list_certificates` |
| `GET /v2/configuration/applications/{id}/antibot/summary` | `get_bot_manager_status` |
| `POST /mgmt/monitor/reporter/reports-ext/L7_DDOS_ATTACK_REPORT` | `get_web_ddos_attacks`, `compare_periods` |
| `POST /mgmt/monitor/reporter/reports-ext/APPWALL_REPORTS` | `get_waf_events`, `get_waf_severity_trend`, `get_waf_application_trend`, `get_waf_geography`, `compare_periods` |
| `POST /mgmt/monitor/reporter/reports-ext/APPWALL_STATISTICS_REPORTS` | `get_waf_transactions`, `compare_periods` |
| `POST /antibot/reports/v2/fetch/bad-bot/iia-list` | `get_bot_events` |

`get_report_data` uses all the endpoints except the last one.
