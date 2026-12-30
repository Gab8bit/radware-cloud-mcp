# Limitations

**English** | [Italiano](it/LIMITI.md)

The project is based on an OpenAPI specification of version 4.0 of the API, which describes itself as a
"generated skeleton" with many missing examples. On 30 December 2026 the reads were tried with the real API, on a
single account and with the Application Basic User role. Other accounts may behave differently.

## Differences between the specification and the real API

| Subject | Specification | Real API |
|---|---|---|
| Application data | `featuresData.WAAPFeatureData` | `featuresData.wafFeatureData`; the code accepts both |
| Aggregated reports | Plain list | List inside `data`, with `metaData.shardsFailed`; the code accepts both |
| WAF event fields | Not documented | `_id` is unique; `id` can be missing or repeated |
| Event total | Not documented | `totalHits` stops at 10,000, the maximum readable per search |
| WAF grouping | Severity by date, country | Application and module also work |

Grouping by application and module is **not documented**: Radware could change it.

## Excluded features

| Feature | Reason |
|---|---|
| **Network DDoS attacks** (`…/vision/securityevents`) | Request and response not documented |
| Infrastructure Protection operational alerts | Request and response not documented |
| Protected assets (`/api/assets`) | Response not documented |
| Network traffic of accounts and assets | How to choose the period or the asset is not documented |
| Network analytics by country, service and protocol | Parameters and response not documented |
| Bot Manager statistics | Responses not documented and, for many, requests as well |

The absence of network attacks in a report **does not mean** that there were none.

## WAF events

- The API does not accept grouping by action, by violation type or on two levels, for example severity by single
  application. It answered HTTP 500 in every form tried.
- **The exact number of blocked WAF events is therefore not available** when there are more events than those
  downloaded: actions are known only for the sample. Blocked, passive and clean transactions are exact totals,
  but they are a different measure.
- The sample contains the most recent events, not randomly chosen ones: its percentages do not apply to the
  period.
- In the sample, the application filter is applied after the download. The total by application is exact.

## Actions and statuses

- The specification shows only the `Blocked` action and the `Terminated` status. Real WAF events also contain
  `Reported` and `Modified`: they are reported by name, without interpretation.
- A Web DDoS attack with an action other than `Blocked` is reported as a finding, even though it could indicate
  another form of mitigation.

## Applications and protections

- The response is split into pages, but the specification does not say how to request the following ones. If the
  list is incomplete, `list_complete` is false.
- The `ACTIVE`, `PASSIVE` and `DISABLE` statuses are documented without a definition. Any other status is
  reported but generates no findings.

## Periods and times

- The filter uses `receivedTimeStamp`. An attack that started before the period and is still in progress may
  therefore not appear.
- Neither the data retention time nor the maximum period is documented. The 90-day limit is a choice of this
  project. For very old periods, zero events may mean that the data is no longer available.
- Trend intervals are UTC days, so they may not match the days of your time zone. The totals of the period do
  follow the configured time zone.

## Request limits

No maximum number of requests is documented. The server makes at most four at a time and handles HTTP 429.

## Bot Manager

- `get_bot_events` answered HTTP 403 with the Application Basic User role, so the structure of its response is
  still unknown. The portal offers `Bot Manager Admin`, but assigning an administration role for a single read is
  not advisable.
- The Bot Manager status and the `antibotProtection` entry of `get_protection_status` come from different sources
  and may not match. The specification does not explain the difference.

## Checks still to be done

1. Compare the totals with those shown in the Radware portal.
2. Check Web DDoS attacks that are not blocked or still in progress: the trial had only one, blocked.
3. Check an account with more than one page of applications.

## How to add a feature

A reliable source is needed: the original "Cloud Services API User Guide", or a real request and response with
credentials and personal data removed. Then update the allowlist, request body, response parsing, tests and this
page.
