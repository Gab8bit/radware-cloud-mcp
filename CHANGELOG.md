# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added

- Local, read-only MCP server with thirteen tools, one of which is experimental.
- `security_report` prompt, based on totals computed by code, in the language of your choice.
- HTTP client with an allowlist of methods and paths, timeout and retries on 429, 5xx and network errors.
- Periods with explicit dates and time zone, complete pagination with a maximum limit.
- Exact WAF totals, computed by Radware by severity, application, module and country, separate from the
  sample of events used for the details.
- Response parsing adapted to the real structure of the API, which differs from the specification.
- Comparison between two periods and rules to identify findings.
- Tests with a simulated API, code checks with ruff and GitHub Actions.
- Documentation in English and Italian.
- Animated demo with sample data, in English and Italian.
