# Architecture

**English** | [Italiano](it/ARCHITETTURA.md)

Claude starts the server as a local process and communicates with it through standard input/output. The
server opens no network ports and does not store the data it receives.

```mermaid
flowchart LR
    U[User] --> C[Claude Desktop<br/>or Claude Code]
    C <-->|MCP over stdio| S[server.py<br/>tools and prompt]
    S --> V[service.py<br/>pagination, filters, report]
    V --> P[periods.py<br/>dates and time zones]
    V --> Q[queries.py<br/>request bodies]
    V --> M[models.py<br/>parsing and cleaning]
    V --> A[analysis.py<br/>totals and findings]
    V --> H[client.py<br/>timeout and retries]
    E[(.env)] --> F[config.py]
    F --> H
    H --> L{allowlist.py<br/>method + path}
    L -->|allowed| R[api.radwarecloud.app]
    L -->|not allowed| X[Request blocked]
```

## Modules

| Module | Responsibility |
|---|---|
| `server.py` | Defines tools and prompt, turns expected errors into readable messages |
| `service.py` | Coordinates requests, pagination, filters, comparisons and report |
| `client.py` | Performs HTTP requests, with timeout, retries and errors without credentials |
| `allowlist.py` | Contains the closed list of allowed operations |
| `config.py` | Reads and validates `.env` |
| `periods.py` | Interprets dates and applies the time zone |
| `queries.py` | Builds the request bodies |
| `models.py` | Checks the structure of responses, cleans text and drops unneeded fields |
| `analysis.py` | Computes totals, changes and findings, without network access |
| `errors.py` | Defines the expected errors |

## Path of a report

```mermaid
sequenceDiagram
    actor U as User
    participant C as Claude
    participant S as MCP server
    participant R as Radware API
    U->>C: security_report(period, applications, topics)
    C->>S: get_report_data(...)
    loop for each topic and page
        S->>R: allowed read
        R-->>S: JSON
        S->>S: check, clean and reduce
    end
    S->>S: compute totals and findings
    S-->>C: numbers, findings and limitations
    C-->>U: report text and recommendations
```

The code computes the numbers. The model writes the text and the recommendations.

## Main choices

- **Operations, not paths.** The client accepts only entries of the `Operation` enumeration. No tool can
  receive a path, a URL or a method.
- **An error never becomes a zero.** If `metaData.totalHits` is missing, or the structure is not the expected
  one, the tool stops with an error.
- **Independent sections.** In a report, the error of one section is listed among the limitations and does not
  remove the others. The exception is HTTP 401, which stops everything.
- **Half-open periods.** The start is included and the end excluded, so two consecutive periods never count the
  same event twice. An end date without time includes the whole day.
- **Configuration read on every call.** The server starts even without `.env` and explains what is missing.

## Totals and sample of WAF events

An account can record hundreds of thousands of WAF events per week, but the API allows reading at most 10,000
per search. The server therefore uses two separate sources:

- **exact totals:** Radware counts all the events by day, severity, application, module or country;
- **sample:** the most recent events, downloaded to obtain actions, violation types and details.

In a report, the total by application and the total by severity are compared: if they differ, the result
contains `inconsistency`.

## Pagination and retries

Events are read up to 1,000 at a time, newest first. Reading ends when the declared total is reached, when a
page contains no new events, at `RADWARE_MAX_EVENTS` or at the API limit of 10,000. Repeated events are
recognized by `_id`, or by `id` if `_id` is missing. If the events read do not match the total, the collection
is partial. Report sections are read in parallel, at most four at a time.

On HTTP 429, 5xx and network errors the client makes up to four attempts, waiting about 1, 2 and 4 seconds. It
honours `Retry-After` up to 60 seconds; beyond that, it stops and says so. Repeating requests is safe because
they are all reads.
