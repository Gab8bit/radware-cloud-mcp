# Security

**English** | [Italiano](it/SICUREZZA.md)

## Read-only

The client can perform only the seven operations listed in
[`allowlist.py`](../src/radware_cloud_mcp/allowlist.py), each defined by method **and** path. Filtering by
method would not be enough: reports are read with POST and, on the path `/v1/gms/applications/`, GET reads
while POST manages applications.

- The check runs before every request is sent.
- Identifiers inserted in paths accept only letters, digits and hyphens.
- The host is fixed and redirects are not followed.
- No tool accepts paths, URLs or methods.
- A test compares the whole list: every change must be intentional.

The allowlist protects against errors in this program; it does not restrict the API key. **Use a key with only
the Application Basic User role**, which the Radware portal describes as view-only.

## Credentials

- They are only in `.env`, in the project folder, excluded from Git.
- They are not copied to environment variables, logs, errors or results.
- Values with invalid characters are rejected before use, because the HTTP library could include them in an
  error message.
- In HTTP 400 errors, the only ones that show text from the API, credentials are masked.

The `.env` file is in plain text: anyone with access to your user account can read it. On macOS and Linux,
restrict its permissions with `chmod 600 .env`. Exclude the folder from cloud synchronization and shared
backups.

If a key is exposed, revoke it immediately in the Radware portal and create a new one. Deleting it from the Git
history is not enough.

Claude Code can read the files of the project it works in. To prevent it from opening `.env`, add this to its
settings:

```json
{ "permissions": { "deny": ["Read(./.env)"] } }
```

This rule is not an absolute barrier: a shell command could still read the file.

## Data sent to the model

Results are processed by Claude, so they **leave your computer**. They can contain application names, domains
and IP addresses, which may be personal data. Check that this use complies with your organization's rules.

To reduce the data sent, the server excludes origin servers, access rules, certificate chains and email
addresses. WAF details do contain the source IP address. The other fields are shown only with
`include_other_fields`; those that may contain cookies, passwords or data submitted by users (`request`,
`details`, `params` and similar) are never shown. The experimental tool `get_bot_events` returns the whole
response, cleaned and reduced.

## Instructions hidden in the data

An attacker can control part of the text recorded in an event, for example a URL, and insert sentences
addressed to the model. The server uses these defenses:

- it removes control and invisible characters, and shortens text;
- it adds a notice to every result stating that it is data;
- it repeats the rule in the server instructions and in the prompt;
- it offers no operation that changes anything.

These defenses reduce the risk but do not eliminate it. Be careful if other tools are active in the same
conversation, for example tools that can send messages or change files.

## Network

TLS certificate verification is always enabled. The HTTP library honours the system variables for proxies and
certificates (`HTTPS_PROXY`, `SSL_CERT_FILE`): set them only to trusted values.

## Reporting

Do not open public issues containing credentials, real events or customer data. Contact the repository
maintainer privately.
