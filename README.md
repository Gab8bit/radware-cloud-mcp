# Radware Cloud MCP

**English** | [Italiano](README.it.md)

A local [MCP](https://modelcontextprotocol.io) server that lets Claude analyze the WAF events and Web
DDoS attacks recorded by Radware Cloud Services, and produce reports in the language you prefer.

[![Animated demo: Claude answers questions about Web DDoS attacks and WAF events and prepares a report](docs/media/demo-en.gif)](https://cdn.jsdelivr.net/gh/Gab8bit/radware-cloud-mcp@main/docs/media/demo-en.mp4)

**[Watch the 30-second demo with sound](https://cdn.jsdelivr.net/gh/Gab8bit/radware-cloud-mcp@main/docs/media/demo-en.mp4)**. Animated illustration with sample data.

- **Read-only.** It can perform only seven read operations, listed in the code.
- **Numbers computed by code.** Totals, comparisons and findings are not estimated by the model.
- **Stated limitations.** If data is partial or unavailable, the result says so.

> [!IMPORTANT]
> **Network DDoS attacks (layers 3 and 4) are not included**: the available documentation does not
> describe how to read them. The main reads were verified with the real API on a single account;
> `get_bot_events` has not been verified yet. Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before using
> the reports to make decisions.

Unofficial project, not affiliated with Radware.

## Requirements

- Python 3.11 or later
- A Radware Cloud Services API key with only the **Application Basic User** role, which allows viewing
  Application Protection data
- The **Application Protection ID** of your account, to be used as `RADWARE_CONTEXT`
- Claude Desktop or Claude Code
- HTTPS access to `api.radwarecloud.app`

## Installation

Download the repository to a permanent folder and open a terminal inside it:

```bash
git clone https://github.com/Gab8bit/radware-cloud-mcp.git
cd radware-cloud-mcp
```

The `-e` option is required:
it lets the server find the `.env` file in the project folder.

### macOS and Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
cp .env.example .env
chmod 600 .env
```

On Debian and Ubuntu you may first need `sudo apt install python3-venv`.

### Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
Copy-Item .env.example .env
```

### Credentials

Open `.env` with a text editor and replace the two placeholder values:

```ini
RADWARE_API_KEY=your-api-key
RADWARE_CONTEXT=your-application-protection-id
```

The file is excluded from Git. **Do not paste the API key into the chat with Claude**: it is never needed.

| Optional variable | Default | Meaning |
|---|---|---|
| `RADWARE_TIMEZONE` | `UTC` | Time zone of the dates, for example `Europe/Rome` |
| `RADWARE_MAX_EVENTS` | `5000` | Maximum number of events downloaded per search (1-10000) |
| `RADWARE_MAX_DAYS` | `90` | Maximum length of a period in days (1-366) |
| `RADWARE_TIMEOUT` | `30` | Maximum wait for each request in seconds (1-120) |

Changes to `.env` apply from the next request, without restarting the server.

## Claude configuration

Always use the **full path** of the installed program:

| System | Path |
|---|---|
| macOS and Linux | `/path/to/project/.venv/bin/radware-cloud-mcp` |
| Windows | `C:\path\to\project\.venv\Scripts\radware-cloud-mcp.exe` |

### Claude Desktop

1. Open **Settings → Developer → Edit Config**. The folder containing `claude_desktop_config.json` opens.
2. Add the server. If the file already contains `mcpServers`, add only the `radware-cloud` entry.

   macOS and Linux:

   ```json
   {
     "mcpServers": {
       "radware-cloud": {
         "command": "/path/to/project/.venv/bin/radware-cloud-mcp"
       }
     }
   }
   ```

   Windows, with doubled backslashes:

   ```json
   {
     "mcpServers": {
       "radware-cloud": {
         "command": "C:\\path\\to\\project\\.venv\\Scripts\\radware-cloud-mcp.exe"
       }
     }
   }
   ```

3. Quit Claude Desktop completely and open it again.

Credentials stay in `.env`: do not copy them into this file.

### Claude Code

macOS and Linux:

```bash
claude mcp add --scope user radware-cloud -- /path/to/project/.venv/bin/radware-cloud-mcp
```

Windows:

```powershell
claude mcp add --scope user radware-cloud -- C:\path\to\project\.venv\Scripts\radware-cloud-mcp.exe
```

Check the connection with `claude mcp list`.

## Example requests

Start with a simple request, which also verifies your credentials:

> List my Radware applications.

Then, for example:

> Which Web DDoS attacks occurred from March 1 to March 15, 2026? How many were not blocked?

> Show the severity trend of WAF events in March 2026.

> Compare February and March 2026 for the "shop" application.

> Which applications have disabled or passive protections?

> Are any certificates expiring in the next 30 days?

### Full report

The `security_report` prompt asks for period, applications, topics and language:

- **Claude Desktop:** choose the prompt from the **+** menu of the chat.
- **Claude Code:** type `/mcp__radware-cloud__security_report`.

You can also ask in your own words:

> Prepare a Radware security report from March 1 to March 31, 2026 for "shop" and "portal", covering Web
> DDoS attacks, WAF and certificates.

The available topics are `web_ddos`, `waf`, `protections`, `certificates` and `bot_manager`.

## Troubleshooting

| Message or symptom | What to do |
|---|---|
| The server does not appear in Claude | Check that the path is complete and the JSON is valid, then restart Claude. |
| "Configuration file not found" | Create `.env` in the folder shown. If the folder is wrong, reinstall with `pip install -e .`. |
| "RADWARE_API_KEY is missing" | Replace the placeholder value in `.env`. |
| HTTP 401 | The API key is invalid or expired. |
| HTTP 403 | Permissions are missing, or `RADWARE_CONTEXT` is the ID of another account or service. |
| HTTP 429 | Too many requests: the server has already retried. Wait a few minutes. |
| "The API did not respond within…" | Shorten the period or increase `RADWARE_TIMEOUT`. |
| "PARTIAL" result | Shorten the period or increase `RADWARE_MAX_EVENTS`. For the WAF, `exact_totals` is still valid. |
| Slow report | With many events it can take about 30 seconds. Reduce the period or `RADWARE_MAX_EVENTS`. |
| "Does not have the expected structure" | The API response differs from the expected format: see [docs/LIMITATIONS.md](docs/LIMITATIONS.md). |
| "Application not found" | Use the exact name, ID or domain shown by `list_applications`. |
| Certificate error on a corporate network | Set the `SSL_CERT_FILE` environment variable to your company's certificate. Do not disable TLS verification. |

Claude Desktop logs are in `~/Library/Logs/Claude` on macOS and `%APPDATA%\Claude\logs` on Windows. Before
sharing them, check that they contain no confidential data.

When started manually, the program waits without showing anything: this is normal, because it communicates
with Claude through standard input. Press `Ctrl+C` to stop it.

## Development

```bash
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

The tests use a simulated API: they need no credentials and block all network access.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Tool reference](docs/TOOLS.md)
- [Security](docs/SECURITY.md)
- [Limitations](docs/LIMITATIONS.md)
- [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE) © 2026 Gab8bit. The license covers only the code and documentation of this project. The
OpenAPI specification and Radware documents are not included in the repository.
