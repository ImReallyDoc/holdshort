# Rolling out Holdshort at a company

This guide is for IT and security teams putting Holdshort on employees' computers.

## 1. Install

Holdshort needs Python 3.11+ and nothing else. It uses only the standard library.

```bash
pip install /path/to/holdshort        # from source (a PyPI package, holdshort, is planned)
```

For managed fleets, install into a fixed location (for example with `pipx` or your software-deployment tool) so the path written into app configs stays valid.

## 2. Set the organization policy

Put a policy file where Holdshort looks for managed settings:

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/Holdshort/policy.toml` |
| Linux | `/etc/holdshort/policy.toml` |
| Windows | `%ProgramData%\Holdshort\policy.toml` |

You can also point to it with the `HOLDSHORT_MANAGED_POLICY` environment variable. Make the file writable by admins only.

What a managed policy guarantees:

- **It's a floor.** Employees can make settings stricter in `~/.holdshort/policy.toml` but never looser.
- **Its rules are checked first**, before any personal rule.
- **Self-protection can't be turned off** while a managed policy exists.

Example:

```toml
[defaults]
medium = "ask"          # stricter than the personal default
high = "ask"
approval_timeout = 90

[injection]
action = "block"        # withhold flagged content entirely

[protect]
extra_paths = ["~/work/secrets", "/srv/credentials"]

[log]
retention_days = 90
jsonl = "~/Library/Logs/holdshort/events.jsonl"   # picked up by your log shipper

[notify]
webhook = "https://hooks.slack.com/services/XXX/YYY/ZZZ"
webhook_format = "slack"        # slack | discord | teams | json
webhook_include_args = false

[[rule]]
tool = "*deploy*"
action = "deny"

[[rule]]
server = "github"
tool = "*merge*"
action = "ask"

[[rule]]
tool = "send_email"
args_match = '"to": "[^"]*@(?!yourcompany\.com)'   # anything leaving the company
action = "ask"
```

## 3. Protect every AI app

```bash
holdshort wrap        # finds Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI
holdshort doctor      # confirms every MCP server is protected; exits 1 if anything needs attention
```

`holdshort doctor` returns exit code 0 only when everything is protected, so you can run it as a compliance check from your MDM or endpoint tooling.

`wrap` is idempotent and keeps a timestamped backup next to each config. Remote servers (`url`) are wrapped too, with their tokens moved into environment variables so they don't appear in the process list. Older SSE-only remote servers aren't supported yet and are reported as skipped.

## 4. Send the audit trail to your SIEM

- **Continuous:** set `[log] jsonl = "<path>"` and point Splunk, Datadog, Elastic or your log shipper at the file. Each line is one event.
- **On demand:** `holdshort export --format jsonl --since 7d -o events.jsonl`, or `--format csv` for spreadsheets.
- **Integrity:** `holdshort verify` checks the hash chain. Exit code 1 means an event was edited or deleted.

Fields in each event: `time_utc`, `server`, `kind` (call, result, flag, list, info, warn), `tool`, `decision` (allowed, asked, approved, denied, cancelled, warned, blocked, dropped), `risk`, `detail` (arguments with secrets redacted, reasons, snippets) and `hash`.

## 5. Teach people the one habit that matters

When the dashboard asks, **read the arguments before approving**. Holdshort is designed so that a fooled agent still has to get past a person. Encourage "Always allow" only for tools that are genuinely harmless. That keeps the questions people do get rare and meaningful.

Show new users `holdshort demo`. In about a minute, with nothing real at risk, they watch an agent get hijacked by a web page and get stopped.

## Checklist

- [ ] Holdshort installed at a stable path on every machine
- [ ] Managed policy deployed, admin-writable only
- [ ] `holdshort wrap` run for each user; `holdshort doctor` passes
- [ ] JSONL log shipped to the SIEM, or export scheduled
- [ ] Webhook channel created for flags and approval requests
- [ ] Users shown `holdshort demo` and the dashboard
