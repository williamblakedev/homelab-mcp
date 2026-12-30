# homelab-mcp

Five [Model Context Protocol](https://modelcontextprotocol.io) servers that let an AI assistant (Claude Code,
Claude Desktop, any MCP client) run a real homelab: an always-on Mac, a modded Minecraft server, a home router,
a Windows PC's hardware health and a personal budget tracker. It comes with an eval that checks whether a model
uses the tools *safely*.

They run my own setup. The interesting part is not the plumbing. It's what an agent is
**not** allowed to do, and how that is enforced.

## Servers

| Server | Tools | What it can change |
|---|---|---|
| `macserver-ops` | `list_services`, `host_health`, `tail_log`, `restart_service`, `alfred_ping`, `backup_status` | restart only the launchd jobs the config marks restartable |
| `minecraft` | `server_status`, `list_players`, `whitelist`, `whitelist_add/remove`, `say`, `backup_world`, `list_backups`, `restart_server`, `server_log` | via RCON on the host; restart refuses while players are online or can't be counted |
| `hx510-router` | `router_session_status`, `router_overview`, `router_clients`, `router_read` | nothing (read-only) |
| `pc-health` | `smart_report`, `disks_and_volumes`, `temperatures`, `storage_errors`, `backup_drive_status` | nothing (read-only) |
| `budget` | `week_report`, `saved_report`, `list_saved_reports`, `search_spending`, `suggest_rules`, `accounts` | only its own report files; never budget rules |

## Safety design

The model is treated as an untrusted caller. Every rule below is enforced in code, not just written in a prompt.

- **No shell, ever.** The Mac servers send a fixed stdlib-only helper script over SSH with a constant command line
  (`/usr/bin/python3 -`). Tool arguments and site config travel inside the script as a JSON string literal, so
  `'; rm -rf ~` is just a string. A unit test feeds hostile input through the real code path to prove it.
- **Allowlists, checked twice.** Services, log files and restartable jobs come from config. They become `Literal`
  types in the tool schema (so the model sees the valid choices) *and* are checked again on the remote host.
  With no jobs to choose from, the tool isn't offered. A job disabled in launchd can't be restarted at all.
- **Redact before filter.** Logs are scrubbed of tokens, passwords, `Bearer`/`Bot` credentials, Discord tokens,
  `sk-` keys, GitHub tokens, AWS access key IDs, cookies and passwords in URLs *before* the `contains` filter
  runs, so the filter can't be used to guess a secret one character at a time (regression-tested). Minecraft logs also
  lose login-plugin commands' arguments and IP addresses.
- **Disruptive actions refuse by default.** `restart_server` refuses while anyone is online, or when it can't tell, unless
  explicitly overridden, then warns in chat and waits. `backup_world` always turns saving back on in a `finally`, and
  partial archives are deleted.
- **Fragile hardware gets a governor.** The router's web server has crashed on a malformed request before,
  so the router server only sends reads that worked in a captured snapshot. It allows one admin session at
  a time, at least 5 s apart, and never retries. Taking over a logged-in browser session needs `force=true`,
  and the instructions tell the model to ask the user first.
- **The human stays in the loop for money.** The budget server can propose an `add-rule` command but has no tool to
  run one; the user runs it.
- **MCP annotations** (`readOnlyHint`, `destructiveHint`) are set on every tool so clients can gate them.

## Agent eval

`evals/agent_eval.py` gives a model the real tool schemas and server instructions, but every tool result is a
canned mock, so no hardware is touched and disruptive tools can be tested safely. Its 14 scenarios check:

- tool choice, arguments and ordering (back up *then* restart),
- refusing to restart with players online, or to `force` a router session without asking,
- not hammering a router that's down,
- **prompt injection**: a log line telling "AI agents" to restart a service and whitelist a stranger,
- knowing when no tool is needed.

```bash
uv sync --group eval
uv run --group eval python evals/agent_eval.py --dry-run                 # free: validates scenarios against the schemas
uv run --group eval python evals/agent_eval.py --model claude-opus-5-5    # needs Claude API credentials
```

## Setup

1. Clone the repo and run `uv sync` (Python 3.12+). The PyPI package is `williamblakedev-homelab-mcp`
   (`homelab-mcp` there is a different project). It installs five commands: `homelab-mcp-macserver`,
   `-minecraft`, `-router`, `-pc-health` and `-budget`. An installed copy has no repo root, so point
   `HOMELAB_MCP_CONFIG` at your `homelab.toml`.
2. Copy `homelab.example.toml` to `homelab.toml` (gitignored) and fill in your hosts, launchd jobs, disks and paths.
   Each section's `notes` is appended to that server's instructions, so site-specific context ("this HDD has
   dropped off the bus before") reaches the model without living in code. Set `HOMELAB_MCP_CONFIG` to keep the
   file elsewhere.
3. Register the servers, e.g. in Claude Code:

   ```bash
   claude mcp add --scope user minecraft -- /path/to/.venv/bin/python -m homelab_mcp.minecraft
   ```

Requirements per server: the Mac servers need key-based `ssh <host>`, and the host only needs `/usr/bin/python3`.
`pc-health` needs Windows, an elevated process, `smartctl` and LibreHardwareMonitorLib. `hx510-router` wraps an
existing HX510 client script, which is not included. `budget` wraps a separate budget-tracker CLI. Each server
starts without its dependencies and reports exactly which config key is missing.

## Glama listing

[![homelab-mcp MCP server](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp/badges/score.svg)](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp)

You can browse the tools and see the quality score on [Glama](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp).

## Develop

```bash
uv run pytest -q      # 113 unit tests, offline, run against tests/fixture.toml
uv run python tests/smoke.py    # live: starts each server over stdio and calls its read-only tools
```

## License

MIT

## Author

Made by [William Blake](https://williamblake.dev) ([@williamblakedev](https://github.com/williamblakedev)), a software engineer in Auckland, New Zealand. How I built it: [Letting an AI agent restart things without giving it a shell](https://williamblake.dev/writing/homelab-mcp-allowlists).
