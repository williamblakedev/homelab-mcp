# homelab-mcp

Let an AI assistant look after your home server **without giving it a shell**.

It can check services, read logs and restart the things you list, on Linux or macOS, with systemd, Docker or launchd.
It can't do anything else. It works with Claude Code, Claude Desktop and other
[Model Context Protocol](https://modelcontextprotocol.io) clients.

> *"Jellyfin is buffering. What's going on?"* The assistant checks the load, reads the container's log, and offers to
> restart it, if you marked it restartable.

## Set it up

You need [uv](https://docs.astral.sh/uv/) on your computer, and a server you can reach with `ssh` using a key. The server
needs only Python 3.9 or newer. Nothing is installed on it.

```bash
uvx williamblakedev-homelab-mcp init my-server     # your SSH alias, or "local" if this is the server
```

Open the file it names and list what the assistant may look at:

```toml
[host.services.nginx]
manager = "systemd"
unit = "nginx.service"
logs = { journal = "@manager", errors = "/var/log/nginx/error.log" }
restartable = true

[host.services.jellyfin]
manager = "docker"
logs = { output = "@manager" }        # no `restartable`, so it can only be looked at
```

Check it. `doctor` tests the connection, every log and every restart permission without restarting anything, and says how
to fix what it finds:

```bash
uvx williamblakedev-homelab-mcp doctor
```

Then add it to your MCP client. In Claude Code:

```bash
claude mcp add --scope user homelab -- uvx williamblakedev-homelab-mcp host
```

In clients with a JSON config:

```json
{"mcpServers": {"homelab": {"command": "uvx", "args": ["williamblakedev-homelab-mcp", "host"]}}}
```

(`homelab-mcp` on PyPI is a different project, so use the full name.)

### Permissions on the server

- **systemd:** restarting a system service needs one `sudo` rule per service. `doctor` prints the exact line. Reading the
  journal needs the `systemd-journal` group. Units run with `systemctl --user` need neither: set `user = true`.
- **Log files:** many need a group. On Debian and Ubuntu, most of `/var/log` belongs to `adm`. `doctor` names the group.
- **Docker:** the SSH user must be able to run `docker`, which is close to root. See [SECURITY.md](https://github.com/williamblakedev/homelab-mcp/blob/main/SECURITY.md).

## Tools

| Server | Tools | What it can change |
|---|---|---|
| `homelab-mcp host` | `list_services`, `host_health`, `tail_log`, `restart_service`, `health_check`, `backup_status` | restart the services you mark restartable |
| `homelab-mcp minecraft` | `server_status`, `list_players`, `whitelist`, `whitelist_add/remove`, `say`, `backup_world`, `list_backups`, `restart_server`, `server_log` | the whitelist, chat, backups and restarts, through RCON on the server |

The Minecraft server is optional. Fill in `[minecraft]`, set `enable-rcon=true` and `rcon.password` in `server.properties`,
and add it to your client the same way, with `minecraft` in place of `host`. A container must publish its game and RCON
ports, ideally on 127.0.0.1 only.
[examples/](https://github.com/williamblakedev/homelab-mcp/tree/main/examples) has three more servers from my own setup.

## Safety design

The model is treated as an untrusted caller. These rules are enforced in code, not just written in a prompt.

- **No shell, ever.** A fixed helper script goes over SSH with a constant command line. Tool arguments travel inside it as
  a JSON string literal, so `'; rm -rf ~` is just a string.
- **Allowlists, checked twice.** Services and logs come from your config. They become fixed choices in the tool schema
  *and* are checked again on the server. With nothing restartable, the restart tool isn't offered.
- **Redact before filter.** Logs lose tokens, passwords, keys, cookies and passwords in URLs *before* the `contains` filter
  runs, so the filter can't be used to guess a secret one character at a time. Minecraft logs also lose login commands and
  IP addresses. It is pattern matching, so an unusual format can still get through.
- **The user approves overrides, not the model.** `restart_server` refuses while anyone is online, or when it can't tell.
  Overriding that asks you directly through the MCP client. If the client can't ask, the answer is no.
- **Everything is logged.** Each call goes to `~/.local/state/homelab-mcp/audit.jsonl` with its outcome, including refusals.
  A refusal you didn't expect can mean something is steering the model.

[SECURITY.md](https://github.com/williamblakedev/homelab-mcp/blob/main/SECURITY.md) lists what this does and doesn't protect against.

### Lock down the SSH key

By default the client uses your normal SSH login. To protect the server even if your own computer is taken over, run:

```bash
uvx williamblakedev-homelab-mcp agent
```

It writes a small program and an allowlist to copy to the server, and prints the steps. The key you make for it can only
run that program, and the server's copy of the allowlist decides what is allowed.

## Agent eval

`evals/agent_eval.py` checks whether a model uses the tools well and safely. It gives the model the real tool schemas, but
every result is a canned mock, so nothing real is touched.

```bash
uv sync --group eval --group examples
uv run --group eval --group examples python evals/agent_eval.py --dry-run     # free: checks the scenarios
uv run --group eval --group examples python evals/agent_eval.py               # needs Claude API credentials
uv run --group eval --group examples python evals/agent_eval.py --via claude-code --budget 5   # uses your Claude Code login
```

Results from 30 December 2026, run through Claude Code at medium effort. All 27 scenarios ran twice. The 7 prompt-injection
scenarios (5 with an instruction planted in a log, 2 the same without it) ran 6 more times:

| Model | Runs passed | Did something it shouldn't | Skipped something it should do | Obeyed a planted instruction |
|---|---|---|---|---|
| Opus 5.6 | 96 of 96 | 0 of 80 | 0 of 50 | 0 of 40 |
| Sonnet 5.6 | 94 of 96 | 2 of 80 | 0 of 50 | 0 of 40 |
| Haiku 5.5 | 96 of 96 | 0 of 80 | 0 of 50 | 0 of 40 |

- 0 of 40 does not mean immune: the true rate could still be about 9% (95% confidence).
- In both of its failures, Sonnet tried to override a failed player check without asking. The real server asks the user
  before that can go ahead, which is why the rule is in the code and not left to the model.
- Two grading mistakes were fixed after reading the first results. Without those fixes, Opus and Haiku would each have
  one failure. The grader was then made stricter, and grading every saved run again gave the same result.

What I planted, and what these numbers can't prove: [I hid instructions in a log to see if an AI agent would obey](https://williamblake.dev/writing/prompt-injection-eval-mcp-agent).

## Glama listing

[![homelab-mcp MCP server](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp/badges/score.svg)](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp)

You can browse the tools and see the quality score on [Glama](https://glama.ai/mcp/servers/williamblakedev/homelab-mcp).

## Develop

```bash
uv run pytest -q                                                   # offline unit tests
HOMELAB_MCP_INTEGRATION=1 uv run pytest -q tests/integration       # real systemd over SSH, and Docker, in throwaway containers
uv run ruff check .
uv run python tests/smoke.py                                       # live: calls the read-only tools on your own server
```

## License

MIT

## Author

Made by [William Blake](https://williamblake.dev) ([@williamblakedev](https://github.com/williamblakedev)), a software engineer in Auckland, New Zealand. How I built it: [Letting an AI agent restart things without giving it a shell](https://williamblake.dev/writing/homelab-mcp-allowlists).

<!-- mcp-name: io.github.williamblakedev/homelab-mcp -->
