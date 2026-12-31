# Changelog

## 0.2.1

- Added what the MCP registry needs to list the server, and PyPI classifiers. The tools are unchanged.

## 0.2.0 (2026-12-30)

### Security
- Minecraft logs were returned without redaction, despite the README. Secrets, login-plugin commands and IP addresses are
  now removed.
- `restart_server` treated a failed player check as "nobody online". It now refuses unless the server is known to be stopped.
- Overriding the player check needs the user's own approval, asked through the MCP client.
- Redaction no longer slows down sharply on very long lines.
- Log files that are symbolic links are refused.
- The helper runs with Python's isolated mode, so a stray `json.py` in the current or home folder can't run.
- Private keys spread over several log lines, and secrets split by colour codes, are redacted.
- Backups of a world no longer prune those of another world whose name starts the same.
- More secret formats are redacted: `Authorization: Token`, `--password x`, JSON web tokens and Slack tokens.
- `restart_service` never applies to the server set up in `[minecraft]`, because it has no player check.
- `restartable` must be exactly `true`; other values used to count as yes.

### Added
- systemd and Docker, as well as launchd. `"@manager"` reads the journal or a container's output.
- `homelab-mcp init` and `homelab-mcp doctor`.
- An audit log of every tool call, including refusals.
- Agent mode: the allowlist and program live on the server, behind an SSH key that can do nothing else.
- `ssh_host = "local"`, for running on the server itself.

### Changed (breaking)
- `macserver-ops` is now `homelab-host`, and `alfred_ping` is `health_check`. `[mac]` in the config still works as `[host]`.
- One command, `homelab-mcp`, replaces the five `homelab-mcp-*` ones: use `homelab-mcp host` and `homelab-mcp minecraft`.
- The router, PC health and budget servers moved to `examples/` and are no longer installed.

## 0.1.0 (2026-12-30)

First release on PyPI.
