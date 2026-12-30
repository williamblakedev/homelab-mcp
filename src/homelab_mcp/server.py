"""The MCP server class both servers use: every tool call, allowed or refused, goes to an audit log."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import InputRequiredResult
from pydantic import ValidationError

from .config import section
from .remote.redact import redact

MAX_BYTES = 5 * 2**20  # then the file moves to audit.jsonl.1


class Refused(ToolError):
    """A safety rule said no, as opposed to something going wrong."""


def audit_path() -> Path | None:
    cfg = section("audit")
    if cfg.get("enabled") is False:
        return None
    if cfg.get("path"):
        return Path(cfg["path"]).expanduser()
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "homelab-mcp" / "audit.jsonl"


def _open(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)  # also repairs a file that already existed
    return os.fdopen(fd, "a", encoding="utf-8")


def audit_writable() -> bool:
    try:
        with _open(audit_path()):
            return True
    except OSError:
        return False


def _write(entry: dict) -> None:
    path = audit_path()
    if path is None:
        return
    try:
        if path.exists() and path.stat().st_size > MAX_BYTES:
            path.replace(path.with_name(path.name + ".1"))
        line = json.dumps(entry) + "\n"
        with _open(path) as f:
            f.write(line)
    except OSError as exc:  # stdout belongs to the MCP protocol
        print(f"homelab-mcp: can't write the audit log {path}: {exc}", file=sys.stderr)


def _outcome(exc: Exception) -> str:
    """The library wraps our errors, so look down the chain. Arguments outside the schema are refusals too."""
    e: BaseException | None = exc
    while e is not None:
        if isinstance(e, (Refused, ValidationError)):
            return "refused"
        e = e.__cause__
    return "error"


class HomelabServer(MCPServer):
    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None):
        t0, entry = time.monotonic(), {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "server": self.name,
                                       "tool": name, "args": {k: redact(str(v))[:200] for k, v in arguments.items()}}
        try:
            result = await super().call_tool(name, arguments, context)
        except asyncio.CancelledError:
            _write({**entry, "outcome": "cancelled", "detail": "It may still have finished on the server.",
                    "seconds": round(time.monotonic() - t0, 1)})
            raise
        except Exception as exc:
            _write({**entry, "outcome": _outcome(exc), "detail": redact(str(exc))[:300], "seconds": round(time.monotonic() - t0, 1)})
            raise
        waiting = isinstance(result, InputRequiredResult)
        _write({**entry, "outcome": "asked the user" if waiting else "ok", "seconds": round(time.monotonic() - t0, 1)})
        return result
