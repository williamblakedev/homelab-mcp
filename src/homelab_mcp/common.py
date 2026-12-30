"""Shared helpers: run a stdlib helper script on the host over SSH."""
from __future__ import annotations

import json
import re
import subprocess
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .config import section
from .server import Refused

REMOTE_DIR = Path(__file__).parent / "remote"
SSH_HOST = section("host").get("ssh_host", "")  # "local": the server is this machine, no SSH
PYTHON = section("host").get("python") or "/usr/bin/python3"
if not re.fullmatch(r"/[A-Za-z0-9._/-]+", PYTHON):  # ssh hands it to the remote shell
    raise SystemExit("[host].python must be an absolute path without spaces, such as /usr/bin/python3")

AGENT = bool(section("host").get("agent"))  # the server runs its own copy with its own allowlists
try:
    VERSION = version("williamblakedev-homelab-mcp")
except PackageNotFoundError:
    VERSION = "unknown"

READ = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
DISRUPTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


def payload(script: str, action: str, args: dict | None, config: dict | None) -> str:
    """What goes to the server on stdin.

    Normally a whole Python program: the helper with the config and the request embedded as JSON string literals, so
    nothing the model passes is ever interpreted by a shell or as code. With [host].agent it is only the request; the
    program and the allowlists already live on the server (see remote/agent.py).
    """
    request = json.dumps({"helper": script, "version": VERSION, "action": action, "args": args or {}})
    if AGENT:
        return request
    source = f"CONFIG = __import__('json').loads({json.dumps(config or {}, default=str)!r})\n"
    for name in ("redact", "services", script):  # the helper uses what the first two define
        source += (REMOTE_DIR / f"{name}.py").read_text(encoding="utf-8") + "\n"
    return source + f"\nimport json as _j\nprint(_j.dumps(dispatch(_j.loads({request!r}))))\n"


def run_remote(script: str, action: str, args: dict | None = None, timeout: int = 60,
               config: dict | None = None) -> dict:
    """Run one action of remote/<script>.py on the server. The remote command line is constant (`<python> -I -`).

    -I matters: without it Python imports from the current folder first, so a stray json.py there would run.
    """
    if not SSH_HOST:
        raise ToolError("Set [host].ssh_host in homelab.toml. `homelab-mcp init` writes one, and `homelab-mcp doctor` checks it.")
    try:
        proc = subprocess.run(
            [PYTHON, "-I", "-"] if SSH_HOST == "local"
            else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", SSH_HOST, PYTHON, "-I", "-"],
            input=payload(script, action, args, config), capture_output=True, text=True, encoding="utf-8",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ToolError(f"{SSH_HOST} did not answer within {timeout}s (asleep, or network down?)")
    if proc.returncode == 255:
        raise ToolError(f"ssh to {SSH_HOST} failed: {proc.stderr.strip()[-400:]}")
    try:
        reply = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        raise ToolError(f"Unexpected reply from {SSH_HOST} (exit {proc.returncode}): "
                        f"{(proc.stderr or proc.stdout).strip()[-400:]}")
    if "error" in reply:
        raise (Refused if reply.get("refused") else ToolError)(reply["error"])
    return reply["ok"]
