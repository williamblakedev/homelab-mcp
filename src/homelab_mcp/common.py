"""Shared helpers: run a stdlib helper script on the remote host over SSH, and run PowerShell locally."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .config import section

REMOTE_DIR = Path(__file__).parent / "remote"
SSH_HOST = section("mac").get("ssh_host", "")

READ = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
DISRUPTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


def run_remote(script: str, action: str, args: dict | None = None, timeout: int = 60,
               config: dict | None = None) -> dict:
    """Send remote/<script>.py to the Mac on stdin and call dispatch() there.

    The remote command line is constant (`/usr/bin/python3 -`); arguments travel inside the script
    as a JSON string literal, so nothing the model passes is ever interpreted by a shell. `config` (the site's
    allowlists and paths, from homelab.toml) is prepended the same way as CONFIG.
    """
    if not SSH_HOST:
        raise ToolError("Set [mac].ssh_host in homelab.toml (see homelab.example.toml).")
    source = f"CONFIG = __import__('json').loads({json.dumps(config or {}, default=str)!r})\n"
    for name in ("redact", script):  # redact.py first: the helpers call its redact()
        source += (REMOTE_DIR / f"{name}.py").read_text(encoding="utf-8") + "\n"
    request = json.dumps({"action": action, "args": args or {}})
    source += f"\nimport json as _j\nprint(_j.dumps(dispatch(_j.loads({request!r}))))\n"
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", SSH_HOST, "/usr/bin/python3", "-"],
            input=source, capture_output=True, text=True, encoding="utf-8", timeout=timeout,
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
        raise ToolError(reply["error"])
    return reply["ok"]


def _windows_env() -> dict:
    """MCP clients may start servers with a minimal environment (the Python SDK keeps ~12 vars). Without
    PSModulePath/windir, Storage cmdlets such as Get-Volume silently return nothing, so fill in defaults."""
    env = dict(os.environ)
    root = env.get("SYSTEMROOT") or env.get("SystemRoot") or r"C:\WINDOWS"
    env.setdefault("windir", root)
    env.setdefault("ProgramFiles", r"C:\Program Files")
    env.setdefault("ProgramData", r"C:\ProgramData")
    env.setdefault("PSModulePath", rf"{root}\system32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules")
    return env


def powershell_json(script: str, timeout: int = 60):
    """Run a Windows PowerShell script whose last output is ConvertTo-Json, and parse it."""
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
         "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
        capture_output=True, text=True, encoding="utf-8", timeout=timeout, stdin=subprocess.DEVNULL,
        env=_windows_env(),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ToolError(f"PowerShell failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    return json.loads(proc.stdout)
