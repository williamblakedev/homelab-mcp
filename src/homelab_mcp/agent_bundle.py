"""Builds the files for [host].agent mode, where the program and its allowlists live on the server.

Without it, the client sends the helper program over SSH each time. That protects the server from the model, but
someone who takes over the client's computer still has a normal SSH login. With it, one SSH key can only run
this agent, and only the server's copy of the config decides what is allowed.
"""
from __future__ import annotations

import json
from pathlib import Path

from .common import REMOTE_DIR, VERSION
from .config import section

SETTINGS = {"host": ("services", "ping_url", "backup"),
            "minecraft": ("root", "manager", "unit", "user", "launchd_label", "port", "rcon_port",
                          "public_address", "keep_backups")}


def build(out: Path) -> tuple[Path, Path]:
    sources = {n: (REMOTE_DIR / f"{n}.py").read_text(encoding="utf-8") for n in ("redact", "services", "host", "minecraft")}
    marker = 'VERSION, SOURCES = "", {}  # filled in when the file is generated'
    template = (REMOTE_DIR / "agent.py").read_text(encoding="utf-8")
    assert marker in template
    program = template.replace(marker, f"VERSION, SOURCES = {VERSION!r}, {sources!r}")
    config = {name: {k: section(name)[k] for k in keys if k in section(name)} for name, keys in SETTINGS.items()}
    out.mkdir(parents=True, exist_ok=True)
    py, cfg = out / "homelab-agent.py", out / "homelab-agent.json"
    py.write_text(program, encoding="utf-8")
    cfg.write_text(json.dumps(config, indent=2, default=str) + "\n", encoding="utf-8")
    return py, cfg
