"""Site configuration: everything specific to one homelab lives in a TOML file, not in the code.

Lookup order: $HOMELAB_MCP_CONFIG, then homelab.toml at the repo root (gitignored). Start from
homelab.example.toml. With no file, every server still starts; tools that need a missing value say which
key to set.
"""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _path() -> Path:
    env = os.environ.get("HOMELAB_MCP_CONFIG")
    return Path(env) if env else REPO_ROOT / "homelab.toml"


def load() -> dict:
    p = _path()
    if not p.exists():
        return {}
    with p.open("rb") as f:
        return tomllib.load(f)


CONFIG = load()


def section(name: str) -> dict:
    found = CONFIG.get(name)
    if found is None and name == "host":
        found = CONFIG.get("mac")  # its name before 0.2
    return dict(found or {})


def instructions(name: str, default: str) -> str:
    """Generic server instructions, plus any site-specific notes from [<name>].notes."""
    notes = section(name).get("notes", "").strip()
    return f"{default} {notes}".strip()
