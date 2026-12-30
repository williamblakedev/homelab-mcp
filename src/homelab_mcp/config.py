"""Site configuration: everything specific to one homelab lives in a TOML file, not in the code.

Lookup order: $HOMELAB_MCP_CONFIG, homelab.toml in a clone of the repo, then ~/.config/homelab-mcp/homelab.toml.
`homelab-mcp init` writes a commented one. With no file, every server still starts; tools that need a missing
value say which key to set.
"""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
_SERVICE = {"manager", "unit", "user", "logs", "restartable"}
_KEYS = {
    "host": {"ssh_host", "python", "agent", "notes", "ping_url", "services", "backup"},
    "minecraft": {"root", "manager", "unit", "user", "launchd_label", "port", "rcon_port", "public_address", "keep_backups", "notes"},
    "audit": {"path", "enabled"},
}


def default_path() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "homelab-mcp" / "homelab.toml"


def path() -> Path:
    if env := os.environ.get("HOMELAB_MCP_CONFIG"):
        return Path(env).expanduser()
    in_repo = REPO_ROOT / "homelab.toml"
    return in_repo if in_repo.exists() else default_path()


def _is_minecraft(cfg: dict, label: str, spec) -> bool:
    mc = cfg.get("minecraft")
    if not isinstance(mc, dict) or not isinstance(spec, dict):
        return False
    return str(spec.get("unit") or label).removesuffix(".service") == str(mc.get("unit") or mc.get("launchd_label")).removesuffix(".service")


def load() -> dict:
    p = path()
    if not p.exists():
        return {}
    try:
        with p.open("rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as exc:
        raise SystemExit(f"{p} is not valid TOML: {exc}") from None


def problems(cfg: dict) -> list[str]:
    """Mistakes that would otherwise be ignored without a word, such as a misspelt `restartable`."""
    out = []

    def check(where: str, table, allowed: set[str]) -> bool:
        if not isinstance(table, dict):
            out.append(f"[{where}] must be a table")
            return False
        out.extend(f"[{where}] has an unknown key: {k}" for k in sorted(set(table) - allowed))
        return True

    for name, allowed in _KEYS.items():
        key = "mac" if name == "host" and "host" not in cfg and "mac" in cfg else name
        if key not in cfg or not check(key, cfg[key], allowed) or name != "host":
            continue
        if "backup" in cfg[key]:
            check(f"{key}.backup", cfg[key]["backup"], {"service", "label", "log", "schedule"})
        services = cfg[key].get("services", {})
        if not isinstance(services, dict):
            out.append(f"[{key}.services] must be a table")
            continue
        for label, spec in services.items():
            if check(f"{key}.services.{label}", spec, _SERVICE):
                if not isinstance(spec.get("logs", {}), dict):
                    out.append(f'[{key}.services.{label}] logs must look like {{ name = "path" }}')
                if not isinstance(spec.get("restartable", False), bool):
                    out.append(f"[{key}.services.{label}] restartable must be true or false")
    host = cfg.get("host", cfg.get("mac"))
    services = host.get("services") if isinstance(host, dict) else None
    for label, spec in (services.items() if isinstance(services, dict) else ()):
        if _is_minecraft(cfg, label, spec) and spec.get("restartable"):
            out.append(f"[host.services.{label}] is the Minecraft server, so `restartable` is ignored here: use the minecraft "
                       "server's restart_server, which checks for players")
    return out


CONFIG = load()


def section(name: str) -> dict:
    found = CONFIG.get(name)
    if found is None and name == "host":
        found = CONFIG.get("mac")  # its name before 0.2
    found = dict(found or {})
    if name == "host" and isinstance(found.get("services"), dict):
        # restart_service has no player check, so it never applies to the Minecraft server, whatever the config says
        found["services"] = {label: {**spec, "restartable": False, "minecraft": True} if _is_minecraft(CONFIG, label, spec) else spec
                             for label, spec in found["services"].items()}
    return found


def instructions(name: str, default: str) -> str:
    """Generic server instructions, plus any site-specific notes from [<name>].notes."""
    notes = section(name).get("notes", "").strip()
    return f"{default} {notes}".strip()
