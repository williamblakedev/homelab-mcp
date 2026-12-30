"""minecraft: admin for a Fabric/vanilla Minecraft server (RCON runs on the server itself)."""
from __future__ import annotations

from mcp.server import MCPServer

from .common import DISRUPTIVE, READ, WRITE, run_remote
from .config import instructions, section

MC = section("minecraft")

mcp = MCPServer(
    "minecraft",
    instructions=instructions("minecraft", (
        "Admin for a whitelisted Minecraft server. Check status before anything disruptive, and take a backup "
        "before risky changes."
    )),
)


def _mc(action: str, args: dict | None = None, timeout: int = 60) -> dict:
    return run_remote("minecraft", action, args, timeout=timeout,
                      config={k: MC.get(k) for k in ("root", "manager", "unit", "user", "launchd_label",
                                               "public_address", "keep_backups")})


@mcp.tool(annotations=READ)
def server_status() -> dict:
    """Is it up, version, players online (names), whitelist/RCON flags and the public address."""
    return _mc("status")


@mcp.tool(annotations=READ)
def list_players() -> dict:
    """Who is online right now."""
    return _mc("players")


@mcp.tool(annotations=READ)
def whitelist() -> dict:
    """Whitelisted players and which of them are ops."""
    return _mc("whitelist_list")


@mcp.tool(annotations=WRITE)
def whitelist_add(name: str) -> dict:
    """Allow a Java username (3-16 letters, digits or _) to join."""
    return _mc("whitelist_add", {"name": name})


@mcp.tool(annotations=DISRUPTIVE)
def whitelist_remove(name: str) -> dict:
    """Remove a username from the whitelist (they can't rejoin; it does not kick them)."""
    return _mc("whitelist_remove", {"name": name})


@mcp.tool(annotations=WRITE)
def say(message: str) -> dict:
    """Broadcast a chat message as [Server] (max 200 chars, one line)."""
    return _mc("say", {"message": message})


@mcp.tool(annotations=WRITE)
def backup_world() -> dict:
    """Consistent world backup: save-off, save-all flush, tar.gz to <server root>/backups, save-on.
    Keeps the newest [minecraft].keep_backups (default 10)."""
    return _mc("backup", timeout=600)


@mcp.tool(annotations=READ)
def list_backups() -> dict:
    """World backups made by backup_world."""
    return _mc("list_backups")


@mcp.tool(annotations=DISRUPTIVE)
def restart_server(even_if_players_online: bool = False) -> dict:
    """Restart the server process. Refuses while anyone is online, or when it can't tell, unless
    even_if_players_online is true (then it warns in chat and waits 10 s first)."""
    return _mc("restart", {"even_if_players_online": even_if_players_online}, timeout=120)


@mcp.tool(annotations=READ)
def server_log(lines: int = 100, events_only: bool = True) -> dict:
    """Recent latest.log lines (max 500), with secrets, login commands and player IPs
    redacted. events_only keeps joins/leaves, chat, deaths, commands, errors and lag."""
    return _mc("log", {"lines": lines, "events_only": events_only})


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
