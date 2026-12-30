"""minecraft: admin for a Fabric/vanilla Minecraft server (RCON runs on the server itself)."""
from __future__ import annotations

from typing import Annotated

from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.resolve import Elicit, Resolve
from mcp.types import ClientCapabilities, ElicitationCapability
from pydantic import BaseModel, Field

from .common import DISRUPTIVE, READ, WRITE, run_remote
from .config import instructions, section
from .server import HomelabServer, Refused

MC = section("minecraft")

mcp = HomelabServer(
    "minecraft",
    instructions=instructions("minecraft", (
        "Admin for a whitelisted Minecraft server. Check status before anything disruptive, and take a backup "
        "before risky changes."
    )),
)


def _mc(action: str, args: dict | None = None, timeout: int = 60) -> dict:
    return run_remote("minecraft", action, args, timeout=timeout,
                      config={k: MC.get(k) for k in ("root", "manager", "unit", "user", "launchd_label", "port", "rcon_port",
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


class Approval(BaseModel):
    approve: bool = Field(description="Restart now, even if it disconnects players")


def ask_user(ctx: Context, even_if_players_online: bool) -> Elicit[Approval] | Approval:
    """The override is the user's decision, so ask them directly. The model never sees or answers this question."""
    if not even_if_players_online:
        return Approval(approve=False)  # nothing to approve: the server's own check decides
    if not ctx.session.check_client_capability(ClientCapabilities(elicitation=ElicitationCapability())):
        raise Refused("Overriding the player check needs the user's approval, and this MCP client can't ask them. "
                      "They can restart the server themselves, or wait until nobody is online.")
    return Elicit("The assistant wants to restart the Minecraft server even if players are online. "
                  "They get a 10-second warning in chat. Restart now?", Approval)


@mcp.tool(annotations=DISRUPTIVE)
def restart_server(approval: Annotated[ElicitationResult[Approval], Resolve(ask_user)],
                   even_if_players_online: bool = False) -> dict:
    """Restart the server process. Refuses while anyone is online, or when it can't tell, unless
    even_if_players_online is true. That override asks the user to approve, then warns in chat and waits 10 s."""
    if even_if_players_online and not (isinstance(approval, AcceptedElicitation) and approval.data.approve):
        raise Refused("The user did not approve the restart.")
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
