"""homelab-host: services, host health and logs on an always-on server over SSH.

Which jobs exist, which logs they have and which may be restarted all come from [host] in homelab.toml;
the same allowlists are enforced again on the host by remote/host.py.
"""
from __future__ import annotations

from typing import Literal

from mcp.server import MCPServer

from .common import DISRUPTIVE, READ, run_remote
from .config import instructions, section

HOST = section("host")
_services = HOST.get("services") or {}
_labels = tuple(_services)
_restartable = tuple(label for label, spec in _services.items() if spec.get("restartable"))

# Literal types put the allowlists into the tool schema, so the model sees the valid choices up front.
# Literal can't be empty, so a tool with nothing to choose from is left out below.

mcp = MCPServer(
    "homelab-host",
    instructions=instructions("host", (
        "Operate an always-on server over SSH: services, host health, logs and the nightly backup. "
        "Reads are safe. " + ("restart_service only accepts the services the config marks restartable." if _restartable
                              else "No service is marked restartable, so there is no restart tool.")
    )),
)


def _remote(action: str, args: dict | None = None, timeout: int = 60) -> dict:
    return run_remote("host", action, args, timeout=timeout,
                      config={k: HOST.get(k) for k in ("services", "ping_url", "backup")})


@mcp.tool(annotations=READ)
def list_services() -> dict:
    """State of every known launchd job: running/PID, last exit status, disabled flag, and which logs it has."""
    return _remote("services")


@mcp.tool(annotations=READ)
def host_health() -> dict:
    """Memory (incl. pressure, compressed, swap), load average, uptime, root disk free, and top memory users."""
    return _remote("health")


if any(spec.get("logs") for spec in _services.values()):
    Service = Literal[_labels]  # type: ignore[valid-type]

    @mcp.tool(annotations=READ)
    def tail_log(service: Service, log: str | None = None, lines: int = 100,
                 contains: str | None = None) -> dict:
        """Last `lines` (max 500) of a service's log, secrets redacted.

        `log` picks one of the names list_services shows (default: the first). `contains` filters those lines
        case-insensitively (it does not search further back).
        """
        return _remote("tail_log", {"service": service, "log": log, "lines": lines, "contains": contains})


if _restartable:
    Restartable = Literal[_restartable]  # type: ignore[valid-type]

    @mcp.tool(annotations=DISRUPTIVE)
    def restart_service(service: Restartable) -> dict:
        """Restart a launchd job with `launchctl kickstart -k`. Whatever the job was doing is interrupted."""
        return _remote("restart", {"service": service}, timeout=90)


@mcp.tool(annotations=READ)
def health_check() -> dict:
    """Fetch the configured health URL ([host].ping_url), from the host itself."""
    return _remote("health_check")


@mcp.tool(annotations=READ)
def backup_status() -> dict:
    """The nightly backup job: launchd state, schedule and the tail of its log."""
    return _remote("backup_status")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
