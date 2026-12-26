"""Live smoke test: start each server over stdio like Claude Code does and call its read-only tools.

    uv run python tests/smoke.py [server ...]

Not part of pytest: it touches the real Mac, router, PC sensors and bank data feed.
"""
import asyncio
import json
import sys
import time

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from homelab_mcp.config import section

_logged = [(label, sorted(spec["logs"])[0]) for label, spec in (section("mac").get("services") or {}).items()
           if spec.get("logs")][:1]

CALLS = {
    "macserver_ops": [("list_services", {}), ("host_health", {}), ("alfred_ping", {}), ("backup_status", {}),
                      *[("tail_log", {"service": s, "log": log, "lines": 5}) for s, log in _logged]],
    "minecraft": [("server_status", {}), ("whitelist", {}), ("list_backups", {}), ("server_log", {"lines": 5})],
    "hx510_router": [("router_session_status", {}), ("router_overview", {}), ("router_clients", {})],
    "pc_health": [("disks_and_volumes", {}), ("smart_report", {}), ("temperatures", {}), ("storage_errors", {}),
                  ("backup_drive_status", {})],
    "budget": [("list_saved_reports", {}), ("saved_report", {}), ("accounts", {}),
               ("search_spending", {"text": "grocer", "limit": 3})],
}


async def smoke(name):
    params = StdioServerParameters(command=sys.executable, args=["-m", f"homelab_mcp.{name}"])
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        tools = [t.name for t in (await s.list_tools()).tools]
        print(f"\n### {name}: {len(tools)} tools: {', '.join(tools)}")
        for tool, args in CALLS[name]:
            t0 = time.monotonic()
            res = await s.call_tool(tool, args)
            text = res.content[0].text if res.content else ""
            try:
                text = json.dumps(json.loads(text), separators=(",", ":"))
            except ValueError:
                pass
            flag = "ERROR" if res.is_error else "ok"
            print(f"- {tool} [{flag}, {time.monotonic() - t0:.1f}s]: {text[:700]}")


async def main():
    for name in sys.argv[1:] or CALLS:
        try:
            await smoke(name)
        except Exception as exc:
            print(f"\n### {name}: FAILED {type(exc).__name__}: {exc}")
            while getattr(exc, "exceptions", None):
                exc = exc.exceptions[0]
            print(f"    root cause {type(exc).__name__}: {exc!r}")


if __name__ == "__main__":
    asyncio.run(main())
