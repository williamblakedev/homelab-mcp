"""hx510-router: read-only view of a TP-Link HX510, built on an existing client script ([router].client_path).

The router's web server has crashed once on a malformed request, so this server only ever calls the
existing client's read() with OIDs that succeeded in the 2026-11-01 snapshot, one session at a time,
spaced out, and never retries.
"""
from __future__ import annotations

import importlib.util
import os
import threading
import time
from contextlib import contextmanager

import requests
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from homelab_mcp.common import READ
from homelab_mcp.config import instructions, section

ROUTER = section("router")
CLIENT_PATH = os.environ.get("HX510_CLIENT") or ROUTER.get("client_path") or ""
MIN_GAP_S = 5.0     # between admin sessions
READ_GAP_S = 0.25   # between reads inside one session (same as the client's own snapshot)

# Rejected by this firmware in the 2026-11-01 snapshot (router errors 9003/9804); never sent.
FAILED_OIDS = {
    "DEV2_SSH_CFG", "DEV2_ACL_CFG", "DEV2_TPAPP_CFG", "DEV2_IGMP_CFG", "DEV2_WIFI_CONTROLFUNCTION", "DEV2_IPTV",
    "DEV2_QOS", "DEV2_WIFI_NEIGHBORWIFI", "DEV2_FWD_RULE", "DEV2_PORT_MIRROR",
}


class _Client:
    """Loads the router client on first use, so the server starts (and reports a clear error) without it."""

    def __init__(self):
        self.mod = None
        self.load_lock = threading.Lock()  # not _lock: session() holds that while calling hx.Client()

    def __getattr__(self, name):
        if self.mod is None:
            with self.load_lock:
                if self.mod is None:
                    if not CLIENT_PATH or not os.path.exists(CLIENT_PATH):
                        raise ToolError("Router client not found: set [router].client_path in homelab.toml.")
                    spec = importlib.util.spec_from_file_location("hx510_client", CLIENT_PATH)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    mod.HOST = os.environ.get("HX510_HOST") or ROUTER.get("host") or mod.HOST
                    self.mod = mod
        return getattr(self.mod, name)


hx = _Client()
_lock = threading.Lock()
_last_session = 0.0


def _allowed(kind: str) -> list[str]:
    return [o for o in getattr(hx, kind) if o not in FAILED_OIDS]


mcp = MCPServer(
    "hx510-router",
    instructions=instructions("router", (
        "Read-only access to a TP-Link HX510 router. Each tool logs in, reads, and logs out. "
        "If it is unreachable, say so and stop: its web server has hung before and only a power cycle fixed it. "
        "If the user has the admin page open, calls fail unless force=true, which takes over (logs out) their "
        "browser session, so only use force when they agree. Secret fields are redacted by the client."
    )),
)


@contextmanager
def session(force: bool):
    global _last_session
    with _lock:
        wait = MIN_GAP_S - (time.monotonic() - _last_session)
        if wait > 0:
            time.sleep(wait)
        c = hx.Client()
        try:
            c.login(force=force)
            yield c
        except hx.RouterError as exc:
            raise ToolError(str(exc))
        except requests.RequestException as exc:
            # If this hit after the login itself succeeded, the client has no token to log out with.
            hint = "" if c.token else " The router may still hold a half-open admin session until it times out."
            raise ToolError(f"Router connection problem ({type(exc).__name__}); not retrying.{hint}")
        finally:
            c.logout()
            _last_session = time.monotonic()


def _read(c, oid: str) -> list[dict]:
    op = hx.ACT_GET if oid in _allowed("SINGLE_OIDS") else hx.ACT_GL
    rows = c.read(op, oid)
    time.sleep(READ_GAP_S)
    return [{k: v for k, v in r.items() if k != "stack"} for r in rows]


@mcp.tool(annotations=READ)
def router_session_status() -> dict:
    """Whether someone is logged in to the admin page right now (no login needed)."""
    global _last_session
    with _lock:  # same one-at-a-time pacing as full sessions; tools run in parallel threads
        wait = MIN_GAP_S - (time.monotonic() - _last_session)
        if wait > 0:
            time.sleep(wait)
        try:
            busy = hx.Client().busy()
        except requests.RequestException as exc:
            raise ToolError(f"Router admin page at {hx.HOST} unreachable ({type(exc).__name__}).")
        finally:
            _last_session = time.monotonic()
    return {"admin_session_open": busy.get("isLogined") == "1", "raw": busy}


@mcp.tool(annotations=READ)
def router_overview(force: bool = False) -> dict:
    """Model/firmware, uptime, CPU and memory use, WAN connection, and LAN/WAN IPv4 addresses."""
    with session(force) as c:
        info = _read(c, "DEV2_DEV_INFO")[0]
        mem = _read(c, "DEV2_MEM_STATUS")[0]
        cpu = _read(c, "DEV2_PROC_STATUS")[0]
        wan = _read(c, "DEV2_ADT_WAN")
        addrs = _read(c, "DEV2_IP_INTF_V4ADDR")
    total, free = int(mem.get("total", 0)), int(mem.get("free", 0))
    return {
        "model": info.get("modelName"), "firmware": info.get("softwareVersion"),
        "uptime_hours": round(int(info.get("upTime", 0) or 0) / 3600, 1),
        "cpu_percent": cpu.get("CPUUsage"),
        "memory_used_percent": round(100 * (total - free) / total) if total else None,
        "wan": [{k: w.get(k) for k in ("name", "connType", "connStatusV4", "connStatusV6", "connIPv4Address",
                                         "connIPv4Gateway", "connIPv4DnsServer", "connIPv6Address", "X_TP_Uptime")
                 if k in w} for w in wan],
        "ipv4": [{k: a.get(k) for k in ("IPAddress", "subnetMask", "addressingType", "status")} for a in addrs],
    }


@mcp.tool(annotations=READ)
def router_clients(active_only: bool = True, force: bool = False) -> dict:
    """Devices the router knows (DHCP hosts) joined with Wi-Fi client stats: name, IP, MAC, band, lease."""
    with session(force) as c:
        hosts = _read(c, "DEV2_HOST_ENTRY")
        wifi = _read(c, "DEV2_ADT_WIFI_CLIENT")
    by_mac = {w.get("MACAddress", "").lower(): w for w in wifi}
    out = []
    for h in hosts:
        if active_only and h.get("active") != "1":
            continue
        w = by_mac.get(h.get("physAddress", "").lower(), {})
        out.append({"name": h.get("hostName"), "ip": h.get("IPAddress"), "mac": h.get("physAddress"),
                    "connection": h.get("interfaceType"), "band": w.get("band"), "active": h.get("active") == "1",
                    "source": h.get("addressSource"), "lease_s": h.get("leaseTimeRemaining")})
    return {"count": len(out), "clients": sorted(out, key=lambda x: tuple(int(p) for p in (x["ip"] or "0").split(".")
                                                                           if p.isdigit()))}


@mcp.tool(annotations=READ)
def router_read(oid: str, force: bool = False) -> dict:
    """Raw rows for one data-model object. Only OIDs this firmware answered before are allowed;
    call with oid='?' to list them."""
    single, lists = _allowed("SINGLE_OIDS"), _allowed("LIST_OIDS")
    if oid not in single and oid not in lists:
        return {"allowed_single": single, "allowed_list": lists,
                **({} if oid == "?" else {"error": f"{oid} is not an allowed OID"})}
    with session(force) as c:
        return {"oid": oid, "rows": _read(c, oid)}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
