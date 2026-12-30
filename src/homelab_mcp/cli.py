"""The `homelab-mcp` command: run a server, or set one up."""
from __future__ import annotations

import argparse
from pathlib import Path

AGENT_STEPS = """Wrote {py} and {cfg}.

{cfg} is the allowlist the server will use. Check it, then:

1. Copy both files to the server:
     ssh {host} mkdir -p .homelab-mcp
     scp {py} {cfg} {host}:.homelab-mcp/
2. Make a key that is only for this:
     ssh-keygen -t ed25519 -N "" -f ~/.ssh/homelab-mcp
3. On the server, add one line to ~/.ssh/authorized_keys, ending with the text of ~/.ssh/homelab-mcp.pub:
     restrict,command="{python} -I $HOME/.homelab-mcp/homelab-agent.py" ssh-ed25519 AAAA...
4. In ~/.ssh/config, add a host alias that uses that key with `IdentitiesOnly yes`.
5. In homelab.toml, set [host].ssh_host to that alias and `agent = true`.

Run this again, and copy the new files, after changing the allowlist or updating homelab-mcp."""


def serve_host(_):
    from . import host
    host.main()


def serve_minecraft(_):
    from . import minecraft
    minecraft.main()


def agent(a) -> int:
    from . import agent_bundle, common
    py, cfg = agent_bundle.build(Path(a.dir))
    print(AGENT_STEPS.format(py=py, cfg=cfg, host=common.SSH_HOST or "<server>", python=common.PYTHON))
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="homelab-mcp", description="Let an AI assistant look after a home server, safely.")
    sub = ap.add_subparsers(dest="command", required=True, metavar="command")
    sub.add_parser("host", help="run the host server (your MCP client starts this)").set_defaults(fn=serve_host)
    sub.add_parser("minecraft", help="run the Minecraft server (your MCP client starts this)").set_defaults(fn=serve_minecraft)
    p = sub.add_parser("agent", help="write the files that keep the allowlist on the server itself")
    p.add_argument("dir", nargs="?", default="homelab-agent", help="folder to write to (default: ./homelab-agent)")
    p.set_defaults(fn=agent)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    return a.fn(a) or 0
