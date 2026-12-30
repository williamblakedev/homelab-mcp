"""The `homelab-mcp` command: run a server, or set one up."""
from __future__ import annotations

import argparse
import json
import os
import sys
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
4. In ~/.ssh/config on this computer, add:
     Host homelab-mcp
       HostName <the server's address>
       User <your user there>
       IdentityFile ~/.ssh/homelab-mcp
       IdentitiesOnly yes
5. In homelab.toml, set [host].ssh_host = "homelab-mcp" and agent = true.
6. Run `uvx williamblakedev-homelab-mcp doctor`.

Run this again after changing the allowlist or updating homelab-mcp, and copy the new files over."""
AGENT_UPDATE = """Wrote {py} and {cfg}.

{cfg} is the allowlist the server will use. Check it, then copy both files with your normal SSH login, because
the homelab-mcp key can't copy files:
     scp {py} {cfg} <your normal SSH login>:.homelab-mcp/"""


def serve_host(_):
    from . import host
    host.main()


def serve_minecraft(_):
    from . import minecraft
    minecraft.main()


def init(a) -> int:
    from . import config
    path = Path(os.environ.get("HOMELAB_MCP_CONFIG") or config.default_path()).expanduser()
    if path.exists():
        print(f"{path} already exists, so nothing was changed.")
        return 1
    text = (Path(__file__).parent / "homelab.example.toml").read_text(encoding="utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.replace('ssh_host = ""', f"ssh_host = {json.dumps(a.ssh_host)}", 1), encoding="utf-8")
    print(f"Wrote {path}.\n\nNext:\n1. Open it and list the services the assistant may look at.\n"
          "2. Run `uvx williamblakedev-homelab-mcp doctor` to check it.")
    return 0


def doctor(_) -> int:
    from mcp.server.mcpserver.exceptions import ToolError

    from . import common, config, server
    bad = 0

    def say(ok: bool, text: str, fix: str = "") -> bool:
        nonlocal bad
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'}  {text}" + (f"\n      {fix}" if fix and not ok else ""))
        return ok

    path = config.path()
    if not say(path.exists(), f"config file {path}", "Run `uvx williamblakedev-homelab-mcp init` to create it."):
        return 1
    for p in config.problems(config.CONFIG):
        say(False, p)
    log = server.audit_path()
    if log:
        say(server.audit_writable(), f"audit log {log}", "Set [audit].path to somewhere this user can write.")
    if not say(bool(common.SSH_HOST), "ssh_host is set", "Set [host].ssh_host to your server's SSH alias, or \"local\"."):
        return 1
    where = "this machine" if common.SSH_HOST == "local" else common.SSH_HOST
    try:
        found = common.run_remote("host", "check", config=config.section("host"))
    except ToolError as exc:
        say(False, f"connect to {where}: {exc}",
            f"`ssh -o BatchMode=yes {common.SSH_HOST} {common.PYTHON} --version` should print 3.9 or newer without asking anything.")
        return 1
    say(tuple(map(int, found["python"].split("."))) >= (3, 9), f"connect to {where} ({found['system']}, Python {found['python']})",
        "Install Python 3.9 or newer on the server, and set [host].python to its path.")
    say(bool(found["services"]), f"{len(found['services'])} service(s) listed", "Add at least one [host.services.<name>] section.")
    for s in found["services"]:
        say(not s["problems"], f"{s['label']}: {s['state'] or 'unknown'}", "\n      ".join(s["problems"]))
    if mc := config.section("minecraft"):
        try:
            st = common.run_remote("minecraft", "check", config=mc)
            say(not st["problems"], f"minecraft: {st['state']}", "\n      ".join(st["problems"]))
        except ToolError as exc:
            say(False, f"minecraft: {exc}")
    print("\nAll good." if not bad else f"\n{bad} problem(s) to fix.")
    return 1 if bad else 0


def agent(a) -> int:
    from . import agent_bundle, common
    py, cfg = agent_bundle.build(Path(a.dir))
    if common.AGENT:  # already set up; its key can't copy files
        print(AGENT_UPDATE.format(py=py, cfg=cfg))
    else:
        print(AGENT_STEPS.format(py=py, cfg=cfg, host=common.SSH_HOST or "<server>", python=common.PYTHON))
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="homelab-mcp", description="Let an AI assistant look after a home server, safely.")
    sub = ap.add_subparsers(dest="command", required=True, metavar="command")
    sub.add_parser("host", help="run the host server (your MCP client starts this)").set_defaults(fn=serve_host)
    sub.add_parser("minecraft", help="run the Minecraft server (your MCP client starts this)").set_defaults(fn=serve_minecraft)
    p = sub.add_parser("init", help="write a commented config file to fill in")
    p.add_argument("ssh_host", nargs="?", default="", help='your server\'s SSH alias, or "local"')
    p.set_defaults(fn=init)
    sub.add_parser("doctor", help="check the config, the connection and every listed service").set_defaults(fn=doctor)
    p = sub.add_parser("agent", help="write the files that keep the allowlist on the server itself")
    p.add_argument("dir", nargs="?", default="homelab-agent", help="folder to write to (default: ./homelab-agent)")
    p.set_defaults(fn=agent)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
