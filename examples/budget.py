"""budget: access to a budget-tracker checkout ([budget].dir), which pulls bank data through Akahu.

All maths stays in budget-tracker (its CLI, with tests). This server only calls the CLI with --json and
reads saved weekly reports. It never runs add-rule or set-tokens: budget.json changes need the user's yes
to the exact command, and tokens are typed by the user.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from homelab_mcp.common import READ, WRITE
from homelab_mcp.config import instructions, section

ROOT = Path(os.environ.get("BUDGET_TRACKER_DIR") or section("budget").get("dir") or "budget-tracker")
EXE = ROOT / ".venv" / "Scripts" / "budget.exe"
WEEK = re.compile(r"^\d{4}-W\d{2}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
EXIT_HELP = {3: "Akahu tokens missing or rejected: the user should run `! uv run budget set-tokens` in budget-tracker."}

mcp = MCPServer(
    "budget",
    instructions=instructions("budget", (
        "A weekly budget tracker (weeks are ISO weeks). Numbers come from the tracker's code; quote them, don't "
        "recompute. Bank data is private. To change budget.json, propose the `uv run budget add-rule ...` command "
        "(suggest_rules gives them) and let the user approve and run it."
    )),
)


def _run(*args: str, timeout: int = 120):
    if not EXE.exists():
        raise ToolError(f"{EXE} not found; run `uv sync` in {ROOT}.")
    p = subprocess.run([str(EXE), *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       timeout=timeout, stdin=subprocess.DEVNULL, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if p.returncode:
        raise ToolError(EXIT_HELP.get(p.returncode, f"budget {args[0]} failed ({p.returncode}): "
                                                     f"{p.stderr.strip()[-500:]}"))
    return p.stdout


def _date(name: str, value: str | None) -> list[str]:
    if value is None:
        return []
    if not DATE.match(value):
        raise ToolError(f"{name} must be YYYY-MM-DD")
    return [f"--{name}={value}"]


@mcp.tool(annotations=WRITE)
def week_report(week: str | None = None) -> dict:
    """Budget vs actual for an ISO week (e.g. 2026-W48; default: the current week), fetched live from Akahu.
    Also rewrites reports/<week>.json and .md, as the scheduled run does."""
    args = ["report", "--json"]
    if week:
        if not WEEK.match(week):
            raise ToolError("week must look like 2026-W48")
        args.append(f"--week={week}")
    return json.loads(_run(*args))


@mcp.tool(annotations=READ)
def saved_report(week: str | None = None) -> dict:
    """A weekly report already on disk (no Akahu call). Default: the newest one."""
    reports = sorted((ROOT / "reports").glob("*-W*.json"))
    if not reports:
        raise ToolError("No saved reports.")
    if week:
        if not WEEK.match(week):
            raise ToolError("week must look like 2026-W48")
        path = ROOT / "reports" / f"{week}.json"
        if not path.exists():
            raise ToolError(f"No saved report for {week}. Have: {', '.join(p.stem for p in reports[-8:])}")
    else:
        path = reports[-1]
    return {"week": path.stem, **json.loads(path.read_text(encoding="utf-8"))}


@mcp.tool(annotations=READ)
def list_saved_reports() -> dict:
    """Which weekly reports exist on disk."""
    return {"weeks": [p.stem for p in sorted((ROOT / "reports").glob("*-W*.json"))]}


@mcp.tool(annotations=READ)
def search_spending(text: str | None = None, line: str | None = None, category: str | None = None,
                    since: str | None = None, until: str | None = None, include_transfers_and_income: bool = False,
                    limit: int = 50) -> dict:
    """Search transactions (default last 90 days) by description/merchant text, budget line (or 'Unmapped'),
    or Akahu category. Returns totals by line and month plus the matching transactions."""
    args = ["search", "--json", *_date("since", since), *_date("until", until), f"--limit={max(1, min(limit, 500))}"]
    for flag, value in (("text", text), ("line", line), ("category", category)):
        if value:
            args.append(f"--{flag}={value}")
    if include_transfers_and_income:
        args.append("--all")
    return json.loads(_run(*args))


@mcp.tool(annotations=READ)
def suggest_rules(since: str | None = None, until: str | None = None) -> dict:
    """Unmapped spending (default last 60 days) with a proposed `add-rule` command for each merchant.
    Show the commands to the user; don't run them."""
    return {"suggestions": json.loads(_run("suggest-rules", "--json", *_date("since", since), *_date("until", until)))}


@mcp.tool(annotations=READ)
def accounts() -> dict:
    """Accounts connected through Akahu (name, number, type)."""
    return {"accounts": _run("accounts").strip().splitlines()}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
