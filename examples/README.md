# Example servers

Three servers that work for my own setup. They show the same safety patterns on other kinds of hardware, but each
needs something you may not have, so they are not part of the installed package.

| File | Needs | What it can change |
|---|---|---|
| `pc_health.py` | Windows, an elevated process, `smartctl`, LibreHardwareMonitorLib | nothing (read-only) |
| `hx510_router.py` | a TP-Link HX510 and a client script for it, which is not included | nothing (read-only) |
| `budget.py` | a separate budget-tracker CLI, which is not included | only its own report files |

Run one from a clone of the repo, after adding its section from `homelab.example.toml` to your config:

```bash
uv sync --group examples
uv run --group examples python examples/pc_health.py
```
