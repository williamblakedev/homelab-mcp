import json
import subprocess

import budget
import pc_health
import pytest
from mcp.server.mcpserver.exceptions import ToolError


# ---- pc_health SMART flags ----
def smart_json(serial, attrs, passed=True):
    return json.dumps({"model_name": "X", "serial_number": serial, "smart_status": {"passed": passed},
                       "ata_smart_attributes": {"table": [
                           {"id": i, "name": f"A{i}", "value": v, "raw": {"value": r}} for i, (v, r) in attrs.items()]}})


def test_smart_flags_rises_and_life(monkeypatch):
    out = smart_json("SSD0001", {5: (100, 0), 174: (0, 121), 231: (93, 0)})
    monkeypatch.setattr(pc_health.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    r = pc_health._smart("/dev/sda")
    assert any("99 -> 121" in f for f in r["flags"])
    assert any("94% -> 93%" in f for f in r["flags"])


def test_smart_clean_hdd(monkeypatch):
    out = smart_json("HDD0001", {5: (100, 0), 197: (100, 0), 199: (200, 0)})
    monkeypatch.setattr(pc_health.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    assert pc_health._smart("/dev/sdc")["flags"] == []


def test_smart_hdd_pending_sector(monkeypatch):
    out = smart_json("HDD0001", {197: (100, 8)}, passed=False)
    monkeypatch.setattr(pc_health.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ""))
    flags = pc_health._smart("/dev/sdc")["flags"]
    assert flags[0] == "SMART overall health FAILED" and "is 8" in flags[1]


# ---- budget argument handling ----
def test_budget_validation():
    with pytest.raises(ToolError):
        budget.week_report("2026-48")
    with pytest.raises(ToolError):
        budget._date("since", "yesterday")


def test_budget_flag_like_text_stays_a_value(monkeypatch):
    calls = []
    monkeypatch.setattr(budget, "_run", lambda *a, **k: calls.append(a) or "{}")
    budget.search_spending(text="--all")
    assert "--text=--all" in calls[0] and "--all" not in calls[0]


def test_router_session_logs_out_when_read_fails(monkeypatch):
    import hx510_router as hr
    events = []

    class C:
        token = None

        def login(self, force=False):
            self.token = "t"
            events.append("login")

        def read(self, *a):
            raise hr.requests.ConnectionError()

        def logout(self):
            events.append("logout")

    monkeypatch.setattr(hr, "hx", type("HX", (), {"Client": C, "RouterError": RuntimeError,
                                                   "SINGLE_OIDS": ["DEV2_DEV_INFO"], "LIST_OIDS": [],
                                                   "ACT_GET": 1, "ACT_GL": 2}))
    monkeypatch.setattr(hr, "MIN_GAP_S", 0)
    with pytest.raises(ToolError):
        hr.router_overview()
    assert events == ["login", "logout"]


def test_router_without_client_reports_clearly(monkeypatch):
    import hx510_router as hr
    monkeypatch.setattr(hr, "CLIENT_PATH", "")
    monkeypatch.setattr(hr, "hx", hr._Client())
    with pytest.raises(ToolError, match="client_path"):
        hr.router_read("?")


def test_config_reaches_the_disk_table():
    assert pc_health.DISKS["SSD0001"]["baseline"] == {174: 99}
