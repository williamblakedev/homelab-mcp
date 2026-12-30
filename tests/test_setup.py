"""init, doctor and config checks: what a new user meets first."""
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from homelab_mcp import config

EXAMPLE = Path(config.__file__).with_name("homelab.example.toml")


def cli(*args, cfg, **env):
    p = subprocess.run([sys.executable, "-m", "homelab_mcp.cli", *args], capture_output=True, text=True,
                       env={**os.environ, "HOMELAB_MCP_CONFIG": str(cfg), **env})
    return p.returncode, p.stdout + p.stderr


def test_init_writes_a_valid_file_once(tmp_path):
    cfg = tmp_path / "new" / "homelab.toml"
    code, out = cli("init", "my-server", cfg=cfg)
    assert code == 0 and str(cfg) in out
    assert tomllib.loads(cfg.read_text())["host"]["ssh_host"] == "my-server"
    cfg.write_text("# mine\n")
    assert cli("init", cfg=cfg)[0] == 1 and cfg.read_text() == "# mine\n"


def test_every_commented_example_is_valid():
    """Uncomment all the samples: a user will."""
    lines = [l[2:] if l.startswith("# ") and ("=" in l or l.startswith("# [")) and not l.startswith("#  ") else l
             for l in EXAMPLE.read_text().splitlines()]
    cfg = tomllib.loads("\n".join(l for l in lines if not l.startswith("After") and "`" not in l.split("#")[0]))
    assert set(cfg) == {"host", "minecraft", "audit"} and len(cfg["host"]["services"]) == 3
    assert config.problems(cfg) == []


@pytest.mark.parametrize("toml,expect", [
    ("[host.services.web]\nrestartble = true\n", "restartble"), ("[host]\nssh_hots = 'x'\n", "ssh_hots"),
    ("[host.services.web]\nlogs = 'x.log'\n", "logs must"), ("[host.services.web]\nrestartable = 'no'\n", "true or false"),
    ("[host.services]\nweb = 1\n", "must be a table"), ("[host]\nservices = 1\n", "must be a table"),
    ('[host.services.mc]\nunit = "mc.service"\nrestartable = true\n[minecraft]\nunit = "mc"\n', "without checking for players"),
    ("[audit]\nenable = false\n", "enable"), ("[mac]\nfoo = 1\n", "foo")])
def test_config_mistakes_are_named(toml, expect):
    assert any(expect in p for p in config.problems(tomllib.loads(toml)))


def test_doctor_without_a_config_says_what_to_do(tmp_path):
    code, out = cli("doctor", cfg=tmp_path / "none.toml")
    assert code == 1 and "init" in out and "Traceback" not in out


def test_broken_toml_is_a_clear_message(tmp_path):
    cfg = tmp_path / "homelab.toml"
    cfg.write_text("[host\n")
    code, out = cli("doctor", cfg=cfg)
    assert code == 1 and "not valid TOML" in out and "Traceback" not in out


@pytest.mark.skipif(sys.platform == "win32", reason="the server side is macOS or Linux")
def test_doctor_checks_logs_on_the_server(tmp_path):
    (tmp_path / "good.log").write_text("fine\n")
    cfg = tmp_path / "homelab.toml"
    cfg.write_text(f'[host]\nssh_host = "local"\npython = {json.dumps(sys.executable)}\n[host.services.x]\nunit = "homelab-mcp-none"\n'
                   f'logs = {{ good = "{tmp_path}/good.log", gone = "{tmp_path}/gone.log" }}\n')
    code, out = cli("doctor", cfg=cfg)
    assert code == 1 and "gone.log does not exist" in out and "good" not in out.replace("good.", "") and "Traceback" not in out
