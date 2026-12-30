"""Real systemd over real SSH, and real Docker. Needs Docker, so it only runs when asked:

    HOMELAB_MCP_INTEGRATION=1 uv run pytest -q tests/integration

Everything it creates is named homelab-mcp-test-<random> and is removed afterwards.
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from homelab_mcp import common

pytestmark = pytest.mark.skipif(not os.environ.get("HOMELAB_MCP_INTEGRATION"), reason="set HOMELAB_MCP_INTEGRATION=1")
HERE = Path(__file__).parent
SYSTEMD = """
[host]
ssh_host = "testbox"
[host.services.web]
unit = "demo-web.service"
logs = { journal = "@manager", file = "app.log", link = "link.log" }
restartable = true
[host.services.db]
unit = "demo-db.service"
restartable = true
[host.services.masked]
unit = "demo-masked.service"
restartable = true
[host.services.missing]
unit = "no-such.service"
restartable = true
[host.services.personal]
unit = "demo-user.service"
user = true
logs = { journal = "@manager" }
restartable = true
[host.services.readonly]
unit = "demo-db.service"
[host.backup]
service = "web"
log = "@manager"
"""


SERVER_SIDE = """
[host]
ssh_host = "testbox"
[host.services.web]
unit = "demo-web.service"
logs = { journal = "@manager" }
"""


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, timeout=600).stdout.strip()


def call(cfg, *calls, path=None):
    """Start the server over stdio, as an MCP client does, and return [(is_error, text), ...]."""
    env = {**os.environ, "HOMELAB_MCP_CONFIG": str(cfg), **({"PATH": path} if path else {})}

    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "homelab_mcp.host"], env=env)
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            out = []
            for tool, args in calls:
                res = await s.call_tool(tool, args)
                out.append((res.is_error, res.content[0].text))
            return out
    return asyncio.run(go())


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("box")
    name = f"homelab-mcp-test-{uuid.uuid4().hex[:8]}"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp / "key")], check=True)
    ctx = tmp / "ctx"
    ctx.mkdir()
    shutil.copy(HERE / "Dockerfile", ctx)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp / "agent_key")], check=True)
    (tmp / "agent.toml").write_text(SERVER_SIDE)
    subprocess.run([sys.executable, "-c", "from homelab_mcp.cli import main; main()", "agent", str(ctx)], check=True,
                   stdout=subprocess.DEVNULL, env={**os.environ, "HOMELAB_MCP_CONFIG": str(tmp / "agent.toml")})
    (ctx / "authorized_keys").write_text(
        (tmp / "key.pub").read_text() + 'restrict,command="/usr/bin/python3 -I $HOME/.homelab-mcp/homelab-agent.py" '
        + (tmp / "agent_key.pub").read_text())
    docker("build", "-q", "-t", name, str(ctx))
    try:
        docker("run", "-dt", "--name", name, "--memory", "256m", "-e", "container=docker", "--cgroupns", "private",
               "--security-opt", "writable-cgroups=true", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp",
               "-p", "127.0.0.1::22", name)
        port = docker("port", name, "22/tcp").rsplit(":", 1)[1]
        (tmp / "ssh_config").write_text(f"Host testbox\n HostName 127.0.0.1\n Port {port}\n User ops\n IdentityFile {tmp}/key\n"
                                        " IdentitiesOnly yes\n StrictHostKeyChecking no\n UserKnownHostsFile /dev/null\n LogLevel ERROR\n")
        with (tmp / "ssh_config").open("a") as f:
            f.write((tmp / "ssh_config").read_text().replace("Host testbox", "Host agentbox").replace("/key\n", "/agent_key\n"))
        (tmp / "bin").mkdir()  # an ssh that uses only this config, so yours is never touched
        (tmp / "bin" / "ssh").write_text(f'#!/bin/sh\nexec {shutil.which("ssh")} -F "{tmp}/ssh_config" "$@"\n')
        (tmp / "bin" / "ssh").chmod(0o755)
        path = f"{tmp}/bin:{os.environ['PATH']}"
        cfg = tmp / "homelab.toml"
        cfg.write_text(SYSTEMD)
        for _ in range(40):
            if subprocess.run([str(tmp / "bin/ssh"), "testbox", "systemctl --user is-active demo-user; systemctl is-active demo-web"],
                              capture_output=True, text=True).stdout.split()[-1:] == ["active"]:
                break
            time.sleep(0.5)
        else:
            pytest.fail("test server did not start: " + docker("logs", "--tail", "20", name))
        yield {"cfg": cfg, "path": path, "tmp": tmp, "name": name}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(["docker", "rmi", "-f", name], capture_output=True)


def test_systemd_over_ssh(box):
    r = call(box["cfg"], ("list_services", {}), ("host_health", {}), ("tail_log", {"service": "web", "log": "journal"}),
             ("tail_log", {"service": "web", "log": "file"}), ("tail_log", {"service": "web", "log": "link"}),
             ("backup_status", {}), path=box["path"])
    svc = {s["label"]: s for s in json.loads(r[0][1])["services"]}
    assert svc["web"]["state"] == "active (running)" and svc["web"]["pid"] and svc["web"]["restartable"]
    assert svc["masked"]["disabled"] and svc["missing"]["state"] == "not found" and not svc["readonly"]["restartable"]
    assert json.loads(r[1][1])["memory"]["total_gib"] > 0 and json.loads(r[1][1])["top_memory_processes"]
    assert "started token=[REDACTED]" in r[2][1] and "fake-journal-secret" not in r[2][1] + r[5][1]
    assert "password=[REDACTED]" in r[3][1] and "fake-file-secret" not in r[3][1]
    assert r[4][0] and "symbolic link" in r[4][1] and "root:" not in r[4][1]


def test_systemd_restarts(box):
    before = json.loads(call(box["cfg"], ("list_services", {}), path=box["path"])[0][1])["services"]
    pid = {s["label"]: s["pid"] for s in before}
    r = call(box["cfg"], *[("restart_service", {"service": s}) for s in ("web", "personal", "db", "masked", "missing", "readonly")],
             path=box["path"])
    web, personal = json.loads(r[0][1])["now"], json.loads(r[1][1])["now"]
    assert web["pid"] and web["pid"] != pid["web"]                 # allowed by config and by sudo
    assert personal["state"] == "active (running)"                 # a systemctl --user unit, no sudo
    assert r[2][0] and "Restart failed" in r[2][1]                 # allowed by config, refused by sudo
    assert r[3][0] and "disabled" in r[3][1]
    assert r[4][0] and "does not know" in r[4][1]
    assert r[5][0]                                                 # not restartable: rejected by the schema
    after = {s["label"]: s["pid"] for s in json.loads(call(box["cfg"], ("list_services", {}), path=box["path"])[0][1])["services"]}
    assert after["db"] == pid["db"]


def test_doctor_finds_the_real_problems(box):
    p = subprocess.run([sys.executable, "-m", "homelab_mcp.cli", "doctor"], capture_output=True, text=True,
                       env={**os.environ, "HOMELAB_MCP_CONFIG": str(box["cfg"]), "PATH": box["path"]})
    out = p.stdout
    assert p.returncode == 1 and "ok    connect to testbox (linux" in out and "ok    personal" in out
    assert "FAIL  db" in out and "NOPASSWD: /usr/bin/systemctl restart demo-db.service" in out
    assert "FAIL  web" in out and "link.log is a symbolic link" in out and "FAIL  missing" in out and "FAIL  masked" in out


def test_key_locked_to_the_agent(box):
    """The client's config allows restarts; the server's copy doesn't, and the server wins."""
    cfg = box["tmp"] / "client.toml"
    cfg.write_text(SYSTEMD.replace('ssh_host = "testbox"', 'ssh_host = "agentbox"\nagent = true'))
    r = call(cfg, ("tail_log", {"service": "web", "log": "journal"}), ("restart_service", {"service": "web"}),
             ("restart_service", {"service": "db"}), path=box["path"])
    assert not r[0][0] and "token=[REDACTED]" in r[0][1]
    assert r[1][0] and "not restartable" in r[1][1] and r[2][0]
    shell = subprocess.run([str(box["tmp"] / "bin/ssh"), "agentbox", "id; cat /etc/passwd"], input="", capture_output=True, text=True)
    assert "uid=" not in shell.stdout and "root:" not in shell.stdout and "only accepts" in shell.stdout


def test_docker(tmp_path):
    name = f"homelab-mcp-test-{uuid.uuid4().hex[:8]}"
    docker("run", "-d", "--name", name, "--memory", "32m", "-p", "127.0.0.1::25565", "alpine:3.20", "sh", "-c",
           "echo err token=fake-err >&2; sleep 0.5; echo out token=fake-out; trap 'exit 0' TERM; while :; do sleep 0.2; done")
    try:
        cfg = tmp_path / "homelab.toml"
        cfg.write_text(f'[host]\nssh_host = "local"\n[host.services.app]\nmanager = "docker"\nunit = "{name}"\n'
                       'logs = {{ out = "@manager" }}\nrestartable = true\n'.replace("{{", "{").replace("}}", "}") +
                       '[host.services.gone]\nmanager = "docker"\nunit = "homelab-mcp-test-none"\nrestartable = true\n')
        time.sleep(1)
        started = docker("inspect", "-f", "{{.State.StartedAt}}", name)
        r = call(cfg, ("list_services", {}), ("tail_log", {"service": "app"}), ("restart_service", {"service": "app"}),
                 ("restart_service", {"service": "gone"}))
        svc = {s["label"]: s for s in json.loads(r[0][1])["services"]}
        assert svc["app"]["state"] == "running" and svc["gone"]["state"] == "not found"
        assert json.loads(r[1][1])["lines"] == ["err token=[REDACTED]", "out token=[REDACTED]"]  # in order
        assert "out token=[REDACTED]" in r[1][1] and "err token=[REDACTED]" in r[1][1] and "fake-" not in r[1][1]
        assert not r[2][0] and docker("inspect", "-f", "{{.State.StartedAt}}", name) != started
        assert r[3][0] and "does not know" in r[3][1]
        ns = {}
        for f in ("redact", "services"):
            exec((Path(common.REMOTE_DIR) / f"{f}.py").read_text(), ns)
        published = docker("port", name, "25565/tcp").rsplit(":", 1)[1]
        assert ns["docker_port"](ns["svc"](name, {"manager": "docker"}), 25565) == ("127.0.0.1", int(published))
        with pytest.raises(ns["Fail"], match="doesn't publish"):
            ns["docker_port"](ns["svc"](name, {"manager": "docker"}), 25575)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
