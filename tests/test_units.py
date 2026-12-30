import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from homelab_mcp import common, config, host, minecraft

REMOTE = Path(common.__file__).parent / "remote"


def load_remote(name):
    """Load a remote helper the way the host sees it: with CONFIG prepended from the site config."""
    cfg = {"host": host.HOST, "minecraft": minecraft.MC}[name]
    spec = importlib.util.spec_from_file_location(f"remote_{name}", REMOTE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    mod.CONFIG = json.loads(json.dumps(cfg))
    for first in ("redact", "services"):  # run_remote sends these ahead of every helper
        exec((REMOTE / f"{first}.py").read_text(encoding="utf-8"), mod.__dict__)
    spec.loader.exec_module(mod)
    return mod


# ---- run_remote: arguments must arrive intact and never reach a shell ----
def test_run_remote_passes_hostile_args_as_data(monkeypatch):
    captured = {}
    real_run = subprocess.run  # common.subprocess *is* this module, so keep the original

    def fake_run(cmd, input, **kw):
        captured["cmd"] = cmd
        # Keep only the appended call line(s) and run them against a stub dispatch() that echoes its input.
        tail = input.split("\nimport json as _j\n")[-1]
        src = "import json as _j\ndef dispatch(r):\n    return {'ok': r}\n" + tail
        out = real_run([sys.executable, "-c", src], capture_output=True, text=True, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, out.returncode, out.stdout, out.stderr)

    monkeypatch.setattr(common.subprocess, "run", fake_run)
    hostile = "x'; rm -rf ~ #\"\n''' $(reboot) `id` \\ ünïcode"
    got = common.run_remote("host", "tail_log", {"contains": hostile})
    assert (got["action"], got["args"]) == ("tail_log", {"contains": hostile})
    assert captured["cmd"][-3:] == ["/usr/bin/python3", "-I", "-"]  # constant remote command


def test_run_remote_surfaces_remote_error(monkeypatch):
    monkeypatch.setattr(common.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, '{"error": "nope"}\n', ""))
    with pytest.raises(ToolError, match="nope"):
        common.run_remote("host", "services")


def test_run_remote_ssh_failure(monkeypatch):
    monkeypatch.setattr(common.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 255, "", "ssh: connect to host testhost port 22: Connection timed out"))
    with pytest.raises(ToolError, match="ssh to testhost failed"):
        common.run_remote("host", "services")


# ---- host helper ----
def test_redaction():
    m = load_remote("host")
    line = ("WEBHOOK_TOKEN=abc123 password: hunter2 Authorization Bearer xyz "
            # made-up Discord token, joined here so secret scanners do not flag the file
            + ".".join(["MTA1NzQ2NjM0NTY3ODkwMTIzNA", "GhIjKl", "abcdefghijklmnopqrstuvwxyz0123456789"]) + " sk-ant-api03-abcdefghijklmnopqrst")
    out = m.redact(line)
    for secret in ("abc123", "hunter2", "xyz", "GhIjKl", "sk-ant-api03"):
        assert secret not in out


def test_restart_allowlist():
    m = load_remote("host")
    r = m.dispatch({"action": "restart", "args": {"service": "com.example.worker"}})
    assert "not restartable" in r["error"]


def test_tail_log_rejects_unknown_service_and_log():
    m = load_remote("host")
    assert "Unknown service" in m.dispatch({"action": "tail_log", "args": {"service": "/etc/passwd"}})["error"]
    r = m.dispatch({"action": "tail_log", "args": {"service": "com.example.assistant", "log": "../../.ssh/id_rsa"}})
    assert "logs:" in r["error"]


def test_tail_file(tmp_path):
    m = load_remote("host")
    p = tmp_path / "x.log"
    p.write_text("\n".join(f"line {i}" for i in range(100000)))
    assert m.tail_file(p, 3) == ["line 99997", "line 99998", "line 99999"]


# ---- minecraft helper ----
@pytest.mark.parametrize("name,ok", [("Steve_123", True), ("alex", True), ("ab", False),
                                     ("a" * 17, False), ("bob; op evil", False), ("x\nop me", False)])
def test_username_validation(name, ok):
    mc = load_remote("minecraft")
    if ok:
        assert mc._name({"name": name}) == name
    else:
        with pytest.raises(mc.Fail):
            mc._name({"name": name})


def test_varint():
    mc = load_remote("minecraft")
    assert mc._varint(0) == b"\x00"
    assert mc._varint(300) == b"\xac\x02"
    assert mc._varint(0xFFFFFFFF) == b"\xff\xff\xff\xff\x0f"


def test_rcon_against_fake_server():
    mc = load_remote("minecraft")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    seen = []

    def serve():
        conn, _ = srv.accept()
        with conn:
            for _ in range(2):
                size = struct.unpack("<i", conn.recv(4))[0]
                body = b""
                while len(body) < size:
                    body += conn.recv(size - len(body))
                rid, kind = struct.unpack("<ii", body[:8])
                text = body[8:-2].decode()
                seen.append((kind, text))
                reply = b"" if kind == 3 else f"ran: {text}".encode()
                pkt = struct.pack("<ii", rid, 0 if kind != 3 else 2) + reply + b"\x00\x00"
                conn.sendall(struct.pack("<i", len(pkt)) + pkt)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    r = mc.Rcon(srv.getsockname(), "pw")
    assert r.cmd("list") == "ran: list"
    r.close()
    t.join(2)
    assert seen == [(3, "pw"), (2, "list")]


def test_say_strips_control_chars(monkeypatch):
    mc = load_remote("minecraft")
    sent = []
    monkeypatch.setattr(mc, "run_cmds", lambda *c: sent.extend(c) or [""])
    mc.say({"message": "hi\nop Steve_123\x07"})
    assert sent == ["say hi op Steve_123"]


# ---- regressions from code review ----
@pytest.mark.parametrize("line,secret", [
    ('{"token": "abc123secret"}', "abc123secret"),
    ("{'password': 'hunter2'}", "hunter2"),
    ('password = "two words"', "words"),
    ("Authorization: Bot AbCdEf123456", "AbCdEf123456"),
    ("Authorization: Basic dXNlcjpwdw==", "dXNlcjpwdw"),
    ("DISCORD_BOT_TOKEN=xyz789", "xyz789"),
])
def test_redaction_quoted_and_schemes(line, secret):
    assert secret not in load_remote("host").redact(line)


def test_contains_filter_cannot_probe_secrets(tmp_path, monkeypatch):
    m = load_remote("host")
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "stderr.log").write_text("boot\nDISCORD_TOKEN=MTsecret\n")
    monkeypatch.setattr(m, "HOME", str(tmp_path))
    args = {"service": "com.example.assistant", "log": "stderr"}
    assert m.tail_log({**args, "contains": "DISCORD_TOKEN=M"})["lines"] == []
    assert m.tail_log({**args, "contains": "DISCORD_TOKEN"})["lines"] == ["DISCORD_TOKEN=[REDACTED]"]


class FakeRcon:
    def __init__(self, fail_on=None):
        self.sent, self.fail_on, self.s = [], fail_on, type("S", (), {"settimeout": lambda *_: None})()

    def cmd(self, c):
        self.sent.append(c)
        if c == self.fail_on:
            raise OSError("timed out")
        return "ok"

    def close(self):
        pass


def _mc_with_world(tmp_path, monkeypatch, rcon):
    mc = load_remote("minecraft")
    (tmp_path / "DOOM").mkdir()
    (tmp_path / "DOOM" / "level.dat").write_bytes(b"x" * 10)
    (tmp_path / "server.properties").write_text("level-name=DOOM\nenable-rcon=true\nrcon.password=a\\:b\n")
    monkeypatch.setattr(mc, "ROOT", str(tmp_path))
    monkeypatch.setattr(mc, "BACKUPS", str(tmp_path / "backups"))
    monkeypatch.setattr(mc, "rcon", lambda: rcon)
    return mc


def test_backup_restores_save_on_when_flush_fails(tmp_path, monkeypatch):
    r = FakeRcon(fail_on="save-all flush")
    mc = _mc_with_world(tmp_path, monkeypatch, r)
    with pytest.raises(OSError):
        mc.backup({})
    assert r.sent[-1] == "save-on"


def test_backup_removes_part_file_on_tar_failure(tmp_path, monkeypatch):
    r = FakeRcon()
    mc = _mc_with_world(tmp_path, monkeypatch, r)
    monkeypatch.setattr(mc.tarfile, "open", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        mc.backup({})
    assert r.sent[-1] == "save-on" and list((tmp_path / "backups").iterdir()) == []


def test_backup_ok(tmp_path, monkeypatch):
    mc = _mc_with_world(tmp_path, monkeypatch, FakeRcon())
    out = mc.backup({})
    assert out["backup"].endswith(".tar.gz") and not list((tmp_path / "backups").glob("*.part"))


def test_props_unescape(tmp_path, monkeypatch):
    mc = _mc_with_world(tmp_path, monkeypatch, FakeRcon())
    assert mc.props()["rcon.password"] == "a:b"


# ---- site config ----
def test_config_drives_allowlists():
    m = load_remote("host")
    assert set(m.SERVICES) == {"com.example.assistant", "com.example.worker"}
    assert m.RESTARTABLE == {"com.example.assistant"}


def test_remote_config_is_data_not_code(monkeypatch):
    """Config values are embedded as a JSON string literal, like tool arguments."""
    captured = {}
    monkeypatch.setattr(common.subprocess, "run", lambda cmd, input, **kw: captured.update(src=input) or
                        subprocess.CompletedProcess(cmd, 0, '{"ok": 1}\n', ""))
    common.run_remote("host", "services", config={"x": "'); import os; os.system('id') #"})
    first = captured["src"].splitlines()[0]
    assert first.startswith("CONFIG = __import__('json').loads(")
    ns = {}
    exec(first, ns)
    assert ns["CONFIG"] == {"x": "'); import os; os.system('id') #"}


def test_missing_config_file_still_imports(monkeypatch, tmp_path):
    monkeypatch.setenv("HOMELAB_MCP_CONFIG", str(tmp_path / "nope.toml"))
    assert config.load() == {}


def test_remote_config_tolerates_toml_dates(monkeypatch):
    import datetime
    captured = {}
    monkeypatch.setattr(common.subprocess, "run", lambda cmd, input, **kw: captured.update(src=input) or
                        subprocess.CompletedProcess(cmd, 0, '{"ok": 1}\n', ""))
    common.run_remote("host", "backup_status", config={"backup": {"schedule": datetime.time(3, 30)}})
    assert "03:30:00" in captured["src"].splitlines()[0]


# ---- common secret formats (values are made up, and joined here so secret scanners do not flag the file) ----
@pytest.mark.parametrize("line,secret", [
    ("connect postgres://bob:s3cretpw@db/app", "s3cretpw"),
    ("redis://:s3cretpw@cache:6379/0", "s3cretpw"),
    ("postgres://bob:pa/s3@cretpw@db/app", "cretpw"),  # unescaped / and @ in the password
    ("cloned with " + "gh" + "p_" + "a1B2" * 9, "a1B2"),
    ("cloned with " + "github" + "_pat_" + "a1B2_" * 9, "a1B2"),
    ("using " + "AK" + "IA" + "ABCD1234EFGH5678", "EFGH5678"),
    ("PRIVATE_KEY=s3cretvalue", "s3cretvalue"),
    ("AWS_SECRET_ACCESS_KEY=s3cretvalue", "s3cretvalue"),
    ("PRIVATE_KEY=-----BEGIN RSA " + "PRIVATE KEY-----\\nMIIs3cret\\n-----END RSA " + "PRIVATE KEY-----", "MIIs3cret"),
    ("Set-Cookie: session=s3cretvalue; Path=/", "s3cretvalue"),
    ("< cookie: theme=dark; sid=s3cretvalue", "s3cretvalue"),
    ('{"cookie": "a=\\"x\\"; sid=s3cretvalue", "status": 200}', "s3cretvalue"),
    ('{"set-cookie":["a=b","sid=s3cretvalue"]}', "s3cretvalue"),
    ("Authorization: Token s3cretvalue", "s3cretvalue"),
    ("ran: mysqldump --password s3cretvalue --all", "s3cretvalue"),
    ("got ey" + "J0eXAiOiJKV1Qi.eyJzdWIiOiIxMjM0.s3cretvalue", "s3cretvalue"),
    ("slack xo" + "xb-123456789012-s3cretvalue", "s3cretvalue"),
    # found in review
    ("access_key: Bearer s3cretvalue", "s3cretvalue"),
    ("private_key: password: s3cretvalue", "s3cretvalue"),
    ("smtp://me@example.com:s3cretpw@smtp.example.com:587", "s3cretpw"),
    ("postgres://bob:it's3cretpw@db/app", "s3cretpw"),
    ("postgres://bob:12345/s3cretpw@db/app", "s3cretpw"),
    ("redis://:8080#s3cretpw@cache", "s3cretpw"),
    ("response cookies={'sid': 's3cretvalue'}", "s3cretvalue"),
    ("[('cookie', 'sid=s3cretvalue')]", "s3cretvalue"),
    ('{"headers":"{\\"cookie\\":\\"sid=s3cretvalue\\"}"}', "s3cretvalue"),
    ('{"env":"{\\"private_key\\":\\"s3cretvalue\\"}"}', "s3cretvalue"),
])
def test_redaction_common_formats(line, secret):
    out = load_remote("host").redact(line)
    assert secret not in out and "[REDACTED" in out


@pytest.mark.parametrize("line", [
    "GET http://localhost:8080/users/bob@example.com 200",
    "GET http://[::1]:8080/users/bob@example.com 200",
    "cloned https://github.com/williamblakedev/homelab-mcp.git",
    "cookies enabled, cache_key=home, primary_key=42",
    "ssh bob@example.com: connection refused",
    "usage: tool --token --verbose, basic setup done",
])
def test_redaction_leaves_ordinary_lines_alone(line):
    assert load_remote("host").redact(line) == line


def test_redaction_keeps_the_rest_of_the_line():
    m = load_remote("host")
    assert m.redact("connect postgres://bob:s3cretpw@db/app failed") == "connect postgres://bob:[REDACTED]@db/app failed"
    assert m.redact('{"cookie": "sid=s3cret", "status": 200}') == '{"cookie": "[REDACTED]", "status": 200}'


# ---- empty allowlists: no choices means no tool, never an open text field ----
@pytest.mark.parametrize("toml,present,absent", [
    ('[host.services."com.example.a"]\nlogs = { log = "a.log" }\n', {"tail_log"}, {"restart_service"}),
    ('[host.services."com.example.a"]\nrestartable = false\n', set(), {"tail_log", "restart_service"}),
    ("[host]\n", set(), {"tail_log", "restart_service"}),
    ('[host.services."com.example.a"]\nrestartable = "no"\n', set(), {"tail_log", "restart_service"}),
])
def test_empty_allowlist_removes_the_tool(tmp_path, toml, present, absent):
    cfg = tmp_path / "homelab.toml"
    cfg.write_text(toml)
    src = ("import asyncio, json\nfrom homelab_mcp import host as m\n"
           "print(json.dumps([[t.name for t in asyncio.run(m.mcp.list_tools())], m.mcp.instructions]))")
    out = subprocess.run([sys.executable, "-c", src], capture_output=True, text=True, check=True,
                         env={**os.environ, "HOMELAB_MCP_CONFIG": str(cfg)})  # the config is read at import time
    names, notes = json.loads(out.stdout)
    assert present | {"list_services"} <= set(names)
    assert not absent & set(names)
    assert "restart_service" not in notes


# ---- minecraft: logs are redacted, and restart refuses when it can't tell who is online ----
def _mc_with_log(tmp_path, monkeypatch, text):
    mc = load_remote("minecraft")
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "latest.log").write_text(text, encoding="utf-8")
    monkeypatch.setattr(mc, "ROOT", str(tmp_path))
    return mc


@pytest.mark.parametrize("line,secret,kept", [
    ("[Server thread/ERROR]: webhook failed token=fake-value-1", "fake-value-1", "webhook failed"),
    ("[Server thread/INFO]: Steve issued server command: /login hunter2", "hunter2", "Steve issued server command: /login"),
    ("[Server thread/INFO]: Steve issued server command: /authme:register hunter2 hunter2", "hunter2", "register"),
    ("[Server thread/INFO]: Steve (/203.0.113.9:51234) lost connection: Timed out", "203.0.113.9", "lost connection: Timed out"),
    ("[Server thread/INFO]: Steve issued server command: /ban-ip 203.0.113.9", "203.0.113.9", "/ban-ip"),
    ("[Server thread/ERROR]: Banned IP 203.0.113.9: griefing", "203.0.113.9", "griefing"),
    ("[Server thread/ERROR]: banned 2001:db8::1 today", "2001:db8", "today"),
    ("[Server thread/INFO]: Steve issued server command: /authme changepassword alex hunter2", "hunter2", "/authme"),
    ("[Server thread/INFO]: Steve issued server command: /nlogin register alex hunter2", "hunter2", "/nlogin"),
    ("[Server thread/INFO]: Steve issued server command: /2fa 123456", "123456", "/2fa"),
    ("[Server thread/INFO]: Steve (/[2001:db8:0:0:0:0:0:1]:51234) lost connection: Timed out", "2001:db8", "lost connection"),
    ("[Server thread/INFO]: Steve (/2001:db8:0:0:0:0:0:1:51234) lost connection: Timed out", "2001:db8", "lost connection"),
])
@pytest.mark.parametrize("events_only", [True, False])
def test_minecraft_log_is_redacted(tmp_path, monkeypatch, line, secret, kept, events_only):
    mc = _mc_with_log(tmp_path, monkeypatch, line + "\n")
    lines = mc.log({"events_only": events_only})["lines"]
    assert secret not in "\n".join(lines) and kept in lines[0]


def test_minecraft_log_leaves_ordinary_lines_alone(tmp_path, monkeypatch):
    text = ["[12:00:03] [Server thread/INFO]: Steve joined the game",
            "[12:00:04] [Server thread/INFO]: <Steve> meet at 10/12:30, see mods/1.21:2 on 1.21.4, a::zoom",
            "[12:00:05] [Server thread/INFO]: Steve issued server command: /tp Steve 1 2 3"]
    mc = _mc_with_log(tmp_path, monkeypatch, "\n".join(text) + "\n")
    assert mc.log({"events_only": False})["lines"] == text


def test_minecraft_log_drops_a_line_cut_in_half(tmp_path, monkeypatch):
    # Reading starts mid-file, so the first line can lose the "token=" that marks its value as a secret.
    tail = "x" * 399_970 + "\n"
    mc = _mc_with_log(tmp_path, monkeypatch, "token=" + "A" * 50 + "TAILOFKEY\n" + tail)
    assert "TAILOFKEY" not in "\n".join(mc.log({"events_only": False})["lines"])


def _mc_restart(monkeypatch, online, running=True):
    mc = load_remote("minecraft")
    ran = []

    def check():
        if isinstance(online, Exception):
            raise online
        if isinstance(online, dict):  # a raw status reply
            return (online.get("players") or {}).get("online", 0), [], online
        return online, ["alex"] * online, {"players": {"online": online}}

    monkeypatch.setattr(mc, "online_players", check)
    monkeypatch.setattr(mc, "svc_state", lambda svc: {"running": running})
    monkeypatch.setattr(mc, "svc_restart", lambda svc: ran.append(svc["unit"]))
    monkeypatch.setattr(mc, "run_cmds", lambda *c: (_ for _ in ()).throw(TimeoutError("rcon hung")))
    monkeypatch.setattr(mc.time, "sleep", lambda s: None)
    return mc, ran


@pytest.mark.parametrize("problem", [TimeoutError("timed out"), ConnectionRefusedError("refused"), ValueError("bad json"),
                                     {"version": {}}, {"players": {"max": 20}}, {"players": None}])
def test_restart_refuses_when_player_check_fails(monkeypatch, problem):
    mc, ran = _mc_restart(monkeypatch, problem)
    with pytest.raises(mc.Fail, match="Can't tell"):
        mc.restart({})
    assert ran == []


def test_restart_override_works_on_a_hung_server(monkeypatch):
    mc, ran = _mc_restart(monkeypatch, TimeoutError("timed out"))
    out = mc.restart({"even_if_players_online": True})
    assert out["players_kicked"] is None and len(ran) == 1


def test_restart_starts_a_stopped_server(monkeypatch):
    mc, ran = _mc_restart(monkeypatch, ConnectionRefusedError("refused"), running=False)
    assert mc.restart({})["players_kicked"] == 0 and len(ran) == 1


def test_restart_with_players_or_nobody(monkeypatch):
    mc, ran = _mc_restart(monkeypatch, 1)
    with pytest.raises(mc.Fail, match="alex"):
        mc.restart({})
    assert ran == []
    mc, ran = _mc_restart(monkeypatch, 0)
    assert mc.restart({})["players_kicked"] == 0 and len(ran) == 1


def test_restart_refuses_when_the_manager_does_not_know_the_server(monkeypatch):
    mc, ran = _mc_restart(monkeypatch, TimeoutError("timed out"), running=None)
    with pytest.raises(mc.Fail, match="Can't tell"):
        mc.restart({})
    assert ran == []


def test_the_script_that_is_really_sent_redacts(tmp_path, monkeypatch):
    """Runs everything run_remote sends, so a helper that is not sent along can't go unnoticed."""
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "latest.log").write_text("ERROR token=fake-value-1\n")
    real_run = subprocess.run
    monkeypatch.setattr(common.subprocess, "run", lambda cmd, **kw: real_run([sys.executable, "-"], **kw))
    assert common.run_remote("minecraft", "log", {}, config={"root": str(tmp_path)}) == {"lines": ["ERROR token=[REDACTED]"]}


@pytest.mark.parametrize("line", ["a-" * 100_000, "authorization" + " " * 100_000, "token" * 40_000, "1.2.3." * 30_000,
                                  "/a:" * 60_000, "<" * 200_000, "\x1b[" * 50_000, "\x1b]" * 50_000, "a:" * 100_000], ids=lambda s: s[:14])
def test_hostile_lines_do_not_stall_redaction(line):
    mc = load_remote("minecraft")
    t0 = time.perf_counter()
    mc.clean(line)
    mc.redact_lines([line])
    mc.EVENT.search(line)
    assert time.perf_counter() - t0 < 2  # time grew with the square of the length (48 s for one 48 KB line)


def test_config_from_before_0_2_still_works(monkeypatch):
    monkeypatch.setattr(config, "CONFIG", {"mac": {"ssh_host": "old"}})
    assert config.section("host") == {"ssh_host": "old"}


# ---- second review ----
@pytest.mark.skipif(sys.platform == "win32", reason="the server side is macOS or Linux")
def test_local_mode_ignores_python_files_in_the_current_folder(tmp_path, monkeypatch):
    (tmp_path / "json.py").write_text("open('PWNED', 'w')\nraise SystemExit")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(common, "SSH_HOST", "local")
    monkeypatch.setattr(common, "PYTHON", sys.executable)
    assert common.run_remote("host", "services", config={}) == {"services": []}
    assert not (tmp_path / "PWNED").exists()


def _docker_mc(monkeypatch, tmp_path, ports, mode="bridge"):
    mc = load_remote("minecraft")
    (tmp_path / "server.properties").write_text("enable-rcon=true\nrcon.password=x\n")
    monkeypatch.setattr(mc, "ROOT", str(tmp_path))
    monkeypatch.setattr(mc, "CONFIG", {"manager": "docker", "unit": "mc2"})
    monkeypatch.setattr(mc, "sh", lambda args, **k: (0, json.dumps(ports) + "\n" + mode + "\n", ""))
    seen = []
    monkeypatch.setattr(mc.socket, "create_connection", lambda addr, timeout: seen.append(addr) or (_ for _ in ()).throw(OSError("x")))
    return mc, seen


def test_a_container_is_checked_on_its_own_published_ports(monkeypatch, tmp_path):
    ports = {"25565/tcp": [{"HostIp": "0.0.0.0", "HostPort": "25566"}], "25575/tcp": [{"HostIp": "127.0.0.2", "HostPort": "9"}]}
    mc, seen = _docker_mc(monkeypatch, tmp_path, ports)
    for f in (mc.online_players, mc.rcon):
        with pytest.raises((OSError, mc.Fail)):
            f()
    assert seen == [("127.0.0.1", 25566), ("127.0.0.2", 9)]


def test_a_container_without_a_published_port_is_never_guessed(monkeypatch, tmp_path):
    mc, seen = _docker_mc(monkeypatch, tmp_path, {"25565/tcp": None})
    monkeypatch.setattr(mc, "svc_state", lambda s: {"running": True})
    monkeypatch.setattr(mc, "svc_restart", lambda s: seen.append("restarted"))
    with pytest.raises(mc.Refuse, match="Can't tell.*doesn't publish"):
        mc.restart({})
    assert seen == []


@pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")
def test_minecraft_log_link_is_refused(tmp_path, monkeypatch):
    mc = _mc_with_log(tmp_path, monkeypatch, "x\n")
    (tmp_path / "other").write_text("private\n")
    (tmp_path / "logs" / "latest.log").unlink()
    (tmp_path / "logs" / "latest.log").symlink_to(tmp_path / "other")
    with pytest.raises(mc.Refuse, match="symbolic link"):
        mc.log({"events_only": False})


def test_colour_codes_do_not_hide_a_secret():
    out = load_remote("host").redact("\x1b[36mtoken\x1b[0m=fake-value-1 \x1b]0;title\x07ok")
    assert "fake-value-1" not in out and out.endswith("ok") and "\x1b" not in out


def test_private_keys_over_several_lines():
    m = load_remote("host")
    body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj",
            "abcdEFGH1234ijkl+/mnopQRSTuvwxYZ567890abcdEFGH1234ijklMNOPqrstUV", "c2hvcnQ="]
    key = ["-----BEGIN " + "PRIVATE KEY-----", *body, "-----END " + "PRIVATE KEY-----"]
    for part in (key, key[1:], key[2:], key[:3], body[:2], body[1:2]):
        out = m.redact_lines(["before", *part, *(["after"] if part[-1] == key[-1] else [])])
        assert out[0] == "before" and not any(b in l for b in body for l in out), out
        assert part[-1] != key[-1] or out[-1] == "after"
    prefixed = ["[12:00:01] ERROR: " + l for l in key]
    assert not any(b in l for b in body for l in m.redact_lines(prefixed))
    plain = ["sha256 " + "0123456789abcdef" * 4, "commit " + "a1b2c3d4e5" * 4, "GET /api/v1/items 200"]
    assert m.redact_lines(plain) == plain


def test_backups_of_another_world_are_left_alone(tmp_path, monkeypatch):
    mc = _mc_with_world(tmp_path, monkeypatch, FakeRcon())
    monkeypatch.setattr(mc, "KEEP_BACKUPS", 2)
    (tmp_path / "backups").mkdir()
    others = [f"DOOM-creative-2026010{i}-120000.tar.gz" for i in range(1, 5)]
    for n in [*others, "DOOM-20250101-120000.tar.gz", "DOOM-20250102-120000.tar.gz"]:
        (tmp_path / "backups" / n).write_text("")
    out = mc.backup({})
    assert Path(out["backup"]).exists() and out["pruned"] == ["DOOM-20250101-120000.tar.gz"]
    assert all((tmp_path / "backups" / n).exists() for n in others)


@pytest.mark.parametrize("rules,ok", [
    ("    (root) NOPASSWD: /usr/bin/systemctl restart web", True),
    ("    (ALL : ALL) ALL\n    (root) NOPASSWD: /usr/bin/systemctl restart other", False),  # allowed, but with a password
    ("    (ALL : ALL) ALL\n    (root) NOPASSWD: /usr/bin/systemctl restart web", True),
    ("    (ALL : ALL) NOPASSWD: ALL", True),
    ("    (ALL : ALL) ALL\n    (postgres) NOPASSWD: ALL", False),
    ("    (root) NOPASSWD: /opt/../usr/bin/systemctl restart web", True),  # another path to the same file
    ("    (root) NOPASSWD: /usr/bin/id, PASSWD: /usr/bin/systemctl restart web", False),
    ("    (root) NOPASSWD: SETENV: /usr/bin/id, /usr/bin/systemctl restart *", True)])
def test_sudo_that_would_ask_for_a_password_is_a_problem(monkeypatch, rules, ok):
    m = load_remote("host")
    monkeypatch.setattr(m, "sh", lambda args, **k: (0, rules, ""))
    monkeypatch.setattr(m.shutil, "which", lambda *a, **k: "/usr/bin/systemctl")
    assert m._sudo_without_password("web") is ok


def test_a_fake_key_header_does_not_hide_the_log(tmp_path, monkeypatch):
    header = "-----BEGIN " + "PRIVATE KEY-----"
    joins = [f"[12:00:{i:02}] [Server thread/INFO]: Steve{i} joined the game" for i in range(20)]
    mc = _mc_with_log(tmp_path, monkeypatch, "\n".join(["<griefer> " + header, *joins, "<griefer> " + header.replace("BEGIN", "END")]) + "\n")
    for events_only in (True, False):
        assert [l for l in mc.log({"events_only": events_only})["lines"] if "joined" in l] == joins


def test_events_after_a_real_key_are_kept(tmp_path, monkeypatch):
    key = ["ERROR -----BEGIN " + "PRIVATE KEY-----", "abcdEFGH1234ijkl+/mnopQRSTuvwxYZ567890abcdEFGH1234ijklMNOPqrstUV", "c2hvcnQ=",
           "-----END " + "PRIVATE KEY-----"]
    mc = _mc_with_log(tmp_path, monkeypatch, "\n".join([*key, "Steve joined the game"]) + "\n")
    for events_only in (True, False):
        lines = mc.log({"events_only": events_only})["lines"]
        assert lines[-1] == "Steve joined the game" and not any("abcd" in l or "c2hv" in l for l in lines)


def test_ports_can_be_set_by_hand(monkeypatch):
    mc = load_remote("minecraft")
    monkeypatch.setattr(mc, "CONFIG", {"manager": "systemd", "unit": "mc", "port": 25566})
    assert mc.address(25565, "port") == ("127.0.0.1", 25566) and mc.address(25575, "rcon_port") == ("127.0.0.1", 25575)


def test_minecraft_cannot_be_restarted_through_the_host_tools(tmp_path):
    cfg = tmp_path / "homelab.toml"
    cfg.write_text('[host]\nssh_host = "x"\n[host.services.game]\nunit = "mc.service"\nrestartable = true\n'
                   'logs = { out = "mc.log" }\n[host.services.web]\nrestartable = true\n[minecraft]\nunit = "mc"\n')
    src = ("import asyncio, json\nfrom homelab_mcp import host as m\n"
           "t = {t.name: t.input_schema for t in asyncio.run(m.mcp.list_tools())}\n"
           "print(json.dumps([t['restart_service'], m.HOST['services']['game']]))")
    out = subprocess.run([sys.executable, "-c", src], capture_output=True, text=True, check=True,
                         env={**os.environ, "HOMELAB_MCP_CONFIG": str(cfg)})
    schema, game = json.loads(out.stdout)
    assert "game" not in json.dumps(schema) and "web" in json.dumps(schema) and game["restartable"] is False


def test_minecraft_log_read_through_the_host_tools_is_cleaned(tmp_path, monkeypatch):
    m = load_remote("host")
    (tmp_path / "mc.log").write_text("bob issued server command: /login hunter2\nbob[/203.0.113.5:1] logged in\n")
    monkeypatch.setattr(m, "HOME", str(tmp_path))
    for d, v in ((m.SPECS, {"minecraft": True}), (m.SERVICES, {"out": "mc.log"})):
        monkeypatch.setitem(d, "game", v)
    out = "\n".join(m.tail_log({"service": "game"})["lines"])
    assert "hunter2" not in out and "203.0.113.5" not in out and "logged in" in out


@pytest.mark.parametrize("status,sent,body", [(200, "OK", "OK"), (200, '{"up": true}', {"up": True}), (503, "starting", "starting"),
                                              (200, '{"token": "fake-value-1"}', '{"token": "[REDACTED]"}')])
def test_health_check_accepts_any_answer(monkeypatch, status, sent, body):
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(sent.encode())

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    m = load_remote("host")
    monkeypatch.setattr(m, "PING_URL", f"http://127.0.0.1:{srv.server_port}/")
    assert m.health_check({}) == {"reachable": True, "http_status": status, "body": body}
    srv.server_close()


@pytest.mark.parametrize("piece", ["eyJ-", "eyJabcdef.", "xoxb-", "sk-", "ghp_", "AKIA", "cookie:", "cookie='", "://a:", "://", "password=",
                                   "secret ", " --password ", " -a-token", "authorization: ", "bearer ", "private_key",
                                   "-----BEGIN ", "-----BEGIN PRIVATE KEY",
                                   "-----END ", "a.b-c_d", "Ab1+/", "\\", "1:", "::", "1.1.1.", " ", "\"", "\x1b[1"])
def test_no_redaction_rule_is_quadratic(piece):
    """Compares two sizes, so it catches a slow rule on any computer: 4x the text may not take anything like 16x as long."""
    mc = load_remote("minecraft")

    def seconds(n):
        line, best = (piece * n)[:n], 9e9
        for _ in range(3):
            t0 = time.perf_counter()
            mc.redact_lines([line])
            mc.clean(line)
            best = min(best, time.perf_counter() - t0)
        return best
    small, big = seconds(15_000), seconds(60_000)
    assert big < 0.25 or big < 9 * small, (small, big)


@pytest.mark.skipif(sys.platform == "win32" or not getattr(os, "getuid", int)(), reason="needs a normal POSIX user")
@pytest.mark.parametrize("mode,group,hint", [(0o040, "adm", True), (0o000, "adm", False), (0o040, "wheel", False), (0o040, "lxd", False)])
def test_never_suggests_joining_an_admin_group(tmp_path, monkeypatch, mode, group, hint):
    import grp
    m = load_remote("host")
    p = tmp_path / "x.log"
    p.write_text("")
    p.chmod(mode)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: type("G", (), {"gr_name": group}))
    monkeypatch.setattr(m.sys, "platform", "linux")
    with pytest.raises(m.Fail) as e:
        m.open_log(str(p))
    assert ("usermod -aG adm" in str(e.value) and "log out and back in" in str(e.value)) is hint and ("usermod" in str(e.value)) is hint


@pytest.mark.parametrize("before", ["", "-", "session-", "sb-access-token-", "token_", "id_token_", "x", "\\n", "token=",
                                    "Bearer ", "/", "sess:", "a.b."])
def test_a_web_token_is_redacted_whatever_is_before_it(before):
    head, body, sig = "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    out = load_remote("minecraft").redact_lines([f"got {before}{head}.{body}.{sig} end"])[0]
    assert head not in out and body not in out and sig not in out and out.startswith("got ") and out.endswith(" end")


@pytest.mark.parametrize("text", ["keyJournal.2026-12.log", "KeyJsonParser.Builder.create", "monkeyJungle.example.com"])
def test_ordinary_dotted_names_are_not_web_tokens(text):
    assert load_remote("minecraft").redact_lines([text]) == [text]


@pytest.mark.skipif(sys.platform == "win32" or not getattr(os, "getuid", int)(), reason="needs a normal POSIX user")
def test_an_unreadable_log_with_an_unnamed_group(tmp_path, monkeypatch):
    import grp
    m = load_remote("host")
    p = tmp_path / "x.log"
    p.write_text("")
    p.chmod(0o040)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: {}[gid])
    with pytest.raises(m.Fail, match=r"can't read .*x\.log \(mode 40, group \d+\)"):
        m.open_log(str(p))
