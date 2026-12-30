# Runs ON the server (Python 3.9, stdlib only), after redact.py and services.py; see host.py for how it is sent.
# RCON talks to 127.0.0.1 with the password read from server.properties here, so the password never
# leaves the server and nothing extra is exposed to the network by this tool.
import datetime
import glob
import json
import os
import re
import socket
import struct
import tarfile
import time

try:
    CONFIG  # prepended by homelab_mcp.common.run_remote: the [minecraft] section of homelab.toml
except NameError:
    CONFIG = {}

ROOT = os.path.expanduser(CONFIG.get("root") or "~/minecraft")
BACKUPS = os.path.join(ROOT, "backups")
KEEP_BACKUPS = max(1, int(CONFIG.get("keep_backups") or 10))
NAME = re.compile(r"^[A-Za-z0-9_]{3,16}$")
PUBLIC_ADDRESS = CONFIG.get("public_address") or None


def job():
    unit = CONFIG.get("unit") or CONFIG.get("launchd_label")  # its name before 0.2
    if not unit:
        raise Fail("Set [minecraft].unit in homelab.toml to the server's launchd job, systemd unit or container.")
    return svc("minecraft", {"unit": unit, "user": CONFIG.get("user"),
                             "manager": CONFIG.get("manager") or ("launchd" if CONFIG.get("launchd_label") else None)})


def props():
    out = {}
    with open(os.path.join(ROOT, "server.properties"), encoding="utf-8") as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.rstrip("\n").split("=", 1)
                out[k] = re.sub(r"\\(.)", r"\1", v)  # Java properties escape :, =, # and ! in values
    return out


# ---- Server List Ping (works without RCON) ----
def _varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _read_varint(sock):
    n = shift = 0
    while True:
        b = sock.recv(1)
        if not b:
            raise Fail("connection closed during status read")
        n |= (b[0] & 0x7F) << shift
        if not b[0] & 0x80:
            return n
        shift += 7


def address(port):
    """Where this server's port really is. A container's own port number says nothing about the host's."""
    s = job()
    return docker_port(s, port) if s["manager"] == "docker" else ("127.0.0.1", port)


def ping(addr):
    port = addr[1]
    with socket.create_connection(addr, timeout=5) as s:
        host = b"127.0.0.1"
        hs = _varint(0) + _varint(0xFFFFFFFF) + _varint(len(host)) + host + struct.pack(">H", port) + _varint(1)
        s.sendall(_varint(len(hs)) + hs + _varint(1) + _varint(0))
        _read_varint(s)  # packet length
        _read_varint(s)  # packet id
        size = _read_varint(s)
        data = b""
        while len(data) < size:
            chunk = s.recv(size - len(data))
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode("utf-8"))


# ---- RCON ----
class Rcon:
    def __init__(self, addr, password):
        self.s = socket.create_connection(addr, timeout=10)
        self.rid = 0
        if self._send(3, password)[0] == -1:
            raise Fail("RCON login refused")

    def _send(self, kind, body):
        self.rid += 1
        payload = struct.pack("<ii", self.rid, kind) + body.encode("utf-8") + b"\x00\x00"
        self.s.sendall(struct.pack("<i", len(payload)) + payload)
        size = struct.unpack("<i", self._recv(4))[0]
        rid, _ = struct.unpack("<ii", self._recv(8))
        return rid, self._recv(size - 8)[:-2].decode("utf-8", "replace")

    def _recv(self, n):
        data = b""
        while len(data) < n:
            chunk = self.s.recv(n - len(data))
            if not chunk:
                raise Fail("RCON connection closed")
            data += chunk
        return data

    def cmd(self, command):
        return self._send(2, command)[1]

    def close(self):
        self.s.close()


def rcon():
    p = props()
    if p.get("enable-rcon") != "true" or not p.get("rcon.password"):
        raise Fail("RCON is not enabled in server.properties, so this action is unavailable.")
    try:
        return Rcon(address(int(p.get("rcon.port", "25575"))), p["rcon.password"])
    except OSError as exc:
        raise Fail("Server is not accepting RCON (%s). Is it running?" % exc)


def run_cmds(*cmds):
    r = rcon()
    try:
        return [r.cmd(c) for c in cmds]
    finally:
        r.close()


# ---- actions ----
def online_players():
    p = props()
    st = ping(address(int(p.get("server-port", "25565"))))
    pl = st.get("players") or {}  # some servers hide it
    return pl.get("online", 0), [x.get("name") for x in pl.get("sample") or []], st


def status(_):
    p = props()
    try:
        process = svc_state(job())
    except Fail as exc:
        process = {"error": str(exc)}
    out = {"address": PUBLIC_ADDRESS, "process": process, "rcon_enabled": p.get("enable-rcon") == "true",
           "whitelist_enforced": p.get("white-list") == "true", "level": p.get("level-name")}
    try:
        n, names, st = online_players()
        desc = st.get("description")
        out.update({"accepting_connections": True, "version": st.get("version", {}).get("name"),
                    "players_online": n, "players_max": (st.get("players") or {}).get("max"), "players": names,
                    "motd": desc.get("text") if isinstance(desc, dict) else desc})
    except (OSError, Fail, ValueError) as exc:
        out.update({"accepting_connections": False, "error": "%s: %s" % (type(exc).__name__, exc)})
    return out


def players(_):
    try:
        return {"rcon": run_cmds("list")[0]}
    except Fail:
        n, names, _ = online_players()
        return {"online": n, "names": names, "note": "from server list ping (RCON unavailable)"}


def whitelist_list(_):
    with open(os.path.join(ROOT, "whitelist.json"), encoding="utf-8") as f:
        wl = json.load(f)
    with open(os.path.join(ROOT, "ops.json"), encoding="utf-8") as f:
        ops = {o["name"] for o in json.load(f)}
    return {"whitelist": [{"name": e["name"], "op": e["name"] in ops} for e in wl]}


def _name(a):
    name = (a.get("name") or "").strip()
    if not NAME.match(name):
        raise Refuse("Not a valid Minecraft username: %r" % name)
    return name


def whitelist_add(a):
    return {"result": run_cmds("whitelist add " + _name(a))[0]}


def whitelist_remove(a):
    return {"result": run_cmds("whitelist remove " + _name(a))[0]}


def say(a):
    msg = re.sub(r"[\x00-\x1f\x7f]", " ", a.get("message") or "").strip()[:200]
    if not msg:
        raise Fail("Empty message.")
    return {"result": run_cmds("say " + msg)[0] or "sent"}


def backup(_):
    p = props()
    level = p.get("level-name", "world")
    if not re.match(r"^[A-Za-z0-9_. -]+$", level):
        raise Fail("Unexpected level-name %r" % level)
    os.makedirs(BACKUPS, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(BACKUPS, "%s-%s.tar.gz" % (level, stamp))
    r = rcon()
    notes = []
    try:
        notes.append(r.cmd("save-off"))
        r.s.settimeout(300)  # save-all flush only answers once every chunk is on disk
        notes.append(r.cmd("save-all flush"))
        r.s.settimeout(10)
        tmp = dest + ".part"
        try:
            with tarfile.open(tmp, "w:gz") as tar:
                tar.add(os.path.join(ROOT, level), arcname=level)
            os.replace(tmp, dest)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
    finally:
        try:
            notes.append(r.cmd("save-on"))
        finally:
            r.close()
    removed = []
    # The whole name must match, or "world" would also prune the backups of "world-creative"
    mine = sorted(f for f in os.listdir(BACKUPS) if re.match(re.escape(level) + r"-\d{8}-\d{6}\.tar\.gz$", f))
    for old in mine[:-KEEP_BACKUPS]:
        os.remove(os.path.join(BACKUPS, old))
        removed.append(old)
    return {"backup": dest, "size_mib": round(os.path.getsize(dest) / 2**20, 1), "rcon": notes,
            "pruned": removed, "kept": KEEP_BACKUPS}


def list_backups(_):
    files = sorted(glob.glob(os.path.join(BACKUPS, "*.tar.gz")))
    return {"dir": BACKUPS, "backups": [{"file": os.path.basename(f), "size_mib": round(os.path.getsize(f) / 2**20, 1)}
                                        for f in files]}


def restart(a):
    job()  # a missing setting should fail before anyone is warned
    try:
        n, names, st = online_players()
        if type((st.get("players") or {}).get("online")) is not int:
            raise Fail("the server didn't report a player count")
    except (OSError, Fail, ValueError) as exc:
        # A stopped server has nobody on it. A running one that doesn't answer may be lagging with players on,
        # and a server its manager doesn't know may be running some other way.
        n, names = (0 if svc_state(job())["running"] is False else None), []
        if n is None and not a.get("even_if_players_online"):
            raise Refuse("Can't tell whether anyone is online (%s: %s). Refusing to restart; pass "
                       "even_if_players_online to override." % (type(exc).__name__, exc))
    if n and not a.get("even_if_players_online"):
        raise Refuse("%d player(s) online (%s). Refusing to restart; pass even_if_players_online to override."
                   % (n, ", ".join(filter(None, names)) or "names hidden"))
    if n != 0:
        try:
            run_cmds("say Server restarting in 10 seconds")
            time.sleep(10)
        except (OSError, Fail):  # a hung server can't pass on the warning
            pass
    svc_restart(job())
    return {"restarted": True, "players_kicked": n, "note": "Startup takes about a minute; check status."}


# On top of redact(): anything typed into login plugins (including their admin and 2FA commands), and IP addresses.
LOGIN_COMMAND = re.compile(r"(?i)(issued server command: /(?:\w+:)?(?:login|log|l|register|reg|unregister|unreg|"
                           r"changepassword|changepass|changepw|cp|authme|nlogin|loginsecurity|ls|librelogin|jpremium|"
                           r"2fa|totp|pin)\s).*")
OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IP = re.compile(
    r"/\[?[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%\w+)?\]?:\d{1,5}\b"   # /[2001:db8::1]:51234, as Java prints it
    r"|(?<![\d.])(?:" + OCTET + r"\.){3}" + OCTET + r"(?!\.?\d)(?::\d{1,5}\b)?"  # 1.2.3.4, with or without a port
    r"|(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])"          # full IPv6 (12:00:00 is too short)
    r"|(?<![\w:])(?=[0-9A-Fa-f:]{0,37}::)[0-9A-Fa-f:]{3,39}(?![\w:])")       # shortened IPv6


def clean(line):
    return IP.sub("[REDACTED-IP]", LOGIN_COMMAND.sub(r"\1[REDACTED]", redact(line)))


EVENT = re.compile(r"(joined the game|left the game|lost connection|<[^<>]{1,64}>|\[Server\]|issued server command|"
                   r"has made the advancement|was slain|died|ERROR|Exception|Can't keep up)")


def log(a):
    lines = max(1, min(int(a.get("lines", 100)), 500))
    with open_log(os.path.join(ROOT, "logs", "latest.log")) as f:
        f.seek(0, 2)
        size = f.tell()
        start = max(0, size - 400000)
        f.seek(start)
        text = f.read().decode("utf-8", "replace").splitlines()
    if start:
        text = text[1:]  # probably cut in half, which could hide the "token=" that marks a secret
    if a.get("events_only"):
        text = [l for l in text if EVENT.search(l)]
    return {"lines": [clean(l) for l in redact_lines(text[-lines:])]}


def check(_):
    """For `homelab-mcp doctor`: does everything the tools rely on really answer?"""
    issues = []
    for what, test in (("status", online_players), ("RCON", lambda: run_cmds("list"))):
        try:
            test()
        except (OSError, Fail, ValueError) as exc:
            issues.append("%s: %s" % (what, exc))
    st = svc_state(job())
    if st["running"] is None:
        issues.insert(0, "the service manager doesn't know this unit")
    why = svc_restart_problem(job())
    if why:
        issues.append("restart: " + why)
    return {"state": st["state"], "problems": issues}


ACTIONS = {"check": check, "status": status, "players": players, "whitelist_list": whitelist_list, "whitelist_add": whitelist_add,
           "whitelist_remove": whitelist_remove, "say": say, "backup": backup, "list_backups": list_backups,
           "restart": restart, "log": log}


def dispatch(req):
    return run_action(ACTIONS, req)
