# Runs ON the remote Mac under /usr/bin/python3 (3.9, stdlib only).
# Sent over `ssh <host> /usr/bin/python3 -` by homelab_mcp.common.run_remote; the caller
# appends one line that calls dispatch() with a JSON literal, so no shell quoting is involved.
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request

HOME = os.path.expanduser("~")
UID = os.getuid() if hasattr(os, "getuid") else 0  # always set on the Mac; lets tests import this on Windows

try:
    CONFIG  # prepended by homelab_mcp.common.run_remote: the [mac] section of homelab.toml
except NameError:
    CONFIG = {}

# Every launchd job this tool may look at, with the logs it may read (paths relative to $HOME).
SERVICES = {label: dict(spec.get("logs") or {}) for label, spec in (CONFIG.get("services") or {}).items()}
# Restart is deliberately narrow: only jobs marked restartable in the config, and never while disabled.
RESTARTABLE = {label for label, spec in (CONFIG.get("services") or {}).items() if spec.get("restartable")}
PING_URL = CONFIG.get("ping_url") or ""
BACKUP = CONFIG.get("backup") or {}

SECRET = [
    # A private key on one line, before the KEY=value rule can split it at the first space
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
     "[REDACTED-PRIVATE-KEY]"),
    # scheme://user:password@host. Runs to the last @, as passwords are often left unescaped, but
    # http://host:port/path is not a password. The lengths are capped so a hostile line can't stall the scan.
    (re.compile(r"(?!(?:(?<=http)|(?<=https)|(?<=ws)|(?<=wss))://[^\s/:@]+:\d{1,5}[/?#])"
                r"(://[^\s/:\[]{0,256}:)[^\s\"<>]{1,2048}@"), r"\1[REDACTED]@"),
    # Cookie / Set-Cookie / cookies: the whole quoted value, or the rest of the line. The name can be quoted,
    # escaped (JSON inside JSON) or the first half of a ('cookie', 'value') pair
    (re.compile(r"(?i)(cookies?(?:\\*[\"']?\s*[=:]|\\*[\"']\s*,)\s*)(\\*[\"']?)"
                r"(?:(?<=\")(?:\\.|[^\"\\])*|(?<=')(?:\\.|[^'\\])*|.+)"),
     r"\1\2[REDACTED]"),
    # KEY=value / key: value, including prefixed names such as WEBHOOK_TOKEN or DISCORD_BOT_TOKEN
    # also quoted keys as in JSON / Python dict reprs: {"token": "x"}, 'password': 'y'
    (re.compile(r"(?i)\b([A-Za-z0-9_.-]*(?:token|passw(?:or)?d|secret|api[_-]?key))([\"']?\s*[=:]\s*)([\"']?)"
                r"(?:(?<=\")[^\"]*|(?<=')[^']*|[^\s\"',}]+)"),
     r"\1\2\3[REDACTED]"),
    # Authorization: Bearer xyz / Bot xyz / Basic xyz, and bare "Bearer xyz"
    (re.compile(r"(?i)\b(authorization|bearer)\b([\"']?\s*[=:]?\s*[\"']?)(?:(?:bearer|bot|basic)\s+)?[^\s\"',}]+"),
     r"\1\2[REDACTED]"),
    # PRIVATE_KEY / access_key. Runs after the rules above, or `access_key: Bearer xyz` would only lose "Bearer"
    (re.compile(r"(?i)((?:private|access)[_-]?key\\*[\"']?\s*[=:]\s*)(\\*[\"']?)"
                r"(?:(?<=\")[^\"]*|(?<=')[^']*|[^\s\"',}]+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,40}"), "[REDACTED-DISCORD-TOKEN]"),
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}"), "[REDACTED-KEY]"),
    # GitHub tokens and AWS access key IDs
    (re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{20,}"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED-AWS-KEY-ID]"),
]


class Fail(Exception):
    pass


def sh(args, timeout=20):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def redact(text):
    for pat, rep in SECRET:
        text = pat.sub(rep, text)
    return text


def disabled_jobs():
    _, out, _ = sh(["launchctl", "print-disabled", "gui/%d" % UID])
    return {m.group(1) for m in re.finditer(r'"([^"]+)" => (?:disabled|true)', out)}


def job_state(label, disabled):
    code, out, _ = sh(["launchctl", "list", label])
    if code != 0:
        state = "not loaded"
        pid = last_exit = None
    else:
        pid = re.search(r'"PID" = (\d+);', out)
        last = re.search(r'"LastExitStatus" = (-?\d+);', out)
        pid = int(pid.group(1)) if pid else None
        last_exit = int(last.group(1)) if last else None
        state = "running" if pid else "loaded, not running"
    return {"label": label, "state": state, "pid": pid, "last_exit_status": last_exit,
            "disabled": label in disabled, "restartable": label in RESTARTABLE,
            "logs": sorted(SERVICES.get(label, {}))}


def services(_):
    dis = disabled_jobs()
    return {"services": [job_state(l, dis) for l in SERVICES]}


def health(_):
    _, vm, _ = sh(["vm_stat"])
    page = int(re.search(r"page size of (\d+) bytes", vm).group(1))
    pages = {k.strip().strip('"'): int(v) for k, v in re.findall(r"^([^:]+):\s+(\d+)\.", vm, re.M)}
    gib = lambda n: round(n * page / 2**30, 2)
    total = int(sh(["sysctl", "-n", "hw.memsize"])[1]) / 2**30
    _, mp, _ = sh(["memory_pressure"], timeout=30)
    free_pct = re.search(r"free percentage: (\d+)%", mp)
    _, swap, _ = sh(["sysctl", "-n", "vm.swapusage"])
    _, load, _ = sh(["sysctl", "-n", "vm.loadavg"])
    _, boot, _ = sh(["sysctl", "-n", "kern.boottime"])
    boot_s = int(re.search(r"sec = (\d+)", boot).group(1))
    du = shutil.disk_usage("/")
    _, ps, _ = sh(["ps", "-axm", "-o", "pid=,rss=,comm="])
    top = []
    for line in ps.splitlines()[:8]:
        pid, rss, comm = line.split(None, 2)
        top.append({"pid": int(pid), "rss_mib": round(int(rss) / 1024), "command": os.path.basename(comm)})
    return {
        "memory": {"total_gib": round(total, 1), "free_percent": int(free_pct.group(1)) if free_pct else None,
                   "active_gib": gib(pages.get("Pages active", 0)), "wired_gib": gib(pages.get("Pages wired down", 0)),
                   "compressed_gib": gib(pages.get("Pages occupied by compressor", 0)),
                   "free_gib": gib(pages.get("Pages free", 0)), "swap": swap.strip()},
        "load_average": load.strip().strip("{} ").split(),
        "uptime_hours": round((time.time() - boot_s) / 3600, 1),
        "disk_root": {"free_gib": round(du.free / 2**30, 1), "total_gib": round(du.total / 2**30, 1)},
        "top_memory_processes": top,
    }


def tail_file(path, lines):
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        block, data = 65536, b""
        while size > 0 and data.count(b"\n") <= lines:
            step = min(block, size)
            size -= step
            f.seek(size)
            data = f.read(step) + data
    return data.decode("utf-8", "replace").splitlines()[-lines:]


def tail_log(a):
    label, which = a.get("service"), a.get("log")
    if label not in SERVICES:
        raise Fail("Unknown service %r. Known: %s" % (label, ", ".join(SERVICES)))
    logs = SERVICES[label]
    if not logs:
        raise Fail("%s has no log file configured." % label)
    which = which or sorted(logs)[0]
    if which not in logs:
        raise Fail("%s logs: %s" % (label, ", ".join(sorted(logs))))
    lines = max(1, min(int(a.get("lines", 100)), 500))
    path = os.path.join(HOME, logs[which])
    if not os.path.exists(path):
        raise Fail("%s does not exist." % path)
    # Redact BEFORE filtering, or `contains` could be used to guess a secret one character at a time.
    out = [redact(l) for l in tail_file(path, lines)]
    grep = a.get("contains")
    if grep:
        out = [l for l in out if grep.lower() in l.lower()]
    st = os.stat(path)
    return {"path": path, "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            "size_kib": st.st_size // 1024, "lines": out}


def restart(a):
    label = a.get("service")
    if label not in RESTARTABLE:
        raise Fail("%s is not restartable from this tool. Allowed: %s" % (label, ", ".join(sorted(RESTARTABLE))))
    if label in disabled_jobs():
        raise Fail("%s is disabled in launchd; enable it deliberately first." % label)
    code, out, err = sh(["launchctl", "kickstart", "-k", "gui/%d/%s" % (UID, label)], timeout=60)
    if code != 0:
        raise Fail("kickstart failed (%d): %s" % (code, (err or out).strip()))
    time.sleep(3)
    return {"restarted": label, "now": job_state(label, disabled_jobs())}


def alfred_ping(_):
    if not PING_URL:
        raise Fail("No [mac].ping_url configured.")
    try:
        with urllib.request.urlopen(PING_URL, timeout=5) as r:
            return {"http_status": r.status, "body": json.loads(r.read().decode())}
    except Exception as exc:
        return {"reachable": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def backup_status(_):
    if not BACKUP.get("label") or not BACKUP.get("log"):
        raise Fail("No [mac.backup] label/log configured.")
    dis = disabled_jobs()
    path = os.path.join(HOME, BACKUP["log"])
    tail = tail_file(path, 25) if os.path.exists(path) else []
    mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.stat(path).st_mtime)) if tail else None
    return {"job": job_state(BACKUP["label"], dis), "schedule": BACKUP.get("schedule"),
            "log_modified": mtime, "log_tail": [redact(l) for l in tail]}


ACTIONS = {"services": services, "health": health, "tail_log": tail_log, "restart": restart,
           "alfred_ping": alfred_ping, "backup_status": backup_status}


def dispatch(req):
    try:
        return {"ok": ACTIONS[req["action"]](req.get("args") or {})}
    except Fail as exc:
        return {"error": str(exc)}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
