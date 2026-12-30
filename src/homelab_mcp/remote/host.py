# Runs ON the server (Python 3.9, stdlib only), after redact.py and services.py.
# Sent on stdin by homelab_mcp.common.run_remote; the caller appends one line that calls dispatch() with a
# JSON literal, so no shell quoting is involved.
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.request

HOME = os.path.expanduser("~")

try:
    CONFIG  # prepended by homelab_mcp.common.run_remote: the [host] section of homelab.toml
except NameError:
    CONFIG = {}

SPECS = CONFIG.get("services") or {}
# Every service this tool may look at, with the logs it may read: a path (relative ones start at $HOME), or
# "@manager" for the systemd journal or a container's output.
SERVICES = {label: dict(spec.get("logs") or {}) for label, spec in SPECS.items()}
# Restart is deliberately narrow: only services marked restartable in the config, and never while disabled.
RESTARTABLE = {label for label, spec in SPECS.items() if spec.get("restartable") is True}  # not "no" or 1
PING_URL = CONFIG.get("ping_url") or ""
BACKUP = CONFIG.get("backup") or {}


def job_state(label, spec=None):
    st = svc_state(svc(label, spec or SPECS.get(label) or {}))
    st.pop("running")
    return dict({"label": label}, **st, restartable=label in RESTARTABLE, logs=sorted(SERVICES.get(label, {})))


def services(_):
    out = []
    for label in SERVICES:
        try:
            out.append(job_state(label))
        except Fail as exc:  # one broken entry shouldn't hide the others
            out.append({"label": label, "state": "unknown", "error": str(exc)})
    return {"services": out}


def health(_):
    du = shutil.disk_usage("/")
    out = _health_mac() if sys.platform == "darwin" else _health_linux()
    out["load_average"] = [round(x, 2) for x in os.getloadavg()]
    out["disk_root"] = {"free_gib": round(du.free / 2**30, 1), "total_gib": round(du.total / 2**30, 1)}
    return out


def _health_linux():
    with open("/proc/meminfo") as f:
        kib = {k: int(v.split()[0]) for k, v in (line.split(":", 1) for line in f)}
    gib = lambda k: round(kib.get(k, 0) / 2**20, 2)
    with open("/proc/uptime") as f:
        up = float(f.read().split()[0])
    top = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/%s/statm" % pid) as f:
                rss = int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
            with open("/proc/%s/comm" % pid) as f:
                top.append({"pid": int(pid), "rss_mib": round(rss / 2**20), "command": f.read().strip()})
        except OSError:  # it exited meanwhile
            pass
    return {
        "memory": {"total_gib": gib("MemTotal"), "free_percent": round(100 * kib["MemAvailable"] / kib["MemTotal"]),
                   "available_gib": gib("MemAvailable"), "swap_total_gib": gib("SwapTotal"),
                   "swap_free_gib": gib("SwapFree")},
        "uptime_hours": round(up / 3600, 1),
        "top_memory_processes": sorted(top, key=lambda p: -p["rss_mib"])[:8],
    }


def _health_mac():
    _, vm, _ = sh(["vm_stat"])
    page = int(re.search(r"page size of (\d+) bytes", vm).group(1))
    pages = {k.strip().strip('"'): int(v) for k, v in re.findall(r"^([^:]+):\s+(\d+)\.", vm, re.M)}
    gib = lambda k: round(pages.get(k, 0) * page / 2**30, 2)
    _, mp, _ = sh(["memory_pressure"], timeout=30)
    free_pct = re.search(r"free percentage: (\d+)%", mp)
    boot = int(re.search(r"sec = (\d+)", sh(["sysctl", "-n", "kern.boottime"])[1]).group(1))
    top = []
    for line in sh(["ps", "-axm", "-o", "pid=,rss=,comm="])[1].splitlines()[:8]:
        pid, rss, comm = line.split(None, 2)
        top.append({"pid": int(pid), "rss_mib": round(int(rss) / 1024), "command": os.path.basename(comm)})
    return {
        "memory": {"total_gib": round(int(sh(["sysctl", "-n", "hw.memsize"])[1]) / 2**30, 1),
                   "free_percent": int(free_pct.group(1)) if free_pct else None,
                   "active_gib": gib("Pages active"), "wired_gib": gib("Pages wired down"),
                   "compressed_gib": gib("Pages occupied by compressor"), "free_gib": gib("Pages free"),
                   "swap": sh(["sysctl", "-n", "vm.swapusage"])[1].strip()},
        "uptime_hours": round((time.time() - boot) / 3600, 1),
        "top_memory_processes": top,
    }


def tail_file(path, lines):
    with open_log(path) as f:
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
        raise Refuse("Unknown service %r. Known: %s" % (label, ", ".join(SERVICES)))
    logs = SERVICES[label]
    if not logs:
        raise Fail("%s has no log file configured." % label)
    which = which or sorted(logs)[0]
    if which not in logs:
        raise Refuse("%s logs: %s" % (label, ", ".join(sorted(logs))))
    lines = max(1, min(int(a.get("lines", 100)), 500))
    if logs[which] == "@manager":
        raw, about = svc_log(svc(label, SPECS[label]), lines), {"source": "journal or container output"}
    else:
        path = os.path.join(HOME, logs[which])  # an absolute path stays as it is
        raw, st = tail_file(path, lines), os.stat(path)
        about = {"path": path, "size_kib": st.st_size // 1024,
                 "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}
    # Redact BEFORE filtering, or `contains` could be used to guess a secret one character at a time.
    out = redact_lines(raw)
    if SPECS[label].get("minecraft"):  # set by config.py for the server in [minecraft]
        out = [clean(l) for l in out]
    grep = a.get("contains")
    if grep:
        out = [l for l in out if grep.lower() in l.lower()]
    return dict(about, lines=out)


def restart(a):
    label = a.get("service")
    if label not in RESTARTABLE:
        raise Refuse("%s is not restartable from this tool. Allowed: %s" % (label, ", ".join(sorted(RESTARTABLE))))
    svc_restart(svc(label, SPECS[label]))
    time.sleep(3)
    return {"restarted": label, "now": job_state(label)}


def health_check(_):
    if not PING_URL:
        raise Fail("No [host].ping_url configured.")
    try:
        with urllib.request.urlopen(PING_URL, timeout=5) as r:
            status, raw = r.status, r.read(20000)
    except urllib.error.HTTPError as exc:  # it answered, just not with a 200
        status, raw = exc.code, exc.read(20000)
    except Exception as exc:
        return {"reachable": False, "error": "%s: %s" % (type(exc).__name__, exc)}
    text = raw.decode("utf-8", "replace")
    body = "\n".join(redact_lines(text.splitlines()))[:2000]
    if body == text:  # nothing to hide, so JSON can stay structured
        try:
            body = json.loads(text)
        except ValueError:
            pass
    return {"reachable": True, "http_status": status, "body": body}


def backup_status(_):
    label = BACKUP.get("service") or BACKUP.get("label")  # `label` was the name before 0.2
    if not label or not BACKUP.get("log"):
        raise Fail("No [host.backup] service/log configured.")
    out = {"job": job_state(label), "schedule": BACKUP.get("schedule"), "log_modified": None, "log_tail": []}
    if BACKUP["log"] == "@manager":
        out["log_tail"] = redact_lines(svc_log(svc(label, SPECS.get(label) or {}), 25))
        return out
    path = os.path.join(HOME, BACKUP["log"])
    if os.path.exists(path):
        out["log_tail"] = redact_lines(tail_file(path, 25))
        out["log_modified"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.stat(path).st_mtime))
    return out


def check(_):
    """For `homelab-mcp doctor`: can each service be found, each log read, and each allowed restart done?"""
    out = []
    for label, spec in SPECS.items():
        found, issues = None, []
        try:
            s = svc(label, spec)
            st = svc_state(s)
            found = st["state"]
            if st["running"] is None:
                issues.append("%s does not know %s" % (s["manager"], s["unit"]))
            elif label in RESTARTABLE:
                why = "it is disabled in %s" % s["manager"] if st["disabled"] else svc_restart_problem(s)
                if why:
                    issues.append("restart: " + why)
        except Fail as exc:
            issues.append(str(exc))
        for name in SERVICES[label]:
            try:
                tail_log({"service": label, "log": name, "lines": 1})
            except (Fail, OSError) as exc:
                issues.append("log %s: %s" % (name, exc))
        out.append({"label": label, "state": found, "problems": issues})
    return {"python": "%d.%d" % sys.version_info[:2], "system": sys.platform, "services": out}


ACTIONS = {"check": check, "services": services, "health": health, "tail_log": tail_log, "restart": restart,
           "health_check": health_check, "backup_status": backup_status}


def dispatch(req):
    return run_action(ACTIONS, req)
