# Runs ON the server, sent ahead of every helper by homelab_mcp.common.run_remote (Python 3.9, stdlib only).
# One interface over launchd, systemd and Docker. Unit names come from the config, never from the model.
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys

UID = os.getuid() if hasattr(os, "getuid") else 0  # always set on a server; lets tests import this on Windows
MANAGERS = ("launchd", "systemd", "docker")
UNIT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]*$")  # can't start with "-", so it is never read as an option
# A non-interactive SSH session has a short PATH that misses Homebrew and Docker Desktop.
ENV = dict(os.environ, PATH=os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/local/bin:/opt/homebrew/bin:/usr/sbin:/sbin")
ENV.setdefault("XDG_RUNTIME_DIR", "/run/user/%d" % UID)  # systemctl --user needs it


class Fail(Exception):
    """Something went wrong. The message goes back to the model."""


class Refuse(Fail):
    """A safety rule said no. Logged as a refusal by the client."""


def run_action(actions, req):
    try:
        return {"ok": actions[req["action"]](req.get("args") or {})}
    except Refuse as exc:
        return {"error": str(exc), "refused": True}
    except Fail as exc:
        return {"error": str(exc)}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def sh(args, timeout=20, merge=False):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT if merge else subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=timeout, env=ENV)
    except FileNotFoundError:
        raise Fail("%s is not installed on the server." % args[0])
    except subprocess.TimeoutExpired:
        raise Fail("%s did not answer within %d s." % (args[0], timeout))
    return p.returncode, p.stdout.decode("utf-8", "replace"), (p.stderr or b"").decode("utf-8", "replace")


RELOGIN = " (then log out and back in, and restart your MCP client)"


def user():
    import pwd
    return pwd.getpwuid(UID).pw_name


def docker_fail(err):
    if "permission denied" in err.lower():
        return Fail("This user can't use Docker. Run on the server: sudo usermod -aG docker %s%s. That is close to "
                    "root access: see SECURITY.md" % (user(), RELOGIN))
    return Fail("docker failed: %s" % err.strip()[-300:])


def svc(name, spec):
    """Normalise one config entry to {name, manager, unit, user}."""
    manager = spec.get("manager") or ("launchd" if sys.platform == "darwin" else "systemd")
    unit = spec.get("unit") or name
    if manager not in MANAGERS:
        raise Fail("%s: manager must be one of %s, not %r." % (name, ", ".join(MANAGERS), manager))
    if not isinstance(unit, str) or not UNIT.match(unit):
        raise Fail("%s: %r is not a valid unit name." % (name, unit))
    return {"name": name, "manager": manager, "unit": unit, "user": bool(spec.get("user"))}


def _systemctl(s, *args):
    return ["systemctl"] + (["--user"] if s["user"] else []) + list(args)


def svc_state(s):
    """state, pid and last exit status, plus `running`: True, False, or None when the manager doesn't know the unit."""
    if s["manager"] == "launchd":
        code, out, _ = sh(["launchctl", "list", s["unit"]])
        pid, last = re.search(r'"PID" = (\d+);', out), re.search(r'"LastExitStatus" = (-?\d+);', out)
        _, dis, _ = sh(["launchctl", "print-disabled", "gui/%d" % UID])
        disabled = {m.group(1) for m in re.finditer(r'"([^"]+)" => (?:disabled|true)', dis)}
        return {"state": "not loaded" if code else "running" if pid else "loaded, not running",
                "running": None if code else bool(pid), "pid": int(pid.group(1)) if pid else None,
                "last_exit_status": int(last.group(1)) if last else None, "disabled": s["unit"] in disabled}
    if s["manager"] == "systemd":
        code, out, err = sh(_systemctl(s, "show", s["unit"], "--property",
                                       "LoadState,ActiveState,SubState,MainPID,ExecMainStatus"))
        if code:
            raise Fail("systemctl failed: %s" % err.strip()[-300:])
        p = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        known = p.get("LoadState") not in ("not-found", None)
        return {"state": "%s (%s)" % (p.get("ActiveState"), p.get("SubState")) if known else "not found",
                "running": p.get("ActiveState") not in ("inactive", "failed") if known else None,
                "pid": int(p.get("MainPID") or 0) or None, "last_exit_status": int(p.get("ExecMainStatus") or 0),
                "disabled": p.get("LoadState") == "masked"}
    code, out, err = sh(["docker", "container", "inspect", "--format", "{{json .State}}", s["unit"]])
    if code:
        if "no such container" in err.lower():
            return {"state": "not found", "running": None, "pid": None, "last_exit_status": None, "disabled": False}
        raise docker_fail(err)
    st = json.loads(out)
    health = (st.get("Health") or {}).get("Status")
    return {"state": st.get("Status", "unknown") + (" (%s)" % health if health else ""),
            "running": st.get("Status") not in ("created", "exited", "dead"), "pid": st.get("Pid") or None,
            "last_exit_status": st.get("ExitCode"), "disabled": False}


def svc_restart(s):
    st = svc_state(s)
    if st["running"] is None:
        raise Fail("%s: %s does not know %s." % (s["name"], s["manager"], s["unit"]))
    if st["disabled"]:
        raise Refuse("%s is disabled in %s; enable it deliberately first." % (s["name"], s["manager"]))
    if s["manager"] == "launchd":
        cmd = ["launchctl", "kickstart", "-k", "gui/%d/%s" % (UID, s["unit"])]
    elif s["manager"] == "systemd":
        cmd = _systemctl(s, "restart", s["unit"])
        if UID and not s["user"]:
            cmd = ["sudo", "-n"] + cmd  # needs a sudoers rule for exactly this command (see the README)
    else:
        cmd = ["docker", "restart", s["unit"]]
    code, out, err = sh(cmd, timeout=75)
    if code:
        raise Fail("Restart failed (%s): %s" % (" ".join(cmd), (err or out).strip()[-300:]))


def _sudo_without_password(unit):
    code, _, _ = sh(["sudo", "-n", "-l", "systemctl", "restart", unit])
    if code:
        return False
    # Allowed, but maybe only with a password, which nobody is there to type. The last matching rule wins.
    _, rules, _ = sh(["sudo", "-n", "-l"])
    if "!authenticate" in rules:
        return True
    tail, free = " restart " + unit, False
    systemctl = os.path.realpath(shutil.which("systemctl", path=ENV["PATH"]) or "/usr/bin/systemctl")
    for line in rules.splitlines():
        m = re.match(r"\s*\(([^:)]*)[^)]*\)\s*(.*)", line)
        if not m or not {"root", "ALL"} & {u.strip() for u in m.group(1).split(",")}:
            continue  # a rule for running things as some other user
        nopass = False
        for part in m.group(2).split(", "):
            while True:
                tag = re.match(r"([A-Z_]+):\s*", part)
                if not tag:
                    break
                nopass = {"NOPASSWD": True, "PASSWD": False}.get(tag.group(1), nopass)
                part = part[tag.end():]
            path, _, args = part.partition(" ")  # /bin/systemctl and /usr/bin/systemctl can be the same file
            if part == "ALL" or (os.path.realpath(path) == systemctl and (not args or fnmatch.fnmatchcase(tail, " " + args))):
                free = nopass
    return free


def svc_restart_problem(s):
    """Why a restart would fail, without doing one. None if it should work."""
    if s["manager"] == "systemd" and UID and not s["user"]:
        if not _sudo_without_password(s["unit"]):
            return ("sudo won't allow it. Run `sudo visudo -f /etc/sudoers.d/homelab-mcp` on the server and add: "
                    "%s ALL=(root) NOPASSWD: %s restart %s" % (
                        user(), shutil.which("systemctl", path=ENV["PATH"]), s["unit"]))
    return None


def svc_log(s, lines):
    """The manager's own log for a unit: the systemd journal, or a container's output."""
    if s["manager"] == "systemd":
        code, out, err = sh(["journalctl"] + (["--user"] if s["user"] else []) +
                            ["--unit", s["unit"], "--lines", str(lines), "--no-pager", "--output", "short-iso"])
        if "not seeing messages from other users" in err:
            raise Fail("This user can't read the system journal; run on the server: sudo usermod -aG systemd-journal %s%s" % (user(), RELOGIN))
    elif s["manager"] == "docker":
        # containers log to both streams; merging them keeps the lines in order
        code, out, _ = sh(["docker", "logs", "--tail", str(lines), s["unit"]], merge=True)
        err = out
    else:
        raise Fail("launchd keeps no log of its own; list the job's log files instead.")
    if code:
        raise Fail("Reading the log failed: %s" % err.strip()[-300:])
    return out.splitlines()[-lines:]


def open_log(path):
    # A service that can write to its log folder could swap the log for a link to some other file.
    if os.path.islink(path):
        raise Refuse("%s is a symbolic link; list the real path in the config instead." % path)
    if not os.path.isfile(path):
        raise Fail("%s does not exist." % path)
    try:
        return os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb")
    except PermissionError:
        import grp
        st = os.stat(path)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:  # common with container bind mounts
            group = str(st.st_gid)
        # Only the usual log groups: joining another one (lxd, disk, wheel...) can amount to root. macOS has no usermod.
        if st.st_mode & 0o040 and group in ("adm", "syslog", "log", "logs") and sys.platform != "darwin":
            raise Fail("This user can't read %s. Run on the server: sudo usermod -aG %s %s%s" % (path, group, user(), RELOGIN))
        raise Fail("This user can't read %s (mode %s, group %s). Change its permissions, or leave it out."
                   % (path, oct(st.st_mode & 0o777)[2:], group))


def docker_port(s, port):
    """Where a container's port is reachable on this machine: (address, port). Never a guess: another container
    may be using the same number."""
    code, out, err = sh(["docker", "container", "inspect", "--format",
                         "{{json .NetworkSettings.Ports}}\n{{.HostConfig.NetworkMode}}", s["unit"]])
    if code:
        raise docker_fail(err)
    ports, mode = out.strip().split("\n")
    if mode == "host":
        return "127.0.0.1", port
    for b in (json.loads(ports) or {}).get("%d/tcp" % port) or []:
        return ("127.0.0.1" if b.get("HostIp") in ("", "0.0.0.0", "::", None) else b["HostIp"]), int(b["HostPort"])
    raise Fail("Container %s doesn't publish port %d. Publish it on 127.0.0.1 so it can be checked." % (s["unit"], port))
