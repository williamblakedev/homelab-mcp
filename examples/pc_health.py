"""pc-health: temperatures, SMART, disks, storage errors and backup drive status for a Windows PC.

SMART counters are compared with a recorded per-disk baseline from [pc] in homelab.toml. SMART and the
LibreHardwareMonitor sensors need an elevated process.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from homelab_mcp.common import READ
from homelab_mcp.config import instructions, section


def _windows_env() -> dict:
    """MCP clients may start servers with a minimal environment (the Python SDK keeps ~12 vars). Without
    PSModulePath/windir, Storage cmdlets such as Get-Volume silently return nothing, so fill in defaults."""
    env = dict(os.environ)
    root = env.get("SYSTEMROOT") or env.get("SystemRoot") or r"C:\WINDOWS"
    env.setdefault("windir", root)
    env.setdefault("ProgramFiles", r"C:\Program Files")
    env.setdefault("ProgramData", r"C:\ProgramData")
    env.setdefault("PSModulePath", rf"{root}\system32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules")
    return env


def powershell_json(script: str, timeout: int = 60):
    """Run a Windows PowerShell script whose last output is ConvertTo-Json, and parse it."""
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
         "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
        capture_output=True, text=True, encoding="utf-8", timeout=timeout, stdin=subprocess.DEVNULL,
        env=_windows_env(),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ToolError(f"PowerShell failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    return json.loads(proc.stdout)


PC = section("pc")
SMARTCTL = PC.get("smartctl") or r"C:\Program Files\smartmontools\bin\smartctl.exe"
LHM_DLL = Path(PC.get("lhm_dll") or Path(os.environ.get("LOCALAPPDATA", "")) / (
    r"Microsoft\WinGet\Packages\LibreHardwareMonitor.LibreHardwareMonitor_Microsoft.Winget.Source_8wekyb3d8bbwe"
    r"\LibreHardwareMonitorLib.dll"))
BASELINE_DATE = PC.get("baseline_date", "the baseline")

# serial -> role and the raw SMART counters that should never rise.
DISKS = {
    serial: {"role": d.get("role", serial), "zero": list(d.get("zero") or []),
             "baseline": {int(k): v for k, v in (d.get("baseline") or {}).items()},
             "life_attr": d.get("life_attr"), "life_baseline": d.get("life_baseline")}
    for serial, d in (PC.get("disks") or {}).items()
}
# These two are interpolated into PowerShell, so they must be plain names.
_SAFE = re.compile(r"^[A-Za-z0-9._ -]*$")
BACKUP_DRIVE_SERIAL = PC.get("backup_drive_serial", "")
BACKUP_DEST = PC.get("backup_dest", "")
if not (_SAFE.fullmatch(BACKUP_DRIVE_SERIAL) and _SAFE.fullmatch(BACKUP_DEST)):
    raise SystemExit("[pc].backup_drive_serial / backup_dest may only contain letters, digits, '.', '_', '-' and spaces")
TEMP_LIMITS = dict(PC.get("temp_limits") or {"CPU Package": 90, "GPU Hot Spot": 95})

mcp = MCPServer(
    "pc-health",
    instructions=instructions("pc", (
        f"Hardware health for this Windows PC. SMART flags are relative to the {BASELINE_DATE} baseline; any "
        "new flag or storahci 129 / disk 157 events mean back that disk up before it gets worse."
    )),
)


def _smart(dev: str, dtype: str = "ata") -> dict:
    p = subprocess.run([SMARTCTL, "-j", "-a", "-d", dtype, dev], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    j = json.loads(p.stdout or "{}")
    if not j.get("serial_number"):
        msgs = [m.get("string") for m in j.get("smartctl", {}).get("messages", [])]
        return {"device": dev, "error": "; ".join(filter(None, msgs)) or "no data (not elevated?)"}
    attrs = {a["id"]: a for a in j.get("ata_smart_attributes", {}).get("table", [])}
    serial = j["serial_number"]
    known = DISKS.get(serial, {})
    flags = []
    for aid in known.get("zero", []):
        if aid in attrs and attrs[aid]["raw"]["value"]:
            flags.append(f"{attrs[aid]['name']} (#{aid}) is {attrs[aid]['raw']['value']}, baseline 0")
    for aid, base in known.get("baseline", {}).items():
        if aid in attrs and attrs[aid]["raw"]["value"] > base:
            flags.append(f"{attrs[aid]['name']} (#{aid}) rose {base} -> {attrs[aid]['raw']['value']} since {BASELINE_DATE}")
    life = None
    if known.get("life_attr") in attrs:
        life = attrs[known["life_attr"]]["value"]
        if life < known["life_baseline"]:
            flags.append(f"life left fell {known['life_baseline']}% -> {life}%")
    if not j.get("smart_status", {}).get("passed", False):
        flags.insert(0, "SMART overall health FAILED")
    # Hours (9) and temperature (194) are packed vendor-specific raws; temp_c/power_on_hours carry them cleanly.
    watch = set(known.get("zero", [])) | set(known.get("baseline", {})) | {12}
    return {
        "device": dev, "model": j.get("model_name"), "serial": serial, "role": known.get("role", "unknown disk"),
        "passed": j.get("smart_status", {}).get("passed"), "temp_c": j.get("temperature", {}).get("current"),
        "power_on_hours": j.get("power_on_time", {}).get("hours"), "life_left_percent": life,
        "flags": flags,
        "attributes": {f"{a['id']} {a['name']}": a["raw"]["value"] for i, a in sorted(attrs.items()) if i in watch},
    }


@mcp.tool(annotations=READ)
def smart_report() -> dict:
    """SMART health for every disk smartctl can see, with counters that rose since the baseline flagged."""
    scan = subprocess.run([SMARTCTL, "--scan"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL).stdout
    devs = []  # "/dev/sda -d ata # ..." -> keep the type smartctl detected (USB drives are sat/scsi)
    for line in scan.splitlines():
        parts = line.split("#")[0].split()
        if parts and parts[0].startswith("/dev/"):
            dtype = parts[parts.index("-d") + 1] if "-d" in parts[:-1] else "auto"
            devs.append((parts[0], dtype))
    disks = [_smart(d, t) for d, t in devs]
    seen = {d.get("serial") for d in disks}
    missing = [v["role"] for s, v in DISKS.items() if s not in seen]
    return {"disks": disks, "missing_disks": missing,
            "any_flags": any(d.get("flags") or d.get("error") for d in disks) or bool(missing)}


@mcp.tool(annotations=READ)
def disks_and_volumes() -> dict:
    """Physical disks (serial, health, bus) and volumes with free space; flags low free space and missing disks."""
    data = powershell_json(
        "$d=Get-PhysicalDisk | Select-Object FriendlyName,SerialNumber,MediaType,BusType,"
        "@{n='Health';e={[string]$_.HealthStatus}},@{n='SizeGB';e={[math]::Round($_.Size/1GB)}};"
        "$v=Get-Volume | Where-Object DriveLetter | Select-Object @{n='Letter';e={[string]$_.DriveLetter}},"
        "FileSystemLabel,@{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}},@{n='SizeGB';e={[math]::Round($_.Size/1GB)}};"
        "@{disks=@($d);volumes=@($v)} | ConvertTo-Json -Depth 4")
    data["disks"] = [d for d in data.get("disks") or [] if d]
    data["volumes"] = [v for v in data.get("volumes") or [] if v]
    if not data["disks"] or not data["volumes"]:
        raise ToolError("Windows returned no disks/volumes (Storage module not loaded?)")
    warnings = []
    for v in data["volumes"]:
        if v["SizeGB"] and v["FreeGB"] / v["SizeGB"] < 0.05:
            warnings.append(f"{v['Letter']}: only {v['FreeGB']} GB free of {v['SizeGB']} GB")
    serials = {(d.get("SerialNumber") or "").strip() for d in data["disks"]}
    for s, info in DISKS.items():
        if s not in serials:
            warnings.append(f"missing: {info['role']}")
    data["backup_drive_connected"] = BACKUP_DRIVE_SERIAL in serials
    data["warnings"] = warnings
    return data


@mcp.tool(annotations=READ)
def temperatures() -> dict:
    """CPU, GPU, motherboard and drive temperatures, fan speeds and package power (takes ~3 s)."""
    if not LHM_DLL.exists():
        raise ToolError(f"LibreHardwareMonitorLib.dll not found at {LHM_DLL}")
    rows = powershell_json(
        f"Add-Type -Path '{LHM_DLL}'; $c=New-Object LibreHardwareMonitor.Hardware.Computer;"
        "$c.IsCpuEnabled=$true;$c.IsGpuEnabled=$true;$c.IsMotherboardEnabled=$true;$c.IsStorageEnabled=$true;"
        "$c.Open(); $out=@(); foreach($h in $c.Hardware){ $h.Update(); foreach($s in $h.SubHardware){$s.Update()};"
        " foreach($s in @($h.Sensors)+@($h.SubHardware|ForEach-Object{$_.Sensors})){"
        "  if(($s.SensorType -in 'Temperature','Fan','Power') -and $s.Name -notlike '*Distance to TjMax*'){"
        "   $out+=[pscustomobject]@{hw=$h.Name;type=[string]$s.SensorType;name=$s.Name;value=$s.Value} } } };"
        "$c.Close(); ConvertTo-Json -InputObject $out -Depth 3", timeout=90)
    out: dict[str, dict] = {}
    warnings = []
    for r in rows:
        if r["value"] is None:
            continue
        val = round(float(r["value"]), 1)
        if r["type"] == "Temperature" and val == 0:
            continue  # absent sensor (e.g. GPU Liquid/PLX)
        if r["type"] == "Temperature" and r["name"].startswith("CPU Core #"):
            continue  # Core Max / Package cover these
        out.setdefault(r["type"].lower(), {})[f"{r['hw'].strip()} / {r['name']}"] = val
        limit = TEMP_LIMITS.get(r["name"])
        if r["type"] == "Temperature" and limit and val >= limit:
            warnings.append(f"{r['name']} at {val} C (limit {limit} C)")
        if r["type"] == "Fan" and r["name"] == "CPU Fan" and val < 300:
            warnings.append(f"CPU fan reads {val} RPM")
    out["warnings"] = warnings
    return out


@mcp.tool(annotations=READ)
def storage_errors(days: int = 14) -> dict:
    """Storage-related System log events: storahci 129 (port resets), disk 7/51/153/157 (bad block, paging
    error, retried I/O, surprise removal): the usual warning signs before a disk drops off the bus."""
    days = max(1, min(days, 90))
    data = powershell_json(
        f"$since=(Get-Date).AddDays(-{days}); $ev=@();"
        "foreach($f in @(@{LogName='System';ProviderName='storahci';Id=129;StartTime=$since},"
        "@{LogName='System';ProviderName='disk';Id=7,51,153,157;StartTime=$since})){"
        " try{ $ev+=Get-WinEvent -FilterHashtable $f -ErrorAction Stop }catch{} };"
        "$rows=$ev | Sort-Object TimeCreated -Descending | Select-Object -First 50 @{n='time';e={$_.TimeCreated.ToString('s')}},"
        "@{n='source';e={$_.ProviderName}},Id,@{n='message';e={($_.Message -split \"`n\")[0].Trim()}};"
        "ConvertTo-Json -InputObject @($rows) -Depth 3")
    counts: dict[str, int] = {}
    for e in data:
        key = f"{e['source']} {e['Id']}"
        counts[key] = counts.get(key, 0) + 1
    return {"days": days, "counts": counts, "recent": data[:20]}


@mcp.tool(annotations=READ)
def backup_drive_status() -> dict:
    """Is the USB backup drive ([pc].backup_drive_serial) connected, where, and does [pc].backup_dest exist on it."""
    if not BACKUP_DRIVE_SERIAL:
        raise ToolError("Set [pc].backup_drive_serial in homelab.toml.")
    data = powershell_json(
        f"$disk=Get-Disk | Where-Object {{ $_.SerialNumber -and $_.SerialNumber.Trim() -eq '{BACKUP_DRIVE_SERIAL}' }};"
        "if(-not $disk){ @{connected=$false} | ConvertTo-Json; return };"
        "$vol=$disk | Get-Partition | Get-Volume | Where-Object DriveLetter | Select-Object -First 1;"
        "$letter=[string]$vol.DriveLetter;"
        f"$dest=\"$($letter):\\{BACKUP_DEST}\"; $exists=Test-Path $dest;"
        "@{connected=$true; letter=$letter; free_gb=[math]::Round($vol.SizeRemaining/1GB,1);"
        " size_gb=[math]::Round($vol.Size/1GB); dest=$dest; dest_exists=$exists;"
        " dest_modified=$(if($exists){(Get-Item $dest).LastWriteTime.ToString('s')}else{$null})} | ConvertTo-Json")
    return data


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
