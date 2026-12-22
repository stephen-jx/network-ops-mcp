"""MCP server for network device operations.

Run with stdio (default) or Streamable HTTP:
    NETWORK_OPS_MOCK=true network-ops-mcp
    NETWORK_OPS_TRANSPORT=streamable-http network-ops-mcp
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from .config import DeviceConfig, Settings, load_settings
from .drivers import Driver, MockDriver, SSHDriver, mock_devices, running_config_text
from .parsers import (
    parse_arp,
    parse_cpu,
    parse_interface_detail,
    parse_interfaces,
    parse_logs,
    parse_memory,
    parse_ping,
    parse_routes,
    parse_version,
)

# MCP stdio transport requires stdout to contain only JSON-RPC messages.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("network_ops_mcp")

NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
IFACE_RE = re.compile(r"^[A-Za-z0-9/.:_-]+$")
TARGET_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

DANGEROUS_COMMAND_PATTERNS = [
    r"\breload\b",
    r"\breboot\b",
    r"\berase\b",
    r"\bdelete\b",
    r"\bformat\b",
    r"\bfactory\b",
    r"\breset\s+saved(?:-configuration)?\b",
    r"\bshutdown\b",
    r"\bkill\b",
    r"\brestart\b",
    r"\bpoweroff\b",
    r"\bdebug\b",
    r"\bexecute\s+reboot\b",
    r"\bexecute\s+shutdown\b",
    r"\bexecute\s+factoryreset\b",
    r"\bdelete-all\b",
    r"\brestore\s+config\b",
]

settings: Settings = load_settings()
if settings.mock_mode and not settings.devices:
    settings.devices = mock_devices()

driver: Driver = MockDriver(settings.devices) if settings.mock_mode else SSHDriver(settings.command_timeout)
mcp = MCPServer("network-ops-mcp", version="0.1.0")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_name(value: str, label: str, pattern: re.Pattern[str] = NAME_RE) -> str:
    if not value or not pattern.fullmatch(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def _device(name: str) -> DeviceConfig:
    _require_name(name, "device name")
    device = settings.devices.get(name)
    if device is None:
        known = ", ".join(sorted(settings.devices)) or "(none)"
        raise ValueError(f"Unknown device {name!r}. Available: {known}")
    return device


def _audit(action: str, detail: str) -> None:
    entry = f"{datetime.now(timezone.utc).isoformat()}  {action}  {detail}\n"
    settings.backup_dir.mkdir(parents=True, exist_ok=True)
    with (settings.backup_dir / "audit.log").open("a", encoding="utf-8") as fh:
        fh.write(entry)
    logger.info("%s %s", action, detail)


def _show(device: DeviceConfig, key: str, **params: Any) -> str:
    return driver.show(device, key, **params)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def list_devices() -> dict[str, Any]:
    """List all configured network devices (never exposes credentials)."""
    return {
        "mode": "mock" if settings.mock_mode else "ssh",
        "allow_write": settings.allow_write,
        "count": len(settings.devices),
        "devices": [d.to_public_dict() for d in settings.devices.values()],
    }


@mcp.tool()
def get_device_info(device: str) -> dict[str, Any]:
    """Get hostname, software version, model, serial and uptime of a device."""
    dev = _device(device)
    return {
        "device": dev.name,
        "host": dev.host,
        "vendor": dev.vendor,
        "site": dev.site,
        "info": parse_version(dev.device_type, _show(dev, "version")),
    }


@mcp.tool()
def get_interface_status(device: str, interface: str | None = None) -> dict[str, Any]:
    """Get status summary of all interfaces, or a single interface when specified."""
    dev = _device(device)
    if interface is not None:
        _require_name(interface, "interface name", IFACE_RE)
    items = parse_interfaces(dev.device_type, _show(dev, "interfaces"))
    if interface:
        items = [i for i in items if i["name"].lower() == interface.lower()]
    return {
        "device": dev.name,
        "count": len(items),
        "up": sum(1 for i in items if i.get("status") == "up" and i.get("protocol") == "up"),
        "down": sum(1 for i in items if i.get("status") != "up" or i.get("protocol") != "up"),
        "interfaces": items,
    }


@mcp.tool()
def get_interface_details(device: str, interface: str) -> dict[str, Any]:
    """Get detailed counters, speed, duplex and errors for one interface."""
    dev = _device(device)
    iface = _require_name(interface, "interface name", IFACE_RE)
    return {
        "device": dev.name,
        "details": parse_interface_detail(
            dev.device_type, _show(dev, "interface_detail", interface=iface), iface
        ),
    }


@mcp.tool()
def get_system_resources(device: str) -> dict[str, Any]:
    """Get CPU and memory utilization of a device."""
    dev = _device(device)
    return {
        "device": dev.name,
        "cpu": parse_cpu(dev.device_type, _show(dev, "cpu")),
        "memory": parse_memory(dev.device_type, _show(dev, "memory")),
    }


@mcp.tool()
def get_route_table(device: str, destination: str | None = None) -> dict[str, Any]:
    """Get the IP routing table, optionally filtered by destination prefix."""
    dev = _device(device)
    routes = parse_routes(dev.device_type, _show(dev, "routes"))
    if destination:
        prefix = _require_name(destination, "destination prefix", re.compile(r"^[0-9./]+$"))
        routes = [r for r in routes if r["destination"].startswith(prefix)]
    return {"device": dev.name, "count": len(routes), "routes": routes}


@mcp.tool()
def get_arp_table(device: str, ip: str | None = None) -> dict[str, Any]:
    """Get ARP entries, optionally filtered by IP address."""
    dev = _device(device)
    entries = parse_arp(dev.device_type, _show(dev, "arp"))
    if ip:
        _require_name(ip, "IP address", re.compile(r"^[0-9.]+$"))
        entries = [e for e in entries if e["ip"] == ip]
    return {"device": dev.name, "count": len(entries), "entries": entries}


@mcp.tool()
def get_device_logs(device: str, lines: int = 50, keyword: str | None = None) -> dict[str, Any]:
    """Get recent device log lines, optionally filtered by keyword."""
    dev = _device(device)
    lines = max(1, min(int(lines), 500))
    return {
        "device": dev.name,
        "lines": parse_logs(_show(dev, "logs", lines=200), lines=lines, keyword=keyword),
    }


@mcp.tool()
def check_connectivity(
    device: str, target: str, count: int = 4, traceroute: bool = False
) -> dict[str, Any]:
    """Run ping (or traceroute) from a network device to a target IP/host."""
    dev = _device(device)
    addr = _require_name(target, "target address", TARGET_RE)
    count = max(1, min(int(count), 20))
    if traceroute:
        raw = _show(dev, "traceroute", target=addr)
        return {"device": dev.name, "mode": "traceroute", "target": addr, "output": raw.strip()}
    raw = _show(dev, "ping", target=addr, count=count)
    return {"device": dev.name, "mode": "ping", "target": addr, **parse_ping(raw)}


@mcp.tool()
def backup_config(device: str) -> dict[str, Any]:
    """Fetch the running configuration and save a timestamped local backup."""
    dev = _device(device)
    raw = (
        running_config_text(dev)
        if settings.mock_mode
        else _show(dev, "running_config")
    )
    settings.backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = settings.backup_dir / f"{dev.name}_{stamp}.cfg"
    path.write_text(raw, encoding="utf-8")
    _audit("BACKUP", f"{dev.name} -> {path}")
    return {
        "device": dev.name,
        "backup_path": str(path),
        "bytes": len(raw.encode("utf-8")),
        "lines": len(raw.splitlines()),
    }


@mcp.tool()
def diagnose_device(device: str) -> dict[str, Any]:
    """Run a read-only health check: interfaces, errors, CPU, memory and logs."""
    dev = _device(device)
    findings: list[dict[str, str]] = []

    ifaces = parse_interfaces(dev.device_type, _show(dev, "interfaces"))
    for item in ifaces:
        if item.get("status") == "up" and item.get("protocol") != "up":
            findings.append({"severity": "warning", "category": "interface", "message": f"{item['name']} is up/down (protocol down)"})
        if item.get("admin_up") is False:
            findings.append({"severity": "info", "category": "interface", "message": f"{item['name']} is administratively down"})
        if (item.get("in_errors") or 0) > 0 or (item.get("out_errors") or 0) > 0:
            findings.append({"severity": "warning", "category": "errors", "message": f"{item['name']} has input errors={item.get('in_errors')}, output errors={item.get('out_errors')}"})

    cpu = parse_cpu(dev.device_type, _show(dev, "cpu"))
    cpu_pct = cpu.get("five_seconds_pct") or cpu.get("one_minute_pct")
    if cpu_pct is not None and cpu_pct >= 75:
        findings.append({"severity": "critical", "category": "cpu", "message": f"CPU utilization high: {cpu_pct}%"})

    mem = parse_memory(dev.device_type, _show(dev, "memory"))
    mem_pct = mem.get("utilization_pct")
    if mem_pct is not None and mem_pct >= 80:
        findings.append({"severity": "critical", "category": "memory", "message": f"Memory utilization high: {mem_pct}%"})

    logs = parse_logs(_show(dev, "logs", lines=200), lines=200)
    for line in logs:
        if re.search(r"DOWN|ERROR|HIGH|DROP|FAIL|FLAP", line, re.I):
            findings.append({"severity": "info", "category": "log", "message": line})

    severity_order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    return {
        "device": dev.name,
        "status": "unhealthy" if any(f["severity"] in {"critical", "warning"} for f in findings) else "healthy",
        "interface_count": len(ifaces),
        "cpu": cpu,
        "memory": mem,
        "findings": findings,
    }


@mcp.tool()
def apply_config_commands(
    device: str, commands: list[str], confirm: bool = False
) -> dict[str, Any]:
    """Apply configuration commands. Requires NETWORK_OPS_ALLOW_WRITE=true and confirm=true.

    Destructive commands (reload, erase, shutdown, delete, etc.) are always blocked.
    """
    dev = _device(device)
    if not settings.allow_write:
        return {
            "ok": False,
            "error": "Write operations are disabled. Set NETWORK_OPS_ALLOW_WRITE=true to enable.",
        }
    if not confirm:
        return {"ok": False, "error": "Set confirm=true to execute configuration changes."}
    if not commands or len(commands) > 50:
        raise ValueError("commands must contain between 1 and 50 entries")

    for cmd in commands:
        if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > 500:
            return {"ok": False, "error": f"Invalid command: {cmd!r}"}
        for pattern in DANGEROUS_COMMAND_PATTERNS:
            if re.search(pattern, cmd, re.I):
                return {
                    "ok": False,
                    "error": f"Blocked dangerous command: {cmd!r} (matched {pattern})",
                }

    _audit("CONFIG", f"{dev.name} commands={commands}")
    output = driver.configure(dev, commands)
    return {"ok": True, "device": dev.name, "commands": commands, "output": output}


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------


@mcp.resource("network://devices")
def devices_resource() -> str:
    """Device inventory in JSON (credentials excluded)."""
    return json.dumps(
        [d.to_public_dict() for d in settings.devices.values()],
        ensure_ascii=False,
        indent=2,
    )


@mcp.resource("network://backups")
def backups_resource() -> str:
    """List of local configuration backups."""
    if not settings.backup_dir.is_dir():
        return json.dumps({"backups": []}, ensure_ascii=False)
    files = sorted(p.name for p in settings.backup_dir.glob("*.cfg"))
    return json.dumps({"backup_dir": str(settings.backup_dir), "backups": files}, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------


@mcp.prompt()
def troubleshoot_interface(device: str, interface: str) -> str:
    """Structured workflow for troubleshooting a network interface."""
    return f"""请按以下步骤排查设备 {device} 的接口 {interface}：
1. 调用 get_interface_status 确认物理状态与协议状态（up/down、admin down）。
2. 调用 get_interface_details 查看 speed/duplex、input errors、CRC、drops 及最后收发时间。
3. 调用 get_device_logs（keyword 可用接口名）查找链路抖动、错误或 CAR 丢包记录。
4. 若为二层/三层问题，结合 get_arp_table 与 get_route_table 核对邻居与路由。
5. 给出可能根因（线缆/光模块、速率双工不匹配、对端配置、拥塞）与建议动作；
   任何配置变更都必须先向用户确认，不得自动执行。"""


@mcp.prompt()
def investigate_connectivity(source_device: str, target: str) -> str:
    """Structured workflow for investigating network reachability."""
    return f"""请排查从 {source_device} 到 {target} 的连通性：
1. 调用 check_connectivity 执行 ping 并记录丢包率与 RTT。
2. 若不通，调用 check_connectivity(traceroute=true) 定位中断跳数。
3. 调用 get_route_table 检查去往 {target} 的路由是否存在、下一跳是否正确。
4. 调用 get_arp_table 检查下一跳 ARP 是否解析成功。
5. 调用诊断相关接口状态与日志，汇总结论并给出下一步建议。"""


@mcp.prompt()
def daily_health_check() -> str:
    """Daily read-only inspection workflow across all devices."""
    return """请对清单中所有设备执行日常只读巡检：
1. 调用 list_devices 获取设备清单。
2. 对每台设备调用 diagnose_device，汇总 critical / warning 项。
3. 对异常设备进一步调用 get_interface_details 或 get_device_logs 定位细节。
4. 调用 backup_config 备份所有设备配置并列出备份路径。
5. 输出按严重级别排序的巡检报告，标注需要人工介入的设备；不要执行任何配置变更。"""


def main() -> None:
    transport = os.environ.get("NETWORK_OPS_TRANSPORT", "stdio")
    logger.info(
        "starting network-ops-mcp mode=%s devices=%d transport=%s",
        "mock" if settings.mock_mode else "ssh",
        len(settings.devices),
        transport,
    )
    mcp.run(transport=transport)  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
