"""CLI command mapping for Huawei VRP / YunShan OS, H3C Comware, Fortinet FortiOS and Sangfor AF."""

from __future__ import annotations

HUAWEI = {
    "version": "display version",
    "interfaces": "display interface brief",
    "interface_detail": "display interface {interface}",
    "cpu": "display cpu-usage",
    "memory": "display memory-usage",
    "routes": "display ip routing-table",
    "arp": "display arp",
    "mac": "display mac-address",
    "logs": "display logbuffer",
    "ping": "ping -c {count} {target}",
    "traceroute": "tracert {target}",
    "running_config": "display current-configuration",
}

# YunShan OS (云杉 OS) shares VRP's display command set; the substantive differences
# are the `display version` banner, `[~]/[*]` prompts and two-phase commit (handled
# in parsers.py and drivers.py).
YUNSHAN = dict(HUAWEI)

COMWARE = {
    "version": "display version",
    "interfaces": "display interface brief",
    "interface_detail": "display interface {interface}",
    "cpu": "display cpu-usage",
    "memory": "display memory",
    "routes": "display ip routing-table",
    "arp": "display arp",
    "mac": "display mac-address",
    "logs": "display logbuffer",
    "ping": "ping -c {count} {target}",
    "traceroute": "tracert {target}",
    "running_config": "display current-configuration",
}

FORTINET = {
    "version": "get system status",
    "interfaces": "get system interface",
    "interface_detail": "diagnose hardware deviceinfo nic {interface}",
    "cpu": "get system performance status",
    "memory": "get system performance status",
    "routes": "get router info routing-table all",
    "arp": "get system arp",
    "logs": "execute log display",
    "ping": "execute ping {target}",
    "traceroute": "execute traceroute {target}",
    "running_config": "show full-configuration",
}

SANGFOR = {
    "version": "show system info",
    "interfaces": "show interface",
    "interface_detail": "show interface {interface}",
    "cpu": "show system info",
    "memory": "show system info",
    "routes": "show ip route",
    "arp": "show arp",
    "logs": "show log",
    "ping": "ping {target}",
    "traceroute": "traceroute {target}",
    "running_config": "show configuration",
}

# Only these netmiko device types are supported.
SUPPORTED_DEVICE_TYPES: dict[str, dict[str, str]] = {
    "huawei_vrp": HUAWEI,
    "huawei_yunshan": YUNSHAN,
    "hp_comware": COMWARE,
    "fortinet": FORTINET,
    "sangfor_af": SANGFOR,
}

DEFAULT_VENDOR = {
    "huawei_vrp": "huawei",
    "huawei_yunshan": "huawei",
    "hp_comware": "h3c",
    "fortinet": "fortinet",
    "sangfor_af": "sangfor",
}

# Commands that must be sent before the main command (e.g. FortiOS log filter).
PRE_COMMANDS: dict[tuple[str, str], list[str]] = {
    ("fortinet", "ping"): ["execute ping-options repeat-count {count}"],
    ("fortinet", "logs"): ["execute log filter view-lines {lines}"],
}


def commands_for(device_type: str) -> dict[str, str]:
    """Resolve command table from device_type."""
    key = device_type.strip().lower()
    table = SUPPORTED_DEVICE_TYPES.get(key)
    if table is None:
        supported = ", ".join(sorted(SUPPORTED_DEVICE_TYPES))
        raise ValueError(f"Unsupported device_type {device_type!r}. Supported: {supported}")
    return table


def render_command(device_type: str, key: str, **params: object) -> str:
    table = commands_for(device_type)
    template = table.get(key)
    if template is None:
        raise ValueError(f"Unsupported command key {key!r} for {device_type!r}")
    return template.format(**params)


def render_pre_commands(device_type: str, key: str, **params: object) -> list[str]:
    templates = PRE_COMMANDS.get((device_type.strip().lower(), key), [])
    return [t.format(**params) for t in templates]
