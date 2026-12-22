"""Parse CLI text from Huawei VRP / YunShan OS, H3C Comware, Fortinet FortiOS and Sangfor AF."""

from __future__ import annotations

import re
from typing import Any

ARP_TYPE_WORDS = {"dynamic", "static", "d-0", "s-0", "m-0", "temp", "publish"}


def _percent(text: str) -> float | None:
    m = re.search(r"(\d+(?:\.\d+)?)\s*%", text)
    return float(m.group(1)) if m else None


# ---------------------------------------------------------------------------
# Huawei VRP / YunShan OS / H3C Comware
# ---------------------------------------------------------------------------


def _vrp_comware_version(device_type: str, raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if "YunShan OS" in raw:
        result["os_name"] = "YunShan OS"
    elif "VRP" in raw:
        result["os_name"] = "VRP"
    elif "Comware" in raw or device_type == "hp_comware":
        result["os_name"] = "Comware"
    m = re.search(r"Version\s+([0-9][^\s,\)]+)", raw)
    if m:
        result["software_version"] = m.group(1)
    m = re.search(r"(?:Huawei|H3C)\s+([A-Za-z0-9-]+)\s+uptime is", raw, re.I)
    if not m:
        m = re.search(r"\(([A-Za-z0-9*_-]+(?:\s+[A-Za-z0-9-]+)?)\s+V\d", raw)
    if m:
        result["model"] = m.group(1).strip()
    m = re.search(r"\(([A-Za-z0-9*_-]+)\s+(V\d{3}R\d{2}[A-Z0-9]*)\)", raw)
    if m:
        result["package_version"] = m.group(2)
    m = re.search(r"uptime is\s+(.+)", raw, re.I)
    if m:
        result["uptime"] = m.group(1).strip().rstrip(",")
    m = re.search(r"(?:ESN|Serial Number)\s*:\s*(\S+)", raw, re.I)
    if m:
        result["serial"] = m.group(1)
    result["vendor"] = "huawei" if device_type.startswith("huawei") else "h3c"
    result["raw_excerpt"] = raw.strip()[:600]
    return result


def _vrp_comware_interfaces(raw: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9/.:_-]+)\s+(up|down)\s+(up|down)\s+"
            r"([\d.]+%|-)\s+([\d.]+%|-)\s+(\d+|-)\s+(\d+|-)",
            line.strip(),
            re.I,
        )
        if m:
            interfaces.append(
                {
                    "name": m.group(1),
                    "status": m.group(2).lower(),
                    "protocol": m.group(3).lower(),
                    "in_util": m.group(4),
                    "out_util": m.group(5),
                    "in_errors": None if m.group(6) == "-" else int(m.group(6)),
                    "out_errors": None if m.group(7) == "-" else int(m.group(7)),
                }
            )
    return interfaces


def _vrp_comware_interface_detail(raw: str, interface: str) -> dict[str, Any]:
    info: dict[str, Any] = {"interface": interface}
    m = re.search(r"Current state\s*:\s*(UP|DOWN)", raw, re.I)
    if m:
        info["admin_state"] = m.group(1).lower()
    m = re.search(r"Line protocol state\s*:\s*(UP|DOWN)", raw, re.I)
    if m:
        info["line_protocol"] = m.group(1).lower()
    m = re.search(r"Description\s*:\s*(.+)", raw, re.I)
    if m:
        info["description"] = m.group(1).strip()
    m = re.search(r"Speed\s*:\s*([^\s,]+)", raw, re.I)
    if m:
        info["speed"] = m.group(1)
    m = re.search(r"Duplex\s*:\s*([^\s,]+)", raw, re.I)
    if m:
        info["duplex"] = m.group(1)
    m = re.search(r"IP Address\s*:\s*(\S+)", raw, re.I)
    if m:
        info["ip_address"] = m.group(1)
    for key, pattern in {
        "input_packets": r"Input\s*:\s*(\d+)\s+packets",
        "output_packets": r"Output\s*:\s*(\d+)\s+packets",
        "input_drops": r"(\d+)\s+input drops",
        "input_errors": r"(\d+)\s+input errors",
        "output_errors": r"(\d+)\s+output errors",
        "crc_errors": r"(\d+)\s+CRC",
    }.items():
        m = re.search(pattern, raw, re.I)
        if m:
            info[key] = int(m.group(1))
    m = re.search(r"Last input\s+([0-9:]+|never)", raw, re.I)
    if m:
        info["last_input"] = m.group(1)
    return info


def _vrp_comware_cpu(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    value = _percent(raw)
    if value is not None:
        result["five_seconds_pct"] = value
    m = re.search(r"Last\s+1\s+minute\s*:\s*([\d.]+)%", raw, re.I)
    if m:
        result["one_minute_pct"] = float(m.group(1))
    m = re.search(r"Last\s+5\s+minutes\s*:\s*([\d.]+)%", raw, re.I)
    if m:
        result["five_minutes_pct"] = float(m.group(1))
    if not result:
        result["raw_excerpt"] = raw.strip()[:400]
    return result


def _vrp_comware_memory(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    m = re.search(r"Memory [Uu]tilization(?: is)?\s*:?\s*([\d.]+)%", raw)
    if m:
        result["utilization_pct"] = float(m.group(1))
    for key in ("Total", "Used", "Free"):
        m = re.search(rf"{key}\s*:\s*(\d+\s*[MmKkGg])", raw)
        if m:
            result[key.lower()] = m.group(1)
    if not result:
        result["raw_excerpt"] = raw.strip()[:400]
    return result


def _vrp_comware_routes(raw: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(
            r"^(\d+\.\d+\.\d+\.\d+/\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)",
            line.strip(),
        )
        if m:
            routes.append(
                {
                    "destination": m.group(1),
                    "protocol": m.group(2).lower(),
                    "ad": int(m.group(3)),
                    "metric": int(m.group(4)),
                    "flags": m.group(5),
                    "next_hop": m.group(6),
                    "interface": m.group(7),
                }
            )
    return routes


def _vrp_comware_arp(raw: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F.:-]+)\s+(.+)$", line.strip())
        if not m:
            continue
        tokens = m.group(3).split()
        iface = next((t for t in tokens if "/" in t or t.lower().startswith("vlan")), None)
        if iface is None:
            candidates = [
                t for t in tokens if t.lower() not in ARP_TYPE_WORDS and not t.isdigit()
            ]
            iface = candidates[-1] if candidates else ""
        entries.append({"ip": m.group(1), "mac": m.group(2), "interface": iface})
    return entries


# ---------------------------------------------------------------------------
# Fortinet FortiOS
# ---------------------------------------------------------------------------


def _fortinet_version(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {"vendor": "fortinet"}
    m = re.search(r"^Version:\s*(\S+)\s+v([\d.]+)", raw, re.M)
    if m:
        result["model"] = m.group(1)
        result["software_version"] = m.group(2)
    m = re.search(r"Serial-Number:\s*\"?([^\"\s]+)", raw, re.I)
    if m:
        result["serial"] = m.group(1)
    m = re.search(r"System uptime:\s*(.+)", raw, re.I)
    if m:
        result["uptime"] = m.group(1).strip()
    m = re.search(r"Hostname:\s*(\S+)", raw, re.I)
    if m:
        result["hostname"] = m.group(1)
    result["raw_excerpt"] = raw.strip()[:600]
    return result


def _fortinet_interfaces(raw: str) -> list[dict[str, Any]]:
    """Parse ``get system interface`` block format (== [ port1 ] ...)."""
    interfaces: list[dict[str, Any]] = []
    blocks = re.split(r"(?m)^\s*==\s*\[\s*([^\]]+)\s*\]\s*=?\s*$", raw)
    for i in range(1, len(blocks), 2):
        name, body = blocks[i].strip(), blocks[i + 1]
        item: dict[str, Any] = {"name": name}
        for key in ("status", "link", "ip", "speed", "duplex", "mac"):
            m = re.search(rf"^\s*{key}\s*:\s*(.+)$", body, re.M | re.I)
            if m:
                item[key] = m.group(1).strip()
        item["status"] = item.get("status", "unknown").lower()
        item["protocol"] = item.get("link", "unknown").lower()
        interfaces.append(item)
    return interfaces


def _fortinet_interface_detail(raw: str, interface: str) -> dict[str, Any]:
    info: dict[str, Any] = {"interface": interface}
    for key, pattern in {
        "speed": r"Speed\s*:\s*([^\s,]+)",
        "duplex": r"Duplex\s*:\s*([^\s,]+)",
        "link_status": r"Link [Ss]tatus\s*:\s*(\S+)",
        "mac": r"MAC(?: Address)?\s*:\s*([0-9a-fA-F:.-]+)",
        "rx_packets": r"RX packets\s*:\s*(\d+)",
        "tx_packets": r"TX packets\s*:\s*(\d+)",
        "rx_errors": r"RX (?:CRC )?errors\s*:\s*(\d+)",
        "tx_errors": r"TX errors\s*:\s*(\d+)",
        "rx_drops": r"RX drops\s*:\s*(\d+)",
    }.items():
        m = re.search(pattern, raw, re.I)
        if m:
            info[key] = int(m.group(1)) if key.startswith(("rx_", "tx_")) else m.group(1)
    return info


def _fortinet_performance(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    m = re.search(r"CPU usage\s*:\s*([\d.]+)%", raw, re.I)
    if m:
        result["five_seconds_pct"] = float(m.group(1))
    m = re.search(r"Memory states\s*:\s*([\d.]+)%\s*used", raw, re.I)
    if m:
        result["utilization_pct"] = float(m.group(1))
    m = re.search(r"^Sessions\s*:\s*(\d+)", raw, re.M | re.I)
    if m:
        result["sessions"] = int(m.group(1))
    return result


def _fortinet_routes(raw: str) -> list[dict[str, Any]]:
    """Parse ``get router info routing-table all`` (Cisco-like output)."""
    routes: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(
            r"^([A-Za-z][A-Za-z*+-]{0,6})\s+(\S+)\s+"
            r"(?:\[(\d+)/(\d+)\]\s+via\s+(\S+),\s*(\S+)|is directly connected,\s*(\S+))",
            line.strip(),
        )
        if m:
            routes.append(
                {
                    "code": m.group(1),
                    "destination": m.group(2),
                    "protocol": m.group(1).rstrip("*"),
                    "ad": None if m.group(3) is None else int(m.group(3)),
                    "metric": None if m.group(4) is None else int(m.group(4)),
                    "next_hop": m.group(5) or "directly connected",
                    "interface": m.group(6) or m.group(7),
                }
            )
    return routes


def _fortinet_arp(raw: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(
            r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F:.-]+)\s+([^\s,]+)", line.strip()
        )
        if m:
            entries.append({"ip": m.group(1), "mac": m.group(2), "interface": m.group(3)})
    return entries


# ---------------------------------------------------------------------------
# Sangfor AF
# ---------------------------------------------------------------------------


def _sangfor_version(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {"vendor": "sangfor"}
    for key, label in {
        "software_version": r"(?:Software\s+)?Version\s*[:：]\s*(AF\s*[\d.]+|[\w.()-]+)",
        "model": r"(?:Model|Device\s+Model|Product)\s*[:：]\s*(\S+)",
        "serial": r"(?:Serial(?:\s+Number)?|SN)\s*[:：]\s*(\S+)",
        "uptime": r"(?:Uptime|Running\s+time)\s*[:：]\s*(.+)",
        "hostname": r"Hostname\s*[:：]\s*(\S+)",
    }.items():
        m = re.search(label, raw, re.I)
        if m:
            result[key] = m.group(1).strip()
    result["raw_excerpt"] = raw.strip()[:600]
    return result


def _sangfor_interfaces(raw: str) -> list[dict[str, Any]]:
    """Parse ``show interface`` output (ethX with Link/Phy status and IP)."""
    interfaces: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not re.match(r"^(eth|ge|xe|vlan|bond|agg)\d", line, re.I):
            continue
        name = re.split(r"[:|\s]", line, maxsplit=1)[0]
        link = re.search(r"Link\s*(?:[Ss]tatus)?\s*[:：]?\s*(UP|DOWN)", line, re.I)
        phy = re.search(r"Phy\s*(?:[Ss]tatus)?\s*[:：]?\s*(UP|DOWN)", line, re.I)
        ip = re.search(r"(\d+\.\d+\.\d+\.\d+/\d+)", line)
        if not (link or phy or ip):
            continue
        interfaces.append(
            {
                "name": name,
                "status": (link.group(1) if link else (phy.group(1) if phy else "unknown")).lower(),
                "protocol": (phy.group(1) if phy else (link.group(1) if link else "unknown")).lower(),
                "ip": ip.group(1) if ip else None,
            }
        )
    return interfaces


def _sangfor_interface_detail(raw: str, interface: str) -> dict[str, Any]:
    info: dict[str, Any] = {"interface": interface}
    items = _sangfor_interfaces(raw)
    if items:
        info.update(items[0])
    for key, label in {
        "mtu": r"MTU\s*[:：]\s*(\d+)",
        "speed": r"Speed\s*[:：]\s*([^\s,]+)",
        "duplex": r"Duplex\s*[:：]\s*([^\s,]+)",
        "zone": r"Zone\s*[:：]\s*([^\s,]+)",
        "mac": r"MAC\s*[:：]\s*([0-9a-fA-F:.-]+)",
    }.items():
        m = re.search(label, raw, re.I)
        if m:
            info[key] = m.group(1)
    return info


def _sangfor_performance(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    m = re.search(r"CPU\s*(?:usage|utilization|利用率)?\s*[:：]\s*([\d.]+)%", raw, re.I)
    if m:
        result["five_seconds_pct"] = float(m.group(1))
    m = re.search(r"Memory\s*(?:usage|utilization|利用率)?\s*[:：]\s*([\d.]+)%", raw, re.I)
    if m:
        result["utilization_pct"] = float(m.group(1))
    return result


def _sangfor_routes(raw: str) -> list[dict[str, Any]]:
    """Parse Linux-style ``route`` / ``show ip route`` output."""
    routes: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(
            r"^(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?\s+(\d+\.\d+\.\d+\.\d+)\s+"
            r"(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+.*?\s+(\S+)\s*$",
            line.strip(),
        )
        if m:
            ip, prefix, gateway, mask, flags, iface = m.groups()
            cidr = f"{ip}/{int(prefix)}" if prefix else _mask_to_cidr(ip, mask)
            routes.append(
                {
                    "destination": cidr,
                    "protocol": "static" if "G" in flags else "connected",
                    "flags": flags,
                    "next_hop": gateway if gateway != "0.0.0.0" else "directly connected",
                    "interface": iface,
                }
            )
    return routes


def _mask_to_cidr(ip: str, mask: str) -> str:
    parts = mask.split(".")
    if len(parts) != 4:
        return f"{ip}/0"
    bits = sum(bin(int(p)).count("1") for p in parts if p.isdigit())
    return f"{ip}/{bits}"


def _sangfor_arp(raw: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:.-]+)\s+.*?\s+on\s+(\S+)", line)
        if m:
            entries.append({"ip": m.group(1), "mac": m.group(2), "interface": m.group(3)})
            continue
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:.-]+)\s+(\S+)", line)
        if m:
            entries.append({"ip": m.group(1), "mac": m.group(2), "interface": m.group(3)})
    return entries


# ---------------------------------------------------------------------------
# Public dispatch API
# ---------------------------------------------------------------------------


def parse_version(device_type: str, raw: str) -> dict[str, Any]:
    if device_type == "fortinet":
        return _fortinet_version(raw)
    if device_type == "sangfor_af":
        return _sangfor_version(raw)
    return _vrp_comware_version(device_type, raw)


def parse_interfaces(device_type: str, raw: str) -> list[dict[str, Any]]:
    if device_type == "fortinet":
        return _fortinet_interfaces(raw)
    if device_type == "sangfor_af":
        return _sangfor_interfaces(raw)
    return _vrp_comware_interfaces(raw)


def parse_interface_detail(device_type: str, raw: str, interface: str) -> dict[str, Any]:
    if device_type == "fortinet":
        return _fortinet_interface_detail(raw, interface)
    if device_type == "sangfor_af":
        return _sangfor_interface_detail(raw, interface)
    return _vrp_comware_interface_detail(raw, interface)


def parse_cpu(device_type: str, raw: str) -> dict[str, Any]:
    if device_type == "fortinet":
        result = {
            k: v
            for k, v in _fortinet_performance(raw).items()
            if k in {"five_seconds_pct", "one_minute_pct", "five_minutes_pct", "sessions"}
        }
    elif device_type == "sangfor_af":
        result = {k: v for k, v in _sangfor_performance(raw).items() if "pct" in k}
    else:
        return _vrp_comware_cpu(raw)
    if not result:
        result["raw_excerpt"] = raw.strip()[:400]
    return result


def parse_memory(device_type: str, raw: str) -> dict[str, Any]:
    if device_type == "fortinet":
        result = {k: v for k, v in _fortinet_performance(raw).items() if "utilization" in k}
    elif device_type == "sangfor_af":
        result = {k: v for k, v in _sangfor_performance(raw).items() if "utilization" in k}
    else:
        return _vrp_comware_memory(raw)
    if not result:
        result["raw_excerpt"] = raw.strip()[:400]
    return result


def parse_routes(device_type: str, raw: str) -> list[dict[str, Any]]:
    if device_type == "fortinet":
        return _fortinet_routes(raw)
    if device_type == "sangfor_af":
        return _sangfor_routes(raw)
    return _vrp_comware_routes(raw)


def parse_arp(device_type: str, raw: str) -> list[dict[str, Any]]:
    if device_type == "fortinet":
        return _fortinet_arp(raw)
    if device_type == "sangfor_af":
        return _sangfor_arp(raw)
    return _vrp_comware_arp(raw)


def parse_logs(raw: str, lines: int = 50, keyword: str | None = None) -> list[str]:
    result = [line.rstrip() for line in raw.splitlines() if line.strip()]
    if keyword:
        needle = keyword.lower()
        result = [line for line in result if needle in line.lower()]
    return result[-lines:]


def parse_ping(raw: str) -> dict[str, Any]:
    loss = re.search(r"([\d.]+)%\s*(?:packet loss|loss)", raw, re.I)
    loss_pct = float(loss.group(1)) if loss else None
    rtt = re.search(
        r"(?:round-trip|rtt)\s+min/avg/max[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)", raw, re.I
    )
    received = re.search(r"(\d+)\s+packets?(?:\(s\))?\s+received", raw, re.I) or re.search(
        r",\s*(\d+)\s+received", raw, re.I
    )
    transmitted = re.search(r"(\d+)\s+packets?(?:\(s\))?\s+transmitted", raw, re.I)
    return {
        "success": loss_pct is not None and loss_pct < 100,
        "packet_loss_pct": loss_pct,
        "packets_transmitted": int(transmitted.group(1)) if transmitted else None,
        "packets_received": int(received.group(1)) if received else None,
        "rtt_ms": (
            {"min": float(rtt.group(1)), "avg": float(rtt.group(2)), "max": float(rtt.group(3))}
            if rtt
            else None
        ),
        "raw_excerpt": raw.strip()[-800:],
    }
