"""Device transport layer: Netmiko SSH driver and built-in mock driver."""

from __future__ import annotations

from abc import ABC, abstractmethod
import importlib
import re
from typing import Any

from .commands import render_command, render_pre_commands
from .config import DeviceConfig


# YunShan OS is not a distinct netmiko platform; huawei_vrpv8 handles its
# `[~]/[*]` prompts, `system-view` mode and two-phase `commit`.
NETMIKO_TYPE_OVERRIDE = {"huawei_yunshan": "huawei_vrpv8"}


def _register_sangfor_driver() -> None:
    """Register a Sangfor AF driver with netmiko (no built-in support)."""
    from netmiko.linux.linux_ssh import LinuxSSH

    class SangforAFSSH(LinuxSSH):
        """Sangfor AF CLI uses Linux-style SSH with a ``show`` command set."""

        def session_preparation(self) -> None:
            self._test_channel_read()
            self.set_base_prompt()
            self.clear_buffer()

    dispatcher = importlib.import_module("netmiko.ssh_dispatcher")
    dispatcher.CLASS_MAPPER["sangfor_af"] = SangforAFSSH
    if "sangfor_af" not in dispatcher.platforms:
        dispatcher.platforms.append("sangfor_af")


class Driver(ABC):
    @abstractmethod
    def run_command(self, device: DeviceConfig, command: str) -> str:
        """Execute a read-only CLI command and return raw text."""

    @abstractmethod
    def configure(self, device: DeviceConfig, commands: list[str]) -> str:
        """Apply configuration commands and return device output."""

    def show(self, device: DeviceConfig, key: str, **params: Any) -> str:
        for pre in render_pre_commands(device.device_type, key, **params):
            self.run_command(device, pre)
        return self.run_command(device, render_command(device.device_type, key, **params))


class SSHDriver(Driver):
    """Real device access over SSH via Netmiko."""

    def __init__(self, timeout: int = 20) -> None:
        self.timeout = timeout
        _register_sangfor_driver()

    def _connect(self, device: DeviceConfig) -> Any:
        from netmiko import ConnectHandler

        params: dict[str, Any] = {
            "device_type": NETMIKO_TYPE_OVERRIDE.get(device.device_type, device.device_type),
            "host": device.host,
            "port": device.port,
            "username": device.username,
            "password": device.password,
            "timeout": self.timeout,
        }
        if device.secret:
            params["secret"] = device.secret
        conn = ConnectHandler(**params)
        if device.device_type == "sangfor_af" and device.login_user:
            self._sangfor_console_login(conn, device)
        return conn

    def _sangfor_console_login(self, conn: Any, device: DeviceConfig) -> None:
        """AF 8.0.59+ web console requires a second ``login <admin>`` auth step."""
        conn.write_channel(f"login {device.login_user}\n")
        prompt = conn.read_until_pattern(r"(?i)password|[#$>]", timeout=self.timeout)
        if "password" in prompt.lower():
            conn.write_channel(device.password + "\n")
            conn.read_until_pattern(r"[#$>]", timeout=self.timeout)
        conn.clear_buffer()

    def run_command(self, device: DeviceConfig, command: str) -> str:
        conn = self._connect(device)
        try:
            if device.secret:
                conn.enable()
            return conn.send_command(command, read_timeout=self.timeout)
        finally:
            conn.disconnect()

    def configure(self, device: DeviceConfig, commands: list[str]) -> str:
        if device.device_type == "fortinet":
            # FortiOS uses config/end blocks rather than a config-mode toggle.
            conn = self._connect(device)
            try:
                return "\n".join(
                    conn.send_command(cmd, read_timeout=self.timeout) for cmd in commands
                )
            finally:
                conn.disconnect()
        conn = self._connect(device)
        try:
            if device.secret:
                conn.enable()
            output = conn.send_config_set(commands, read_timeout=self.timeout)
            if device.device_type == "huawei_yunshan":
                # YunShan OS uses two-phase commit: candidate config takes effect
                # only after `commit`; huawei_vrpv8/commit() also checks for failure.
                output += "\n" + conn.commit(read_timeout=self.timeout)
            return output
        finally:
            conn.disconnect()


# ---------------------------------------------------------------------------
# Built-in simulated devices (used when NETWORK_OPS_MOCK=true or no inventory)
# ---------------------------------------------------------------------------

_MOCK_CLI: dict[str, dict[str, str]] = {
    "core-sw01": {
        "version": """Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)
Copyright (C) 2012-2020 Huawei Technologies Co., Ltd.
Huawei S5720-36C-EI-AC uptime is 62 days, 14 hours, 22 minutes
ESN: 210235448310A1B2C3D4
""",
        "interfaces": """Interface                   PHY   Protocol  InUti  OutUti   inErrors  outErrors
GE0/0/1                      up    up        0.12%   0.08%    0         0
GE0/0/2                      up    up        0.34%   0.21%    0         0
GE0/0/23                     up    up        3.80%   2.10%   142        7
GE0/0/24                     down  down      0.00%   0.00%    0         0
Vlanif100                    up    up        --      --       0         0
""",
        "interface_detail": """Interface: {interface}
Description: Uplink to access switch
Current state: UP
Line protocol state: UP
IP Address: 10.0.0.2/24
Speed: 1000Mbps, Duplex: Full
Input: 1289432 packets, 0 input drops, 142 input errors, 142 CRC
Output: 982311 packets, 7 output errors, 0 output drops
Last input 00:00:01, output 00:00:00
""",
        "cpu": """CPU Usage: 34%
CPU utilization statistics:
  Last 1 minute: 32%
  Last 5 minutes: 30%
""",
        "memory": """Memory utilization: 48%
Memory Total: 2048M, Used: 983M, Free: 1065M
""",
        "routes": """Route Flags: R - relay, D - download to fib
Destination/Mask    Proto   Pre  Cost  Flags  NextHop         Interface
0.0.0.0/0           Static  60   0     RD     10.0.0.1        Vlanif100
10.0.0.0/24         Direct  0    0     D      10.0.0.2        Vlanif100
10.10.20.0/24       OSPF    10   2     D      10.0.0.3        GE0/0/23
192.168.1.0/24      Direct  0    0     D      192.168.1.1     Vlanif200
""",
        "arp": """IP ADDRESS      MAC ADDRESS     EXPIRE(M)  TYPE        INTERFACE   VLAN
10.0.0.1        00e0-fc12-3401  20         D-0         GE0/0/1     -
10.0.0.3        00e0-fc12-3403  18         D-0         GE0/0/23    -
10.10.20.44     0050-56c0-0044  12         Dynamic     GE0/0/23    20
""",
        "logs": """Dec 22 2026 19:58:12 core-sw01 %%01IFNET/4/LINK_STATE(l)[88]:The line protocol IP on the interface GE0/0/24 has entered the DOWN state.
Dec 22 2026 19:42:05 core-sw01 %%01DEFD/4/CPCAR_DROP(l)[87]:Some packets on GE0/0/23 are discarded due to CAR.
Dec 22 2026 18:10:33 core-sw01 %%01IFNET/4/LINK_STATE(l)[86]:Interface GE0/0/23 changed state to up.
Dec 22 2026 12:00:01 core-sw01 %%01SYSMAN/6/STARTUP(l)[85]:System started successfully.
""",
        "ping": """PING {target}: 56 data bytes, press CTRL_C to break
Reply from {target}: bytes=56 Sequence=1 ttl=64 time=1 ms
Reply from {target}: bytes=56 Sequence=2 ttl=64 time=1 ms
Reply from {target}: bytes=56 Sequence=3 ttl=64 time=2 ms
--- {target} ping statistics ---
{count} packet(s) transmitted, {count} packet(s) received, 0.00% packet loss
round-trip min/avg/max = 1/1/2 ms
""",
        "traceroute": """traceroute to {target}, 30 hops max
 1  10.0.0.1  1.204 ms  1.105 ms  1.087 ms
 2  {target}  8.442 ms  8.120 ms  8.308 ms
""",
        "running_config": """!Software Version V200R019C00SPC500
sysname core-sw01
#
vlan batch 100 200
#
interface Vlanif100
 ip address 10.0.0.2 255.255.255.0
#
interface GigabitEthernet0/0/23
 description Uplink to access switch
 port link-type trunk
 port trunk allow-pass vlan 100 200
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.1
#
return
""",
    },
    "core-sw03": {
        "version": """Huawei YunShan OS
Version 1.24.0.1 (S5700 V600R024C00)
Copyright (C) 2012-2024 Huawei Technologies Co., Ltd.
Huawei S5700-28P-LI-AC uptime is 15 days, 3 hours, 42 minutes
ESN: 210235448310F9E8D7C6
""",
        "interfaces": """Interface                   PHY   Protocol  InUti  OutUti   inErrors  outErrors
10GE0/0/1                    up    up        8.42%   5.10%   318        0
10GE0/0/2                    up    up        0.22%   0.15%    0         0
GE0/0/1                      up    up        0.00%   0.00%    0         0
GE0/0/2                      down  down      0.00%   0.00%    0         0
Vlanif100                    up    up        --      --       0         0
""",
        "interface_detail": """Interface: {interface}
Description: Uplink to aggregation
Current state: UP
Line protocol state: UP
IP Address: 10.0.0.4/24
Speed: 10000Mbps, Duplex: Full
Input: 8823412 packets, 0 input drops, 318 input errors, 318 CRC
Output: 7123411 packets, 0 output errors, 0 output drops
Last input 00:00:00, output 00:00:00
""",
        "cpu": """CPU Usage: 82%
CPU utilization statistics:
  Last 1 minute: 79%
  Last 5 minutes: 76%
""",
        "memory": """Memory utilization: 71%
Memory Total: 4096M, Used: 2908M, Free: 1188M
""",
        "routes": """Route Flags: R - relay, D - download to fib
Destination/Mask    Proto   Pre  Cost  Flags  NextHop         Interface
0.0.0.0/0           Static  60   0     RD     10.0.0.1        Vlanif100
10.0.0.0/24         Direct  0    0     D      10.0.0.4        Vlanif100
10.10.30.0/24       OSPF    10   2     D      10.0.0.3        10GE0/0/1
""",
        "arp": """IP ADDRESS      MAC ADDRESS     EXPIRE(M)  TYPE        INTERFACE   VLAN
10.0.0.1        00e0-fc12-3401  20         D-0         Vlanif100   -
10.10.30.2      0050-56c0-0030  14         Dynamic     10GE0/0/1   30
""",
        "logs": """Dec 22 2026 20:41:02 core-sw03 %%01IFNET/4/CRC_ERROR(l)[31]:CRC error count on 10GE0/0/1 exceeded threshold.
Dec 22 2026 20:15:47 core-sw03 %%01CMI/4/CPU_HIGH(l)[30]:CPU utilization 82% exceeded threshold 80%.
Dec 22 2026 19:02:11 core-sw03 %%01IFNET/4/LINK_STATE(l)[29]:Interface GE0/0/2 has entered the DOWN state.
""",
        "ping": """PING {target}: 56 data bytes, press CTRL_C to break
Reply from {target}: bytes=56 Sequence=1 ttl=64 time=1 ms
Reply from {target}: bytes=56 Sequence=2 ttl=64 time=1 ms
--- {target} ping statistics ---
{count} packet(s) transmitted, {count} packet(s) received, 0.00% packet loss
round-trip min/avg/max = 1/1/2 ms
""",
        "traceroute": """traceroute to {target}, 30 hops max
 1  10.0.0.1  1.204 ms  1.105 ms  1.087 ms
 2  {target}  8.442 ms  8.120 ms  8.308 ms
""",
        "running_config": """!Software Version V600R024C00
sysname core-sw03
#
vlan batch 100 300
#
interface Vlanif100
 ip address 10.0.0.4 255.255.255.0
#
interface 10GE0/0/1
 description Uplink to aggregation
 port link-type trunk
 port trunk allow-pass vlan 100 300
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.1
#
return
""",
    },
    "acc-sw02": {
        "version": """H3C Comware Software, Version 7.1.070, Release 6320P01
H3C S5130S-28P-EI uptime is 31 days, 5 hours, 9 minutes
Serial Number: H3C210235A1B2C3D4E5F6
""",
        "interfaces": """Interface            Link  Protocol  InUti  OutUti  inErrors  outErrors
GE1/0/1              UP    UP        0.08%   0.05%   0         0
GE1/0/2              UP    UP        0.00%   0.00%   0         0
GE1/0/3              DOWN  DOWN      0.00%   0.00%   0         0
GE1/0/28             UP    UP        1.20%   0.90%   0         0
Vlan-interface100    UP    UP        --      --      0         0
""",
        "interface_detail": """Interface: {interface}
Description: Access port
Current state: UP
Line protocol state: UP
IP Address: unassigned
Speed: 1000Mbps, Duplex: Full
Input: 412331 packets, 0 input drops, 0 input errors, 0 CRC
Output: 398112 packets, 0 output errors, 0 output drops
""",
        "cpu": """CPU usage: 12%
""",
        "memory": """Memory utilization: 39%
Memory Total: 1024M, Used: 399M, Free: 625M
""",
        "routes": """Destination/Mask    Proto  Pre  Cost  Flags  NextHop         Interface
0.0.0.0/0           Static 60   0     RD     10.0.0.2        Vlan-interface100
10.0.0.0/24         Direct 0    0     D      10.0.0.3        Vlan-interface100
""",
        "arp": """IP Address      MAC Address     VLAN  Interface          Type
10.0.0.2        00e0-fc12-3402  100   GE1/0/28           Dynamic
10.10.20.44     0050-56c0-0044  20    GE1/0/1            Dynamic
""",
        "logs": """Dec 22 2026 17:20:01: LINK-3-UPDOWN: Interface GigabitEthernet1/0/3, changed state to down
Dec 22 2026 09:00:00: SYSTEM-6-STARTUP: Device started successfully.
""",
        "ping": """PING {target} (56 bytes of data):
Reply from {target}: bytes=56 sequence=1 ttl=63 time=1 ms
Reply from {target}: bytes=56 sequence=2 ttl=63 time=1 ms
--- {target} ping statistics ---
{count} packets transmitted, {count} packets received, 0.00% packet loss
round-trip min/avg/max = 1/1/1 ms
""",
        "traceroute": """traceroute to {target}:
 1  10.0.0.2  1.102 ms  1.044 ms  1.021 ms
 2  {target}  7.882 ms  7.640 ms  7.901 ms
""",
        "running_config": """#
sysname acc-sw02
#
vlan 100
#
interface Vlan-interface100
 ip address 10.0.0.3 255.255.255.0
#
interface GigabitEthernet1/0/28
 description Uplink to core-sw01
 port link-type trunk
 port trunk permit vlan 100
#
ip route-static 0.0.0.0 0.0.0.0 10.0.0.2
#
return
""",
    },
    "fw-forti01": {
        "version": """Version: FortiGate-60F v7.4.3,build2573(230208)
Serial-Number: "FG60FTK12345678"
BIOS version: 04000012
System time: 2026-12-22 20:30:00
System uptime: 45 days, 6 hours, 12 minutes
Hostname: fw-forti01
Operation Mode: NAT
""",
        "interfaces": """== [ port1 ]
    name: port1
    ip: 203.0.113.10 255.255.255.0
    status: up
    link: up
    speed: 1000Mbps
    duplex: Full
    mac: 00:11:22:33:44:01

== [ port2 ]
    name: port2
    ip: 10.0.0.1 255.255.255.0
    status: up
    link: up
    speed: 1000Mbps
    duplex: Full

== [ port3 ]
    name: port3
    ip: 0.0.0.0 0.0.0.0
    status: down
    link: down
""",
        "interface_detail": """Name: {interface}
Speed: 1000Mbps
Duplex: Full
Link Status: Up
MAC: 00:11:22:33:44:01
RX packets: 9823412  RX bytes: 8234123123
TX packets: 8412399  TX bytes: 7123411234
RX errors: 12
RX drops: 0
TX errors: 0
""",
        "cpu": """CPU states: 12% user 3% system 0% nice 85% idle
CPU usage: 15%
Memory states: 52% used
Sessions: 1842
""",
        "memory": """CPU states: 12% user 3% system 0% nice 85% idle
CPU usage: 15%
Memory states: 52% used
Sessions: 1842
""",
        "routes": """Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP
S*      0.0.0.0/0 [10/0] via 203.0.113.1, port1
C       10.0.0.0/24 is directly connected, port2
C       203.0.113.0/24 is directly connected, port1
""",
        "arp": """Address          Age(min)   Hardware Addr      Interface
203.0.113.1      4          00:11:22:33:44:fe  port1, arp
10.0.0.2         12         00e0:fc12:3402     port2, arp
""",
        "logs": """1: date=2026-12-22 time=19:45:02 logid="0100020000" type="event" subtype="system" level="warning" msg="Link monitor status change on port1"
2: date=2026-12-22 time=18:12:33 logid="0001000014" type="traffic" subtype="forward" level="notice" msg="Session created"
""",
        "ping": """PING {target} ({target}): 56 data bytes
64 bytes from {target}: icmp_seq=0 ttl=57 time=8.2 ms
--- {target} ping statistics ---
{count} packets transmitted, {count} packets received, 0% packet loss
round-trip min/avg/max = 8.1/8.5/9.0 ms
""",
        "traceroute": """traceroute to {target}, 30 hops max
 1  203.0.113.1  4.204 ms  3.105 ms  3.087 ms
 2  {target}  8.442 ms  8.120 ms  8.308 ms
""",
        "running_config": """#config-version=FGT60F-7.4.3-FW-build2573
config system global
    set hostname fw-forti01
end
config system interface
    edit "port1"
        set ip 203.0.113.10 255.255.255.0
        set allowaccess ping https ssh
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "port1"
    next
end
""",
    },
    "fw-sangfor01": {
        "version": """Hostname: fw-sangfor01
Model: AF-1000-FH1800A
Software Version: AF 8.0.85
Serial Number: SGAF20261200123
Uptime: 28 days, 4 hours, 16 minutes
CPU usage: 41%
Memory usage: 63%
""",
        "interfaces": """eth0: Link: UP, Phy: UP, IP: 10.0.0.254/24, Zone: 内网区
eth1: Link: UP, Phy: UP, IP: 203.0.113.20/26, Zone: 外网区
eth2: Link: DOWN, Phy: DOWN, IP: --, Zone: 未绑定
""",
        "interface_detail": """eth0: Link: UP, Phy: UP, IP: 10.0.0.254/24, Zone: 内网区, MTU: 1500, Speed: 1000Mbps, Duplex: Full, MAC: 00:1a:2b:3c:4d:5e
""",
        "cpu": """CPU usage: 41%
""",
        "memory": """Memory usage: 63%
""",
        "routes": """Destination     Gateway         Genmask         Flags Metric Ref Use Iface
0.0.0.0         203.0.113.1     0.0.0.0         UG    0      0   0   eth1
10.0.0.0        0.0.0.0         255.255.255.0   U     0      0   0   eth0
203.0.113.0     0.0.0.0         255.255.255.192 U     0      0   0   eth1
""",
        "arp": """? (203.0.113.1) at 00:11:22:33:44:fe [ether] on eth1
? (10.0.0.2) at 00e0:fc12:3402 [ether] on eth0
""",
        "logs": """2026-12-22 19:30:11 [WARN] eth2 link down
2026-12-22 18:02:44 [INFO] admin login from 10.0.0.10
""",
        "ping": """PING {target} ({target}) 56(84) bytes of data.
64 bytes from {target}: icmp_seq=1 ttl=57 time=6.4 ms
--- {target} ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3005ms
rtt min/avg/max = 6.2/6.4/6.8 ms
""",
        "traceroute": """traceroute to {target}, 30 hops max
 1  203.0.113.1  3.204 ms  3.105 ms  3.087 ms
 2  {target}  6.442 ms  6.120 ms  6.308 ms
""",
        "running_config": """hostname fw-sangfor01
interface eth0
 ip address 10.0.0.254 255.255.255.0
 zone 内网区
interface eth1
 ip address 203.0.113.20 255.255.255.192
 zone 外网区
route 0.0.0.0 0.0.0.0 203.0.113.1
""",
    },
}


def mock_devices() -> dict[str, DeviceConfig]:
    return {
        "core-sw01": DeviceConfig(
            name="core-sw01", host="10.0.0.2", device_type="huawei_vrp", vendor="huawei",
            site="总部机房", model="S5720-36C-EI-AC", tags=["core", "switch"],
        ),
        "core-sw03": DeviceConfig(
            name="core-sw03", host="10.0.0.4", device_type="huawei_yunshan", vendor="huawei",
            site="总部机房", model="S5700-28P-LI-AC", tags=["core", "switch", "yunshan"],
        ),
        "acc-sw02": DeviceConfig(
            name="acc-sw02", host="10.0.0.3", device_type="hp_comware", vendor="h3c",
            site="3F 弱电间", model="S5130S-28P-EI", tags=["access", "switch"],
        ),
        "fw-forti01": DeviceConfig(
            name="fw-forti01", host="10.0.0.1", device_type="fortinet", vendor="fortinet",
            site="总部机房", model="FortiGate-60F", tags=["firewall", "edge"],
        ),
        "fw-sangfor01": DeviceConfig(
            name="fw-sangfor01", host="10.0.0.254", device_type="sangfor_af", vendor="sangfor",
            site="总部机房", model="AF-1000-FH1800A", tags=["firewall", "edge"],
        ),
    }


class MockDriver(Driver):
    """Deterministic simulated CLI for demos and automated tests."""

    def __init__(self, devices: dict[str, DeviceConfig]) -> None:
        self.devices = devices

    def run_command(self, device: DeviceConfig, command: str) -> str:
        templates = _MOCK_CLI.get(device.name)
        if templates is None:
            raise ValueError(f"No mock CLI data for device: {device.name}")

        for key, template in templates.items():
            if key == "running_config":
                continue
            cmd_template = render_command(
                device.device_type, key, interface="__IF__", target="__T__", count="__COUNT__"
            )
            pattern = re.escape(cmd_template)
            pattern = re.sub(
                r"\\\{(\w+)\\\}", lambda m: f"(?P<{m.group(1)}>.+?)", pattern
            )
            pattern = (
                pattern.replace("__IF__", "(?P<interface>.+?)")
                .replace("__T__", "(?P<target>.+?)")
                .replace("__COUNT__", r"(?P<count>\d+)")
            )
            match = re.fullmatch(pattern, command)
            if match:
                params = {"count": 4, "interface": "GE0/0/1", "target": "8.8.8.8"}
                params.update({k: v for k, v in match.groupdict().items() if v})
                return template.format(**params)

        # Pre-commands (e.g. FortiOS log filter / ping-options) are no-ops in mock mode.
        keys = [k for k in templates if k != "running_config"]
        for key in keys:
            pre_templates = render_pre_commands(
                device.device_type, key, interface="__IF__", target="__T__",
                count="__COUNT__", lines="__LINES__"
            )
            for pre in pre_templates:
                pattern = re.escape(pre).replace("__COUNT__", r"\d+").replace("__LINES__", r"\d+")
                if re.fullmatch(pattern, command):
                    return ""
        raise ValueError(f"Mock device {device.name} cannot answer: {command}")

    def configure(self, device: DeviceConfig, commands: list[str]) -> str:
        lines = ["MOCK CONFIG MODE - no changes applied to real hardware"]
        lines.extend(f"[ok] {cmd}" for cmd in commands)
        return "\n".join(lines)


def running_config_text(device: DeviceConfig) -> str:
    """Return the mock running config for a simulated device."""
    return _MOCK_CLI[device.name]["running_config"]
