# network-ops-mcp

An MCP (Model Context Protocol) server for read-only monitoring and controlled configuration of network devices, built with the official Python MCP SDK and Netmiko. Devices from different vendors are normalized into a single structured JSON schema so LLMs receive clean data instead of raw CLI noise.

<!-- mcp-name: io.github.stephenjiang/network-ops-mcp -->

## Supported devices

| Vendor / OS | `device_type` | Transport notes |
|---|---|---|
| Huawei VRP | `huawei_vrp` | netmiko `huawei_vrp` |
| Huawei YunShan OS (云杉) | `huawei_yunshan` | mapped to netmiko `huawei_vrpv8`; two-phase `commit` applied automatically |
| H3C Comware | `hp_comware` | netmiko `hp_comware` |
| Fortinet FortiOS | `fortinet` | netmiko `fortinet` (`get` / `execute` syntax) |
| Sangfor AF (深信服) | `sangfor_af` | custom `SangforAFSSH` driver; SSH often on port `22345`, optional `login_user` for console re-auth |

## Capabilities

- **12 tools**: `list_devices`, `get_device_info`, `get_interface_status`, `get_interface_details`, `get_system_resources`, `get_route_table`, `get_arp_table`, `get_device_logs`, `check_connectivity`, `backup_config`, `diagnose_device`, `apply_config_commands`.
- **2 resources**: `network://devices`, `network://backups`.
- **3 prompts**: `troubleshoot_interface`, `investigate_connectivity`, `daily_health_check`.

`diagnose_device` aggregates interface errors, CPU, memory and log anomalies into severity-ranked findings.

## Install

```bash
pip install network-ops-mcp
# or from source
pip install -e .
```

## Configure

Register the server in your MCP client config (e.g. `~/.workbuddy/mcp.json`):

```json
{
  "mcpServers": {
    "network-ops": {
      "command": "network-ops-mcp",
      "env": {
        "NETWORK_OPS_DEVICES": "/path/to/devices.json",
        "NET_DEV_USER": "<username>",
        "NET_DEV_PASS": "<password>"
      }
    }
  }
}
```

See `mcp.json.example` for a mock-mode configuration and `devices.example.json` for the inventory template.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `NETWORK_OPS_DEVICES` | `./devices.json` | Path to the device inventory JSON |
| `NETWORK_OPS_MOCK` | `false` | Use built-in simulated devices (no hardware required) |
| `NETWORK_OPS_ALLOW_WRITE` | `false` | Enable `apply_config_commands` |
| `NETWORK_OPS_BACKUP_DIR` | `./backups` | Directory for config backups and `audit.log` |
| `NETWORK_OPS_COMMAND_TIMEOUT` | `20` | Per-command timeout in seconds |
| `NETWORK_OPS_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |

Credentials in `devices.json` should use `${ENV_VAR}` references so secrets never touch disk or version control.

## Security

- Credentials are resolved from environment variables only; `list_devices` and all resources strip secrets.
- Configuration changes require both `NETWORK_OPS_ALLOW_WRITE=true` and `confirm=true`;
  destructive commands (`reload`, `reboot`, `erase`, `shutdown`, `delete`, `reset saved-configuration`, etc.) are blocked by a deny-list.
- Every backup and config change is recorded in `backups/audit.log`.
- Logs go to stderr so stdout carries only valid JSON-RPC messages on stdio.

## Try it without hardware

```bash
NETWORK_OPS_MOCK=true network-ops-mcp
```

Built-in simulated devices: `core-sw01` (Huawei VRP), `core-sw03` (Huawei YunShan OS), `acc-sw02` (H3C Comware), `fw-forti01` (FortiGate), `fw-sangfor01` (Sangfor AF), with preset faults to exercise diagnostics.

Run the smoke test:

```bash
NETWORK_OPS_MOCK=true PYTHONPATH=src python tests/smoke_test.py
```

## License

MIT — see [LICENSE](LICENSE).
