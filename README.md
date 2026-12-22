# network-ops-mcp

中文 | [English](README.en.md)

基于官方 Python MCP SDK 与 Netmiko 构建的 **MCP（Model Context Protocol）服务器**，用于网络设备的只读监控与受控配置下发。不同厂商设备的 CLI 回显会被统一解析为结构化 JSON，让大模型拿到干净的数据，而不是原始命令行噪声。

<!-- mcp-name: io.github.stephen-jx/network-ops-mcp -->

## 支持的设备

| 厂商 / 系统 | `device_type` | 接入说明 |
|---|---|---|
| 华为 VRP | `huawei_vrp` | 对应 netmiko `huawei_vrp` |
| 华为 YunShan OS（云杉） | `huawei_yunshan` | 映射到 netmiko `huawei_vrpv8`；配置两阶段生效，自动追加 `commit` |
| 华三 Comware | `hp_comware` | 对应 netmiko `hp_comware` |
| 飞塔 FortiOS | `fortinet` | 对应 netmiko `fortinet`，使用 `get` / `execute` 语法 |
| 深信服 AF | `sangfor_af` | 自定义 `SangforAFSSH` 驱动；SSH 端口常为 `22345`，可选 `login_user` 支持控制台二次鉴权 |

## 能力清单

- **12 个工具（tools）**：`list_devices`、`get_device_info`、`get_interface_status`、`get_interface_details`、`get_system_resources`、`get_route_table`、`get_arp_table`、`get_device_logs`、`check_connectivity`、`backup_config`、`diagnose_device`、`apply_config_commands`。
- **2 个资源（resources）**：`network://devices`、`network://backups`。
- **3 个提示词（prompts）**：`troubleshoot_interface`（接口排障）、`investigate_connectivity`（连通性排查）、`daily_health_check`（每日巡检）。

其中 `diagnose_device` 会汇总接口错误、CPU、内存与日志异常，按严重级别排序输出体检结论。

## 安装

```bash
pip install network-ops-mcp
# 或从源码安装
pip install -e .
```

## 配置

在 MCP 客户端配置文件（如 `~/.workbuddy/mcp.json`）中注册该服务：

```json
{
  "mcpServers": {
    "network-ops": {
      "command": "network-ops-mcp",
      "env": {
        "NETWORK_OPS_DEVICES": "/path/to/devices.json",
        "NET_DEV_USER": "<用户名>",
        "NET_DEV_PASS": "<密码>"
      }
    }
  }
}
```

模拟模式配置见 `mcp.json.example`，设备清单模板见 `devices.example.json`。

### 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `NETWORK_OPS_DEVICES` | `./devices.json` | 设备清单 JSON 路径 |
| `NETWORK_OPS_MOCK` | `false` | 使用内置模拟设备（无需真机） |
| `NETWORK_OPS_ALLOW_WRITE` | `false` | 启用 `apply_config_commands` 写操作 |
| `NETWORK_OPS_BACKUP_DIR` | `./backups` | 配置备份与 `audit.log` 存放目录 |
| `NETWORK_OPS_COMMAND_TIMEOUT` | `20` | 单条命令超时时间（秒） |
| `NETWORK_OPS_TRANSPORT` | `stdio` | 传输方式：`stdio` 或 `streamable-http` |

`devices.json` 中的密码请使用 `${ENV_VAR}` 形式引用环境变量，避免凭据落盘或进入版本库。

## 安全设计

- 凭据仅从环境变量解析；`list_devices` 与所有资源返回均不含密码。
- 配置下发需同时满足 `NETWORK_OPS_ALLOW_WRITE=true` 与 `confirm=true` 双重开关；`reload`、`reboot`、`erase`、`shutdown`、`delete`、`reset saved-configuration` 等破坏性命令由黑名单硬性拦截。
- 每次备份与配置变更均记录到 `backups/audit.log`。
- 日志统一输出到 stderr，保证 stdio 传输下 stdout 只有合法的 JSON-RPC 消息。

## 无真机体验

```bash
NETWORK_OPS_MOCK=true network-ops-mcp
```

内置 5 台模拟设备：`core-sw01`（华为 VRP）、`core-sw03`（华为 YunShan OS）、`acc-sw02`（华三 Comware）、`fw-forti01`（FortiGate）、`fw-sangfor01`（深信服 AF），并预设了故障用于演示体检功能。

运行冒烟测试：

```bash
NETWORK_OPS_MOCK=true PYTHONPATH=src python tests/smoke_test.py
```

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
