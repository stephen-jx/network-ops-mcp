"""End-to-end smoke test against the built-in mock devices.

Run: NETWORK_OPS_MOCK=true PYTHONPATH=src .venv/bin/python tests/smoke_test.py
"""

from __future__ import annotations

import asyncio
import json
import sys

from network_ops_mcp import server


async def main() -> None:
    mcp = server.mcp
    tools = await mcp.list_tools()
    print(f"tools: {len(tools)}")
    for tool in tools:
        schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", {})
        print(f"  - {tool.name}: {list(schema.get('properties', {}))}")

    calls = [
        ("list_devices", {}),
        ("get_device_info", {"device": "acc-sw02"}),
        ("get_interface_status", {"device": "core-sw01"}),
        ("get_interface_status", {"device": "core-sw01", "interface": "GE0/0/23"}),
        ("get_interface_details", {"device": "core-sw01", "interface": "GE0/0/23"}),
        ("get_device_info", {"device": "core-sw03"}),
        ("get_interface_status", {"device": "core-sw03"}),
        ("get_interface_details", {"device": "core-sw03", "interface": "10GE0/0/1"}),
        ("get_system_resources", {"device": "core-sw03"}),
        ("get_route_table", {"device": "core-sw03"}),
        ("get_arp_table", {"device": "core-sw03"}),
        ("get_device_logs", {"device": "core-sw03", "lines": 10}),
        ("check_connectivity", {"device": "core-sw03", "target": "8.8.8.8", "count": 5}),
        ("diagnose_device", {"device": "core-sw03"}),
        ("backup_config", {"device": "core-sw03"}),
        ("get_system_resources", {"device": "acc-sw02"}),
        ("get_route_table", {"device": "core-sw01"}),
        ("get_arp_table", {"device": "acc-sw02"}),
        ("get_device_logs", {"device": "core-sw01", "lines": 10, "keyword": "DOWN"}),
        ("check_connectivity", {"device": "core-sw01", "target": "8.8.8.8", "count": 5}),
        ("check_connectivity", {"device": "core-sw01", "target": "8.8.8.8", "traceroute": True}),
        ("backup_config", {"device": "acc-sw02"}),
        ("diagnose_device", {"device": "core-sw01"}),
        ("diagnose_device", {"device": "acc-sw02"}),
        ("get_device_info", {"device": "fw-forti01"}),
        ("get_interface_status", {"device": "fw-forti01"}),
        ("get_interface_details", {"device": "fw-forti01", "interface": "port1"}),
        ("get_system_resources", {"device": "fw-forti01"}),
        ("get_route_table", {"device": "fw-forti01"}),
        ("get_arp_table", {"device": "fw-forti01"}),
        ("get_device_logs", {"device": "fw-forti01", "lines": 10}),
        ("check_connectivity", {"device": "fw-forti01", "target": "8.8.8.8", "count": 5}),
        ("diagnose_device", {"device": "fw-forti01"}),
        ("backup_config", {"device": "fw-forti01"}),
        ("get_device_info", {"device": "fw-sangfor01"}),
        ("get_interface_status", {"device": "fw-sangfor01"}),
        ("get_interface_details", {"device": "fw-sangfor01", "interface": "eth0"}),
        ("get_system_resources", {"device": "fw-sangfor01"}),
        ("get_route_table", {"device": "fw-sangfor01"}),
        ("get_arp_table", {"device": "fw-sangfor01"}),
        ("get_device_logs", {"device": "fw-sangfor01", "lines": 10}),
        ("check_connectivity", {"device": "fw-sangfor01", "target": "8.8.8.8"}),
        ("diagnose_device", {"device": "fw-sangfor01"}),
        ("backup_config", {"device": "fw-sangfor01"}),
        ("apply_config_commands", {"device": "core-sw01", "commands": ["description test"]}),
    ]

    for name, args in calls:
        result = await mcp.call_tool(name, args)
        payload = result.structuredContent if hasattr(result, "structuredContent") else None
        if payload is None:
            text = "".join(
                getattr(c, "text", "") for c in getattr(result, "content", [])
            )
            try:
                payload = json.loads(text)
            except Exception:
                payload = text[:300]
        summary = json.dumps(payload, ensure_ascii=False)[:420]
        flag = "ERROR" if getattr(result, "isError", False) else "OK"
        print(f"[{flag}] {name}({args}) -> {summary}")

    resources = await mcp.list_resources()
    print(f"resources: {[str(r.uri) for r in resources]}")
    for res in resources:
        content = await mcp.read_resource(res.uri)
        print(f"  - {res.uri}: {str(content)[:220]}")

    prompts = await mcp.list_prompts()
    print(f"prompts: {[p.name for p in prompts]}")
    prompt_args = {
        "troubleshoot_interface": {"device": "core-sw01", "interface": "GE0/0/23"},
        "investigate_connectivity": {"source_device": "core-sw01", "target": "8.8.8.8"},
        "daily_health_check": {},
    }
    for prompt in prompts:
        rendered = await mcp.get_prompt(prompt.name, prompt_args.get(prompt.name, {}))
        print(f"  - {prompt.name}: {str(rendered)[:180]}")


if __name__ == "__main__":
    asyncio.run(main())
