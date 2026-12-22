"""Configuration and device inventory loading.

Credentials are never hardcoded: use ``${ENV_VAR}`` references in the inventory
file so secrets stay in the process environment.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .commands import DEFAULT_VENDOR, SUPPORTED_DEVICE_TYPES

ENV_REF = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class DeviceConfig:
    name: str
    host: str
    device_type: str = "huawei_vrp"
    vendor: str = "huawei"
    site: str = ""
    model: str = ""
    port: int = 22
    username: str = ""
    password: str = ""
    secret: str = ""
    login_user: str = ""
    timeout: int = 20
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DeviceConfig":
        device_type = str(data.get("device_type", "huawei_vrp")).strip().lower()
        if device_type not in SUPPORTED_DEVICE_TYPES:
            supported = ", ".join(sorted(SUPPORTED_DEVICE_TYPES))
            raise ValueError(
                f"Device {data.get('name')!r} uses unsupported device_type {device_type!r}; "
                f"supported types: {supported}"
            )
        return cls(
            name=str(data["name"]),
            host=str(data["host"]),
            device_type=device_type,
            vendor=str(data.get("vendor", DEFAULT_VENDOR[device_type])),
            site=str(data.get("site", "")),
            model=str(data.get("model", "")),
            port=int(data.get("port", 22)),
            username=resolve_secret(data.get("username", "")),
            password=resolve_secret(data.get("password", "")),
            secret=resolve_secret(data.get("secret", "")),
            login_user=resolve_secret(data.get("login_user", "")),
            timeout=int(data.get("timeout", 20)),
            tags=[str(t) for t in data.get("tags", [])],
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Safe representation for tools/resources: never includes credentials."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "device_type": self.device_type,
            "vendor": self.vendor,
            "site": self.site,
            "model": self.model,
            "tags": self.tags,
            "has_credentials": bool(self.username and self.password),
        }


@dataclass
class Settings:
    devices: dict[str, DeviceConfig]
    mock_mode: bool
    allow_write: bool
    backup_dir: Path
    command_timeout: int


def resolve_secret(value: Any) -> str:
    """Resolve ``${ENV_VAR}`` references; plain strings pass through."""
    text = "" if value is None else str(value)
    match = ENV_REF.match(text.strip())
    if match:
        return os.environ.get(match.group(1), "")
    return text


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def load_settings() -> Settings:
    inventory_path = Path(
        os.environ.get("NETWORK_OPS_DEVICES", str(PROJECT_ROOT / "devices.json"))
    )
    mock_mode = _truthy(os.environ.get("NETWORK_OPS_MOCK"))
    devices: dict[str, DeviceConfig] = {}

    if inventory_path.is_file():
        raw = json.loads(inventory_path.read_text(encoding="utf-8"))
        entries = raw.get("devices", raw) if isinstance(raw, dict) else raw
        for item in entries:
            device = DeviceConfig.from_dict(item)
            devices[device.name] = device
    else:
        # No inventory yet: fall back to built-in demo devices so the server is
        # immediately usable with MCP Inspector.
        mock_mode = True

    allow_write = _truthy(os.environ.get("NETWORK_OPS_ALLOW_WRITE"))
    backup_dir = Path(
        os.environ.get("NETWORK_OPS_BACKUP_DIR", str(PROJECT_ROOT / "backups"))
    ).expanduser()
    command_timeout = int(os.environ.get("NETWORK_OPS_COMMAND_TIMEOUT", "20"))

    return Settings(
        devices=devices,
        mock_mode=mock_mode,
        allow_write=allow_write,
        backup_dir=backup_dir,
        command_timeout=command_timeout,
    )
