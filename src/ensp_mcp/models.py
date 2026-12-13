"""Pydantic data models for enspMCP."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class InterfaceGroup(BaseModel):
    """Represents a group of interfaces on an eNSP device slot."""

    sztype: str = Field(default="Ethernet", description="Interface bus type, e.g. Ethernet or Serial")
    interfacename: str = Field(default="GE", description="Display interface prefix, e.g. GE, Ethernet, Serial")
    count: int = Field(default=0, ge=0, description="Number of ports in this group")


class SlotSpec(BaseModel):
    """Represents a slot element inside a `<dev>` node."""

    number: str | None = Field(default="slot17")
    is_main_board: bool = Field(default=True)
    slot_id: str | None = Field(default=None)
    slot_type: str | None = Field(default=None)
    interfaces: list[InterfaceGroup] = Field(default_factory=list)


class PCSettings(BaseModel):
    """Parsed IPv4/DHCP settings for an eNSP simulated PC."""

    ip: str = "0.0.0.0"
    mask: str = "0.0.0.0"
    gateway: str = "0.0.0.0"
    mac: str = ""
    dns1: str = "0.0.0.0"
    dns2: str = "0.0.0.0"
    dhcp: bool = False


class ServerSettings(BaseModel):
    """Parsed network settings for an eNSP simulated Server."""

    ipaddr: str = "0.0.0.0"
    ipmask: str = "0.0.0.0"
    gateway: str = "0.0.0.0"
    ipv4dns: str = "0.0.0.0"
    ipv6addr: str = ""
    ipv6gateway: str = ""
    prefixlen: str = ""
    ipv6dns: str = ""
    eth: str = ""


class STASettings(BaseModel):
    """Parsed network settings for an eNSP wireless STA / Cellphone."""

    ip: str = "0.0.0.0"
    mask: str = "0.0.0.0"
    gateway: str = "0.0.0.0"
    mac: str = ""
    dhcp: bool = False


class APSettings(BaseModel):
    """Parsed MAC and SN settings for an eNSP wireless AP."""

    ap_mac: str = ""
    ap_sn: str = ""


class CloudInterfaceMap(BaseModel):
    """Represents an `<interfaceMap>` forwarding rule inside a Cloud device."""

    sztype: str = "Ethernet"
    interfacename: str = "Ethernet"
    display_no: int = 0
    remote_display_no: int = 0
    adapter_uid: str = ""
    is_open: bool = False
    udp_port: int = 0
    peer_ip: str = "0.0.0.0"
    peer_port: int = 0


class DeviceInfo(BaseModel):
    """Represents a device inside an eNSP `.topo` file."""

    id: str = Field(description="Device UUID")
    name: str = Field(description="Display name in topology (e.g. R1, LSW1, PC1)")
    model: str = Field(description="Device model (e.g. AR1220, AR2220, S5700, S3700, PC, Cloud)")
    role: str = Field(default="", description="Human-readable Chinese device role classification")
    com_port: int = Field(default=0, description="Local Telnet console port (0 for non-CLI devices like PC/Cloud)")
    bootmode: int = Field(default=0)
    cx: float = Field(default=100.0)
    cy: float = Field(default=100.0)
    settings: str = Field(default="")
    pc_settings: PCSettings | None = Field(default=None)
    server_settings: ServerSettings | None = Field(default=None)
    sta_settings: STASettings | None = Field(default=None)
    ap_settings: APSettings | None = Field(default=None)
    cloud_maps: list[CloudInterfaceMap] = Field(default_factory=list)
    slots: list[SlotSpec] = Field(default_factory=list)
    interfaces: list[str] = Field(default_factory=list, description="Ordered list of resolved interface names by index")
    has_vrpcfg: bool = Field(default=False, description="Whether <topo_dir>/<id>/vrpcfg.zip exists")


class LinkInfo(BaseModel):
    """Represents a link between two devices in an eNSP `.topo` file."""

    src_device_id: str
    src_device_name: str
    src_index: int
    src_interface: str
    dest_device_id: str
    dest_device_name: str
    dest_index: int
    dest_interface: str
    line_name: str = "Copper"


class TextTip(BaseModel):
    """Canvas annotation inside an eNSP `.topo` file."""

    content: str
    left: int = 0
    top: int = 0
    right: int = 160
    bottom: int = 20


class TopologyInfo(BaseModel):
    """Complete parsed representation of an eNSP `.topo` file."""

    path: str
    devices: list[DeviceInfo] = Field(default_factory=list)
    links: list[LinkInfo] = Field(default_factory=list)
    txttips: list[TextTip] = Field(default_factory=list)


class CommandExecutionResult(BaseModel):
    """Result of executing a single CLI command on a VRP device."""

    command: str
    output: str
    prompt: str = ""
    view: Literal["user", "system", "unknown"] = "unknown"
    completed: bool = True
    timed_out: bool = False
    status: Literal["completed", "timed_out", "disconnected", "error"] = "completed"
    has_error: bool = False
    error_lines: list[str] = Field(default_factory=list)
    duration_ms: int = 0


class ConfigPushResult(BaseModel):
    """Result of pushing a configuration block to a VRP device."""

    target: str
    host: str
    port: int
    sysname: str = ""
    success: bool
    saved: bool = False
    aborted: bool = False
    commands_executed: int = 0
    errors: list[dict[str, Any]] = Field(default_factory=list)
    results: list[CommandExecutionResult] = Field(default_factory=list)


class DiscoveredPort(BaseModel):
    """Result of scanning a localhost Telnet console port."""

    host: str = "127.0.0.1"
    port: int
    open: bool = True
    vrp_verified: bool = False
    sysname: str | None = None
    prompt: str | None = None
    view: str | None = None
    matched_device_name: str | None = None
    matched_model: str | None = None
    probe_error: str | None = None


class PingStats(BaseModel):
    """Parsed Huawei VRP ping statistics."""

    source_device: str
    target_ip: str
    source_ip: str | None = None
    status: Literal["ok", "unreachable", "command_error", "parse_error"] = "unreachable"
    parsed_stats: bool = False
    reachable: bool = False
    transmitted: int = 0
    received: int = 0
    loss_percent: float = 100.0
    rtt_min_ms: float | None = None
    rtt_avg_ms: float | None = None
    rtt_max_ms: float | None = None
    error: str | None = None
    raw_output: str = ""
