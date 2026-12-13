"""Huawei eNSP `.topo` XML parser, generator, atomic modifier, and `vrpcfg.zip` manager."""

from __future__ import annotations

import hashlib
import html as html_lib
import math
import re
import struct
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from ensp_mcp.models import (
    APSettings,
    CloudInterfaceMap,
    DeviceInfo,
    InterfaceGroup,
    LinkInfo,
    PCSettings,
    ServerSettings,
    SlotSpec,
    STASettings,
    TextTip,
    TopologyInfo,
)

MAX_VRPCFG_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap against malformed ZIP archives

# Verified eNSP device templates matching real Huawei eNSP `.topo` files.
DEVICE_TEMPLATES: dict[str, dict[str, Any]] = {
    "AR1220": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 2,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 2},
            {"sztype": "Ethernet", "interfacename": "Ethernet", "count": 8},
        ],
    },
    "AR2220": {
        "cli": True,
        "bootmode": 1,
        "one_based": False,
        "mainboard_groups": 2,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 3},
        ],
    },
    "AR2240": {
        "cli": True,
        "bootmode": 1,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 3},
        ],
    },
    "AR201": {
        "cli": True,
        "bootmode": 1,
        "one_based": False,
        "mainboard_groups": 2,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "Ethernet", "count": 9},
        ],
    },
    "Router": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 2,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 2},
            {"sztype": "Ethernet", "interfacename": "Ethernet", "count": 2},
        ],
    },
    "S5700": {
        "cli": True,
        "bootmode": 0,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 24},
        ],
    },
    "S3700": {
        "cli": True,
        "bootmode": 0,
        "one_based": True,
        "mainboard_groups": 2,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "Ethernet", "count": 22},
            {"sztype": "Ethernet", "interfacename": "GE", "count": 2},
        ],
    },
    "CE6800": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 24},
        ],
    },
    "USG6000V": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 7},
        ],
    },
    "USG5500": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 7},
        ],
    },
    "AC6005": {
        "cli": True,
        "bootmode": 0,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 8},
        ],
    },
    "AC6605": {
        "cli": True,
        "bootmode": 0,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 24},
        ],
    },
    "AP6050": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 2},
        ],
    },
    "AP4050": {
        "cli": True,
        "bootmode": 0,
        "one_based": False,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 2},
        ],
    },
    "PC": {
        "cli": False,
        "bootmode": 1,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 1},
        ],
    },
    "Server": {
        "cli": False,
        "bootmode": 1,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 1},
        ],
    },
    "STA": {
        "cli": False,
        "bootmode": 1,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 1},
        ],
    },
    "Cellphone": {
        "cli": False,
        "bootmode": 1,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 1},
        ],
    },
    "Laptop": {
        "cli": False,
        "bootmode": 1,
        "one_based": True,
        "mainboard_groups": 1,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "GE", "count": 1},
        ],
    },
    "Cloud": {
        "cli": False,
        "bootmode": 0,
        "one_based": True,
        "mainboard_groups": 3,
        "interfaces": [
            {"sztype": "Ethernet", "interfacename": "Ethernet", "count": 4},
            {"sztype": "Ethernet", "interfacename": "GE", "count": 0},
            {"sztype": "Ethernet", "interfacename": "Serial", "count": 0},
        ],
    },
}

# Known Huawei AR expansion card type -> number of `<interface>` groups contributed in slot17
EXPANSION_CARD_GROUP_COUNTS: dict[str, int] = {
    "4": 2,    # 8FE + 1GE combo card (e.g. AR1220 -> Ethernet2/0/0..7 + GigabitEthernet2/0/0)
    "6": 1,    # 1GE card
    "521": 1,  # 2SA Serial card
}

NON_CLI_MODELS = {
    "PC", "Server", "Cloud", "Hub", "FRSW", "STA", "Cellphone", "Laptop", "MCS", "Client"
}
ONE_BASED_MODELS = {
    "S5700", "S3700", "AC6005", "AC6605", "PC", "Server", "STA", "Cellphone", "Laptop", "Cloud"
}
TERMINAL_EDITABLE_MODELS = {"PC", "Server", "STA", "Cellphone", "Laptop"}

DEVICE_ROLE_MAP: dict[str, str] = {
    "AR1220": "路由器",
    "AR2220": "路由器",
    "AR2240": "路由器",
    "AR201": "路由器",
    "AR3260": "路由器",
    "Router": "路由器",
    "NE40E": "核心路由器",
    "S5700": "三层交换机",
    "S3700": "三层交换机",
    "CE6800": "数据中心交换机",
    "CE12800": "核心交换机",
    "USG6000V": "防火墙",
    "USG5500": "防火墙",
    "AC6005": "无线控制器(AC)",
    "AC6605": "无线控制器(AC)",
    "AP6050": "无线AP",
    "AP4050": "无线AP",
    "AP2050": "无线AP",
    "PC": "终端PC",
    "Server": "服务器",
    "STA": "无线终端(STA)",
    "Cellphone": "移动终端",
    "Laptop": "无线终端(笔记本)",
    "Cloud": "云/外部桥接",
    "Hub": "集线器",
    "FRSW": "帧中继交换机",
}

XML_ENCODING_RE = re.compile(r'encoding\s*=\s*["\'][^"\']+["\']', re.IGNORECASE)


def classify_device_role(model: str) -> str:
    """Return a concise Chinese functional role label for an eNSP device model."""
    m = model.strip()
    if m in DEVICE_ROLE_MAP:
        return DEVICE_ROLE_MAP[m]
    up = m.upper()
    if up.startswith(("AR", "NE", "ROUTER")):
        return "路由器"
    if up.startswith(("S3", "S5", "S7", "CE", "LSW")):
        return "交换机"
    if up.startswith(("USG", "FW")):
        return "防火墙"
    if up.startswith("AC"):
        return "无线控制器(AC)"
    if up.startswith("AP"):
        return "无线AP"
    return f"网络设备({m})" if m else "未知设备"


def _deterministic_mac(seed: str, oui: str = "54-89-98") -> str:
    """Generate a valid Huawei-style eNSP virtual MAC address."""
    digest = hashlib.md5(seed.encode("utf-8")).digest()
    return f"{oui}-{digest[0]:02X}-{digest[1]:02X}-{digest[2]:02X}"


def _deterministic_ap_sn(seed: str) -> str:
    """Generate a Huawei-style 20-character AP serial number."""
    digest = hashlib.md5(seed.encode("utf-8")).hexdigest().upper()
    return f"2102354483{digest[:10]}"


def _extract_flag(settings: str, flag: str, default: str = "") -> str:
    m = re.search(rf"(?:^|\s){re.escape(flag)}[ \t]+(?!-)(\S+)", settings)
    return m.group(1) if m else default


def _upsert_flag(settings: str, flag: str, value: str) -> str:
    """Replace `-flag <old>` in-place (preserving empty-value flags before another `-flag`) or append."""
    pat_val = re.compile(rf"((?:^|\s){re.escape(flag)}[ \t]+)(?!-)(\S+)")
    if pat_val.search(settings):
        return pat_val.sub(lambda m: f"{m.group(1)}{value}", settings, count=1)
    pat_empty = re.compile(rf"((?:^|\s){re.escape(flag)})(?=[ \t]+-|[ \t]*$)")
    if pat_empty.search(settings):
        return pat_empty.sub(lambda m: f"{m.group(1)} {value}", settings, count=1)
    sep = "" if (not settings or settings.endswith(" ")) else " "
    return f"{settings}{sep}{flag} {value} "


def parse_pc_settings(settings: str) -> PCSettings | None:
    """Parse `-simpc_*` flags from a PC/Laptop `<dev settings="...">` attribute."""
    if "-simpc_" not in settings:
        return None
    return PCSettings(
        ip=_extract_flag(settings, "-simpc_ip", "0.0.0.0"),
        mask=_extract_flag(settings, "-simpc_mask", "0.0.0.0"),
        gateway=_extract_flag(settings, "-simpc_gateway", "0.0.0.0"),
        mac=_extract_flag(settings, "-simpc_mac", ""),
        dns1=_extract_flag(settings, "-simpc_dns1", "0.0.0.0"),
        dns2=_extract_flag(settings, "-simpc_dns2", "0.0.0.0"),
        dhcp=_extract_flag(settings, "-simpc_dhcp_state", "0") == "1",
    )


def format_pc_settings(
    ip: str = "0.0.0.0",
    mask: str = "0.0.0.0",
    gateway: str = "0.0.0.0",
    mac: str = "",
    dns1: str = "0.0.0.0",
    dns2: str = "0.0.0.0",
    dhcp: bool = False,
    seed: str = "",
) -> str:
    """Build an eNSP-compatible `-simpc_*` settings attribute string."""
    mac_val = mac or _deterministic_mac(seed or f"{ip}-{uuid.uuid4()}")
    dhcp_flag = "1" if dhcp else "0"
    return (
        f" -simpc_ip {ip} "
        f" -simpc_mask {mask} "
        f" -simpc_gateway {gateway} "
        f" -simpc_mac {mac_val} "
        f" -simpc_mc_dstip 0.0.0.0 "
        f" -simpc_mc_dstmac 00-00-00-00-00-00 "
        f" -simpc_dns1 {dns1} "
        f" -simpc_dns2 {dns2} "
        f" -simpc_ipv6 :: "
        f" -simpc_prefix 128 "
        f" -simpc_gatewayv6 :: "
        f" -simpc_dhcp_state {dhcp_flag} "
        f" -simpc_dhcpv6_state 0 "
        f" -simpc_dns_auto_state 0 "
    )


def parse_server_settings(settings: str) -> ServerSettings | None:
    """Parse `-ipaddr/-ipmask/-gateway/-ipv4dns` flags from a Server `<dev settings="...">`."""
    if "-ipaddr" not in settings and "-ipmask" not in settings and "-gateway" not in settings:
        return None
    return ServerSettings(
        ipaddr=_extract_flag(settings, "-ipaddr", "0.0.0.0"),
        ipmask=_extract_flag(settings, "-ipmask", "0.0.0.0"),
        gateway=_extract_flag(settings, "-gateway", "0.0.0.0"),
        ipv4dns=_extract_flag(settings, "-ipv4dns", _extract_flag(settings, "-dnslist", "0.0.0.0")),
        ipv6addr=_extract_flag(settings, "-ipv6addr", ""),
        ipv6gateway=_extract_flag(settings, "-ipv6gateway", ""),
        prefixlen=_extract_flag(settings, "-prefixlen", ""),
        ipv6dns=_extract_flag(settings, "-ipv6dns", ""),
        eth=_extract_flag(settings, "-eth", ""),
    )


def format_server_settings(
    ip: str = "0.0.0.0",
    mask: str = "0.0.0.0",
    gateway: str = "0.0.0.0",
    dns1: str = "0.0.0.0",
    ipv6addr: str = "::",
    ipv6gateway: str = "::",
    prefixlen: str = "128",
    ipv6dns: str = "::",
) -> str:
    """Build an eNSP-compatible Server settings string."""
    return (
        f" -ipaddr {ip} "
        f" -ipmask {mask} "
        f" -gateway {gateway} "
        f" -ipv4dns {dns1} "
        f" -ipv6addr {ipv6addr} "
        f" -prefixlen {prefixlen} "
        f" -ipv6gateway {ipv6gateway} "
        f" -ipv6dns {ipv6dns} "
    )


def parse_sta_settings(settings: str) -> STASettings | None:
    """Parse `-simsta_*` flags from a wireless STA/Cellphone/Laptop `<dev settings="...">`."""
    if "-simsta_" not in settings:
        return None
    return STASettings(
        ip=_extract_flag(settings, "-simsta_ip", "0.0.0.0"),
        mask=_extract_flag(settings, "-simsta_mask", "0.0.0.0"),
        gateway=_extract_flag(settings, "-simsta_gateway", "0.0.0.0"),
        mac=_extract_flag(settings, "-simsta_mac", ""),
        dhcp=_extract_flag(settings, "-simsta_check", "0") == "1",
    )


def format_sta_settings(
    ip: str = "0.0.0.0",
    mask: str = "0.0.0.0",
    gateway: str = "0.0.0.0",
    mac: str = "",
    dhcp: bool = False,
    seed: str = "",
) -> str:
    """Build an eNSP-compatible wireless STA `-simsta_*` settings string."""
    mac_val = mac or _deterministic_mac(seed or f"sta-{ip}-{uuid.uuid4()}")
    dhcp_flag = "1" if dhcp else "0"
    return (
        f" -simsta_ip {ip} "
        f" -simsta_mask {mask} "
        f" -simsta_gateway {gateway} "
        f" -simsta_mac {mac_val} "
        f" -simsta_check {dhcp_flag} "
    )


def parse_ap_settings(model: str, settings: str, system_mac: str = "") -> APSettings | None:
    """Parse `-apMac` and `-apSN` strictly for wireless AP models only."""
    if not model.strip().upper().startswith("AP"):
        return None
    if "-apMac" not in settings and "-apSN" not in settings and not system_mac:
        return None
    mac = _extract_flag(settings, "-apMac", system_mac)
    sn = _extract_flag(settings, "-apSN", "")
    if not mac and not sn:
        return None
    return APSettings(ap_mac=mac, ap_sn=sn)


def format_ap_settings(ap_mac: str = "", ap_sn: str = "", seed: str = "") -> str:
    """Build an eNSP-compatible AP `-apMac / -apSN` settings string."""
    mac_val = ap_mac or _deterministic_mac(seed or f"ap-{uuid.uuid4()}", oui="00-E0-FC")
    sn_val = ap_sn or _deterministic_ap_sn(seed or mac_val)
    return f" -apMac {mac_val} -apSN {sn_val}"


def _build_device_settings(model: str, name: str, dev_id: str, spec: dict[str, Any]) -> str:
    """Unified settings builder shared by `create_topo_file` and `modify_topo_file`."""
    raw = str(spec.get("settings", ""))
    if raw:
        return raw
    if model == "PC":
        return format_pc_settings(
            ip=str(spec.get("ip", "0.0.0.0")),
            mask=str(spec.get("mask", "255.255.255.0" if spec.get("ip") else "0.0.0.0")),
            gateway=str(spec.get("gateway", "0.0.0.0")),
            mac=str(spec.get("mac", "")),
            dns1=str(spec.get("dns1", "0.0.0.0")),
            dns2=str(spec.get("dns2", "0.0.0.0")),
            dhcp=bool(spec.get("dhcp", False)),
            seed=f"{name}-{dev_id}",
        )
    if model == "Server":
        return format_server_settings(
            ip=str(spec.get("ip", "0.0.0.0")),
            mask=str(spec.get("mask", "255.255.255.0" if spec.get("ip") else "0.0.0.0")),
            gateway=str(spec.get("gateway", "0.0.0.0")),
            dns1=str(spec.get("dns1", "0.0.0.0")),
            ipv6addr=str(spec.get("ipv6addr", "::")),
            ipv6gateway=str(spec.get("ipv6gateway", "::")),
            prefixlen=str(spec.get("prefixlen", "128")),
            ipv6dns=str(spec.get("ipv6dns", "::")),
        )
    if model in ("STA", "Cellphone", "Laptop"):
        return format_sta_settings(
            ip=str(spec.get("ip", "0.0.0.0")),
            mask=str(spec.get("mask", "255.255.255.0" if spec.get("ip") else "0.0.0.0")),
            gateway=str(spec.get("gateway", "0.0.0.0")),
            mac=str(spec.get("mac", "")),
            dhcp=bool(spec.get("dhcp", False)),
            seed=f"{name}-{dev_id}",
        )
    if model.strip().upper().startswith("AP"):
        return format_ap_settings(
            ap_mac=str(spec.get("ap_mac", "")),
            ap_sn=str(spec.get("ap_sn", "")),
            seed=f"{name}-{dev_id}",
        )
    return ""


def _update_terminal_settings_in_place(
    model: str,
    existing_settings: str,
    upd: dict[str, Any],
    name: str,
    dev_id: str,
) -> str:
    """Non-destructively update only specified fields for PC/Server/STA/Laptop devices."""
    if model not in TERMINAL_EDITABLE_MODELS:
        raise ValueError(
            f"Cannot apply terminal IP settings update to device '{name}' of model '{model}'."
        )

    # Detect actual flag family on Laptop/PC/Server/STA
    use_pc = (model == "PC") or ("-simpc_" in existing_settings)
    use_server = (model == "Server") or ("-ipaddr" in existing_settings)
    use_sta = (not use_pc and not use_server)

    updated = existing_settings
    if use_pc:
        if not updated:
            updated = format_pc_settings(seed=f"{name}-{dev_id}")
        flag_map = {
            "ip": "-simpc_ip",
            "mask": "-simpc_mask",
            "gateway": "-simpc_gateway",
            "mac": "-simpc_mac",
            "dns1": "-simpc_dns1",
            "dns2": "-simpc_dns2",
        }
        for key, flag in flag_map.items():
            if key in upd and upd[key] is not None:
                updated = _upsert_flag(updated, flag, str(upd[key]))
        if "dhcp" in upd and upd["dhcp"] is not None:
            updated = _upsert_flag(updated, "-simpc_dhcp_state", "1" if upd["dhcp"] else "0")
        return updated

    if use_server:
        if not updated:
            updated = format_server_settings()
        flag_map = {
            "ip": "-ipaddr",
            "ipaddr": "-ipaddr",
            "mask": "-ipmask",
            "ipmask": "-ipmask",
            "gateway": "-gateway",
            "dns1": "-ipv4dns",
            "ipv4dns": "-ipv4dns",
            "ipv6addr": "-ipv6addr",
            "ipv6gateway": "-ipv6gateway",
            "prefixlen": "-prefixlen",
            "ipv6dns": "-ipv6dns",
        }
        for key, flag in flag_map.items():
            if key in upd and upd[key] is not None:
                updated = _upsert_flag(updated, flag, str(upd[key]))
        return updated

    # STA / Cellphone / wireless Laptop
    if not updated:
        updated = format_sta_settings(seed=f"{name}-{dev_id}")
    flag_map = {
        "ip": "-simsta_ip",
        "mask": "-simsta_mask",
        "gateway": "-simsta_gateway",
        "mac": "-simsta_mac",
    }
    for key, flag in flag_map.items():
        if key in upd and upd[key] is not None:
            updated = _upsert_flag(updated, flag, str(upd[key]))
    if "dhcp" in upd and upd["dhcp"] is not None:
        updated = _upsert_flag(updated, "-simsta_check", "1" if upd["dhcp"] else "0")
    return updated


def expand_interfaces(model: str, slots: list[SlotSpec]) -> list[str]:
    """Expand `<slot>/<interface>` definitions into an indexed list matching real VRP interface names.

    Handles both mainboard ports (`0/0/x`, 1-based for switches/terminals and 0-based for AR routers)
    AND Huawei AR expansion cards (`<slot isMainBoard="0" id="X" type="Y" />` -> VRP slot `int(X) + 1`,
    e.g., `id="0"` -> `1/0/x`, `id="1"` -> `2/0/x`).
    """
    one_based = model in ONE_BASED_MODELS
    main_slot = next((s for s in slots if s.is_main_board), None)
    exp_slots = [s for s in slots if not s.is_main_board and s.slot_id is not None]

    if main_slot is None:
        return []

    groups = main_slot.interfaces
    tpl = DEVICE_TEMPLATES.get(model)
    base_group_count = tpl.get("mainboard_groups", len(groups)) if tpl else len(groups)

    # Map each group index in slot17 -> VRP slot number (0 for mainboard, int(slot_id)+1 for expansion cards)
    group_vrp_slots: list[int] = [0] * len(groups)
    if exp_slots and len(groups) > base_group_count:
        g_idx = base_group_count
        for card_pos, exp in enumerate(exp_slots):
            vrp_slot = (int(exp.slot_id) + 1) if (exp.slot_id and exp.slot_id.isdigit()) else (card_pos + 1)
            card_groups = EXPANSION_CARD_GROUP_COUNTS.get(str(exp.slot_type or ""), 1)
            # If this is the last expansion card, assign all remaining groups to it
            if card_pos == len(exp_slots) - 1:
                while g_idx < len(groups):
                    group_vrp_slots[g_idx] = vrp_slot
                    g_idx += 1
            else:
                for _ in range(card_groups):
                    if g_idx < len(groups):
                        group_vrp_slots[g_idx] = vrp_slot
                        g_idx += 1

    # Track per-(vrp_slot, prefix) port index counters
    counters: dict[tuple[int, str], int] = {}
    names: list[str] = []

    for g_idx, grp in enumerate(groups):
        prefix_raw = grp.interfacename or grp.sztype or "Ethernet"
        prefix = "GigabitEthernet" if prefix_raw.upper() == "GE" else prefix_raw
        vrp_slot = group_vrp_slots[g_idx]

        # Serial ports without explicit expansion card default to slot 1
        if prefix.lower() == "serial" and vrp_slot == 0:
            vrp_slot = 1

        start = counters.get((vrp_slot, prefix), 1 if one_based else 0)
        for offset in range(grp.count):
            port_no = start + offset
            if model == "Cloud":
                names.append(f"{prefix}{port_no}")
            else:
                names.append(f"{prefix}{vrp_slot}/0/{port_no}")
        counters[(vrp_slot, prefix)] = start + grp.count

    return names


def _normalize_iface_alias(name: str) -> str:
    """Normalize shorthand Huawei interface names like `GE0/0/0`, `G0/0/0`, `Eth0/0/1`, `S2/0/0`."""
    s = name.strip().lower().replace(" ", "")
    s = re.sub(r"^gigabitethernet", "ge", s)
    s = re.sub(r"^g(?=\d)", "ge", s)
    s = re.sub(r"^ethernet", "eth", s)
    s = re.sub(r"^e(?=\d)", "eth", s)
    s = re.sub(r"^serial", "s", s)
    return s


def resolve_interface_index(
    device: DeviceInfo,
    spec: int | str,
    used_indices: set[int] | None = None,
) -> tuple[int, str]:
    """Strictly resolve an interface index, name, or `'auto'` on a device (rejecting out-of-range/occupied)."""
    used = used_indices or set()
    max_ports = len(device.interfaces)
    if max_ports == 0:
        raise ValueError(
            f"Device '{device.name}' ({device.model}) has no wired interfaces (total ports=0)."
        )

    def _validate_idx(idx: int) -> tuple[int, str]:
        if not (0 <= idx < max_ports):
            raise ValueError(
                f"Interface index {idx} out of range for device '{device.name}' ({device.model}); "
                f"valid indices: 0..{max_ports - 1}."
            )
        if idx in used:
            iface_lbl = device.interfaces[idx]
            raise ValueError(
                f"Interface {iface_lbl} (index {idx}) on device '{device.name}' is already connected."
            )
        return idx, device.interfaces[idx]

    if isinstance(spec, int):
        return _validate_idx(spec)

    spec_str = str(spec).strip()
    if spec_str.isdigit():
        return _validate_idx(int(spec_str))

    if spec_str.lower() == "auto":
        for idx, iface in enumerate(device.interfaces):
            if idx not in used:
                return idx, iface
        raise ValueError(
            f"No free interfaces remaining on device '{device.name}' ({device.model}, total ports={max_ports})."
        )

    target_norm = _normalize_iface_alias(spec_str)
    for idx, iface in enumerate(device.interfaces):
        if _normalize_iface_alias(iface) == target_norm:
            return _validate_idx(idx)

    raise ValueError(
        f"Interface '{spec}' not found on device '{device.name}' ({device.model}). "
        f"Available: {device.interfaces[:12]}"
    )


def _decode_topo_xml_with_meta(raw_bytes: bytes) -> tuple[str, str, bytes]:
    """Decode raw `.topo` bytes cleanly and return `(et_ready_xml, encoding_name, bom_bytes)`."""
    encoding = "utf-8"
    bom = b""

    if raw_bytes.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
        bom = b"\xff\xfe"
        text = raw_bytes[2:].decode("utf-16-le")
    elif raw_bytes.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
        bom = b"\xfe\xff"
        text = raw_bytes[2:].decode("utf-16-be")
    elif raw_bytes.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8"
        bom = b"\xef\xbb\xbf"
        text = raw_bytes[3:].decode("utf-8")
    elif raw_bytes.startswith((b"<\x00?\x00", b"<\x00t\x00")):
        encoding = "utf-16-le"
        text = raw_bytes.decode("utf-16-le")
    elif raw_bytes.startswith((b"\x00<\x00?", b"\x00<\x00t")):
        encoding = "utf-16-be"
        text = raw_bytes.decode("utf-16-be")
    else:
        try:
            text = raw_bytes.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                text = raw_bytes.decode("gb18030")
                encoding = "gb18030"
            except UnicodeDecodeError as exc:
                raise ValueError(f"Unable to decode .topo XML without data loss: {exc}") from exc

    if text.lstrip().startswith("<?xml"):
        end_decl = text.find("?>")
        if end_decl != -1:
            header = text[: end_decl + 2]
            header_fixed = XML_ENCODING_RE.sub('encoding="utf-8"', header, count=1)
            text = header_fixed + text[end_decl + 2 :]

    # Huawei eNSP `.paper` exam topologies append a sibling `<paper>...</paper>` block after `</topo>`,
    # which causes strict XML parsers (`ElementTree`) to fail with "junk after document element".
    m_close = re.search(r"</topo\s*>", text, re.IGNORECASE)
    if m_close:
        trailing = text[m_close.end() :].strip()
        if trailing.lower().startswith("<paper"):
            text = text[: m_close.end()]
    return text, encoding, bom


def _decode_topo_xml(raw_bytes: bytes) -> str:
    """Decode raw `.topo` bytes safely into UTF-8-declared XML string for ElementTree."""
    text, _, _ = _decode_topo_xml_with_meta(raw_bytes)
    return text


def _serialize_topo_xml(
    root: ET.Element,
    encoding: str = "utf-8",
    bom: bytes = b"",
) -> bytes:
    """Serialize an ElementTree back to official eNSP `.topo` format preserving original encoding/BOM."""
    ET.indent(root, space="    ")
    body = ET.tostring(root, encoding="unicode")
    full_text = '<?xml version="1.0" encoding="UNICODE" ?>\n' + body + "\n"
    return bom + full_text.encode(encoding)


def _serialize_and_validate_topo_xml(
    root: ET.Element,
    encoding: str = "utf-8",
    bom: bytes = b"",
) -> bytes:
    """Serialize `.topo` XML and round-trip parse it in memory before touching disk."""
    serialized = _serialize_topo_xml(root, encoding=encoding, bom=bom)
    try:
        ET.fromstring(_decode_topo_xml(serialized))
    except ET.ParseError as exc:
        raise ValueError(
            f"Generated .topo XML failed validation (likely illegal XML control characters): {exc}"
        ) from exc
    return serialized


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write file bytes using a unique sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_bytes(data)
        tmp.replace(path)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except Exception:
            pass
        raise


def _parse_topology_from_root(root: ET.Element, path: Path) -> TopologyInfo:
    """Build `TopologyInfo` from an already-parsed XML root."""
    topo_dir = path.parent
    devices: list[DeviceInfo] = []
    dev_by_id: dict[str, DeviceInfo] = {}

    devices_elem = root.find("devices")
    if devices_elem is not None:
        for dev_el in devices_elem.findall("dev"):
            dev_id = dev_el.attrib.get("id", "")
            name = dev_el.attrib.get("name", "")
            model = dev_el.attrib.get("model", "")
            com_port = int(dev_el.attrib.get("com_port", "0") or 0)
            bootmode = int(dev_el.attrib.get("bootmode", "0") or 0)
            cx = float(dev_el.attrib.get("cx", "100.0") or 100.0)
            cy = float(dev_el.attrib.get("cy", "100.0") or 100.0)
            settings = dev_el.attrib.get("settings", "")
            sys_mac = dev_el.attrib.get("system_mac", "")

            slots: list[SlotSpec] = []
            cloud_maps: list[CloudInterfaceMap] = []
            for slot_el in dev_el.findall("slot"):
                ifaces: list[InterfaceGroup] = []
                for if_el in slot_el.findall("interface"):
                    ifaces.append(
                        InterfaceGroup(
                            sztype=if_el.attrib.get("sztype", "Ethernet"),
                            interfacename=if_el.attrib.get("interfacename", "GE"),
                            count=int(if_el.attrib.get("count", "0") or 0),
                        )
                    )
                for map_el in slot_el.findall("interfaceMap"):
                    cloud_maps.append(
                        CloudInterfaceMap(
                            sztype=map_el.attrib.get("sztype", "Ethernet"),
                            interfacename=map_el.attrib.get("interfacename", "Ethernet"),
                            display_no=int(map_el.attrib.get("displayNo", "0") or 0),
                            remote_display_no=int(map_el.attrib.get("remoteDisplayNo", "0") or 0),
                            adapter_uid=map_el.attrib.get("adapterUid", ""),
                            is_open=map_el.attrib.get("isOpen", "0") == "1",
                            udp_port=int(map_el.attrib.get("udpPort", "0") or 0),
                            peer_ip=map_el.attrib.get("peerIPAdd", "0.0.0.0"),
                            peer_port=int(map_el.attrib.get("peerPort", "0") or 0),
                        )
                    )
                slots.append(
                    SlotSpec(
                        number=slot_el.attrib.get("number"),
                        is_main_board=slot_el.attrib.get("isMainBoard", "1") == "1",
                        slot_id=slot_el.attrib.get("id"),
                        slot_type=slot_el.attrib.get("type"),
                        interfaces=ifaces,
                    )
                )

            expanded_ifaces = expand_interfaces(model, slots)
            vrpcfg_path = topo_dir / dev_id / "vrpcfg.zip"

            info = DeviceInfo(
                id=dev_id,
                name=name,
                model=model,
                role=classify_device_role(model),
                com_port=com_port,
                bootmode=bootmode,
                cx=cx,
                cy=cy,
                settings=settings,
                pc_settings=parse_pc_settings(settings),
                server_settings=parse_server_settings(settings),
                sta_settings=parse_sta_settings(settings),
                ap_settings=parse_ap_settings(model, settings, system_mac=sys_mac),
                cloud_maps=cloud_maps,
                slots=slots,
                interfaces=expanded_ifaces,
                has_vrpcfg=vrpcfg_path.is_file(),
            )
            devices.append(info)
            dev_by_id[dev_id] = info

    links: list[LinkInfo] = []
    lines_elem = root.find("lines")
    if lines_elem is not None:
        for line_el in lines_elem.findall("line"):
            src_id = line_el.attrib.get("srcDeviceID", "")
            dst_id = line_el.attrib.get("destDeviceID", "")
            src_dev = dev_by_id.get(src_id)
            dst_dev = dev_by_id.get(dst_id)

            for pair_el in line_el.findall("interfacePair"):
                src_idx = int(pair_el.attrib.get("srcIndex", "0") or 0)
                tar_idx = int(pair_el.attrib.get("tarIndex", "0") or 0)
                line_name = pair_el.attrib.get("lineName", "Copper")

                src_iface = (
                    src_dev.interfaces[src_idx]
                    if src_dev and 0 <= src_idx < len(src_dev.interfaces)
                    else f"port[{src_idx}]"
                )
                dst_iface = (
                    dst_dev.interfaces[tar_idx]
                    if dst_dev and 0 <= tar_idx < len(dst_dev.interfaces)
                    else f"port[{tar_idx}]"
                )

                links.append(
                    LinkInfo(
                        src_device_id=src_id,
                        src_device_name=src_dev.name if src_dev else src_id,
                        src_index=src_idx,
                        src_interface=src_iface,
                        dest_device_id=dst_id,
                        dest_device_name=dst_dev.name if dst_dev else dst_id,
                        dest_index=tar_idx,
                        dest_interface=dst_iface,
                        line_name=line_name,
                    )
                )

    txttips: list[TextTip] = []
    tips_elem = root.find("txttips")
    if tips_elem is not None:
        for tip_el in tips_elem.findall("txttip"):
            txttips.append(
                TextTip(
                    content=tip_el.attrib.get("content", ""),
                    left=int(tip_el.attrib.get("left", "0") or 0),
                    top=int(tip_el.attrib.get("top", "0") or 0),
                    right=int(tip_el.attrib.get("right", "160") or 160),
                    bottom=int(tip_el.attrib.get("bottom", "20") or 20),
                )
            )

    return TopologyInfo(
        path=str(path),
        devices=devices,
        links=links,
        txttips=txttips,
    )


def parse_topo_file(topo_path: str | Path) -> TopologyInfo:
    """Parse a Huawei eNSP `.topo` XML file into a structured `TopologyInfo`."""
    path = Path(topo_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Topology file not found: {path}")
    if path.suffix.lower() == ".paper":
        raise ValueError(
            f"'{path.name}' is a Huawei eNSP `.paper` exam archive, not a plain `.topo` XML file. "
            "Call `ensp_extract_paper` first to unpack its `.topo`, `instruction.txt`, and `vrpcfg.zip` files."
        )

    xml_text = _decode_topo_xml(path.read_bytes())
    root = ET.fromstring(xml_text)
    return _parse_topology_from_root(root, path)


def _compute_layout_coords(
    count: int,
    layout: str = "grid",
    origin_x: float = 200.0,
    origin_y: float = 160.0,
    spacing_x: float = 220.0,
    spacing_y: float = 180.0,
) -> list[tuple[float, float]]:
    """Compute clean canvas coordinates for generated eNSP topologies."""
    if count <= 0:
        return []
    coords: list[tuple[float, float]] = []
    if layout == "ring" and count > 1:
        radius = max(160.0, count * 42.0)
        cx0 = origin_x + radius
        cy0 = origin_y + radius
        for i in range(count):
            angle = -math.pi / 2 + (2 * math.pi * i) / count
            coords.append((cx0 + radius * math.cos(angle), cy0 + radius * math.sin(angle)))
        return coords

    cols = max(1, math.ceil(math.sqrt(count)))
    for i in range(count):
        row, col = divmod(i, cols)
        coords.append((origin_x + col * spacing_x, origin_y + row * spacing_y))
    return coords


def _build_dev_element(dev: DeviceInfo) -> ET.Element:
    """Create a `<dev>` XML element matching official Huawei eNSP attributes."""
    attrib: dict[str, str] = {
        "id": dev.id,
        "name": dev.name,
        "model": dev.model,
        "settings": dev.settings,
        "com_port": str(dev.com_port),
        "bootmode": str(dev.bootmode),
        "cx": f"{dev.cx:.6f}",
        "cy": f"{dev.cy:.6f}",
        "edit_left": str(int(dev.cx + 27)),
        "edit_top": str(int(dev.cy + 54)),
    }
    dev_el = ET.Element("dev", attrib)

    for slot in dev.slots:
        slot_attrib: dict[str, str] = {}
        if slot.number is not None:
            slot_attrib["number"] = slot.number
        slot_attrib["isMainBoard"] = "1" if slot.is_main_board else "0"
        if slot.slot_id is not None:
            slot_attrib["id"] = slot.slot_id
        if slot.slot_type is not None:
            slot_attrib["type"] = slot.slot_type
        slot_el = ET.SubElement(dev_el, "slot", slot_attrib)
        for iface in slot.interfaces:
            ET.SubElement(
                slot_el,
                "interface",
                {
                    "sztype": iface.sztype,
                    "interfacename": iface.interfacename,
                    "count": str(iface.count),
                },
            )
    return dev_el


def _build_line_element(src: DeviceInfo, dst: DeviceInfo, link: LinkInfo) -> ET.Element:
    """Create a `<line>` XML element connecting two devices."""
    line_el = ET.Element(
        "line",
        {
            "srcDeviceID": src.id,
            "destDeviceID": dst.id,
        },
    )
    sx = src.cx + (dst.cx - src.cx) * 0.25 + 27.0
    sy = src.cy + (dst.cy - src.cy) * 0.25 + 27.0
    tx = src.cx + (dst.cx - src.cx) * 0.75 + 27.0
    ty = src.cy + (dst.cy - src.cy) * 0.75 + 27.0
    ET.SubElement(
        line_el,
        "interfacePair",
        {
            "lineName": link.line_name,
            "srcIndex": str(link.src_index),
            "srcBoundRectIsMoved": "0",
            "srcBoundRect_X": f"{sx:.6f}",
            "srcBoundRect_Y": f"{sy:.6f}",
            "srcOffset_X": "0.000000",
            "srcOffset_Y": "0.000000",
            "tarIndex": str(link.dest_index),
            "tarBoundRectIsMoved": "0",
            "tarBoundRect_X": f"{tx:.6f}",
            "tarBoundRect_Y": f"{ty:.6f}",
            "tarOffset_X": "0.000000",
            "tarOffset_Y": "0.000000",
        },
    )
    return line_el


def _rollback_zip_snapshots(snapshots: list[tuple[Path, bytes | None]]) -> None:
    """Restore pre-existing vrpcfg.zip bytes or unlink newly created ones on failed commit."""
    for zp, prior_bytes in reversed(snapshots):
        try:
            if prior_bytes is None:
                if zp.exists():
                    zp.unlink()
            else:
                try:
                    _atomic_write_bytes(zp, prior_bytes)
                except Exception:
                    zp.write_bytes(prior_bytes)
        except Exception:
            pass


def _commit_zips_with_snapshots(
    topo_path: Path,
    configs: list[tuple[str, str]],
    snapshots: list[tuple[Path, bytes | None]],
) -> None:
    """Snapshot pre-existing vrpcfg.zip files into caller-owned `snapshots` before writing each file."""
    topo_dir = topo_path.parent.resolve()
    for dev_id, cfg_text in configs:
        zp = (topo_dir / dev_id / "vrpcfg.zip").resolve()
        prior = zp.read_bytes() if zp.is_file() else None
        # Record snapshot BEFORE mutating disk so mid-loop failure still rolls back every touched file
        snapshots.append((zp, prior))
        _write_vrpcfg_raw(topo_path, dev_id, cfg_text)


def _write_vrpcfg_raw(topo_path: Path, dev_id: str, config_content: str) -> Path:
    """Internal atomic writer for `<topo_dir>/<dev_id>/vrpcfg.zip`."""
    topo_dir = topo_path.parent.resolve()
    dev_dir = (topo_dir / dev_id).resolve()
    if not dev_dir.is_relative_to(topo_dir) or dev_dir == topo_dir:
        raise ValueError(f"Unsafe device directory resolved outside topology folder: '{dev_id}'")
    efz_path = dev_dir / "flash.efz"
    if efz_path.is_file():
        raise ValueError(
            f"Device directory '{dev_id}' uses binary flash image ({efz_path.name}); "
            "writing vrpcfg.zip would be ignored by eNSP. Push config via live Telnet (`ensp_push_config`) instead."
        )
    dev_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dev_dir / "vrpcfg.zip"

    normalized = config_content.replace("\r\n", "\n").replace("\n", "\r\n")
    if not normalized.endswith("\r\n"):
        normalized += "\r\n"

    tmp_zip = dev_dir / f".vrpcfg.{uuid.uuid4().hex}.tmp"
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("vrpcfg.cfg", normalized.encode("utf-8"))
        tmp_zip.replace(zip_path)
    except Exception:
        try:
            if tmp_zip.exists():
                tmp_zip.unlink()
        except Exception:
            pass
        raise
    return zip_path


def create_topo_file(
    output_path: str | Path,
    devices: list[dict[str, Any]],
    links: list[dict[str, Any]] | None = None,
    txttips: list[dict[str, Any]] | None = None,
    layout: str = "grid",
    start_com_port: int = 2000,
) -> TopologyInfo:
    """Create a validated Huawei eNSP `.topo` file atomically (with optional `vrpcfg.zip` configs)."""
    path = Path(output_path).expanduser().resolve()
    if path.suffix.lower() != ".topo":
        path = path.with_suffix(".topo")

    coords = _compute_layout_coords(len(devices), layout=layout)

    # Pass 1: Pre-validate all explicit device names (case-insensitive), UUIDs, and explicit COM ports
    seen_names_lower: set[str] = set()
    seen_ids_upper: set[str] = set()
    used_ports: set[int] = set()
    prepped_ids: list[str] = []

    for spec in devices:
        name = str(spec.get("name", "")).strip()
        if not name:
            raise ValueError("Each device must have a non-empty 'name'.")
        if name.lower() in seen_names_lower:
            raise ValueError(f"Duplicate device name (case-insensitive): '{name}'")
        seen_names_lower.add(name.lower())

        dev_id = str(spec.get("id") or uuid.uuid4()).strip().upper()
        if dev_id in seen_ids_upper:
            raise ValueError(f"Duplicate device UUID: '{dev_id}'")
        seen_ids_upper.add(dev_id)
        prepped_ids.append(dev_id)

        if "com_port" in spec and spec["com_port"] is not None:
            p = int(spec["com_port"])
            if p < 0 or p > 65535:
                raise ValueError(f"Invalid com_port {p} for device '{name}'.")
            if p > 0:
                if p in used_ports:
                    raise ValueError(f"Duplicate explicit com_port {p} on device '{name}'.")
                used_ports.add(p)

    # Pass 2: Build DeviceInfo objects (reserving explicit ports first)
    if start_com_port < 1 or start_com_port > 65535:
        raise ValueError(f"Invalid start_com_port: {start_com_port} (must be 1..65535).")
    next_port = start_com_port
    built_devices: list[DeviceInfo] = []
    dev_by_name_lower: dict[str, DeviceInfo] = {}
    startup_configs: list[tuple[str, str]] = []

    for idx, spec in enumerate(devices):
        name = str(spec["name"]).strip()
        model = str(spec.get("model", "AR1220")).strip()
        tpl = DEVICE_TEMPLATES.get(model, DEVICE_TEMPLATES["AR1220"])
        is_cli = tpl["cli"] and model not in NON_CLI_MODELS
        dev_id = prepped_ids[idx]

        if "com_port" in spec and spec["com_port"] is not None:
            com_port = int(spec["com_port"])
        elif is_cli:
            while next_port in used_ports:
                next_port += 1
            if next_port > 65535:
                raise ValueError(
                    f"Auto-assigned com_port overflow (>65535) for device '{name}'. "
                    "Specify a lower start_com_port or explicit com_port."
                )
            com_port = next_port
            used_ports.add(com_port)
            next_port += 1
        else:
            com_port = 0

        cx = float(spec.get("cx", coords[idx][0]))
        cy = float(spec.get("cy", coords[idx][1]))
        settings = _build_device_settings(model, name, dev_id, spec)

        iface_groups = [InterfaceGroup(**g) for g in tpl["interfaces"]]
        if spec.get("add_serial"):
            iface_groups.append(InterfaceGroup(sztype="Serial", interfacename="Serial", count=2))

        slots = [SlotSpec(number="slot17", is_main_board=True, interfaces=iface_groups)]
        if spec.get("add_serial"):
            slots.append(SlotSpec(number=None, is_main_board=False, slot_id="1", slot_type="521"))

        expanded = expand_interfaces(model, slots)
        dev_info = DeviceInfo(
            id=dev_id,
            name=name,
            model=model,
            role=classify_device_role(model),
            com_port=com_port,
            bootmode=int(spec.get("bootmode", tpl["bootmode"])),
            cx=cx,
            cy=cy,
            settings=settings,
            pc_settings=parse_pc_settings(settings),
            server_settings=parse_server_settings(settings),
            sta_settings=parse_sta_settings(settings),
            ap_settings=parse_ap_settings(model, settings),
            slots=slots,
            interfaces=expanded,
            has_vrpcfg=bool(spec.get("startup_config")),
        )
        built_devices.append(dev_info)
        dev_by_name_lower[name.lower()] = dev_info

        if spec.get("startup_config"):
            startup_configs.append((dev_id, str(spec["startup_config"])))

    # Pass 3: Strictly validate & resolve all links in memory before writing anything
    used_ports_per_dev: dict[str, set[int]] = {d.id: set() for d in built_devices}
    built_links: list[LinkInfo] = []
    for link_spec in links or []:
        src_name = str(link_spec["src"]).strip()
        dst_name = str(link_spec["dst"]).strip()
        src_dev = dev_by_name_lower.get(src_name.lower())
        dst_dev = dev_by_name_lower.get(dst_name.lower())
        if src_dev is None:
            raise ValueError(f"Link source device not found: '{src_name}'")
        if dst_dev is None:
            raise ValueError(f"Link destination device not found: '{dst_name}'")

        src_idx, src_iface = resolve_interface_index(
            src_dev, link_spec.get("src_interface", "auto"), used_ports_per_dev[src_dev.id]
        )
        used_ports_per_dev[src_dev.id].add(src_idx)
        dst_idx, dst_iface = resolve_interface_index(
            dst_dev, link_spec.get("dst_interface", "auto"), used_ports_per_dev[dst_dev.id]
        )
        used_ports_per_dev[dst_dev.id].add(dst_idx)

        line_name = str(link_spec.get("line_name", "")).strip()
        if not line_name:
            line_name = (
                "Serial"
                if "serial" in src_iface.lower() or "serial" in dst_iface.lower()
                else "Copper"
            )

        built_links.append(
            LinkInfo(
                src_device_id=src_dev.id,
                src_device_name=src_dev.name,
                src_index=src_idx,
                src_interface=src_iface,
                dest_device_id=dst_dev.id,
                dest_device_name=dst_dev.name,
                dest_index=dst_idx,
                dest_interface=dst_iface,
                line_name=line_name,
            )
        )

    # Assemble XML tree & commit atomically
    root = ET.Element("topo")
    devs_el = ET.SubElement(root, "devices")
    for d in built_devices:
        devs_el.append(_build_dev_element(d))

    lines_el = ET.SubElement(root, "lines")
    dev_by_id = {d.id: d for d in built_devices}
    for ln in built_links:
        lines_el.append(
            _build_line_element(dev_by_id[ln.src_device_id], dev_by_id[ln.dest_device_id], ln)
        )

    ET.SubElement(root, "shapes")
    tips_el = ET.SubElement(root, "txttips")
    for idx, tip in enumerate(txttips or []):
        left = int(tip.get("left", 50))
        top = int(tip.get("top", 30 + idx * 24))
        content = str(tip.get("content", ""))
        ET.SubElement(
            tips_el,
            "txttip",
            {
                "left": str(left),
                "top": str(top),
                "right": str(int(tip.get("right", left + max(120, len(content) * 8)))),
                "bottom": str(int(tip.get("bottom", top + 18))),
                "content": content,
                "fontname": "Consolas",
                "fontstyle": "0",
                "editsize": "100",
                "txtcolor": "-16777216",
                "txtbkcolor": "-7278960",
                "charset": "1",
            },
        )

    # Validate serialized XML in memory BEFORE touching any files on disk
    serialized = _serialize_and_validate_topo_xml(root)

    path.parent.mkdir(parents=True, exist_ok=True)
    zip_snapshots: list[tuple[Path, bytes | None]] = []
    try:
        _commit_zips_with_snapshots(path, startup_configs, zip_snapshots)
        _atomic_write_bytes(path, serialized)
    except Exception:
        _rollback_zip_snapshots(zip_snapshots)
        raise

    return parse_topo_file(path)


def modify_topo_file(
    topo_path: str | Path,
    add_devices: list[dict[str, Any]] | None = None,
    remove_devices: list[str] | None = None,
    add_links: list[dict[str, Any]] | None = None,
    update_pc_settings: list[dict[str, Any]] | None = None,
) -> TopologyInfo:
    """Atomically modify an existing `.topo` file in memory first, then commit only if all checks pass."""
    path = Path(topo_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Topology file not found: {path}")

    # No-op guard: never rewrite or re-encode untouched files
    if not add_devices and not remove_devices and not add_links and not update_pc_settings:
        return parse_topo_file(path)

    xml_text, orig_encoding, orig_bom = _decode_topo_xml_with_meta(path.read_bytes())
    root = ET.fromstring(xml_text)

    devs_el = root.find("devices")
    if devs_el is None:
        devs_el = ET.SubElement(root, "devices")
    lines_el = root.find("lines")
    if lines_el is None:
        lines_el = ET.SubElement(root, "lines")

    # 1. Remove devices (in-memory only)
    remove_set = {r.strip().lower() for r in (remove_devices or []) if r.strip()}
    if remove_set:
        removed_ids: set[str] = set()
        for dev_el in list(devs_el.findall("dev")):
            dname = dev_el.attrib.get("name", "").lower()
            did = dev_el.attrib.get("id", "").lower()
            if dname in remove_set or did in remove_set:
                removed_ids.add(dev_el.attrib.get("id", ""))
                devs_el.remove(dev_el)
        for line_el in list(lines_el.findall("line")):
            if (
                line_el.attrib.get("srcDeviceID") in removed_ids
                or line_el.attrib.get("destDeviceID") in removed_ids
            ):
                lines_el.remove(line_el)

    # Refresh in-memory view without touching disk
    info = _parse_topology_from_root(root, path)
    used_ports = {d.com_port for d in info.devices if d.com_port > 0}
    existing_names_lower = {d.name.lower() for d in info.devices}
    existing_ids_upper = {d.id.upper() for d in info.devices}
    pending_configs: list[tuple[str, str]] = []

    # 2. Validate & add devices (in-memory only)
    if add_devices:
        # Reserve explicit ports & validate uniqueness upfront
        add_ids: list[str] = []
        for spec in add_devices:
            name = str(spec.get("name", "")).strip()
            if not name:
                raise ValueError("Added device must have a non-empty 'name'.")
            if name.lower() in existing_names_lower:
                raise ValueError(f"Device '{name}' already exists in topology.")
            existing_names_lower.add(name.lower())

            dev_id = str(spec.get("id") or uuid.uuid4()).strip().upper()
            if dev_id in existing_ids_upper:
                raise ValueError(f"Duplicate device UUID '{dev_id}'.")
            existing_ids_upper.add(dev_id)
            add_ids.append(dev_id)

            if "com_port" in spec and spec["com_port"] is not None:
                p = int(spec["com_port"])
                if p < 0 or p > 65535:
                    raise ValueError(f"Invalid com_port {p} for device '{name}'.")
                if p > 0:
                    if p in used_ports:
                        raise ValueError(f"Duplicate com_port {p} for device '{name}'.")
                    used_ports.add(p)

        next_port = max(used_ports, default=1999) + 1
        base_y = max((d.cy for d in info.devices), default=100.0) + 160.0

        for idx, spec in enumerate(add_devices):
            name = str(spec["name"]).strip()
            model = str(spec.get("model", "AR1220")).strip()
            tpl = DEVICE_TEMPLATES.get(model, DEVICE_TEMPLATES["AR1220"])
            is_cli = tpl["cli"] and model not in NON_CLI_MODELS
            dev_id = add_ids[idx]

            if "com_port" in spec and spec["com_port"] is not None:
                com_port = int(spec["com_port"])
            elif is_cli:
                while next_port in used_ports:
                    next_port += 1
                if next_port > 65535:
                    raise ValueError(
                        f"Auto-assigned com_port overflow (>65535) for device '{name}'. "
                        "Specify an explicit com_port."
                    )
                com_port = next_port
                used_ports.add(com_port)
                next_port += 1
            else:
                com_port = 0

            cx = float(spec.get("cx", 180.0 + idx * 200.0))
            cy = float(spec.get("cy", base_y))
            settings = _build_device_settings(model, name, dev_id, spec)

            iface_groups = [InterfaceGroup(**g) for g in tpl["interfaces"]]
            if spec.get("add_serial"):
                iface_groups.append(InterfaceGroup(sztype="Serial", interfacename="Serial", count=2))
            slots = [SlotSpec(number="slot17", is_main_board=True, interfaces=iface_groups)]
            if spec.get("add_serial"):
                slots.append(SlotSpec(number=None, is_main_board=False, slot_id="1", slot_type="521"))

            dev_info = DeviceInfo(
                id=dev_id,
                name=name,
                model=model,
                role=classify_device_role(model),
                com_port=com_port,
                bootmode=int(spec.get("bootmode", tpl["bootmode"])),
                cx=cx,
                cy=cy,
                settings=settings,
                slots=slots,
                interfaces=expand_interfaces(model, slots),
            )
            devs_el.append(_build_dev_element(dev_info))
            if spec.get("startup_config"):
                pending_configs.append((dev_id, str(spec["startup_config"])))

        info = _parse_topology_from_root(root, path)

    # 3. Update terminal settings non-destructively (in-memory only)
    if update_pc_settings:
        pc_map = {str(item["name"]).strip().lower(): item for item in update_pc_settings}
        matched_keys: set[str] = set()
        for dev_el in devs_el.findall("dev"):
            dname = dev_el.attrib.get("name", "")
            key = dname.lower()
            if key in pc_map:
                matched_keys.add(key)
                upd = pc_map[key]
                model = dev_el.attrib.get("model", "")
                dev_el.attrib["settings"] = _update_terminal_settings_in_place(
                    model=model,
                    existing_settings=dev_el.attrib.get("settings", ""),
                    upd=upd,
                    name=dname,
                    dev_id=dev_el.attrib.get("id", ""),
                )
        missing = [k for k in pc_map if k not in matched_keys]
        if missing:
            raise ValueError(f"Terminal device(s) not found for settings update: {missing}")

    # 4. Validate & add links (in-memory only)
    if add_links:
        dev_by_name_lower = {d.name.lower(): d for d in info.devices}
        used_ports_per_dev: dict[str, set[int]] = {d.id: set() for d in info.devices}
        for ln in info.links:
            used_ports_per_dev.setdefault(ln.src_device_id, set()).add(ln.src_index)
            used_ports_per_dev.setdefault(ln.dest_device_id, set()).add(ln.dest_index)

        for link_spec in add_links:
            src_name = str(link_spec["src"]).strip()
            dst_name = str(link_spec["dst"]).strip()
            src_dev = dev_by_name_lower.get(src_name.lower())
            dst_dev = dev_by_name_lower.get(dst_name.lower())
            if src_dev is None:
                raise ValueError(f"Link source device not found: '{src_name}'")
            if dst_dev is None:
                raise ValueError(f"Link destination device not found: '{dst_name}'")

            src_idx, src_iface = resolve_interface_index(
                src_dev, link_spec.get("src_interface", "auto"), used_ports_per_dev[src_dev.id]
            )
            used_ports_per_dev[src_dev.id].add(src_idx)
            dst_idx, dst_iface = resolve_interface_index(
                dst_dev, link_spec.get("dst_interface", "auto"), used_ports_per_dev[dst_dev.id]
            )
            used_ports_per_dev[dst_dev.id].add(dst_idx)

            line_name = str(link_spec.get("line_name", "")).strip() or (
                "Serial"
                if "serial" in src_iface.lower() or "serial" in dst_iface.lower()
                else "Copper"
            )
            ln_info = LinkInfo(
                src_device_id=src_dev.id,
                src_device_name=src_dev.name,
                src_index=src_idx,
                src_interface=src_iface,
                dest_device_id=dst_dev.id,
                dest_device_name=dst_dev.name,
                dest_index=dst_idx,
                dest_interface=dst_iface,
                line_name=line_name,
            )
            lines_el.append(_build_line_element(src_dev, dst_dev, ln_info))

    # 5. Validate serialized XML in memory BEFORE touching disk, then commit atomically!
    serialized = _serialize_and_validate_topo_xml(root, encoding=orig_encoding, bom=orig_bom)
    zip_snapshots: list[tuple[Path, bytes | None]] = []
    try:
        _commit_zips_with_snapshots(path, pending_configs, zip_snapshots)
        _atomic_write_bytes(path, serialized)
    except Exception:
        _rollback_zip_snapshots(zip_snapshots)
        raise

    return parse_topo_file(path)


def _resolve_device_in_topo_strict(topo_path: str | Path, device_ref: str) -> tuple[Path, DeviceInfo, Path]:
    """Strictly resolve a device inside `.topo` and verify its config directory stays inside `topo_dir`."""
    path = Path(topo_path).expanduser().resolve()
    topo = parse_topo_file(path)
    needle = device_ref.strip().lower()
    matched = next(
        (d for d in topo.devices if d.name.lower() == needle or d.id.lower() == needle),
        None,
    )
    if matched is None:
        raise ValueError(f"Device '{device_ref}' not found in topology '{path.name}'.")

    topo_dir = path.parent.resolve()
    dev_dir = (topo_dir / matched.id).resolve()
    if not dev_dir.is_relative_to(topo_dir) or dev_dir == topo_dir:
        raise ValueError(f"Device ID '{matched.id}' resolves outside topology directory.")
    return path, matched, dev_dir


def read_vrpcfg(topo_path: str | Path, device_ref: str) -> dict[str, Any]:
    """Read a device's offline startup configuration from `<topo_dir>/<dev_id>/vrpcfg.zip`."""
    _path, dev, dev_dir = _resolve_device_in_topo_strict(topo_path, device_ref)
    zip_path = dev_dir / "vrpcfg.zip"
    cfg_path = dev_dir / "vrpcfg.cfg"

    if zip_path.is_file():
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            target_info = next((i for i in infos if i.filename.lower() == "vrpcfg.cfg"), None)
            if target_info is None:
                target_info = next((i for i in infos if i.filename.lower().endswith(".cfg")), None)
            if target_info is None:
                raise FileNotFoundError(f"Archive {zip_path} does not contain a .cfg file.")
            if target_info.file_size > MAX_VRPCFG_BYTES:
                raise ValueError(
                    f"Config member '{target_info.filename}' exceeds safety limit "
                    f"({target_info.file_size} > {MAX_VRPCFG_BYTES} bytes)."
                )
            raw = zf.read(target_info.filename)
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                content = raw.decode("gb18030", errors="replace")
        return {
            "device": dev.name,
            "device_id": dev.id,
            "model": dev.model,
            "source_file": str(zip_path),
            "archive_member": target_info.filename,
            "content": content,
        }

    if cfg_path.is_file():
        if cfg_path.stat().st_size > MAX_VRPCFG_BYTES:
            raise ValueError(f"Config file {cfg_path} exceeds safety size limit.")
        raw = cfg_path.read_bytes()
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            content = raw.decode("gb18030", errors="replace")
        return {
            "device": dev.name,
            "device_id": dev.id,
            "model": dev.model,
            "source_file": str(cfg_path),
            "archive_member": "vrpcfg.cfg",
            "content": content,
        }

    efz_path = dev_dir / "flash.efz"
    if efz_path.is_file():
        raise FileNotFoundError(
            f"Device '{dev.name}' ({dev.model}) uses binary switch flash image ({efz_path.name}) "
            "instead of vrpcfg.zip. Use live Telnet CLI (`ensp_get_running_config`) when running."
        )

    raise FileNotFoundError(f"No vrpcfg.zip or vrpcfg.cfg found under {dev_dir}")


def write_vrpcfg(topo_path: str | Path, device_ref: str, config_content: str) -> dict[str, Any]:
    """Atomically write/inject a VRP startup configuration for a verified device in `.topo`."""
    path, dev, dev_dir = _resolve_device_in_topo_strict(topo_path, device_ref)

    efz_path = dev_dir / "flash.efz"
    if efz_path.is_file():
        raise ValueError(
            f"Device '{dev.name}' ({dev.model}) stores config in binary flash image ({efz_path.name}), "
            "so writing vrpcfg.zip would be ignored by eNSP. Push config via live Telnet (`ensp_push_config`) instead."
        )

    zip_path = _write_vrpcfg_raw(path, dev.id, config_content)
    return {
        "device": dev.name,
        "device_id": dev.id,
        "model": dev.model,
        "zip_path": str(zip_path),
        "bytes_written": zip_path.stat().st_size,
    }


PAPER_ENTRY_SIZE = 304  # 4B payload_size + 40B guid + 260B MAX_PATH filename
MAX_PAPER_BYTES = 50 * 1024 * 1024  # 50 MiB safety cap


def _decode_chinese_text(raw: bytes) -> str:
    """Decode Huawei eNSP text payloads (UTF-8 BOM / UTF-8 / GB18030 fallback)."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gb18030", errors="replace")


def _validate_safe_archive_segment(segment: str, field_name: str) -> str:
    """Reject path traversal or nested paths in binary archive headers."""
    clean = segment.strip()
    if not clean:
        return ""
    if (
        "/" in clean
        or "\\" in clean
        or ".." in clean
        or ":" in clean
        or Path(clean).is_absolute()
    ):
        raise ValueError(f"Unsafe archive {field_name} segment rejected: {segment!r}")
    return clean


def _extract_paper_xml_metadata(raw_topo_bytes: bytes) -> tuple[dict[str, str], bytes]:
    """Parse optional trailing `<paper>...</paper>` block from `.topo` bytes and return `(meta, stripped_bytes)`."""
    meta: dict[str, str] = {}
    text, encoding, bom = _decode_topo_xml_with_meta(raw_topo_bytes)
    # Inspect original decoded text before `<paper>` stripping
    if raw_topo_bytes.startswith(b"\xff\xfe"):
        orig_text = raw_topo_bytes[2:].decode("utf-16-le", errors="replace")
    elif raw_topo_bytes.startswith(b"\xfe\xff"):
        orig_text = raw_topo_bytes[2:].decode("utf-16-be", errors="replace")
    elif raw_topo_bytes.startswith(b"\xef\xbb\xbf"):
        orig_text = raw_topo_bytes[3:].decode("utf-8", errors="replace")
    else:
        orig_text = _decode_chinese_text(raw_topo_bytes)

    m_close = re.search(r"</topo\s*>", orig_text, re.IGNORECASE)
    if not m_close:
        return meta, raw_topo_bytes

    trailing = orig_text[m_close.end() :].strip()
    if not trailing.lower().startswith("<paper"):
        return meta, raw_topo_bytes

    try:
        paper_root = ET.fromstring(trailing)
        for child in paper_root:
            meta[child.tag] = (child.text or "").strip()
    except ET.ParseError:
        meta["raw"] = trailing

    stripped_text = orig_text[: m_close.end()] + "\r\n"
    stripped_bytes = bom + stripped_text.encode(encoding, errors="replace")
    return meta, stripped_bytes


def extract_paper_file(
    paper_path: str | Path,
    output_dir: str | Path | None = None,
    strip_paper_lock: bool = True,
) -> dict[str, Any]:
    """Unpack a Huawei eNSP `.paper` exam archive into a runnable `.topo` directory.

    Extracts `instruction.txt`, the `.topo` file (optionally stripping the trailing `<paper>` lock block),
    and every `<GUID>/vrpcfg.cfg` (automatically creating `<GUID>/vrpcfg.zip` so eNSP loads initial configs).
    """
    src = Path(paper_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"eNSP .paper file not found: {src}")

    data = src.read_bytes()
    if len(data) < 8 or len(data) > MAX_PAPER_BYTES:
        raise ValueError(f"Invalid .paper file size ({len(data)} bytes): {src}")

    entry_count, version = struct.unpack_from("<II", data, 0)
    header_end = 8 + entry_count * PAPER_ENTRY_SIZE
    if entry_count == 0 or entry_count > 2048 or header_end > len(data):
        raise ValueError(
            f"Unrecognized or corrupt eNSP .paper header (count={entry_count}, version={version}, size={len(data)})."
        )

    entries: list[tuple[int, str, str]] = []
    offset = 8
    for _ in range(entry_count):
        size = struct.unpack_from("<I", data, offset)[0]
        guid_raw = data[offset + 4 : offset + 44].split(b"\x00", 1)[0]
        name_raw = data[offset + 44 : offset + PAPER_ENTRY_SIZE].split(b"\x00", 1)[0]
        guid = _validate_safe_archive_segment(_decode_chinese_text(guid_raw), "guid")
        name = _validate_safe_archive_segment(_decode_chinese_text(name_raw), "filename")
        if not name:
            raise ValueError("Corrupt .paper archive: encountered entry with empty filename.")
        entries.append((size, guid, name))
        offset += PAPER_ENTRY_SIZE

    total_payload = sum(e[0] for e in entries)
    if header_end + total_payload != len(data):
        raise ValueError(
            f"Corrupt .paper archive size mismatch: header({header_end}) + payloads({total_payload}) != file({len(data)})."
        )

    dest = (
        Path(output_dir).expanduser().resolve()
        if output_dir
        else (src.parent / f"{src.stem}_extracted").resolve()
    )
    dest.mkdir(parents=True, exist_ok=True)

    topo_path: Path | None = None
    instruction_path: Path | None = None
    instruction_text: str | None = None
    paper_metadata: dict[str, str] = {}
    extracted_files: list[str] = []
    cfg_by_guid: dict[str, str] = {}

    pos = header_end
    for size, guid, name in entries:
        payload = data[pos : pos + size]
        pos += size
        if guid:
            target_dir = dest / guid
            target_dir.mkdir(parents=True, exist_ok=True)
            out_file = target_dir / name
            _atomic_write_bytes(out_file, payload)
            extracted_files.append(str(out_file))
            if name.lower() == "vrpcfg.cfg":
                cfg_by_guid[guid.lower()] = _decode_chinese_text(payload)
                zip_out = target_dir / "vrpcfg.zip"
                with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("vrpcfg.cfg", payload)
                extracted_files.append(str(zip_out))
        else:
            out_file = dest / name
            if name.lower().endswith(".topo"):
                paper_metadata, stripped_bytes = _extract_paper_xml_metadata(payload)
                _atomic_write_bytes(out_file, stripped_bytes if strip_paper_lock else payload)
                topo_path = out_file
            else:
                _atomic_write_bytes(out_file, payload)
                if name.lower() == "instruction.txt":
                    instruction_path = out_file
                    instruction_text = _decode_chinese_text(payload)
            extracted_files.append(str(out_file))

    initial_configs: dict[str, str] = {}
    parsed_topo: TopologyInfo | None = None
    if topo_path is not None:
        parsed_topo = parse_topo_file(topo_path)
        for dev in parsed_topo.devices:
            cfg = cfg_by_guid.get(dev.id.lower())
            if cfg is not None:
                initial_configs[dev.name] = cfg

    return {
        "paper_path": str(src),
        "version": version,
        "entry_count": entry_count,
        "output_dir": str(dest),
        "topo_path": str(topo_path) if topo_path else None,
        "instruction_path": str(instruction_path) if instruction_path else None,
        "instruction_text": instruction_text,
        "paper_metadata": paper_metadata,
        "strip_paper_lock": strip_paper_lock,
        "device_count": len(parsed_topo.devices) if parsed_topo else 0,
        "link_count": len(parsed_topo.links) if parsed_topo else 0,
        "initial_configs": initial_configs,
        "extracted_files": extracted_files,
    }


def parse_exam_result_html(result_html_path: str | Path) -> dict[str, Any]:
    """Parse Huawei eNSP Contest/Exam grading report (`result.html`) into structured score diagnostics."""
    path = Path(result_html_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Exam result HTML not found: {path}")

    raw_text = _decode_chinese_text(path.read_bytes())

    def _clean_cell(cell_html: str) -> list[str]:
        s = re.sub(r"<br\s*/?>", " | ", cell_html, flags=re.IGNORECASE)
        s = re.sub(r"</?ul[^>]*>", "", s, flags=re.IGNORECASE)
        items = re.findall(r"<li[^>]*>(.*?)</li>", s, flags=re.IGNORECASE | re.DOTALL)
        if not items:
            plain = html_lib.unescape(re.sub(r"<[^>]+>", "", s)).strip()
            return [plain] if plain else []
        cleaned: list[str] = []
        for item in items:
            txt = html_lib.unescape(re.sub(r"<[^>]+>", "", item)).strip()
            if txt:
                cleaned.append(txt)
        return cleaned

    m_cand = re.search(r"考生ID:\s*([^&\s<]+)", raw_text)
    m_ans = re.search(r"答案文件名:\s*([^<\r\n]+)", raw_text)

    rows = re.findall(r'<tr\s+bgcolor="([^"]+)"[^>]*>(.*?)</tr>', raw_text, flags=re.IGNORECASE | re.DOTALL)
    total_got = 0
    total_full = 0
    passed_count = 0
    failed_count = 0
    deducted_items: list[dict[str, Any]] = []
    by_device: dict[str, list[dict[str, Any]]] = {}

    for _bgcolor, body in rows:
        tds = re.findall(r"<td[^>]*>(.*?)</td>", body, flags=re.IGNORECASE | re.DOTALL)
        if len(tds) < 4:
            continue
        m_val = re.search(r'VALUE="([^"]+)"', tds[2], flags=re.IGNORECASE)
        full_str = re.sub(r"<[^>]+>", "", tds[3]).strip()
        if not full_str.isdigit():
            continue
        full_pts = int(full_str)
        got_pts = int(m_val.group(1)) if (m_val and m_val.group(1).isdigit()) else 0
        if full_pts == 0:
            continue

        total_got += got_pts
        total_full += full_pts
        if got_pts >= full_pts:
            passed_count += 1
        else:
            failed_count += 1
            cand_parts = _clean_cell(tds[0])
            std_parts = _clean_cell(tds[1])
            device_name = (std_parts[0] if std_parts else (cand_parts[0] if cand_parts else "Unknown"))
            item = {
                "device": device_name,
                "got": got_pts,
                "full": full_pts,
                "lost": full_pts - got_pts,
                "candidate_path": " > ".join(cand_parts),
                "standard_path": " > ".join(std_parts),
            }
            deducted_items.append(item)
            by_device.setdefault(device_name, []).append(item)

    return {
        "result_path": str(path),
        "candidate_id": m_cand.group(1).strip() if m_cand else None,
        "answer_file": html_lib.unescape(m_ans.group(1)).strip() if m_ans else None,
        "score": total_got,
        "max_score": total_full,
        "lost_score": total_full - total_got,
        "passed_items": passed_count,
        "failed_items": failed_count,
        "deducted_by_device_summary": {
            dev: {"count": len(items), "lost_score": sum(i["lost"] for i in items)}
            for dev, items in by_device.items()
        },
        "deducted_items": deducted_items,
    }


class TopologyRegistry:
    """Holds the active `.topo` file and optional standalone device port aliases."""

    def __init__(self) -> None:
        self.active: TopologyInfo | None = None
        self._aliases: dict[str, dict[str, Any]] = {}

    def load(self, topo_path: str | Path) -> TopologyInfo:
        self.active = parse_topo_file(topo_path)
        return self.active

    def set_alias(
        self,
        name: str,
        port: int,
        host: str = "127.0.0.1",
        note: str = "",
    ) -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Alias name cannot be empty.")
        if port <= 0 or port > 65535:
            raise ValueError(f"Invalid Telnet port: {port}")
        entry = {"name": clean_name, "host": host, "port": int(port), "note": note}
        self._aliases[clean_name.lower()] = entry
        return entry

    def remove_alias(self, name: str) -> bool:
        return self._aliases.pop(name.strip().lower(), None) is not None

    def clear_aliases(self) -> int:
        cnt = len(self._aliases)
        self._aliases.clear()
        return cnt

    def list_aliases(self) -> list[dict[str, Any]]:
        return list(self._aliases.values())

    def load_aliases(self, entries: list[dict[str, Any]]) -> None:
        """Safely restore aliases, skipping any malformed records instead of crashing startup."""
        self._aliases.clear()
        for item in entries:
            if not isinstance(item, dict):
                continue
            try:
                name = str(item.get("name", "")).strip()
                port = int(item.get("port", 0))
                host = str(item.get("host", "127.0.0.1")).strip() or "127.0.0.1"
                note = str(item.get("note", ""))
                if name and 1 <= port <= 65535:
                    self._aliases[name.lower()] = {
                        "name": name,
                        "host": host,
                        "port": port,
                        "note": note,
                    }
            except (TypeError, ValueError):
                continue

    def get_alias(self, name: str) -> dict[str, Any] | None:
        return self._aliases.get(name.strip().lower())

    def get_alias_by_port(self, port: int, host: str = "127.0.0.1") -> dict[str, Any] | None:
        norm_target = "127.0.0.1" if host.strip().lower() == "localhost" else host.strip()
        for item in self._aliases.values():
            norm_item = "127.0.0.1" if item["host"].strip().lower() == "localhost" else item["host"].strip()
            if item["port"] == port and norm_item == norm_target:
                return item
        return None

    def get_device(self, name_or_id: str) -> DeviceInfo | None:
        if self.active is None:
            return None
        needle = name_or_id.strip().lower()
        for dev in self.active.devices:
            if dev.name.lower() == needle or dev.id.lower() == needle:
                return dev
        return None

    def get_device_by_port(self, port: int) -> DeviceInfo | None:
        if self.active is None:
            return None
        for dev in self.active.devices:
            if dev.com_port == port:
                return dev
        return None

    def cli_devices(self) -> list[DeviceInfo]:
        if self.active is not None:
            return [d for d in self.active.devices if d.com_port > 0]
        return [
            DeviceInfo(
                id=f"alias-{a['host']}-{a['port']}",
                name=a["name"],
                model="Alias",
                role="别名设备",
                com_port=a["port"],
            )
            for a in self._aliases.values()
        ]

    def cli_endpoints(self, default_host: str = "127.0.0.1") -> list[tuple[str, str, int]]:
        """Return `(label, host, port)` for all CLI devices in active topology or standalone aliases."""
        if self.active is not None:
            return [(d.name, default_host, d.com_port) for d in self.active.devices if d.com_port > 0]
        return [(a["name"], a["host"], a["port"]) for a in self._aliases.values()]

    def resolve_target(
        self,
        device: str | None = None,
        port: int | None = None,
        host: str = "127.0.0.1",
        topo_override: TopologyInfo | None = None,
    ) -> tuple[str, int, str]:
        """Resolve `(device_name, port, host)` into `(host, port, label)` with strict conflict checks."""
        topo = topo_override if topo_override is not None else self.active
        norm_host = "127.0.0.1" if host.strip().lower() == "localhost" else host.strip()
        is_local = norm_host.lower() in ("127.0.0.1", "::1")

        def _topo_by_port(p: int) -> DeviceInfo | None:
            if topo is None or not is_local:
                return None
            return next((d for d in topo.devices if d.com_port == p), None)

        def _topo_by_name(n: str) -> DeviceInfo | None:
            if topo is None:
                return None
            low = n.strip().lower()
            return next((d for d in topo.devices if d.name.lower() == low or d.id.lower() == low), None)

        if port is not None:
            p_int = int(port)
            if not (1 <= p_int <= 65535):
                raise ValueError(f"Invalid Telnet port: {p_int}")
            if device and device.strip():
                dev_clean = device.strip()
                matched_dev = _topo_by_name(dev_clean)
                if matched_dev is not None:
                    if matched_dev.com_port <= 0:
                        raise ValueError(
                            f"Target conflict: device '{matched_dev.name}' ({matched_dev.model}) has no "
                            f"Telnet port (com_port=0), cannot connect on port {p_int}."
                        )
                    if matched_dev.com_port != p_int:
                        raise ValueError(
                            f"Target conflict: device '{matched_dev.name}' is mapped to port "
                            f"{matched_dev.com_port}, not {p_int}."
                        )
                    return host, p_int, matched_dev.name
                if topo_override is None:
                    alias_by_name = self.get_alias(dev_clean)
                    if alias_by_name is not None:
                        alias_norm_host = (
                            "127.0.0.1"
                            if alias_by_name["host"].strip().lower() == "localhost"
                            else alias_by_name["host"].strip()
                        )
                        if alias_by_name["port"] != p_int or alias_norm_host != norm_host:
                            raise ValueError(
                                f"Target conflict: alias '{alias_by_name['name']}' is mapped to "
                                f"{alias_by_name['host']}:{alias_by_name['port']}, not {host}:{p_int}."
                            )
                        return alias_by_name["host"], p_int, alias_by_name["name"]
            matched = _topo_by_port(p_int)
            alias = self.get_alias_by_port(p_int, host=host)
            label = (
                device.strip()
                if (device and device.strip())
                else (matched.name if matched else (alias["name"] if alias else f"{host}:{p_int}"))
            )
            return host, p_int, label

        if not device or not device.strip():
            raise ValueError(
                "Please specify either `device` (name from loaded topology / alias / host:port) or `port`."
            )

        dev_str = device.strip()

        # Priority 1: Exact topology device name or ID (checked BEFORE numeric port parsing!)
        matched = _topo_by_name(dev_str)
        if matched is not None:
            if matched.com_port <= 0:
                raise ValueError(
                    f"Device '{matched.name}' ({matched.model}) does not have a Telnet COM port (com_port=0)."
                )
            return host, matched.com_port, matched.name

        # Priority 2: Exact standalone alias (unless scoped to a specific topo_override)
        if topo_override is None:
            alias = self.get_alias(dev_str)
            if alias is not None:
                return alias["host"], alias["port"], alias["name"]

        # Priority 3: Explicit host:port
        if ":" in dev_str:
            h, p_str = dev_str.rsplit(":", 1)
            if h.strip() and p_str.isdigit():
                p_int = int(p_str)
                if not (1 <= p_int <= 65535):
                    raise ValueError(f"Invalid Telnet port: {p_int}")
                return h.strip(), p_int, dev_str

        # Priority 4: Pure numeric port string
        if dev_str.isdigit():
            p_int = int(dev_str)
            if not (1 <= p_int <= 65535):
                raise ValueError(f"Invalid Telnet port: {p_int}")
            matched_port = _topo_by_port(p_int)
            alias_port = self.get_alias_by_port(p_int, host=host)
            label = matched_port.name if matched_port else (alias_port["name"] if alias_port else f"{host}:{p_int}")
            return host, p_int, label

        if topo is None and not self._aliases:
            raise ValueError(
                f"Device '{dev_str}' could not be resolved because no topology is loaded and no port alias exists. "
                "Call `ensp_load_topology`, `ensp_manage_aliases`, or pass an explicit `port` (e.g. 2000)."
            )
        avail_topo = [f"{d.name}(port={d.com_port})" for d in (topo.devices if topo else []) if d.com_port > 0]
        avail_alias = (
            [f"{a['name']}({a['host']}:{a['port']})" for a in self._aliases.values()]
            if topo_override is None
            else []
        )
        avail = ", ".join(avail_topo + avail_alias)
        raise ValueError(
            f"Device '{dev_str}' not found in topology or port aliases. Available: {avail}"
        )
