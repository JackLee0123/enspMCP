"""Intelligent Huawei eNSP topology analyzer: hierarchy inference, Mermaid diagrams, and reports."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from ensp_mcp.models import DeviceInfo, TopologyInfo
from ensp_mcp.topo_manager import classify_device_role

LAYER_ORDER = ("edge", "core", "aggregation", "access", "terminal")
LAYER_LABELS = {
    "edge": "边界/出口层",
    "core": "核心层",
    "aggregation": "汇聚层",
    "access": "接入层",
    "terminal": "终端/服务器层",
}

TERMINAL_MODELS = {"PC", "Server", "STA", "Cellphone", "Laptop", "Client", "MCS"}
EDGE_CLOUD_MODELS = {"Cloud", "FRSW"}
FIREWALL_PREFIXES = ("USG", "FW")
ROUTER_PREFIXES = ("AR", "NE", "ROUTER")
SWITCH_PREFIXES = ("S3", "S5", "S7", "CE", "LSW")


def _cluster_1d(values: list[float], threshold: float = 95.0) -> list[list[float]]:
    """Cluster 1D coordinate values (e.g. canvas `cy`) into horizontal bands."""
    if not values:
        return []
    ordered = sorted(values)
    clusters: list[list[float]] = [[ordered[0]]]
    for v in ordered[1:]:
        if v - clusters[-1][-1] <= threshold:
            clusters[-1].append(v)
        else:
            clusters.append([v])
    return clusters


def _is_model_type(model: str, prefixes: tuple[str, ...]) -> bool:
    return model.strip().upper().startswith(prefixes)


def _escape_md_cell(text: str) -> str:
    """Escape pipe and newline characters for Markdown table cells."""
    return text.replace("|", r"\|").replace("\r", " ").replace("\n", " ")


def _escape_mermaid_label(text: str) -> str:
    """Sanitize characters that can break Mermaid quoted node or edge labels."""
    return (
        text.replace('"', "'")
        .replace("|", "/")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _extract_device_endpoint_summary(dev: DeviceInfo) -> str:
    """Summarize IP/Gateway or AP MAC/SN for a device."""
    if dev.pc_settings:
        if dev.pc_settings.dhcp:
            return f"DHCP (MAC: {dev.pc_settings.mac})" if dev.pc_settings.mac else "DHCP"
        if dev.pc_settings.ip and dev.pc_settings.ip != "0.0.0.0":
            return f"IP: {dev.pc_settings.ip} / GW: {dev.pc_settings.gateway}"
    if dev.server_settings and dev.server_settings.ipaddr != "0.0.0.0":
        return f"IP: {dev.server_settings.ipaddr} / GW: {dev.server_settings.gateway}"
    if dev.sta_settings:
        if dev.sta_settings.dhcp:
            return "DHCP (无线终端)"
        if dev.sta_settings.ip and dev.sta_settings.ip != "0.0.0.0":
            return f"IP: {dev.sta_settings.ip} / GW: {dev.sta_settings.gateway}"
    if dev.ap_settings:
        parts = []
        if dev.ap_settings.ap_mac:
            parts.append(f"MAC: {dev.ap_settings.ap_mac}")
        if dev.ap_settings.ap_sn:
            parts.append(f"SN: {dev.ap_settings.ap_sn}")
        return ", ".join(parts)
    return ""


def _short_iface(name: str) -> str:
    """Shorten verbose Huawei interface names for cleaner Mermaid labels."""
    s = re.sub(r"^GigabitEthernet", "GE", name, flags=re.IGNORECASE)
    s = re.sub(r"^Ethernet", "Eth", s, flags=re.IGNORECASE)
    s = re.sub(r"^Serial", "S", s, flags=re.IGNORECASE)
    return s


def infer_network_hierarchy(topo: TopologyInfo) -> dict[str, Any]:
    """Infer network layers (`edge`, `core`, `aggregation`, `access`, `terminal`) with explicit reasons."""
    dev_by_id = {d.id: d for d in topo.devices}
    neighbors: dict[str, set[str]] = {d.id: set() for d in topo.devices}
    for ln in topo.links:
        if ln.src_device_id in dev_by_id and ln.dest_device_id in dev_by_id:
            neighbors[ln.src_device_id].add(ln.dest_device_id)
            neighbors[ln.dest_device_id].add(ln.src_device_id)

    layer_of: dict[str, str] = {}
    reason_of: dict[str, str] = {}

    switches: list[DeviceInfo] = []
    routers_and_fws: list[DeviceInfo] = []

    for dev in topo.devices:
        m = dev.model.strip()
        if m in TERMINAL_MODELS:
            layer_of[dev.id] = "terminal"
            reason_of[dev.id] = f"终端/服务器型号 ({m})"
        elif m in EDGE_CLOUD_MODELS:
            layer_of[dev.id] = "edge"
            reason_of[dev.id] = f"外部/云桥接型号 ({m})"
        elif m.upper().startswith("AP"):
            layer_of[dev.id] = "access"
            reason_of[dev.id] = f"无线接入点 ({m})"
        elif m.upper().startswith("AC"):
            layer_of[dev.id] = "aggregation"
            reason_of[dev.id] = f"无线控制器 ({m})"
        elif _is_model_type(m, FIREWALL_PREFIXES) or _is_model_type(m, ROUTER_PREFIXES):
            routers_and_fws.append(dev)
        elif _is_model_type(m, SWITCH_PREFIXES):
            switches.append(dev)
        else:
            layer_of[dev.id] = "core"
            reason_of[dev.id] = f"默认归类为核心设备 ({m})"

    has_switches = len(switches) > 0
    has_terminals = any(layer_of.get(d.id) == "terminal" for d in topo.devices)

    for dev in routers_and_fws:
        nbr_models = {dev_by_id[nid].model for nid in neighbors.get(dev.id, set()) if nid in dev_by_id}
        if nbr_models & EDGE_CLOUD_MODELS:
            layer_of[dev.id] = "edge"
            reason_of[dev.id] = "直连外部云/广域网桥接设备"
        elif _is_model_type(dev.model, FIREWALL_PREFIXES) and (has_switches or has_terminals):
            layer_of[dev.id] = "edge"
            reason_of[dev.id] = "园区网安全边界防火墙"
        elif has_switches and has_terminals and any(dev.cy < sw.cy - 40 for sw in switches):
            layer_of[dev.id] = "edge"
            reason_of[dev.id] = "位于交换机层之上，承担出口路由角色"
        else:
            layer_of[dev.id] = "core"
            reason_of[dev.id] = "核心/骨干路由器"

    # Classify switches considering BOTH upstream/downstream switch topology AND vertical band
    if switches:
        sw_ids = {sw.id for sw in switches}
        edge_or_router_ids = {d.id for d in routers_and_fws} | {
            d.id for d in topo.devices if d.model in EDGE_CLOUD_MODELS
        }
        sw_clusters = _cluster_1d([sw.cy for sw in switches], threshold=95.0)
        cluster_means = [sum(c) / len(c) for c in sw_clusters]
        band_of: dict[str, int] = {}
        for sw in switches:
            band_of[sw.id] = min(
                range(len(sw_clusters)),
                key=lambda idx: abs(sw.cy - cluster_means[idx]),
            )
        num_bands = len(sw_clusters)

        for sw in switches:
            nbr_ids = neighbors.get(sw.id, set())
            connects_edge_router = bool(nbr_ids & edge_or_router_ids)
            downstream_switches = [
                dev_by_id[nid] for nid in (nbr_ids & sw_ids) if dev_by_id[nid].cy > sw.cy + 40
            ]
            upstream_switches = [
                dev_by_id[nid] for nid in (nbr_ids & sw_ids) if dev_by_id[nid].cy < sw.cy - 40
            ]
            connects_pc_server = any(
                dev_by_id[nid].model in TERMINAL_MODELS for nid in nbr_ids if nid in dev_by_id
            )
            connects_ap = any(
                dev_by_id[nid].model.upper().startswith("AP") for nid in nbr_ids if nid in dev_by_id
            )
            band = band_of[sw.id]

            # Core switch connecting upstream router/FW and downstream switches stays Core even if an AP is plugged in!
            if (connects_edge_router and downstream_switches) or (
                band == 0 and downstream_switches and not upstream_switches
            ):
                layer_of[sw.id] = "core"
                reason_of[sw.id] = "上联出口/核心且下联其他交换机"
            elif connects_pc_server and not downstream_switches:
                layer_of[sw.id] = "access"
                reason_of[sw.id] = "直连终端/服务器且无下联交换机"
            elif connects_ap and not downstream_switches and not connects_edge_router:
                layer_of[sw.id] = "access"
                reason_of[sw.id] = "直连无线 AP 且无下联交换机"
            elif num_bands >= 3:
                if band == 0:
                    layer_of[sw.id] = "core"
                    reason_of[sw.id] = "位于三层架构最上层交换带"
                elif band == num_bands - 1:
                    layer_of[sw.id] = "access"
                    reason_of[sw.id] = "位于三层架构最下层交换带"
                else:
                    layer_of[sw.id] = "aggregation"
                    reason_of[sw.id] = "位于三层架构中间汇聚带"
            elif num_bands == 2:
                if band == 0:
                    layer_of[sw.id] = "core"
                    reason_of[sw.id] = "位于双层架构上层交换带"
                else:
                    layer_of[sw.id] = "access"
                    reason_of[sw.id] = "位于双层架构下层交换带"
            else:
                if connects_edge_router or not has_terminals:
                    layer_of[sw.id] = "core"
                    reason_of[sw.id] = "单层核心交换机"
                else:
                    layer_of[sw.id] = "aggregation"
                    reason_of[sw.id] = "单层汇聚交换机"

    layers: dict[str, list[dict[str, Any]]] = {k: [] for k in LAYER_ORDER}
    for dev in sorted(topo.devices, key=lambda d: (d.cy, d.cx, d.name)):
        lyr = layer_of.get(dev.id, "core")
        layers[lyr].append(
            {
                "id": dev.id,
                "name": dev.name,
                "model": dev.model,
                "role": dev.role or classify_device_role(dev.model),
                "layer": lyr,
                "layer_label": LAYER_LABELS[lyr],
                "layer_reason": reason_of.get(dev.id, ""),
                "com_port": dev.com_port,
                "endpoint_info": _extract_device_endpoint_summary(dev),
                "degree": len(neighbors.get(dev.id, set())),
            }
        )

    # Infer static terminal subnets (skipping DHCP-enabled terminals with stale static IPs!)
    subnets: dict[str, dict[str, Any]] = {}
    dhcp_terminals: list[dict[str, str]] = []
    for dev in topo.devices:
        ip_s = mask_s = gw_s = ""
        is_dhcp = False
        if dev.pc_settings:
            is_dhcp = dev.pc_settings.dhcp
            if not is_dhcp and dev.pc_settings.ip not in ("", "0.0.0.0"):
                ip_s, mask_s, gw_s = dev.pc_settings.ip, dev.pc_settings.mask, dev.pc_settings.gateway
        elif dev.server_settings and dev.server_settings.ipaddr not in ("", "0.0.0.0"):
            ip_s, mask_s, gw_s = (
                dev.server_settings.ipaddr,
                dev.server_settings.ipmask,
                dev.server_settings.gateway,
            )
        elif dev.sta_settings:
            is_dhcp = dev.sta_settings.dhcp
            if not is_dhcp and dev.sta_settings.ip not in ("", "0.0.0.0"):
                ip_s, mask_s, gw_s = dev.sta_settings.ip, dev.sta_settings.mask, dev.sta_settings.gateway

        if is_dhcp:
            dhcp_terminals.append({"name": dev.name, "model": dev.model, "ip": "DHCP (地址待动态分配)"})
            continue

        if ip_s and mask_s and mask_s != "0.0.0.0":
            try:
                net = ipaddress.IPv4Network(f"{ip_s}/{mask_s}", strict=False)
                cidr = str(net)
                entry = subnets.setdefault(cidr, {"subnet": cidr, "gateways": set(), "hosts": []})
                if gw_s and gw_s != "0.0.0.0":
                    entry["gateways"].add(gw_s)
                entry["hosts"].append({"name": dev.name, "model": dev.model, "ip": ip_s})
            except Exception:
                pass

    subnet_list = [
        {
            "subnet": v["subnet"],
            "gateways": sorted(v["gateways"]),
            "hosts": v["hosts"],
        }
        for v in sorted(subnets.values(), key=lambda x: x["subnet"])
    ]

    return {
        "device_layers": layer_of,
        "layer_reasons": reason_of,
        "layers": layers,
        "subnets": subnet_list,
        "dhcp_terminals": dhcp_terminals,
    }


def generate_mermaid_topology(
    topo: TopologyInfo,
    hierarchy: dict[str, Any],
    direction: str = "TD",
) -> tuple[str, list[dict[str, Any]]]:
    """Generate a clean Mermaid flowchart and return `(mermaid_code, skipped_dangling_links)`."""
    dir_code = "LR" if direction.strip().upper() == "LR" else "TD"
    lines: list[str] = [f"flowchart {dir_code}"]

    node_id_map: dict[str, str] = {}
    for idx, dev in enumerate(topo.devices, 1):
        node_id_map[dev.id] = f"D{idx}"

    dev_by_id = {d.id: d for d in topo.devices}
    layers = hierarchy["layers"]

    for layer_key in LAYER_ORDER:
        items = layers.get(layer_key) or []
        if not items:
            continue
        label = _escape_mermaid_label(LAYER_LABELS[layer_key])
        lines.append(f'    subgraph {layer_key}["{label}"]')
        for item in items:
            dev = dev_by_id[item["id"]]
            nid = node_id_map[dev.id]
            meta_parts = [dev.model]
            if dev.com_port > 0:
                meta_parts.append(f":{dev.com_port}")
            ep = item["endpoint_info"]
            if ep:
                meta_parts.append(ep)
            safe_label = _escape_mermaid_label(f"{dev.name} ({', '.join(meta_parts)})")
            lines.append(f'        {nid}["{safe_label}"]')
        lines.append("    end")

    skipped_links: list[dict[str, Any]] = []
    if topo.links:
        lines.append("")
        for ln in topo.links:
            s_nid = node_id_map.get(ln.src_device_id)
            d_nid = node_id_map.get(ln.dest_device_id)
            if not s_nid or not d_nid:
                skipped_links.append(
                    {
                        "src_device_id": ln.src_device_id,
                        "src_device_name": ln.src_device_name,
                        "dest_device_id": ln.dest_device_id,
                        "dest_device_name": ln.dest_device_name,
                        "reason": "Missing endpoint device in <devices>",
                    }
                )
                continue
            edge_label = _escape_mermaid_label(
                f"{_short_iface(ln.src_interface)} -- {_short_iface(ln.dest_interface)}"
            )
            connector = "-.-" if ln.line_name.lower() == "serial" else "---"
            lines.append(f'    {s_nid} {connector}|"{edge_label}"| {d_nid}')

    return "\n".join(lines), skipped_links


def generate_topology_markdown(
    topo: TopologyInfo,
    hierarchy: dict[str, Any],
    mermaid: str,
    skipped_links: list[dict[str, Any]] | None = None,
) -> str:
    """Generate a structured Markdown topology analysis report with escaped cells."""
    topo_name = Path(topo.path).name
    cli_count = sum(1 for d in topo.devices if d.com_port > 0)
    term_count = sum(1 for d in topo.devices if d.model in TERMINAL_MODELS)
    dev_ids = {d.id for d in topo.devices}
    valid_links = [
        ln for ln in topo.links if ln.src_device_id in dev_ids and ln.dest_device_id in dev_ids
    ]
    valid_link_count = len(valid_links)

    md: list[str] = [
        f"# 华为 eNSP 拓扑分析报告：{topo_name}",
        "",
        f"- **拓扑路径**：`{topo.path}`",
        f"- **设备总数**：{len(topo.devices)} 台（可 CLI 配置设备 {cli_count} 台，终端/服务器 {term_count} 台）",
        f"- **有效链路**：{valid_link_count} 条"
        + (f"（跳过异常/悬空链路 {len(skipped_links)} 条）" if skipped_links else ""),
        "",
        "## 一、网络层级架构",
        "",
    ]

    for layer_key in LAYER_ORDER:
        items = hierarchy["layers"].get(layer_key) or []
        if not items:
            continue
        names = "、".join(f"{x['name']}({x['model']})" for x in items)
        md.append(f"- **{LAYER_LABELS[layer_key]}**：{names}")
    md.append("")

    md.extend(
        [
            "## 二、可视化拓扑图（Mermaid）",
            "",
            "```mermaid",
            mermaid,
            "```",
            "",
            "## 三、设备清单",
            "",
            "| 设备名 | 型号 | 角色 | 推断层级 | 归类依据 | Telnet 端口 | IP / MAC / SN | 离线配置 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    dev_layers = hierarchy["device_layers"]
    reasons = hierarchy.get("layer_reasons", {})
    for dev in sorted(topo.devices, key=lambda d: (LAYER_ORDER.index(dev_layers.get(d.id, "core")), d.name)):
        lyr_lbl = LAYER_LABELS.get(dev_layers.get(dev.id, "core"), "核心层")
        port_s = str(dev.com_port) if dev.com_port > 0 else "-"
        ep_s = _extract_device_endpoint_summary(dev) or "-"
        cfg_s = "vrpcfg.zip" if dev.has_vrpcfg else "-"
        md.append(
            f"| {_escape_md_cell(dev.name)} | {_escape_md_cell(dev.model)} "
            f"| {_escape_md_cell(dev.role or classify_device_role(dev.model))} "
            f"| {lyr_lbl} | {_escape_md_cell(reasons.get(dev.id, '-'))} "
            f"| {port_s} | {_escape_md_cell(ep_s)} | {cfg_s} |"
        )
    md.append("")

    md.extend(
        [
            "## 四、接口互联表",
            "",
            "| 源设备 | 源接口 | 线缆 | 目标设备 | 目标接口 |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for ln in valid_links:
        md.append(
            f"| {_escape_md_cell(ln.src_device_name)} | {_escape_md_cell(ln.src_interface)} "
            f"| {_escape_md_cell(ln.line_name)} | {_escape_md_cell(ln.dest_device_name)} "
            f"| {_escape_md_cell(ln.dest_interface)} |"
        )
    md.append("")

    if skipped_links:
        md.extend(["### 跳过/悬空链路告警", ""])
        for sk in skipped_links:
            md.append(
                f"- `{sk['src_device_name']}` ({sk['src_device_id']}) <-> "
                f"`{sk['dest_device_name']}` ({sk['dest_device_id']})：{sk['reason']}"
            )
        md.append("")

    if hierarchy["subnets"] or hierarchy.get("dhcp_terminals"):
        md.extend(["## 五、已识别终端网段与网关", ""])
        for sn in hierarchy["subnets"]:
            gws = ", ".join(sn["gateways"]) if sn["gateways"] else "未指定"
            hosts = ", ".join(f"{h['name']}({h['ip']})" for h in sn["hosts"])
            md.append(f"- 网段 `{sn['subnet']}` | 网关：`{gws}` | 终端：{hosts}")
        for dt in hierarchy.get("dhcp_terminals", []):
            md.append(f"- 动态地址终端：`{dt['name']}` ({dt['model']}) — {dt['ip']}")
        md.append("")

    if topo.txttips:
        md.extend(["## 六、画布备注信息", ""])
        for tip in topo.txttips:
            if tip.content.strip():
                md.append(f"- {tip.content.strip()}")
        md.append("")

    return "\n".join(md).rstrip() + "\n"


def generate_ai_context(
    topo: TopologyInfo,
    hierarchy: dict[str, Any],
    skipped_links: list[dict[str, Any]] | None = None,
) -> str:
    """Generate a compact, token-efficient context block for LLM network planning."""
    dev_ids = {d.id for d in topo.devices}
    valid_links = [
        ln for ln in topo.links if ln.src_device_id in dev_ids and ln.dest_device_id in dev_ids
    ]
    lines = [
        f"Topology: {Path(topo.path).name} ({len(topo.devices)} devices, {len(valid_links)} valid links)",
        "Hierarchy:",
    ]
    for layer_key in LAYER_ORDER:
        items = hierarchy["layers"].get(layer_key) or []
        if not items:
            continue
        desc = ", ".join(
            f"{x['name']}[{x['model']}"
            + (f",port={x['com_port']}" if x["com_port"] > 0 else "")
            + (f",{x['endpoint_info']}" if x["endpoint_info"] else "")
            + "]"
            for x in items
        )
        lines.append(f"  - {LAYER_LABELS[layer_key]}: {desc}")

    lines.append("Links:")
    for ln in valid_links:
        lines.append(
            f"  - {ln.src_device_name}:{_short_iface(ln.src_interface)} <-> "
            f"{ln.dest_device_name}:{_short_iface(ln.dest_interface)} ({ln.line_name})"
        )

    if skipped_links:
        lines.append(f"DanglingLinksSkipped: {len(skipped_links)}")

    if hierarchy["subnets"]:
        lines.append("StaticSubnets:")
        for sn in hierarchy["subnets"]:
            lines.append(f"  - {sn['subnet']} gw={sn['gateways']} hosts={len(sn['hosts'])}")
    if hierarchy.get("dhcp_terminals"):
        lines.append(
            "DHCPTerminals: " + ", ".join(d["name"] for d in hierarchy["dhcp_terminals"])
        )

    if topo.txttips:
        tips = [t.content.strip() for t in topo.txttips if t.content.strip()]
        if tips:
            lines.append("Annotations: " + " | ".join(tips))

    return "\n".join(lines)


def analyze_topology(
    topo: TopologyInfo,
    direction: str = "TD",
    save_markdown_path: str | None = None,
) -> dict[str, Any]:
    """Run full topology analysis and return hierarchy, Mermaid, Markdown report, and AI context."""
    hierarchy = infer_network_hierarchy(topo)
    mermaid, skipped_links = generate_mermaid_topology(topo, hierarchy, direction=direction)
    markdown = generate_topology_markdown(topo, hierarchy, mermaid, skipped_links=skipped_links)
    ai_context = generate_ai_context(topo, hierarchy, skipped_links=skipped_links)

    saved_file = None
    if save_markdown_path:
        p = Path(save_markdown_path).expanduser().resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(markdown, encoding="utf-8")
        saved_file = str(p)

    return {
        "topology_path": topo.path,
        "device_count": len(topo.devices),
        "link_count": len(topo.links),
        "valid_link_count": len(topo.links) - len(skipped_links),
        "skipped_links": skipped_links,
        "layers": hierarchy["layers"],
        "subnets": hierarchy["subnets"],
        "dhcp_terminals": hierarchy["dhcp_terminals"],
        "mermaid": mermaid,
        "ai_context": ai_context,
        "saved_markdown_path": saved_file,
        "markdown": markdown,
    }
