"""Huawei VRP structured output parsers, config diffing, inspection, and ping diagnostics."""

from __future__ import annotations

import difflib
import ipaddress
import re
from typing import Any

from ensp_mcp.models import PingStats
from ensp_mcp.telnet_client import VRPTelnetSession


def validate_ip_address(value: str, field_name: str = "target_ip") -> str:
    """Strictly validate an IPv4 or IPv6 address (preventing CLI newline/whitespace/scope injection)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    if any(ch in value for ch in ("\r", "\n", "\t", ";", "|")):
        raise ValueError(f"Invalid control/separator characters in {field_name}: {value!r}")
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid whitespace in {field_name}: {value!r}")
    if "%" in cleaned:
        addr_part, scope_part = cleaned.split("%", 1)
        if not scope_part or not re.fullmatch(r"[A-Za-z0-9._:-]+", scope_part):
            raise ValueError(f"Invalid IPv6 scope identifier in {field_name}: {value!r}")
        check_addr = addr_part
    else:
        check_addr = cleaned
    try:
        ipaddress.ip_address(check_addr)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address for {field_name}: '{value}'") from exc
    return cleaned


def _is_ipv6_address(ip_str: str) -> bool:
    base = ip_str.split("%", 1)[0]
    try:
        return isinstance(ipaddress.ip_address(base), ipaddress.IPv6Address)
    except ValueError:
        return False


def _split_status_flag(raw_status: str) -> tuple[str, str]:
    """Split Huawei status like `up(s)` -> `('up', 's')`, `*down` -> `('down', '*')`, `^down` -> `('down', '^')`."""
    s = raw_status.strip()
    flag = ""
    if s and s[0] in ("*", "^", "!", "#"):
        flag = s[0]
        s = s[1:]
    m = re.match(r"^([A-Za-z]+)\(([^)]+)\)$", s)
    if m:
        base = m.group(1).lower()
        sub = m.group(2)
        flag = f"{flag}({sub})" if flag else sub
        return base, flag
    return s.lower(), flag


def parse_ip_interface_brief(output: str) -> list[dict[str, Any]]:
    """Parse `display ip interface brief` output, correctly handling modifiers like `up(s)`."""
    interfaces: list[dict[str, Any]] = []
    header_seen = False
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("Interface") and "IP Address" in s:
            header_seen = True
            continue
        if not header_seen:
            continue
        if s.startswith("*") or s.startswith("^") or s.startswith("("):
            continue
        parts = s.split()
        if len(parts) < 4:
            continue
        iface, ip_addr, physical, protocol = parts[0], parts[1], parts[2], parts[3]
        if iface.startswith("-"):
            continue
        phys_base, phys_flag = _split_status_flag(physical)
        proto_base, proto_flag = _split_status_flag(protocol)
        # Reject trailing summary/footer lines (e.g. "The number of interface that is UP...")
        if phys_base not in ("up", "down") or proto_base not in ("up", "down"):
            continue
        interfaces.append(
            {
                "interface": iface,
                "ip_address": ip_addr,
                "physical": physical,
                "physical_base": phys_base,
                "physical_flag": phys_flag,
                "protocol": protocol,
                "protocol_base": proto_base,
                "protocol_flag": proto_flag,
                "up": phys_base == "up" and proto_base == "up",
            }
        )
    return interfaces


def parse_routing_table(output: str) -> dict[str, Any]:
    """Parse `display ip routing-table` output into summary + route list."""
    summary: dict[str, int] = {}
    routes: list[dict[str, str]] = []

    m_dest = re.search(r"Destinations\s*:\s*(\d+)\s+Routes\s*:\s*(\d+)", output)
    if m_dest:
        summary["destinations"] = int(m_dest.group(1))
        summary["routes"] = int(m_dest.group(2))

    route_re = re.compile(
        r"^\s*(\d+\.\d+\.\d+\.\d+/\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(?:([A-Za-z]+)\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\S+)"
    )
    ecmp_re = re.compile(
        r"^\s{10,}(\S+)\s+(\d+)\s+(\d+)\s+(?:([A-Za-z]+)\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\S+)"
    )
    last_dest = ""
    for line in output.splitlines():
        m = route_re.match(line)
        if m:
            last_dest = m.group(1)
            routes.append(
                {
                    "destination": m.group(1),
                    "protocol": m.group(2),
                    "preference": m.group(3),
                    "cost": m.group(4),
                    "flags": m.group(5) or "",
                    "next_hop": m.group(6),
                    "interface": m.group(7),
                }
            )
            continue
        if last_dest:
            m2 = ecmp_re.match(line)
            if m2:
                routes.append(
                    {
                        "destination": last_dest,
                        "protocol": m2.group(1),
                        "preference": m2.group(2),
                        "cost": m2.group(3),
                        "flags": m2.group(4) or "",
                        "next_hop": m2.group(5),
                        "interface": m2.group(6),
                    }
                )

    parsed_table = bool(summary) or bool(routes) or ("Routing Tables" in output) or ("Destination/Mask" in output)
    parse_mismatch = summary.get("routes", 0) > 0 and len(routes) == 0
    return {
        "parsed": parsed_table,
        "parse_mismatch": parse_mismatch,
        "summary": summary,
        "routes": routes,
    }


def parse_ospf_peer_brief(output: str) -> list[dict[str, str]]:
    """Parse `display ospf peer brief` output."""
    peers: list[dict[str, str]] = []
    peer_re = re.compile(
        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)"
    )
    for line in output.splitlines():
        m = peer_re.match(line)
        if m:
            peers.append(
                {
                    "area_id": m.group(1),
                    "interface": m.group(2),
                    "neighbor_id": m.group(3),
                    "state": m.group(4),
                }
            )
    return peers


def parse_bgp_peer(output: str) -> dict[str, Any]:
    """Parse `display bgp peer` output."""
    info: dict[str, Any] = {"router_id": "", "local_as": "", "peers": []}
    m_rid = re.search(r"BGP local router ID\s*:\s*(\d+\.\d+\.\d+\.\d+)", output)
    if m_rid:
        info["router_id"] = m_rid.group(1)
    m_as = re.search(r"Local AS number\s*:\s*(\d+)", output)
    if m_as:
        info["local_as"] = m_as.group(1)

    peer_re = re.compile(
        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)"
    )
    for line in output.splitlines():
        m = peer_re.match(line)
        if m:
            info["peers"].append(
                {
                    "peer": m.group(1),
                    "remote_as": m.group(2),
                    "msg_rcvd": int(m.group(3)),
                    "msg_sent": int(m.group(4)),
                    "out_q": int(m.group(5)),
                    "up_down": m.group(6),
                    "state": m.group(7),
                    "pref_rcvd": int(m.group(8)),
                }
            )
    return info


def parse_vlan_summary(output: str) -> list[dict[str, Any]]:
    """Parse `display vlan` output including empty-port VLANs and multi-line continuation rows."""
    row_re = re.compile(r"^\s*(\d{1,4})\s+(common|super|sub|mux)(?:\s+(.*))?$", re.IGNORECASE)
    cont_re = re.compile(
        r"^\s{6,}((?:(?:UT|TG):\s*)?(?:GE|Eth|XGE|10GE|GigabitEthernet|Ethernet|Eth-Trunk)\S+.*)$",
        re.IGNORECASE,
    )
    seen: dict[int, dict[str, Any]] = {}
    current_vid: int | None = None

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("-"):
            if stripped.startswith("-"):
                current_vid = None
            continue
        m = row_re.match(line)
        if m:
            vid = int(m.group(1))
            vtype = m.group(2)
            rest = (m.group(3) or "").strip()
            entry = seen.setdefault(vid, {"vlan_id": vid, "type": vtype, "details": []})
            if rest:
                entry["details"].append(rest)
            current_vid = vid
            continue
        if current_vid is not None:
            mc = cont_re.match(line)
            if mc:
                seen[current_vid]["details"].append(mc.group(1).strip())
            else:
                current_vid = None

    return [seen[vid] for vid in sorted(seen)]


def parse_version(output: str) -> dict[str, str]:
    """Parse `display version` output for VRP version, model, and uptime."""
    res: dict[str, str] = {"vrp_version": "", "model": "", "uptime": ""}
    m_vrp = re.search(r"Version\s+([^\r\n]+)", output)
    if m_vrp:
        res["vrp_version"] = m_vrp.group(1).strip()
    m_up = re.search(r"([^\r\n]+?)\s+uptime is\s+([^\r\n]+)", output, re.IGNORECASE)
    if m_up:
        res["model"] = m_up.group(1).strip()
        res["uptime"] = m_up.group(2).strip()
    return res


def parse_ping_output(
    output: str,
    source_device: str,
    target_ip: str,
    source_ip: str | None = None,
) -> PingStats:
    """Parse Huawei VRP `ping` output into structured `PingStats` (distinguishing parse failure)."""
    stats = PingStats(
        source_device=source_device,
        target_ip=target_ip,
        source_ip=source_ip,
        raw_output=output,
    )

    m_tx = re.search(r"(\d+)\s+packet\(s\)\s+transmitted", output, re.IGNORECASE)
    m_rx = re.search(r"(\d+)\s+packet\(s\)\s+received", output, re.IGNORECASE)
    m_loss = re.search(r"([\d.]+)%\s+packet\s+loss", output, re.IGNORECASE)
    m_rtt = re.search(
        r"round-trip\s+min/avg/max\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)\s*ms",
        output,
        re.IGNORECASE,
    )

    if m_tx or m_rx:
        stats.parsed_stats = True
        if m_tx:
            stats.transmitted = int(m_tx.group(1))
        if m_rx:
            stats.received = int(m_rx.group(1))
            stats.reachable = stats.received > 0
        if m_loss:
            stats.loss_percent = float(m_loss.group(1))
        elif stats.transmitted > 0:
            stats.loss_percent = round(
                ((stats.transmitted - stats.received) / stats.transmitted) * 100.0, 2
            )
        if m_rtt:
            stats.rtt_min_ms = float(m_rtt.group(1))
            stats.rtt_avg_ms = float(m_rtt.group(2))
            stats.rtt_max_ms = float(m_rtt.group(3))
        stats.status = "ok" if stats.reachable else "unreachable"
    else:
        stats.parsed_stats = False
        stats.reachable = False
        stats.status = "parse_error"
        stats.error = "Unable to parse Huawei VRP ping statistics from CLI output."

    return stats


def extract_config_section(config_text: str, section: str) -> str:
    """Extract `#`-delimited Huawei VRP configuration blocks matching `section`."""
    if not section.strip():
        return config_text

    needle = section.strip().lower()
    blocks = re.split(r"(?:^|\n)[ \t]*#[ \t]*(?:\n|$)", config_text.replace("\r\n", "\n"))
    matched: list[str] = []
    for block in blocks:
        lines = [ln for ln in block.splitlines() if ln.strip() and ln.strip() != "#"]
        if not lines:
            continue
        if any(needle in ln.lower() for ln in lines):
            matched.append("\n".join(lines))
    return "\n#\n".join(matched)


def diff_config_texts(
    text_a: str,
    text_b: str,
    label_a: str = "baseline",
    label_b: str = "current",
) -> dict[str, Any]:
    """Compute a unified diff between two Huawei VRP configuration texts."""
    lines_a = [ln.rstrip() for ln in text_a.replace("\r\n", "\n").splitlines()]
    lines_b = [ln.rstrip() for ln in text_b.replace("\r\n", "\n").splitlines()]
    diff_lines = list(
        difflib.unified_diff(
            lines_a,
            lines_b,
            fromfile=label_a,
            tofile=label_b,
            lineterm="",
        )
    )
    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
    return {
        "identical": len(diff_lines) == 0,
        "added_lines": added,
        "removed_lines": removed,
        "diff": "\n".join(diff_lines),
    }


INSPECTION_COMMANDS: dict[str, str] = {
    "version": "display version",
    "interfaces": "display ip interface brief",
    "routes": "display ip routing-table",
    "ospf": "display ospf peer brief",
    "bgp": "display bgp peer",
    "vlan": "display vlan",
}


async def inspect_device(
    session: VRPTelnetSession,
    device_label: str,
    checks: list[str] | None = None,
    include_raw: bool = False,
) -> dict[str, Any]:
    """Run selected Huawei VRP inspection commands and return parsed structured state."""
    selected = checks if checks is not None else ["version", "interfaces", "routes", "ospf"]
    if not selected:
        raise ValueError("`checks` cannot be empty; omit for defaults or pass one or more check names.")

    report: dict[str, Any] = {
        "device": device_label,
        "host": session.host,
        "port": session.port,
        "sysname": "",
        "checks": {},
    }

    seen_checks: set[str] = set()
    for check in selected:
        key = check.strip().lower()
        if key in seen_checks:
            continue
        seen_checks.add(key)
        cmd = INSPECTION_COMMANDS.get(key)
        if not cmd:
            report["checks"][key] = {
                "error": f"Unknown check '{check}'. Valid: {list(INSPECTION_COMMANDS)}"
            }
            continue

        res = await session.execute(cmd, timeout=20.0, mode="inspect", device_label=device_label)
        if not report["sysname"]:
            report["sysname"] = session.sysname

        parsed: Any
        if not res.completed or res.has_error:
            parsed = None
        elif key == "version":
            parsed = parse_version(res.output)
        elif key == "interfaces":
            parsed = parse_ip_interface_brief(res.output)
        elif key == "routes":
            parsed = parse_routing_table(res.output)
        elif key == "ospf":
            parsed = parse_ospf_peer_brief(res.output)
        elif key == "bgp":
            parsed = parse_bgp_peer(res.output)
        elif key == "vlan":
            parsed = parse_vlan_summary(res.output)
        else:
            parsed = res.output

        entry: dict[str, Any] = {
            "command": cmd,
            "completed": res.completed,
            "has_error": res.has_error,
            "data": parsed,
        }
        if res.has_error:
            entry["error_lines"] = res.error_lines
        if include_raw:
            entry["raw"] = res.output
        report["checks"][key] = entry

    return report


async def run_ping(
    session: VRPTelnetSession,
    device_label: str,
    target_ip: str,
    count: int = 4,
    source_ip: str | None = None,
    timeout: float = 25.0,
) -> PingStats:
    """Validate IPs, execute Huawei VRP `ping`, and parse statistics with explicit error status."""
    dst = validate_ip_address(target_ip, "target_ip")
    src = validate_ip_address(source_ip, "source_ip") if source_ip else None
    is_v6 = _is_ipv6_address(dst)

    cmd_parts = ["ping", "ipv6"] if is_v6 else ["ping"]
    cmd_parts.extend(["-c", str(max(1, min(count, 20)))])
    if src:
        cmd_parts.extend(["-a", src])
    cmd_parts.append(dst)
    cmd = " ".join(cmd_parts)

    res = await session.execute(cmd, timeout=timeout, mode="ping", device_label=device_label)
    if not res.completed or res.has_error:
        return PingStats(
            source_device=device_label,
            target_ip=dst,
            source_ip=src,
            status="command_error",
            parsed_stats=False,
            reachable=False,
            error="; ".join(res.error_lines) or "Ping command failed or timed out.",
            raw_output=res.output,
        )

    return parse_ping_output(
        output=res.output,
        source_device=device_label,
        target_ip=dst,
        source_ip=src,
    )


async def diagnose_connectivity(
    session: VRPTelnetSession,
    device_label: str,
    target_ip: str,
    source_ip: str | None = None,
) -> dict[str, Any]:
    """Run automated connectivity diagnosis, distinguishing collection failures from real network faults."""
    dst = validate_ip_address(target_ip, "target_ip")
    src = validate_ip_address(source_ip, "source_ip") if source_ip else None
    is_v6 = _is_ipv6_address(dst)

    ping_stats = await run_ping(
        session=session,
        device_label=device_label,
        target_ip=dst,
        count=3,
        source_ip=src,
    )

    route_cmd = f"display ipv6 routing-table {dst}" if is_v6 else f"display ip routing-table {dst}"
    route_res = await session.execute(route_cmd, timeout=15.0, mode="inspect", device_label=device_label)
    iface_res = await session.execute(
        "display ip interface brief", timeout=15.0, mode="inspect", device_label=device_label
    )
    ospf_res = await session.execute(
        "display ospf peer brief", timeout=15.0, mode="inspect", device_label=device_label
    )

    if is_v6:
        parsed_route: dict[str, Any] = {
            "parsed": route_res.completed and not route_res.has_error,
            "parse_mismatch": False,
            "summary": {},
            "routes": [],
            "raw_ipv6_route": route_res.output if route_res.completed else "",
        }
    else:
        parsed_route = (
            parse_routing_table(route_res.output)
            if (route_res.completed and not route_res.has_error)
            else {"parsed": False, "parse_mismatch": False, "summary": {}, "routes": []}
        )
    parsed_ifaces = parse_ip_interface_brief(iface_res.output) if (iface_res.completed and not iface_res.has_error) else []
    parsed_ospf = parse_ospf_peer_brief(ospf_res.output) if (ospf_res.completed and not ospf_res.has_error) else []

    findings: list[str] = []
    collection_errors: list[str] = []

    if ping_stats.status == "command_error":
        collection_errors.append(f"Ping command failed: {ping_stats.error}")
        findings.append(f"Ping execution failed (cannot confirm reachability): {ping_stats.error}")
    elif ping_stats.status == "parse_error":
        collection_errors.append(f"Ping output unparseable: {ping_stats.error}")
        findings.append("Ping completed but statistics could not be parsed; inspect raw output.")
    elif ping_stats.reachable:
        findings.append(
            f"Target {dst} is reachable ({ping_stats.received}/{ping_stats.transmitted}, "
            f"loss {ping_stats.loss_percent}%, avg RTT {ping_stats.rtt_avg_ms} ms)."
        )
    else:
        findings.append(
            f"Target {dst} is UNREACHABLE ({ping_stats.received}/{ping_stats.transmitted}, "
            f"{ping_stats.loss_percent}% packet loss)."
        )
        if not route_res.completed or route_res.has_error:
            collection_errors.append(
                f"Route lookup failed: {'; '.join(route_res.error_lines) or 'timeout'}"
            )
            findings.append(f"Could not check routing table because `{route_cmd}` failed.")
        elif is_v6:
            if re.search(r"Routes\s*:\s*0\b", route_res.output, re.IGNORECASE):
                findings.append(f"Confirmed: no matching IPv6 route found for {dst}.")
            else:
                findings.append(f"Collected IPv6 routing table output for {dst}; inspect raw_ipv6_route.")
        elif not parsed_route["parsed"]:
            collection_errors.append("Route table output format was not recognized.")
            findings.append("Routing table output format unrecognized; cannot confirm whether route exists.")
        elif parsed_route.get("parse_mismatch"):
            collection_errors.append(
                "Routing table summary reported routes, but individual route rows failed to parse."
            )
            findings.append(
                "Routing table parse mismatch (summary indicates routes exist, but row format was unrecognized); "
                "cannot confirm whether a matching route exists."
            )
        elif not parsed_route["routes"]:
            findings.append(f"Confirmed: no matching route found in routing table for {dst}.")
        else:
            first_r = parsed_route["routes"][0]
            findings.append(
                f"Matched route: {first_r['destination']} via {first_r['next_hop']} "
                f"out {first_r['interface']} ({first_r['protocol']})."
            )
            out_iface = first_r["interface"]
            matched_if = next(
                (i for i in parsed_ifaces if i["interface"].lower() == out_iface.lower()),
                None,
            )
            if matched_if and not matched_if["up"]:
                findings.append(
                    f"Egress interface {out_iface} is NOT up "
                    f"(physical={matched_if['physical']}, protocol={matched_if['protocol']})."
                )

    if not iface_res.completed or iface_res.has_error:
        collection_errors.append(f"Interface check failed: {'; '.join(iface_res.error_lines) or 'timeout'}")
    else:
        down_ifaces = [
            i["interface"]
            for i in parsed_ifaces
            if i["ip_address"].lower() not in ("unassigned", "--") and not i["up"]
        ]
        if down_ifaces:
            findings.append(f"Configured interfaces currently down: {', '.join(down_ifaces)}")

    if not ospf_res.completed or ospf_res.has_error:
        collection_errors.append(f"OSPF peer check failed: {'; '.join(ospf_res.error_lines) or 'timeout'}")
    else:
        non_full_ospf = [p for p in parsed_ospf if p["state"].lower() != "full"]
        if non_full_ospf:
            findings.append(f"OSPF peers not in Full state: {non_full_ospf}")

    result: dict[str, Any] = {
        "source_device": device_label,
        "sysname": session.sysname,
        "target_ip": dst,
        "reachable": ping_stats.reachable,
        "ping_status": ping_stats.status,
        "collection_errors": collection_errors,
        "findings": findings,
        "ping": ping_stats.model_dump(exclude={"raw_output"}),
        "matched_routes": parsed_route["routes"],
        "interfaces": parsed_ifaces,
        "ospf_peers": parsed_ospf,
    }
    if is_v6:
        result["raw_ipv6_route"] = parsed_route.get("raw_ipv6_route", "")
    return result
