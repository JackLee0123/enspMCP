"""Huawei eNSP Model Context Protocol (MCP) Server (stdio / streamable-http / sse).

Exposes 29 tools, 5 resources, and 4 prompts across five core modules:
1. Environment, Discovery & Device Startup (`ensp_status`, `ensp_scan_devices`,
   `ensp_open_topology`, `ensp_list_examples`, `ensp_start_devices`,
   `ensp_stop_devices`, `ensp_wait_devices_ready`, `ensp_manage_aliases`)
2. Topology, Exam Paper & Startup Config (`ensp_load_topology`, `ensp_extract_paper`,
   `ensp_create_topology`, `ensp_modify_topology`, `ensp_analyze_topology`,
   `ensp_read_startup_config`, `ensp_write_startup_config`, `ensp_parse_exam_result`)
3. Live Device CLI Automation (`ensp_exec_command`, `ensp_push_config`, `ensp_batch_exec`,
   `ensp_save_config`, `ensp_get_running_config`, `ensp_manage_sessions`)
4. Inspection, Ping & Config Diff (`ensp_inspect_device`, `ensp_ping_test`, `ensp_backup_configs`,
   `ensp_diff_configs`, `ensp_diagnose_connectivity`)
5. Zero-Basis Command Explainer & History (`ensp_explain_commands`, `ensp_command_history`)
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, AsyncIterator, Literal

from mcp.server.mcpserver import MCPServer

from ensp_mcp import __version__

from ensp_mcp.device_lifecycle import (
    CMD_START_ALL_DEVICES,
    CMD_STOP_ALL_DEVICES,
    dialogs_for_pid,
    ensure_ensp_ready_window,
    find_ensp_windows,
    post_ensp_wm_command,
    probe_discrete_ports,
    select_ensp_window,
    send_ensp_hotkey,
    wait_devices_ready,
    wait_devices_stopped,
)
from ensp_mcp.discovery import (
    async_list_ensp_processes,
    find_ensp_home,
    is_process_elevated,
    list_example_topologies,
    open_topology_in_ensp,
    scan_telnet_ports,
)
from ensp_mcp.explainer import (
    CommandHistoryRecorder,
    explain_command_sequence,
    render_beginner_markdown,
    save_markdown_guide,
)
from ensp_mcp.inspector import (
    diagnose_connectivity,
    diff_config_texts,
    extract_config_section,
    inspect_device,
    run_ping,
    validate_ip_address,
)
from ensp_mcp.state_store import StateStore
from ensp_mcp.telnet_client import (
    TelnetSessionPool,
    normalize_endpoint_host,
    validate_auto_confirm,
)
from ensp_mcp.topo_analyzer import analyze_topology
from ensp_mcp.topo_manager import (
    DEVICE_TEMPLATES,
    TopologyInfo,
    TopologyRegistry,
    _atomic_write_bytes,
    _decode_chinese_text,
    create_topo_file,
    extract_paper_file,
    modify_topo_file,
    parse_exam_result_html,
    parse_topo_file,
    read_vrpcfg,
    write_vrpcfg,
)

# Shared runtime state for the MCP server process
state_store = StateStore()
registry = TopologyRegistry()
session_pool = TelnetSessionPool()
history_recorder = CommandHistoryRecorder()


def _on_vrp_command_executed(event: dict[str, Any]) -> None:
    """Real-time audit hook called by `VRPTelnetSession` for every command sent on the wire."""
    history_recorder.record(
        device=str(event.get("device", "")),
        sysname=str(event.get("sysname", "")),
        host=str(event.get("host", "127.0.0.1")),
        port=int(event.get("port", 0)),
        mode=str(event.get("mode", "exec")),
        command=str(event.get("command", "")),
        prompt_before=str(event.get("prompt_before", "")),
        prompt_after=str(event.get("prompt_after", "")),
        view_after=str(event.get("view_after", "unknown")),
        completed=bool(event.get("completed", True)),
        has_error=bool(event.get("has_error", False)),
        error_lines=list(event.get("error_lines") or []),
    )


def _persist_active_topo() -> None:
    state_store.save_active_topo(registry.active.path if registry.active else None)


def init_persistent_state(store: StateStore | None = None) -> None:
    """Bind SQLite persistence, attach real-time audit hook, and restore saved state safely."""
    global state_store
    if store is not None:
        state_store = store

    history_recorder.set_persistence_hooks(
        on_append=state_store.append_history,
        on_clear=state_store.clear_history,
    )
    session_pool.set_on_command(_on_vrp_command_executed)

    saved = state_store.load_state()
    registry.load_aliases(saved.get("port_aliases") or [])

    topo_path = saved.get("active_topo_path")
    if topo_path and Path(topo_path).is_file():
        try:
            registry.load(topo_path)
        except Exception:
            registry.active = None
    else:
        registry.active = None

    history_recorder.load_entries(state_store.load_history())


init_persistent_state()


@asynccontextmanager
async def _lifespan(_server: MCPServer) -> AsyncIterator[None]:
    try:
        yield
    finally:
        await session_pool.close_all()


mcp = MCPServer(
    name="ensp-mcp",
    title="Huawei eNSP MCP Server",
    version=__version__,
    instructions=(
        "Huawei eNSP automation MCP server supporting the full 4-step closed loop: "
        "(1) Draw & analyze topology (`ensp_create_topology` / `ensp_modify_topology` / `ensp_load_topology` / `ensp_analyze_topology`), "
        "(2) Launch & fully boot devices (`ensp_start_devices` / `ensp_wait_devices_ready` / `ensp_stop_devices`), "
        "(3) Auto-configure & verify (`ensp_push_config` / `ensp_batch_exec` / `ensp_exec_command` / "
        "`ensp_inspect_device` / `ensp_ping_test` / `ensp_diagnose_connectivity`), "
        "(4) Output zero-basis line-by-line command explanations (`ensp_explain_commands`)."
    ),
    lifespan=_lifespan,
)


async def _resolve_session(
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    username: str | None = None,
    password: str | None = None,
    topo_override: TopologyInfo | None = None,
):
    resolved_host, resolved_port, label = registry.resolve_target(
        device=device, port=port, host=host, topo_override=topo_override
    )
    sess = session_pool.get_session(
        host=resolved_host,
        port=resolved_port,
        username=username,
        password=password,
        device_label=label,
    )
    if username is not None or password is not None:
        await sess.apply_credentials(username=username, password=password)
    return sess, label


def _collect_targets_strict(
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    topo_override: TopologyInfo | None = None,
    allow_empty_fallback: bool = False,
) -> list[tuple[str, str, int]]:
    """Resolve and deduplicate `(label, host, port)` targets preserving per-alias hosts."""
    if devices is not None and len(devices) == 0 and not ports:
        raise ValueError("`devices` list is empty. Omit `devices` to target all active CLI devices.")
    if ports is not None and len(ports) == 0 and not devices:
        raise ValueError("`ports` list is empty. Omit `ports` to target all active CLI devices.")

    raw_targets: list[tuple[str, str, int]] = []
    if devices:
        for d in devices:
            h, p, lbl = registry.resolve_target(device=d, host=host, topo_override=topo_override)
            raw_targets.append((lbl, h, p))
    if ports:
        for p in ports:
            h, p_int, lbl = registry.resolve_target(port=p, host=host, topo_override=topo_override)
            raw_targets.append((lbl, h, p_int))

    if not raw_targets:
        if topo_override is not None:
            for dev in topo_override.devices:
                if dev.com_port > 0:
                    raw_targets.append((dev.name, host, dev.com_port))
        else:
            raw_targets.extend(registry.cli_endpoints(default_host=host))

    if not raw_targets and not allow_empty_fallback:
        raise ValueError(
            "No target devices provided and no CLI devices in active topology/aliases. "
            "Specify `devices`, `ports`, or call `ensp_load_topology` first."
        )

    # Deduplicate by normalized (host, port) preserving order
    seen: set[tuple[str, int]] = set()
    unique: list[tuple[str, str, int]] = []
    for lbl, h, p in raw_targets:
        norm_h = normalize_endpoint_host(h)
        key = (norm_h, p)
        if key not in seen:
            seen.add(key)
            unique.append((lbl, norm_h, p))
    return unique


# ---------------------------------------------------------------------------
# 1. Environment, Device Discovery & Startup Lifecycle
# ---------------------------------------------------------------------------


@mcp.tool()
async def ensp_status() -> dict[str, Any]:
    """Check local Huawei eNSP installation, running processes, windows, active topology, and sessions."""
    home = find_ensp_home()
    processes = await async_list_ensp_processes()
    ensp_procs = [p for p in processes if p.get("kind") == "ensp"]
    vbox_procs = [p for p in processes if p.get("kind") == "virtualbox"]
    windows, dialogs = find_ensp_windows()
    active_topo = (
        {
            "path": registry.active.path,
            "device_count": len(registry.active.devices),
            "cli_devices": [
                {"name": d.name, "model": d.model, "com_port": d.com_port}
                for d in registry.active.devices
                if d.com_port > 0
            ],
            "link_count": len(registry.active.links),
        }
        if registry.active
        else None
    )
    elevated = is_process_elevated()
    uipi_warning = (
        "MCP server is running without Administrator elevation while eNSP is running. "
        "Windows UAC/UIPI may block launching eNSP_Client.exe or posting WM_COMMAND Start/Stop; "
        "Telnet CLI automation on ports 2000-2099 works normally without elevation."
        if (elevated is False and len(ensp_procs) > 0)
        else None
    )
    return {
        "ensp_installed": home is not None,
        "ensp_home": str(home) if home else None,
        "process_elevated": elevated,
        "uipi_warning": uipi_warning,
        "running_processes": processes,
        "ensp_running": len(ensp_procs) > 0,
        "ensp_client_running": len(ensp_procs) > 0,
        "vbox_running": len(vbox_procs) > 0,
        "ensp_windows": windows,
        "ensp_dialogs": dialogs,
        "active_topology": active_topo,
        "port_aliases": registry.list_aliases(),
        "open_sessions": session_pool.list_sessions(),
        "recorded_commands_count": len(history_recorder.list_entries()),
        "state_dir": str(state_store.state_dir),
        "state_store_error": state_store.last_error,
    }


@mcp.tool()
async def ensp_scan_devices(
    host: str = "127.0.0.1",
    start_port: int = 2000,
    end_port: int = 2099,
    probe_vrp: bool = True,
    auto_register_aliases: bool = False,
) -> dict[str, Any]:
    """Scan Telnet console ports to discover running eNSP devices and verify VRP sysnames.

    Args:
        host: Target host IP (default `127.0.0.1`).
        start_port: First Telnet console port to scan (default `2000`, valid `1..65535`).
        end_port: Last Telnet console port to scan (default `2099`, max 200 ports inclusive).
        probe_vrp: If True, verify each open port speaks Huawei VRP and read its prompt/sysname
            (reusing any active pooled session to avoid console contention).
        auto_register_aliases: If True (and `probe_vrp=True`), register verified VRP sysnames
            as persistent port aliases without overwriting conflicting existing bindings.
    """
    found = await scan_telnet_ports(
        host=host,
        start_port=start_port,
        end_port=end_port,
        probe_vrp=probe_vrp,
        registry=registry,
        session_pool=session_pool,
    )
    registered_aliases: list[dict[str, Any]] = []
    alias_conflicts: list[dict[str, Any]] = []
    if auto_register_aliases and probe_vrp:
        for d in found:
            if not d.vrp_verified:
                continue
            alias_name = d.sysname or d.matched_device_name
            if not alias_name or alias_name.lower() == "huawei":
                continue
            existing = registry.get_alias(alias_name)
            norm_h = normalize_endpoint_host(host)
            if existing and (
                normalize_endpoint_host(existing["host"]) != norm_h or existing["port"] != d.port
            ):
                alias_conflicts.append(
                    {
                        "name": alias_name,
                        "existing": existing,
                        "discovered": {"host": host, "port": d.port},
                    }
                )
                continue
            entry = registry.set_alias(alias_name, d.port, host=host, note="auto-scanned")
            state_store.upsert_alias(entry)
            registered_aliases.append(entry)

    return {
        "host": host,
        "range": f"{start_port}-{end_port}",
        "active_topology": registry.active.path if registry.active else None,
        "discovered_count": len(found),
        "verified_count": sum(1 for d in found if d.vrp_verified),
        "registered_aliases": registered_aliases,
        "alias_conflicts": alias_conflicts,
        "devices": [d.model_dump() for d in found],
    }


@mcp.tool()
async def ensp_manage_aliases(
    action: Literal["list", "set", "remove", "clear"] = "list",
    name: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    note: str = "",
) -> dict[str, Any]:
    """Manage persistent device-name -> Telnet port aliases (usable even without a `.topo` file)."""
    act = action.strip().lower()
    if act == "list":
        aliases = registry.list_aliases()
        return {"count": len(aliases), "aliases": aliases}
    if act == "set":
        if not name or port is None:
            raise ValueError("`name` and `port` are required when `action='set'`.")
        entry = registry.set_alias(name=name, port=port, host=host, note=note)
        state_store.upsert_alias(entry)
        return {"action": "set", "alias": entry}
    if act == "remove":
        if not name:
            raise ValueError("`name` is required when `action='remove'`.")
        removed = registry.remove_alias(name)
        if removed:
            state_store.delete_alias(name)
        return {"action": "remove", "name": name, "removed": removed}
    if act == "clear":
        cnt = registry.clear_aliases()
        state_store.clear_aliases()
        return {"action": "clear", "cleared_count": cnt}
    raise ValueError(f"Unknown action '{action}'. Use 'list', 'set', 'remove', or 'clear'.")


@mcp.tool()
async def ensp_open_topology(
    topo_path: str,
    load_into_registry: bool = True,
    allow_uac_prompt: bool = True,
) -> dict[str, Any]:
    """Open a `.topo` file in the local Huawei eNSP client (`eNSP_Client.exe`).

    By default (`allow_uac_prompt=True`), automatically triggers a standard Windows UAC prompt
    when `eNSP_Client.exe` requires Administrator elevation (`WinError 740`). Set `allow_uac_prompt=False`
    for headless/non-interactive calls.
    """
    launch_info = open_topology_in_ensp(topo_path, allow_uac_prompt=allow_uac_prompt)
    topo_summary = None
    if load_into_registry:
        topo = registry.load(topo_path)
        _persist_active_topo()
        topo_summary = {
            "device_count": len(topo.devices),
            "link_count": len(topo.links),
            "cli_devices": [
                {"name": d.name, "model": d.model, "com_port": d.com_port}
                for d in topo.devices
                if d.com_port > 0
            ],
        }
    return {
        **launch_info,
        "loaded_topology": topo_summary,
    }


@mcp.tool()
async def ensp_list_examples(keyword: str = "", limit: int = 30) -> dict[str, Any]:
    """List built-in Huawei eNSP example `.topo` lab files (optionally filtered by keyword)."""
    items = list_example_topologies(keyword=keyword, limit=max(1, min(limit, 200)))
    return {
        "keyword": keyword,
        "count": len(items),
        "examples": items,
    }


@mcp.tool()
async def ensp_start_devices(
    topo_path: str | None = None,
    wait_ready: bool = True,
    timeout: float = 120.0,
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    hwnd: int | None = None,
    auto_retry_hotkey: bool = True,
    allow_uac_prompt: bool = True,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Start all devices in Huawei eNSP and optionally wait until every device is 100% booted and CLI-ready."""
    # 1. Pre-load & pre-validate all targets BEFORE launching or sending any Win32 command
    topo_for_targets: TopologyInfo | None = None
    effective_topo = topo_path or (registry.active.path if registry.active else None)
    if topo_path:
        topo_for_targets = parse_topo_file(topo_path)

    targets = _collect_targets_strict(
        devices=devices,
        ports=ports,
        host=host,
        topo_override=topo_for_targets,
        allow_empty_fallback=True,
    )

    # 2. Ensure exact target eNSP window is open and unambiguous BEFORE persisting active topology
    win_info = await ensure_ensp_ready_window(
        topo_path=effective_topo,
        hwnd=hwnd,
        allow_uac_prompt=allow_uac_prompt,
    )
    target_win = win_info["window"]
    target_hwnd = target_win["hwnd"]
    target_pid = target_win.get("pid")

    if topo_for_targets is not None:
        registry.active = topo_for_targets
        _persist_active_topo()

    # Re-check modal dialogs right before posting WM_COMMAND
    _, live_dialogs = find_ensp_windows()
    pid_dialogs = dialogs_for_pid(live_dialogs, target_pid) or win_info["dialogs"]
    if pid_dialogs:
        return {
            "started_command_sent": False,
            "launched_client": win_info["launched"],
            "window": target_win,
            "ensp_dialogs": pid_dialogs,
            "error": "Target eNSP window is currently blocked by a modal dialog. Resolve the dialog first.",
        }

    # Snapshot existing simulator PIDs before start so unrelated labs never suppress hotkey fallback
    sim_proc_re = re.compile(r"(eNSP_Router|eNSP_Switch|eNSP_FW|VBoxHeadless|AR_Base)", re.IGNORECASE)
    prior_sim_pids = {
        p["pid"] for p in await async_list_ensp_processes() if sim_proc_re.search(p["name"])
    }

    # 3. Post official MFC WM_COMMAND 32801 to the exact target HWND (auto-prompt UAC if UIPI blocks)
    trigger_info = post_ensp_wm_command(
        CMD_START_ALL_DEVICES, hwnd=target_hwnd, allow_uac_prompt=allow_uac_prompt
    )
    triggers = [trigger_info]

    # 4. Probe discrete target endpoints / newly spawned simulator processes before optional hotkey fallback
    # (Skip non-elevated hotkey fallback if WM_COMMAND already required UAC elevation due to UIPI.)
    if auto_retry_hotkey and targets and not trigger_info.get("elevated_via_uac"):
        probe_deadline = asyncio.get_running_loop().time() + 6.0
        saw_activity = False
        while asyncio.get_running_loop().time() < probe_deadline:
            procs = await async_list_ensp_processes()
            new_sim_pids = {
                p["pid"] for p in procs if sim_proc_re.search(p["name"])
            } - prior_sim_pids
            if new_sim_pids:
                saw_activity = True
                break
            open_eps = await probe_discrete_ports(targets, timeout=0.25, session_pool=session_pool)
            if open_eps:
                saw_activity = True
                break
            await asyncio.sleep(1.0)

        if not saw_activity:
            _, pre_hotkey_dialogs = find_ensp_windows()
            if not dialogs_for_pid(pre_hotkey_dialogs, target_pid):
                triggers.append(send_ensp_hotkey("A", hwnd=target_hwnd))

    if not wait_ready:
        _, dialogs = find_ensp_windows()
        return {
            "started_command_sent": True,
            "launched_client": win_info["launched"],
            "window": target_win,
            "triggers": triggers,
            "waited_for_ready": False,
            "ensp_dialogs": dialogs_for_pid(dialogs, target_pid),
            "target_ports": [{"device": l, "host": h, "port": p} for l, h, p in targets],
        }

    if not targets:
        _, dialogs = find_ensp_windows()
        return {
            "started_command_sent": True,
            "launched_client": win_info["launched"],
            "window": target_win,
            "triggers": triggers,
            "waited_for_ready": False,
            "note": (
                "Start command posted, but no target ports were specified and no .topo is loaded. "
                "Call `ensp_load_topology` or `ensp_scan_devices` to monitor device readiness."
            ),
            "ensp_dialogs": dialogs_for_pid(dialogs, target_pid),
        }

    readiness = await wait_devices_ready(
        targets=targets,
        timeout=timeout,
        username=username,
        password=password,
        target_pid=target_pid,
        session_pool=session_pool,
    )
    return {
        "started_command_sent": True,
        "launched_client": win_info["launched"],
        "window": target_win,
        "triggers": triggers,
        "waited_for_ready": True,
        **readiness,
    }


@mcp.tool()
async def ensp_stop_devices(
    wait_stopped: bool = True,
    timeout: float = 30.0,
    topo_path: str | None = None,
    hwnd: int | None = None,
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    allow_uac_prompt: bool = True,
) -> dict[str, Any]:
    """Stop all running devices in the exact target Huawei eNSP window (`WM_COMMAND 32802`).

    Validates target window uniqueness BEFORE closing sessions, closes ONLY sessions belonging to
    the target topology/ports, posts Stop All Devices, and verifies ports actively refuse connections.
    """
    topo_override = parse_topo_file(topo_path) if topo_path else None
    effective_topo = topo_path or (registry.active.path if registry.active else None)

    # 1. Pre-validate targets and select exact eNSP window BEFORE any side effects
    targets = _collect_targets_strict(
        devices=devices,
        ports=ports,
        host=host,
        topo_override=topo_override,
        allow_empty_fallback=True,
    )

    mains, dialogs = find_ensp_windows()
    target_win = select_ensp_window(mains, topo_path=effective_topo, hwnd=hwnd)
    if target_win is None:
        return {
            "stopped_command_sent": False,
            "closed_sessions": 0,
            "error": (
                f"No running eNSP_Client.exe window matched '{effective_topo or 'any'}'. "
                f"Active windows: {mains}"
            ),
        }

    pid_dialogs = dialogs_for_pid(dialogs, target_win.get("pid"))
    if pid_dialogs:
        return {
            "stopped_command_sent": False,
            "closed_sessions": 0,
            "window": target_win,
            "ensp_dialogs": pid_dialogs,
            "error": "Target eNSP window has an active modal dialog. Resolve it before stopping.",
        }

    # 2. Close ONLY sessions belonging to the explicitly resolved targets (never close unrelated sessions!)
    if targets:
        closed_sessions = await session_pool.close_ports([(h, p) for _, h, p in targets])
    else:
        closed_sessions = 0

    # Re-check modal dialogs right before posting WM_COMMAND 32802
    _, pre_stop_dialogs = find_ensp_windows()
    live_pid_dialogs = dialogs_for_pid(pre_stop_dialogs, target_win.get("pid"))
    if live_pid_dialogs:
        return {
            "stopped_command_sent": False,
            "closed_sessions": closed_sessions,
            "window": target_win,
            "ensp_dialogs": live_pid_dialogs,
            "error": "Target eNSP window showed a modal dialog right before stop command. Resolve it first.",
        }

    trigger = post_ensp_wm_command(
        CMD_STOP_ALL_DEVICES, hwnd=target_win["hwnd"], allow_uac_prompt=allow_uac_prompt
    )

    stop_report = None
    if wait_stopped and targets:
        stop_report = await wait_devices_stopped(targets=targets, timeout=timeout)

    _, after_dialogs = find_ensp_windows()
    return {
        "stopped_command_sent": True,
        "window": target_win,
        "closed_sessions": closed_sessions,
        "trigger": trigger,
        "ensp_dialogs": dialogs_for_pid(after_dialogs, target_win.get("pid")),
        "stop_verification": stop_report,
    }


@mcp.tool()
async def ensp_wait_devices_ready(
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    timeout: float = 120.0,
    poll_interval: float = 1.5,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Wait until specified (or all active-topology) eNSP devices finish booting and verify prompt responsiveness."""
    targets = _collect_targets_strict(devices=devices, ports=ports, host=host)
    return await wait_devices_ready(
        targets=targets,
        timeout=timeout,
        poll_interval=poll_interval,
        username=username,
        password=password,
        session_pool=session_pool,
    )


# ---------------------------------------------------------------------------
# 2. Topology & Startup Config Management
# ---------------------------------------------------------------------------


@mcp.tool()
async def ensp_load_topology(topo_path: str) -> dict[str, Any]:
    """Parse an eNSP `.topo` XML file and set it as the active topology (persisted across restarts)."""
    topo = registry.load(topo_path)
    _persist_active_topo()
    return topo.model_dump()


@mcp.tool()
async def ensp_extract_paper(
    paper_path: str,
    output_dir: str | None = None,
    strip_paper_lock: bool = True,
    load_topology: bool = True,
) -> dict[str, Any]:
    """Unpack a Huawei eNSP `.paper` exam archive into `.topo`, `instruction.txt`, and `<GUID>/vrpcfg.zip`.

    Also returns the decoded exam instructions, `<paper>` metadata, and pre-existing device startup configs
    mapped by device name. When `load_topology=True` (default), automatically sets the extracted `.topo` as active.
    """
    info = extract_paper_file(
        paper_path=paper_path,
        output_dir=output_dir,
        strip_paper_lock=strip_paper_lock,
    )
    if load_topology and info.get("topo_path"):
        registry.load(info["topo_path"])
        _persist_active_topo()
        info["loaded_as_active"] = True
    else:
        info["loaded_as_active"] = False
    return info


@mcp.tool()
async def ensp_parse_exam_result(result_html_path: str) -> dict[str, Any]:
    """Parse a Huawei eNSP exam/contest grading report (`result.html`) into structured score & mismatch details."""
    return parse_exam_result_html(result_html_path)


@mcp.tool()
async def ensp_analyze_topology(
    topo_path: str | None = None,
    report_type: Literal["all", "markdown", "mermaid", "ai_context", "hierarchy"] = "all",
    direction: Literal["TD", "LR"] = "TD",
    save_markdown_path: str | None = None,
) -> dict[str, Any]:
    """Analyze an eNSP `.topo` file: infer layers, generate Mermaid diagram, Markdown report, and AI context."""
    valid_types = ("all", "markdown", "mermaid", "ai_context", "hierarchy")
    rt = report_type.strip().lower()
    if rt not in valid_types:
        raise ValueError(
            f"Unknown report_type '{report_type}'. Use one of: {', '.join(valid_types)}."
        )
    dir_clean = direction.strip().upper()
    if dir_clean not in ("TD", "LR"):
        raise ValueError(f"Unknown direction '{direction}'. Use 'TD' or 'LR'.")

    if topo_path:
        topo = parse_topo_file(topo_path)
    elif registry.active is not None:
        topo = registry.active
    else:
        raise ValueError("Provide `topo_path` or load a topology first with `ensp_load_topology`.")

    result = analyze_topology(
        topo=topo,
        direction=dir_clean,
        save_markdown_path=save_markdown_path,
    )
    if rt == "all":
        return result
    if rt == "markdown":
        return {
            "topology_path": result["topology_path"],
            "saved_markdown_path": result["saved_markdown_path"],
            "markdown": result["markdown"],
        }
    if rt == "mermaid":
        return {
            "topology_path": result["topology_path"],
            "mermaid": result["mermaid"],
            "skipped_links": result["skipped_links"],
        }
    if rt == "ai_context":
        return {
            "topology_path": result["topology_path"],
            "ai_context": result["ai_context"],
        }
    return {
        "topology_path": result["topology_path"],
        "layers": result["layers"],
        "subnets": result["subnets"],
        "dhcp_terminals": result["dhcp_terminals"],
    }


@mcp.tool()
async def ensp_create_topology(
    output_path: str,
    devices: list[dict[str, Any]],
    links: list[dict[str, Any]] | None = None,
    txttips: list[dict[str, Any]] | None = None,
    layout: Literal["grid", "ring"] = "grid",
    start_com_port: int = 2000,
    set_active: bool = True,
) -> dict[str, Any]:
    """Generate a validated Huawei eNSP `.topo` XML file atomically (with optional `vrpcfg.zip` configs)."""
    topo = create_topo_file(
        output_path=output_path,
        devices=devices,
        links=links,
        txttips=txttips,
        layout=layout,
        start_com_port=start_com_port,
    )
    if set_active:
        registry.active = topo
        _persist_active_topo()
    return topo.model_dump()


@mcp.tool()
async def ensp_modify_topology(
    topo_path: str | None = None,
    add_devices: list[dict[str, Any]] | None = None,
    remove_devices: list[str] | None = None,
    add_links: list[dict[str, Any]] | None = None,
    update_pc_settings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Atomically modify an existing `.topo` file (only commits if every validation succeeds)."""
    target_path = topo_path or (registry.active.path if registry.active else None)
    if not target_path:
        raise ValueError("Provide `topo_path` or load a topology first with `ensp_load_topology`.")

    topo = modify_topo_file(
        topo_path=target_path,
        add_devices=add_devices,
        remove_devices=remove_devices,
        add_links=add_links,
        update_pc_settings=update_pc_settings,
    )
    if registry.active and Path(registry.active.path) == Path(topo.path):
        registry.active = topo
    return topo.model_dump()


@mcp.tool()
async def ensp_read_startup_config(device: str, topo_path: str | None = None) -> dict[str, Any]:
    """Read a device's offline startup configuration (`vrpcfg.zip` -> `vrpcfg.cfg`) from a `.topo` directory."""
    target_path = topo_path or (registry.active.path if registry.active else None)
    if not target_path:
        raise ValueError("Provide `topo_path` or load a topology first with `ensp_load_topology`.")
    return read_vrpcfg(target_path, device)


@mcp.tool()
async def ensp_write_startup_config(
    device: str,
    config_content: str,
    topo_path: str | None = None,
) -> dict[str, Any]:
    """Atomically write a VRP startup config (`vrpcfg.zip`) for a verified device in a `.topo` directory."""
    target_path = topo_path or (registry.active.path if registry.active else None)
    if not target_path:
        raise ValueError("Provide `topo_path` or load a topology first with `ensp_load_topology`.")
    res = write_vrpcfg(target_path, device, config_content)
    if registry.active and Path(registry.active.path) == Path(target_path).expanduser().resolve():
        registry.load(target_path)
    return res


# ---------------------------------------------------------------------------
# 3. Live Device CLI Automation
# ---------------------------------------------------------------------------


@mcp.tool()
async def ensp_exec_command(
    commands: str | list[str],
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    timeout: float = 15.0,
    auto_confirm: Literal["Y", "N", "y", "n"] | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Execute one or more Huawei VRP CLI commands atomically on a running eNSP device via Telnet."""
    validated_confirm = validate_auto_confirm(auto_confirm)
    sess, label = await _resolve_session(
        device=device, port=port, host=host, username=username, password=password
    )
    cmd_list = [commands] if isinstance(commands, str) else list(commands)
    if not cmd_list:
        raise ValueError("`commands` cannot be empty.")

    res_objs = await sess.execute_batch(
        cmd_list,
        timeout=timeout,
        auto_confirm=validated_confirm,
        mode="exec",
        device_label=label,
    )
    results = [r.model_dump() for r in res_objs]

    return {
        "target": label,
        "host": sess.host,
        "port": sess.port,
        "sysname": sess.sysname,
        "prompt": sess.prompt,
        "view": sess.view,
        "all_completed": all(r["completed"] for r in results),
        "has_errors": any(r["has_error"] or not r["completed"] for r in results),
        "results": results,
    }


@mcp.tool()
async def ensp_push_config(
    commands: list[str],
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    save: bool = False,
    save_on_error: bool = False,
    stop_on_error: bool = False,
    return_to_user_view: bool = True,
    timeout: float = 15.0,
    auto_confirm: Literal["Y", "N", "y", "n"] | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Enter `system-view` and push Huawei VRP configuration commands with strict completion & error checks."""
    validated_confirm = validate_auto_confirm(auto_confirm)
    if not commands:
        raise ValueError("`commands` list cannot be empty.")

    sess, label = await _resolve_session(
        device=device, port=port, host=host, username=username, password=password
    )
    res = await sess.push_config(
        commands=commands,
        target_label=label,
        save=save,
        save_on_error=save_on_error,
        stop_on_error=stop_on_error,
        return_to_user_view=return_to_user_view,
        command_timeout=timeout,
        auto_confirm=validated_confirm,
    )
    return res.model_dump()


@mcp.tool()
async def ensp_batch_exec(
    commands: str | list[str],
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    mode: Literal["exec", "config"] = "exec",
    save: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run commands across multiple eNSP devices concurrently (strictly validates mode & targets upfront)."""
    mode_clean = mode.strip().lower()
    if mode_clean not in ("exec", "config"):
        raise ValueError(f"Invalid mode '{mode}'. Must be 'exec' or 'config'.")

    cmd_list = [commands] if isinstance(commands, str) else list(commands)
    if not cmd_list:
        raise ValueError("`commands` cannot be empty.")

    targets = _collect_targets_strict(devices=devices, ports=ports, host=host)

    async def _run_one(label: str, h: str, p: int) -> dict[str, Any]:
        try:
            sess = session_pool.get_session(host=h, port=p, device_label=label)
            if mode_clean == "config":
                push_res = await sess.push_config(
                    commands=cmd_list,
                    target_label=label,
                    save=save,
                    command_timeout=timeout,
                )
                return push_res.model_dump()
            res_objs = await sess.execute_batch(
                cmd_list, timeout=timeout, mode="exec", device_label=label
            )
            out = [r.model_dump() for r in res_objs]
            return {
                "target": label,
                "host": sess.host,
                "port": sess.port,
                "sysname": sess.sysname,
                "success": all(r["completed"] and not r["has_error"] for r in out),
                "results": out,
            }
        except Exception as exc:
            return {
                "target": label,
                "host": h,
                "port": p,
                "success": False,
                "error": str(exc),
            }

    results = list(await asyncio.gather(*(_run_one(l, h, p) for l, h, p in targets)))
    return {
        "mode": mode_clean,
        "total": len(results),
        "succeeded": sum(1 for r in results if r.get("success")),
        "failed": sum(1 for r in results if not r.get("success")),
        "devices": results,
    }


@mcp.tool()
async def ensp_save_config(
    devices: list[str] | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Save running configuration (`save` with strict completion & confirmation verification)."""
    targets = _collect_targets_strict(
        devices=devices,
        ports=[port] if port is not None else None,
        host=host,
    )

    async def _save_one(label: str, h: str, p: int) -> dict[str, Any]:
        try:
            sess = session_pool.get_session(host=h, port=p, device_label=label)
            res = await sess.save_config(timeout=timeout, device_label=label)
            return {
                "target": label,
                "host": h,
                "port": p,
                "sysname": sess.sysname,
                "completed": res.completed,
                "saved": res.completed and not res.has_error,
                "error_lines": res.error_lines,
                "output": res.output,
            }
        except Exception as exc:
            return {"target": label, "host": h, "port": p, "completed": False, "saved": False, "error": str(exc)}

    results = list(await asyncio.gather(*(_save_one(l, h, p) for l, h, p in targets)))
    return {
        "total": len(results),
        "saved_count": sum(1 for r in results if r.get("saved")),
        "results": results,
    }


@mcp.tool()
async def ensp_get_running_config(
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    section: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Retrieve a device's running configuration (`display current-configuration`), optionally filtered by section."""
    sess, label = await _resolve_session(device=device, port=port, host=host)
    res = await sess.execute(
        "display current-configuration", timeout=timeout, mode="exec", device_label=label
    )
    content = extract_config_section(res.output, section) if section.strip() else res.output
    return {
        "target": label,
        "host": sess.host,
        "port": sess.port,
        "sysname": sess.sysname,
        "completed": res.completed,
        "has_error": res.has_error,
        "error_lines": res.error_lines,
        "section": section or "full",
        "line_count": len(content.splitlines()),
        "config": content,
    }


@mcp.tool()
async def ensp_manage_sessions(
    action: Literal["list", "close", "close_all"] = "list",
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
) -> dict[str, Any]:
    """List or close persistent Telnet console sessions (useful to release eNSP single-client locks)."""
    act = action.strip().lower()
    if act == "list":
        sessions = session_pool.list_sessions()
        return {"count": len(sessions), "sessions": sessions}
    if act == "close_all":
        closed = await session_pool.close_all()
        return {"action": "close_all", "closed_count": closed}
    if act == "close":
        resolved_host, resolved_port, label = registry.resolve_target(
            device=device, port=port, host=host
        )
        closed = await session_pool.close(resolved_host, resolved_port)
        return {
            "action": "close",
            "target": label,
            "host": resolved_host,
            "port": resolved_port,
            "closed": closed,
        }
    raise ValueError(f"Unknown action '{action}'. Use 'list', 'close', or 'close_all'.")


# ---------------------------------------------------------------------------
# 4. Network Inspection, Troubleshooting, Ping & Config Backup/Diff
# ---------------------------------------------------------------------------


@mcp.tool()
async def ensp_inspect_device(
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    checks: list[str] | None = None,
    include_raw: bool = False,
) -> dict[str, Any]:
    """Collect and parse structured network state from a running eNSP device."""
    sess, label = await _resolve_session(device=device, port=port, host=host)
    return await inspect_device(
        session=sess,
        device_label=label,
        checks=checks,
        include_raw=include_raw,
    )


@mcp.tool()
async def ensp_ping_test(
    targets: list[str],
    devices: list[str] | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    source_ip: str | None = None,
    count: int = 4,
    timeout: float = 25.0,
) -> dict[str, Any]:
    """Run single or batch VRP `ping` tests with strict IP validation and per-device error isolation."""
    if not targets:
        raise ValueError("`targets` list cannot be empty.")
    if timeout <= 0:
        raise ValueError(f"timeout must be > 0 (got {timeout}).")
    validated_targets = [validate_ip_address(t, "targets") for t in targets]
    validated_source = validate_ip_address(source_ip, "source_ip") if source_ip else None

    if devices is not None and len(devices) == 0 and port is None:
        raise ValueError("`devices` list is empty. Omit `devices` to ping from all active CLI devices.")

    source_specs: list[tuple[str | None, int | None, str]] = []
    if port is not None and devices:
        if len(devices) > 1:
            raise ValueError("Cannot combine multiple `devices` with a single `port`.")
        source_specs.append((devices[0], port, host))
    elif port is not None:
        source_specs.append((None, port, host))
    elif devices:
        source_specs.extend((d, None, host) for d in devices)
    else:
        endpoints = registry.cli_endpoints(default_host=host)
        if not endpoints:
            raise ValueError("Specify `devices`, `port`, or load a topology first.")
        source_specs = [(lbl, p, h) for lbl, h, p in endpoints]

    async def _ping_from_device(
        dev: str | None, port_num: int | None, dev_host: str
    ) -> list[dict[str, Any]]:
        label = dev or f"{dev_host}:{port_num}"
        try:
            sess, label = await _resolve_session(device=dev, port=port_num, host=dev_host)
        except Exception as exc:
            return [
                {
                    "source_device": label,
                    "target_ip": dst,
                    "status": "command_error",
                    "reachable": False,
                    "error": str(exc),
                }
                for dst in validated_targets
            ]

        results: list[dict[str, Any]] = []
        for dst in validated_targets:
            try:
                stats = await run_ping(
                    session=sess,
                    device_label=label,
                    target_ip=dst,
                    count=count,
                    source_ip=validated_source,
                    timeout=timeout,
                )
                results.append(stats.model_dump(exclude={"raw_output"}))
            except Exception as exc:
                results.append(
                    {
                        "source_device": label,
                        "target_ip": dst,
                        "status": "command_error",
                        "reachable": False,
                        "error": str(exc),
                    }
                )
        return results

    nested = await asyncio.gather(*(_ping_from_device(d, p, h) for d, p, h in source_specs))
    flat = [item for group in nested for item in group]
    return {
        "total_tests": len(flat),
        "passed": sum(1 for r in flat if r.get("reachable")),
        "failed": sum(1 for r in flat if not r.get("reachable")),
        "results": flat,
    }


@mcp.tool()
async def ensp_backup_configs(
    output_dir: str,
    devices: list[str] | None = None,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    include_timestamp: bool = True,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Atomically backup `display current-configuration` with collision-free filenames and error verification."""
    targets = _collect_targets_strict(devices=devices, ports=ports, host=host)
    out_path = Path(output_dir).expanduser().resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    # Pre-allocate collision-free unique file paths per endpoint (never clobbering existing backups unless overwrite=True)
    reserved_paths: dict[tuple[str, int], Path] = {}
    used_names: set[str] = set()
    for label, h, p in targets:
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("_") or "device"
        safe_host = re.sub(r"[^A-Za-z0-9_.-]+", "_", h)
        base = f"{safe_label}_{safe_host}_{p}"
        if include_timestamp:
            base = f"{base}_{ts}"
        candidate = f"{base}.cfg"
        suffix_idx = 2
        while candidate.lower() in used_names or (not overwrite and (out_path / candidate).exists()):
            candidate = f"{base}_{suffix_idx}.cfg"
            suffix_idx += 1
        used_names.add(candidate.lower())
        reserved_paths[(h, p)] = out_path / candidate

    async def _backup_one(label: str, h: str, p: int) -> dict[str, Any]:
        fpath = reserved_paths[(h, p)]
        try:
            sess = session_pool.get_session(host=h, port=p, device_label=label)
            res = await sess.execute(
                "display current-configuration", timeout=30.0, mode="exec", device_label=label
            )
            if not res.completed or res.has_error or not res.output.strip():
                err_msg = (
                    "; ".join(res.error_lines)
                    if res.error_lines
                    else (
                        "Running configuration output was empty; refused to overwrite backup."
                        if res.completed
                        else "Failed to collect full running configuration."
                    )
                )
                return {
                    "target": label,
                    "host": h,
                    "port": p,
                    "sysname": sess.sysname,
                    "completed": res.completed,
                    "success": False,
                    "error": err_msg,
                }
            payload = (res.output + "\n").encode("utf-8")
            _atomic_write_bytes(fpath, payload)
            return {
                "target": label,
                "host": h,
                "port": p,
                "sysname": sess.sysname,
                "file": str(fpath),
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "success": True,
            }
        except Exception as exc:
            return {"target": label, "host": h, "port": p, "success": False, "error": str(exc)}

    results = list(await asyncio.gather(*(_backup_one(l, h, p) for l, h, p in targets)))
    return {
        "output_dir": str(out_path),
        "total": len(results),
        "succeeded": sum(1 for r in results if r.get("success")),
        "failed": sum(1 for r in results if not r.get("success")),
        "backups": results,
    }


async def _fetch_live_running_config(
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    topo_override: TopologyInfo | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Fetch `display current-configuration` from a live device and return `(output, label, endpoint_meta)`."""
    sess, label = await _resolve_session(
        device=device, port=port, host=host, topo_override=topo_override
    )
    live = await sess.execute(
        "display current-configuration", timeout=30.0, mode="exec", device_label=label
    )
    if not live.completed or live.has_error:
        raise RuntimeError(
            f"Failed to retrieve live config from {label} ({sess.host}:{sess.port}): "
            f"{'; '.join(live.error_lines) or 'timeout'}"
        )
    return (
        live.output,
        f"running:{sess.sysname or label}",
        {"host": sess.host, "port": sess.port},
    )


@mcp.tool()
async def ensp_diff_configs(
    baseline_path: str | None = None,
    compare_path: str | None = None,
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    compare_with_startup_vrpcfg: bool = False,
    topo_path: str | None = None,
) -> dict[str, Any]:
    """Compare two VRP config files, or diff a live running config against a baseline file or `vrpcfg.zip`."""
    text_a = ""
    label_a = ""
    text_b = ""
    label_b = ""
    endpoint_meta: dict[str, Any] = {}

    if compare_with_startup_vrpcfg:
        if not device:
            raise ValueError("`device` is required when `compare_with_startup_vrpcfg=True`.")
        target_topo_path = topo_path or (registry.active.path if registry.active else None)
        if not target_topo_path:
            raise ValueError("Provide `topo_path` or load a topology first.")
        explicit_topo = parse_topo_file(target_topo_path) if topo_path else registry.active
        startup = read_vrpcfg(target_topo_path, device)
        text_a = startup["content"]
        label_a = f"vrpcfg.zip:{device}"

        # Resolve the live device from the SAME topology context!
        text_b, label_b, endpoint_meta = await _fetch_live_running_config(
            device=device, port=port, host=host, topo_override=explicit_topo
        )
        endpoint_meta["topology"] = target_topo_path
    elif baseline_path and compare_path:
        pa = Path(baseline_path).expanduser().resolve()
        pb = Path(compare_path).expanduser().resolve()
        text_a = _decode_chinese_text(pa.read_bytes())
        text_b = _decode_chinese_text(pb.read_bytes())
        label_a = pa.name
        label_b = pb.name
    elif baseline_path and (device or port is not None):
        pa = Path(baseline_path).expanduser().resolve()
        text_a = _decode_chinese_text(pa.read_bytes())
        label_a = pa.name
        explicit_topo = parse_topo_file(topo_path) if topo_path else None
        text_b, label_b, endpoint_meta = await _fetch_live_running_config(
            device=device, port=port, host=host, topo_override=explicit_topo
        )
    else:
        raise ValueError(
            "Provide either (`baseline_path` + `compare_path`), "
            "(`baseline_path` + `device`/`port`), or (`compare_with_startup_vrpcfg=True` + `device`)."
        )

    diff = diff_config_texts(text_a, text_b, label_a=label_a, label_b=label_b)
    if endpoint_meta:
        diff["endpoint"] = endpoint_meta
    return diff


@mcp.tool()
async def ensp_diagnose_connectivity(
    target_ip: str,
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    source_ip: str | None = None,
) -> dict[str, Any]:
    """Run automated connectivity troubleshooting (validates IPs & separates CLI failures from net faults)."""
    validate_ip_address(target_ip, "target_ip")
    if source_ip:
        validate_ip_address(source_ip, "source_ip")
    sess, label = await _resolve_session(device=device, port=port, host=host)
    return await diagnose_connectivity(
        session=sess,
        device_label=label,
        target_ip=target_ip,
        source_ip=source_ip,
    )


# ---------------------------------------------------------------------------
# 5. Zero-Basis Command Explainer & Execution History
# ---------------------------------------------------------------------------


@mcp.tool()
async def ensp_explain_commands(
    source: Literal["history", "running_config", "startup_config", "commands"] = "history",
    device: str | None = None,
    port: int | None = None,
    host: str = "127.0.0.1",
    commands: list[str] | str | None = None,
    topo_path: str | None = None,
    include_failed: bool = False,
    include_display: bool = True,
    title: str = "华为 eNSP 实验 0 基础逐行指令详解",
    save_markdown_path: str | None = None,
) -> dict[str, Any]:
    """Generate a zero-basis, beginner-friendly line-by-line explanation of every Huawei VRP command (secrets redacted)."""
    src = source.strip().lower()
    grouped: dict[str, list[dict[str, Any]]] = {}
    source_desc = ""

    if src == "history":
        entries = history_recorder.list_entries(
            device=device,
            include_failed=include_failed,
            include_display=include_display,
        )
        if not entries:
            return {
                "source": "history",
                "total_devices": 0,
                "total_commands": 0,
                "devices": {},
                "markdown": (
                    f"# {title}\n\n"
                    "当前会话尚未记录任何 CLI 执行指令。请先执行配置/测试命令，"
                    "或改用 `source='running_config'` / `source='startup_config'` / `source='commands'`。\n"
                ),
            }
        by_dev: dict[str, list[Any]] = {}
        for e in entries:
            key = e.device or e.sysname
            by_dev.setdefault(key, []).append(e)

        for dev_key, dev_entries in by_dev.items():
            cmd_strs = [e.command for e in dev_entries]
            statuses = [
                {
                    "prompt_before": e.prompt_before,
                    "prompt_after": e.prompt_after,
                    "has_error": e.has_error or not e.completed,
                    "redacted": e.redacted,
                    "error_lines": e.error_lines,
                    "timestamp": e.timestamp,
                }
                for e in dev_entries
            ]
            grouped[dev_key] = explain_command_sequence(
                commands=cmd_strs,
                device_name=dev_key,
                statuses=statuses,
                redact_secrets=True,
            )
        source_desc = "来源：本轮 MCP 真实执行审计流水（按设备与执行顺序逐行还原，敏感口令已脱敏）"

    elif src == "running_config":
        sess, label = await _resolve_session(device=device, port=port, host=host)
        res = await sess.execute(
            "display current-configuration", timeout=30.0, mode="exec", device_label=label
        )
        if not res.completed or res.has_error:
            raise RuntimeError(
                f"Failed to fetch running config from {label}: {'; '.join(res.error_lines) or 'timeout'}"
            )
        dev_key = sess.sysname or label
        grouped[dev_key] = explain_command_sequence(
            commands=res.output.splitlines(),
            device_name=dev_key,
            initial_view="系统视图 [设备名]",
            redact_secrets=True,
        )
        source_desc = f"来源：在线设备 {dev_key} ({sess.host}:{sess.port}) 的实时运行配置（敏感口令已脱敏）"

    elif src == "startup_config":
        if not device:
            raise ValueError("`device` is required when `source='startup_config'`.")
        target_topo = topo_path or (registry.active.path if registry.active else None)
        if not target_topo:
            raise ValueError("Provide `topo_path` or load a topology first with `ensp_load_topology`.")
        cfg = read_vrpcfg(target_topo, device)
        dev_key = cfg.get("device") or device
        grouped[dev_key] = explain_command_sequence(
            commands=cfg["content"].splitlines(),
            device_name=dev_key,
            initial_view="系统视图 [设备名]",
            redact_secrets=True,
        )
        source_desc = f"来源：离线启动配置文件 {cfg['source_file']}（敏感口令已脱敏）"

    elif src == "commands":
        if not commands:
            raise ValueError("Provide `commands` (list of strings or multi-line text) when `source='commands'`.")
        cmd_lines = commands.splitlines() if isinstance(commands, str) else list(commands)
        dev_key = device or "Device"
        grouped[dev_key] = explain_command_sequence(
            commands=cmd_lines,
            device_name=dev_key,
            redact_secrets=True,
        )
        source_desc = f"来源：自定义指令清单（设备：{dev_key}，敏感口令已脱敏）"

    else:
        raise ValueError(
            f"Unknown source '{source}'. Use 'history', 'running_config', 'startup_config', or 'commands'."
        )

    markdown_text = render_beginner_markdown(
        grouped_explanations=grouped,
        title=title,
        source_description=source_desc,
        is_static_config=(src in ("running_config", "startup_config")),
    )
    saved_file = save_markdown_guide(save_markdown_path, markdown_text) if save_markdown_path else None

    return {
        "source": src,
        "total_devices": len(grouped),
        "total_commands": sum(len(v) for v in grouped.values()),
        "saved_markdown_path": saved_file,
        "devices": grouped,
        "markdown": markdown_text,
    }


@mcp.tool()
async def ensp_command_history(
    action: Literal["list", "clear"] = "list",
    device: str | None = None,
    include_failed: bool = True,
) -> dict[str, Any]:
    """List or clear the recorded VRP command execution history (secrets redacted)."""
    act = action.strip().lower()
    if act == "list":
        entries = history_recorder.list_entries(device=device, include_failed=include_failed)
        return {
            "count": len(entries),
            "entries": [e.to_dict() for e in entries],
        }
    if act == "clear":
        cleared = history_recorder.clear(device=device)
        return {
            "action": "clear",
            "device": device or "all",
            "cleared_count": cleared,
        }
    raise ValueError(f"Unknown action '{action}'. Use 'list' or 'clear'.")


# ---------------------------------------------------------------------------
# MCP Resources
# ---------------------------------------------------------------------------


@mcp.resource("ensp://status")
async def resource_status() -> str:
    """Live JSON snapshot of local eNSP installation, processes, and active sessions."""
    return json.dumps(await ensp_status(), ensure_ascii=False, indent=2)


@mcp.resource("ensp://topology/active")
async def resource_active_topology() -> str:
    """JSON representation of the currently loaded `.topo` topology."""
    if registry.active is None:
        return json.dumps({"loaded": False, "message": "No topology loaded yet."}, indent=2)
    return json.dumps(registry.active.model_dump(), ensure_ascii=False, indent=2)


@mcp.resource("ensp://topology/analysis")
async def resource_topology_analysis() -> str:
    """Markdown architecture report + Mermaid diagram of the active `.topo` topology."""
    if registry.active is None:
        return "No active topology loaded. Call `ensp_load_topology` or `ensp_create_topology` first."
    return analyze_topology(registry.active)["markdown"]


@mcp.resource("ensp://models")
async def resource_device_models() -> str:
    """Catalog of built-in Huawei eNSP device templates supported by `ensp_create_topology`."""
    return json.dumps(DEVICE_TEMPLATES, ensure_ascii=False, indent=2)


@mcp.resource("ensp://history")
async def resource_command_history() -> str:
    """Chronological JSON log of all Huawei VRP commands executed in this session (redacted)."""
    entries = [e.to_dict() for e in history_recorder.list_entries()]
    return json.dumps({"count": len(entries), "entries": entries}, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# MCP Prompts
# ---------------------------------------------------------------------------


@mcp.prompt()
def ensp_lab_build(scenario: str) -> str:
    """Guided workflow to design, build, configure, verify, and explain a Huawei eNSP network lab."""
    return (
        f"请使用 enspMCP 工具为以下实验场景构建并验证 Huawei eNSP 实验：\n"
        f"场景描述：{scenario}\n\n"
        "推荐执行步骤（全自动 4 步闭环）：\n"
        "1. 开始前可先调用 `ensp_command_history(action='clear')` 清空上一轮流水。\n"
        "2. 【画拓扑图】设计设备清单、接口连线和 IP 地址规划，调用 `ensp_create_topology` 生成 `.topo` 文件，并可用 `ensp_analyze_topology` 核对 Mermaid 图。\n"
        "3. 【启动设备】调用 `ensp_start_devices(topo_path=..., wait_ready=True)` 自动打开 eNSP、触发开启全部设备，并等待所有设备彻底跑完开机进度条进入 `<Huawei>` 就绪态。\n"
        "4. 【自动配命令】调用 `ensp_push_config` / `ensp_batch_exec` 下发 VRP 配置并 `ensp_save_config` 保存，再用 `ensp_inspect_device` 和 `ensp_ping_test` 验证连通性。\n"
        "5. 【输出逐行命令】全部跑通后，调用 `ensp_explain_commands(source='history')` 输出 0 基础逐行指令详解，帮助用户彻底看懂每一行配置！"
    )


@mcp.prompt()
def ensp_exam_paper(paper_path: str) -> str:
    """Guided workflow for solving Huawei eNSP `.paper` exam archives with auto-grader exact-match hygiene."""
    return (
        f"请使用 enspMCP 完整解答 Huawei eNSP 试卷：`{paper_path}`\n\n"
        "推荐步骤：\n"
        "1. 调用 `ensp_extract_paper(paper_path=..., load_topology=True)` 解包试卷，读取 `instruction_text`、初始 `vrpcfg.cfg` 与拓扑文件。\n"
        "2. 调用 `ensp_analyze_topology` 核对物理连线、接口索引和画布 `<txttips>` 备注（若 `instruction.txt` 与拓扑连线有笔误，以拓扑连线与画布备注为准）。\n"
        "3. 启动设备（若遇 Windows UAC `WinError 740`，提示用户在 eNSP 中手动打开 `.topo` 并点击启动全部设备，再调用 `ensp_wait_devices_ready`）。\n"
        "4. 【自动阅卷机精确匹配规范】（eNSP 阅卷系统按配置层级树 `Equal : ...` 精确比对字符串）：\n"
        "   - OSPF：除非题目明确指定 Router-ID，否则直接写 `ospf 1`，不要多写 `router-id x.x.x.x`（否则父视图名不匹配会连带整块扣分）；\n"
        "   - BFD：除非题目要求绑定源 IP，否则直接写 `bfd <id> bind peer-ip <ip>`，避免多写 `source-ip` 导致视图头不匹配；\n"
        "   - Trunk：题目写「允许通过vlan」而未限制具体 VLAN 时，优先使用 `port trunk allow-pass vlan all`；\n"
        "   - DHCP 中继：双核心冗余场景下，可在两台核心交换机上同时指向双上行接口 IP；\n"
        "   - 全部验证通过后务必对每台设备执行 `ensp_save_config` 保存配置。\n"
        "5. 若用户提供阅卷报告 `result.html`，可调用 `ensp_parse_exam_result` 一键定位所有扣分项。"
    )


@mcp.prompt()
def ensp_ospf_troubleshoot(symptom: str) -> str:
    """Structured OSPF troubleshooting playbook for Huawei eNSP topologies."""
    return (
        f"请使用 enspMCP 排查以下 Huawei eNSP OSPF 故障：\n"
        f"故障现象：{symptom}\n\n"
        "排查流程：\n"
        "1. 使用 `ensp_scan_devices` 或 `ensp_load_topology` 确认所有涉事设备端口映射。\n"
        "2. 对相关设备执行 `ensp_inspect_device(checks=['interfaces', 'routes', 'ospf'])`。\n"
        "3. 对不通的目的网段执行 `ensp_diagnose_connectivity`。\n"
        "4. 使用 `ensp_get_running_config(section='ospf')` 与 `section='interface'` 检查区域 ID、Router-ID、网络类型、Hello/Dead 定时器、掩码及认证配置。\n"
        "5. 给出根因分析、修复命令，并在确认后下发验证。"
    )


@mcp.prompt()
def ensp_network_audit(backup_dir: str = "./backups") -> str:
    """Audit and backup all running devices in the active Huawei eNSP topology."""
    return (
        "请对当前 eNSP 拓扑中的所有运行设备执行全面巡检与配置备份：\n"
        "1. 调用 `ensp_status` 和 `ensp_scan_devices` 确认在线设备。\n"
        f"2. 调用 `ensp_backup_configs(output_dir='{backup_dir}')` 备份所有设备当前配置。\n"
        "3. 对每台设备调用 `ensp_inspect_device(checks=['version', 'interfaces', 'routes', 'ospf', 'bgp', 'vlan'])`。\n"
        "4. 汇总输出健康报告：down 接口、非 Full OSPF 邻居、非 Established BGP 邻居及配置变更建议。"
    )


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for `ensp-mcp` (defaults to stdio; supports local HTTP/SSE admin mode)."""
    default_transport = os.environ.get("ENSP_MCP_TRANSPORT", "stdio").strip().lower() or "stdio"
    default_host = os.environ.get("ENSP_MCP_HOST", "127.0.0.1").strip() or "127.0.0.1"
    default_port_raw = os.environ.get("ENSP_MCP_PORT", "8765").strip() or "8765"
    try:
        default_port = int(default_port_raw)
    except ValueError:
        default_port = 8765

    parser = argparse.ArgumentParser(
        prog="ensp-mcp",
        description="Huawei eNSP Model Context Protocol (MCP) Server.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=default_transport if default_transport in ("stdio", "streamable-http", "sse") else "stdio",
        help="MCP transport protocol (default: stdio; use streamable-http or sse for elevated background mode).",
    )
    parser.add_argument(
        "--host",
        default=default_host,
        help="Bind host for HTTP/SSE transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help="Bind port for HTTP/SSE transport (default: 8765).",
    )
    parser.add_argument(
        "--path",
        default="",
        help="Custom HTTP endpoint path (defaults to /mcp for streamable-http, /sse for sse).",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding HTTP/SSE transport to non-loopback addresses (unsafe on untrusted networks).",
    )
    args = parser.parse_args(argv)

    if args.transport != "stdio":
        if not (1 <= args.port <= 65535):
            raise ValueError(f"Invalid --port {args.port}: must be in 1..65535.")
        host_clean = args.host.strip()
        if not host_clean:
            raise ValueError("--host cannot be empty.")
        args.host = host_clean
        if not args.allow_remote and host_clean.lower() not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing to bind HTTP/SSE server to non-loopback host '{host_clean}' without --allow-remote. "
                "Use --host 127.0.0.1 for safe local access."
            )
    return args


def main(argv: list[str] | None = None) -> None:
    """Run the enspMCP server over stdio (default), streamable-http, or sse transport."""
    args = parse_cli_args(argv)
    if args.transport == "stdio":
        mcp.run(transport="stdio")
        return

    elevated = is_process_elevated()
    home = find_ensp_home()
    default_path = "/sse" if args.transport == "sse" else "/mcp"
    endpoint_path = args.path.strip() or default_path
    if not endpoint_path.startswith("/"):
        endpoint_path = "/" + endpoint_path
    host_display = f"[{args.host}]" if (":" in args.host and not args.host.startswith("[")) else args.host
    url = f"http://{host_display}:{args.port}{endpoint_path}"

    print(f"[ensp-mcp] Transport : {args.transport}", file=sys.stderr)
    print(f"[ensp-mcp] Endpoint  : {url}", file=sys.stderr)
    print(
        f"[ensp-mcp] Elevated  : {elevated} "
        + ("(OK - can launch eNSP & start/stop devices)" if elevated else "(NOT admin - GUI start/stop may be blocked)"),
        file=sys.stderr,
    )
    print(f"[ensp-mcp] eNSP Home : {home or 'Not detected'}", file=sys.stderr)

    if args.transport == "streamable-http":
        mcp.run(
            transport="streamable-http",
            host=args.host,
            port=args.port,
            streamable_http_path=endpoint_path,
        )
        return

    mcp.run(
        transport="sse",
        host=args.host,
        port=args.port,
        sse_path=endpoint_path,
    )


if __name__ == "__main__":
    main()
