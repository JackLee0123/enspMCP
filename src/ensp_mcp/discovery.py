"""Local Windows Huawei eNSP environment discovery, process check, and Telnet port scanner."""

from __future__ import annotations

import asyncio
import csv
import ctypes
import io
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from ensp_mcp.models import DiscoveredPort
from ensp_mcp.telnet_client import TelnetSessionPool, VRPTelnetSession
from ensp_mcp.topo_manager import TopologyRegistry

COMMON_ENSP_DIRS = (
    Path(r"C:\Program Files\Huawei\eNSP"),
    Path(r"C:\Program Files (x86)\Huawei\eNSP"),
    Path(r"D:\Program Files\Huawei\eNSP"),
    Path(r"D:\Huawei\eNSP"),
    Path(r"E:\Huawei\eNSP"),
)

ENSP_CLIENT_PROCESS_RE = re.compile(
    r"^(eNSP_|eNSP\.exe|AR_Base|AC_Base|FW_Base|SimServer)",
    re.IGNORECASE,
)
VBOX_PROCESS_RE = re.compile(
    r"^(VBoxHeadless|VBoxSVC|VirtualBox)",
    re.IGNORECASE,
)


def find_ensp_home() -> Path | None:
    """Locate the local Huawei eNSP installation directory (requires `eNSP_Client.exe`)."""
    env_home = os.environ.get("ENSP_HOME", "").strip()
    if env_home:
        p = Path(env_home)
        if p.is_dir() and (p / "eNSP_Client.exe").is_file():
            return p

    for candidate in COMMON_ENSP_DIRS:
        if candidate.is_dir() and (candidate / "eNSP_Client.exe").is_file():
            return candidate
    return None


def list_ensp_processes() -> list[dict[str, Any]]:
    """Return currently running eNSP client/simulator and VirtualBox backend processes on Windows."""
    if os.name != "nt":
        return []
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except Exception:
        return []

    matches: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(proc.stdout))
    for row in reader:
        if len(row) < 5:
            continue
        image_name, pid_str, session_name, _sess_num, mem_usage = row[:5]
        if ENSP_CLIENT_PROCESS_RE.search(image_name):
            kind = "ensp"
        elif VBOX_PROCESS_RE.search(image_name):
            kind = "virtualbox"
        else:
            continue
        matches.append(
            {
                "name": image_name,
                "kind": kind,
                "pid": int(pid_str) if pid_str.isdigit() else pid_str,
                "session": session_name,
                "memory": mem_usage,
            }
        )
    return matches


async def async_list_ensp_processes() -> list[dict[str, Any]]:
    """Non-blocking wrapper around `list_ensp_processes` so the asyncio loop stays responsive."""
    return await asyncio.to_thread(list_ensp_processes)


def list_example_topologies(keyword: str = "", limit: int = 50) -> list[dict[str, str]]:
    """List built-in `.topo` lab files under `<ENSP_HOME>/examples`."""
    home = find_ensp_home()
    if home is None:
        return []
    examples_dir = home / "examples"
    if not examples_dir.is_dir():
        return []

    needle = keyword.strip().lower()
    results: list[dict[str, str]] = []
    for topo in sorted(examples_dir.rglob("*.topo")):
        rel = str(topo.relative_to(examples_dir))
        if needle and needle not in rel.lower() and needle not in topo.stem.lower():
            continue
        results.append(
            {
                "name": topo.stem,
                "category": topo.parent.name,
                "relative_path": rel,
                "path": str(topo),
            }
        )
        if len(results) >= limit:
            break
    return results


def is_process_elevated() -> bool | None:
    """Return True if running elevated as Administrator on Windows, False if not, None on non-Windows."""
    if os.name != "nt":
        return None
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def open_topology_in_ensp(
    topo_path: str | Path,
    allow_uac_prompt: bool = False,
) -> dict[str, Any]:
    """Launch `eNSP_Client.exe` with the specified `.topo` file (handles Windows UAC WinError 740)."""
    path = Path(topo_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Topology file not found: {path}")

    home = find_ensp_home()
    if home is None:
        raise FileNotFoundError(
            "Huawei eNSP installation not found (eNSP_Client.exe missing). "
            "Set the ENSP_HOME environment variable to a valid eNSP directory."
        )
    client_exe = home / "eNSP_Client.exe"

    creation_flags = 0
    if os.name == "nt":
        creation_flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]

    try:
        proc = subprocess.Popen(
            [str(client_exe), str(path)],
            cwd=str(home),
            creationflags=creation_flags,
            close_fds=True,
        )
        return {
            "launched": True,
            "pid": proc.pid,
            "elevated_via_uac": False,
            "client": str(client_exe),
            "topology": str(path),
        }
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 740:
            if allow_uac_prompt:
                rc = ctypes.windll.shell32.ShellExecuteW(
                    None,
                    "runas",
                    str(client_exe),
                    f'"{path}"',
                    str(home),
                    1,
                )
                if rc <= 32:
                    raise PermissionError(
                        f"Windows UAC launch of eNSP_Client.exe was cancelled or failed (ShellExecuteW rc={rc}). "
                        "Open the topology in eNSP manually and click 'Start All Devices'; "
                        "Telnet CLI automation (ports 2000-2099) will then work normally without elevation."
                    ) from exc
                return {
                    "launched": True,
                    "pid": None,
                    "elevated_via_uac": True,
                    "client": str(client_exe),
                    "topology": str(path),
                }
            raise PermissionError(
                "Launching eNSP_Client.exe requires Windows Administrator elevation (WinError 740). "
                "Options: (1) pass `allow_uac_prompt=True` to trigger a standard Windows UAC prompt, "
                "(2) run your MCP host as Administrator, or (3) open the `.topo` file manually in eNSP "
                "and click 'Start All Devices' — Telnet CLI automation on ports 2000-2099 works without elevation."
            ) from exc
        raise


async def _check_tcp_port(host: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def scan_telnet_ports(
    host: str = "127.0.0.1",
    start_port: int = 2000,
    end_port: int = 2099,
    probe_vrp: bool = True,
    registry: TopologyRegistry | None = None,
    session_pool: TelnetSessionPool | None = None,
    tcp_timeout: float = 0.35,
    probe_timeout: float = 3.0,
) -> list[DiscoveredPort]:
    """Concurrently scan Telnet console ports and optionally verify VRP sysnames."""
    if not (1 <= start_port <= 65535) or not (1 <= end_port <= 65535):
        raise ValueError(f"Ports must be in 1..65535 (got {start_port}..{end_port}).")
    if end_port < start_port:
        start_port, end_port = end_port, start_port
    port_count = end_port - start_port + 1
    if port_count > 200:
        raise ValueError(f"Port scan range cannot exceed 200 ports per call (requested {port_count}).")

    ports = list(range(start_port, end_port + 1))
    sem = asyncio.Semaphore(32)
    is_local_host = host.strip().lower() in ("127.0.0.1", "localhost", "::1")

    async def _scan_one(p: int) -> int | None:
        # Never poke a TCP socket if we already hold a connected pooled session on this endpoint
        if session_pool is not None and session_pool.peek_connected(host, p) is not None:
            return p
        async with sem:
            return p if await _check_tcp_port(host, p, tcp_timeout) else None

    scan_results = await asyncio.gather(*(_scan_one(p) for p in ports))
    open_ports = [p for p in scan_results if p is not None]

    async def _probe_one(p: int) -> DiscoveredPort:
        async with sem:
            matched = registry.get_device_by_port(p) if (registry and is_local_host) else None
            alias = registry.get_alias_by_port(p, host=host) if (registry and not matched) else None
            item = DiscoveredPort(
                host=host,
                port=p,
                open=True,
                vrp_verified=False,
                matched_device_name=matched.name if matched else (alias["name"] if alias else None),
                matched_model=matched.model if matched else ("Alias" if alias else None),
            )
            if not probe_vrp:
                return item

            if session_pool is not None:
                existing = session_pool.peek_connected(host, p)
                if existing is not None and existing.prompt:
                    item.prompt = existing.prompt
                    item.sysname = existing.sysname or None
                    item.view = existing.view
                    item.vrp_verified = True
                    return item

            sess = VRPTelnetSession(host=host, port=p, connect_timeout=probe_timeout)
            try:
                await asyncio.wait_for(sess.connect(), timeout=probe_timeout + 1.5)
                # Confirm active VRP prompt consistency with one CRLF echo
                verify = await sess.execute("", timeout=1.5, record_audit=False)
                if verify.completed and verify.prompt:
                    item.prompt = verify.prompt
                    item.sysname = sess.sysname or None
                    item.view = verify.view
                    item.vrp_verified = True
            except Exception as exc:
                item.probe_error = str(exc)
            finally:
                await sess.close()
            return item

    if not open_ports:
        return []
    return list(await asyncio.gather(*(_probe_one(p) for p in open_ports)))
