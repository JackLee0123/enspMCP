"""Huawei eNSP device startup, shutdown, and full-boot readiness monitor.

Uses official MFC `WM_COMMAND` IDs extracted from `eNSP_Client.exe`:
- `32801` (`Ctrl+Alt+A`): Start All Devices
- `32802` (`Ctrl+Alt+C`): Stop All Devices

Safeguards:
- Strict multi-window disambiguation (binds target topology to its exact HWND/PID)
- Modal dialog detection for target PID before posting commands
- Verified foreground check before optional hotkey fallback
- Strict VRP boot readiness (requires active post-prompt CRLF confirmation; rejects EOF)
- Strict shutdown verification (distinguishes ConnectionRefusedError from timeout/errors)
"""

from __future__ import annotations

import asyncio
import ctypes
import os
import re
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from ensp_mcp.discovery import open_topology_in_ensp
from ensp_mcp.telnet_client import (
    ANSI_ESCAPE_RE,
    CONFIRM_RE,
    MORE_RE,
    PASSWORD_RE,
    PRESS_ENTER_RE,
    USERNAME_RE,
    TelnetSessionPool,
    VRPTelnetSession,
    detect_prompt,
    extract_sysname,
)

WM_COMMAND = 0x0111
CMD_START_ALL_DEVICES = 32801
CMD_STOP_ALL_DEVICES = 32802

BOOTING_HINT_RE = re.compile(
    r"(?:#{3,}|The device is running|Starting|Booting|Press ENTER|Please press enter|Uncompressing|Auto-Config)",
    re.IGNORECASE,
)


def _get_process_image_basename(pid: int) -> str:
    """Return lowercase executable basename for a Windows PID without external dependencies."""
    if os.name != "nt" or pid <= 0:
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(512)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return Path(buf.value).name.lower()
        return ""
    finally:
        kernel32.CloseHandle(handle)


def find_ensp_windows() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Find visible `eNSP_Client.exe` main frame windows and any modal popup dialogs (`#32770`)."""
    if os.name != "nt":
        return [], []

    import win32gui
    import win32process

    main_windows: list[dict[str, Any]] = []
    dialogs: list[dict[str, Any]] = []

    def _collect_dialog_text(hwnd: int) -> str:
        texts: list[str] = []

        def _child_cb(chwnd: int, _extra: Any) -> bool:
            cls = win32gui.GetClassName(chwnd)
            if cls.lower() in ("static", "edit"):
                t = win32gui.GetWindowText(chwnd).strip()
                if t:
                    texts.append(t)
            return True

        try:
            win32gui.EnumChildWindows(hwnd, _child_cb, None)
        except Exception:
            pass
        return " | ".join(texts)

    def _enum_cb(hwnd: int, _extra: Any) -> bool:
        if not win32gui.IsWindowVisible(hwnd):
            return True
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            exe_name = _get_process_image_basename(pid)
            if exe_name != "ensp_client.exe":
                return True
            cls = win32gui.GetClassName(hwnd)
            title = win32gui.GetWindowText(hwnd)
            if cls == "#32770":
                dialogs.append(
                    {
                        "hwnd": hwnd,
                        "pid": pid,
                        "title": title,
                        "text": _collect_dialog_text(hwnd),
                    }
                )
            elif title or cls.startswith("Afx:"):
                if win32gui.GetWindow(hwnd, 4) == 0:  # GW_OWNER == 4
                    main_windows.append(
                        {
                            "hwnd": hwnd,
                            "pid": pid,
                            "class": cls,
                            "title": title,
                        }
                    )
        except Exception:
            pass
        return True

    win32gui.EnumWindows(_enum_cb, None)
    return main_windows, dialogs


def _extract_title_topo_stem(title: str) -> str:
    """Extract the full topology stem from an eNSP window title like `eNSP - lab1-old.topo`."""
    t = title.strip()
    if not t:
        return ""
    # eNSP main frame titles look like `eNSP - <name>` or `<name> - eNSP` or `<fullpath>`
    if " - " in t:
        parts = [p.strip() for p in t.split(" - ") if p.strip()]
        non_app = [p for p in parts if p.lower() != "ensp"]
        t = non_app[-1] if non_app else parts[-1]
    t = t.rstrip("*").strip()
    # If title contains a file path, take basename
    base = Path(t).name
    if base.lower().endswith(".topo"):
        base = base[:-5]
    return base.strip().lower()


def select_ensp_window(
    mains: list[dict[str, Any]],
    topo_path: str | Path | None = None,
    hwnd: int | None = None,
) -> dict[str, Any] | None:
    """Select the exact matching `eNSP_Client.exe` main window; raise on ambiguous matches."""
    if hwnd is not None:
        found = next((w for w in mains if w.get("hwnd") == hwnd), None)
        if found is None:
            raise RuntimeError(
                f"Requested eNSP window HWND {hwnd} not found. Active windows: {mains}"
            )
        if topo_path is not None:
            stem_low = Path(topo_path).stem.lower()
            win_stem = _extract_title_topo_stem(str(found.get("title") or ""))
            if win_stem and win_stem != stem_low:
                raise RuntimeError(
                    f"HWND {hwnd} ('{found.get('title')}') does not match topology '{Path(topo_path).name}'."
                )
        return found

    if topo_path is not None:
        stem_low = Path(topo_path).stem.lower()
        # Exact full-name match on extracted document stem so `lab1` never matches `lab10` or `lab1-old`
        matched = [
            w for w in mains if _extract_title_topo_stem(str(w.get("title") or "")) == stem_low
        ]
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            raise RuntimeError(
                f"Multiple eNSP windows match topology '{Path(topo_path).name}'. "
                f"Pass explicit `hwnd` to disambiguate. Candidates: {matched}"
            )
        return None

    if len(mains) == 1:
        return mains[0]
    if len(mains) > 1:
        raise RuntimeError(
            "Multiple eNSP windows are open and no topology/hwnd was specified. "
            f"Pass `topo_path` or explicit `hwnd`. Candidates: {mains}"
        )
    return None


def dialogs_for_pid(dialogs: list[dict[str, Any]], pid: int | None) -> list[dict[str, Any]]:
    if pid is None:
        return dialogs
    return [d for d in dialogs if d.get("pid") == pid]


ALLOWED_WM_COMMANDS = {CMD_START_ALL_DEVICES, CMD_STOP_ALL_DEVICES}


def _post_wm_command_via_uac(target_hwnd: int, cmd_id: int, timeout_ms: int = 30000) -> None:
    """Trigger a standard Windows UAC prompt to send an allowlisted `WM_COMMAND` to an elevated eNSP window."""
    if not isinstance(target_hwnd, int) or target_hwnd <= 0:
        raise ValueError(f"Invalid target window HWND: {target_hwnd}")
    if cmd_id not in ALLOWED_WM_COMMANDS:
        raise ValueError(f"Unsupported WM_COMMAND ID for elevated dispatch: {cmd_id}")

    import win32api
    import win32con
    import win32event
    import win32process
    from win32com.shell import shell, shellcon

    inline_code = (
        "import ctypes, sys; from ctypes import wintypes; "
        "f = ctypes.windll.user32.PostMessageW; "
        "f.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]; "
        "f.restype = wintypes.BOOL; "
        "sys.exit(0 if f(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), 0) else 1)"
    )
    params = f'-c "{inline_code}" {int(target_hwnd)} {WM_COMMAND} {int(cmd_id)}'

    try:
        proc_info = shell.ShellExecuteEx(
            fMask=shellcon.SEE_MASK_NOCLOSEPROCESS,
            lpVerb="runas",
            lpFile=sys.executable,
            lpParameters=params,
            nShow=win32con.SW_HIDE,
        )
    except Exception as exc:
        err_code = getattr(exc, "winerror", None) or (
            exc.args[0] if exc.args and isinstance(exc.args[0], int) else None
        )
        if err_code == 1223:  # ERROR_CANCELLED
            raise PermissionError(
                "Windows UAC prompt for eNSP Start/Stop was cancelled by the user. "
                "Click 'Yes' on the UAC dialog, start `scripts/start-admin.bat` once, "
                "or click Start/Stop Devices in eNSP manually."
            ) from exc
        raise PermissionError(f"Failed to launch elevated UAC helper for WM_COMMAND: {exc}") from exc

    h_proc = proc_info.get("hProcess")
    if not h_proc:
        return
    try:
        wait_rc = win32event.WaitForSingleObject(h_proc, timeout_ms)
        if wait_rc != win32event.WAIT_OBJECT_0:
            raise RuntimeError(
                f"Elevated WM_COMMAND helper did not finish within {timeout_ms // 1000}s."
            )
        exit_code = win32process.GetExitCodeProcess(h_proc)
        if exit_code != 0:
            raise RuntimeError(
                f"Elevated PostMessageW(hwnd={target_hwnd}, cmd={cmd_id}) failed with exit code {exit_code}."
            )
    finally:
        win32api.CloseHandle(h_proc)


def post_ensp_wm_command(
    cmd_id: int,
    hwnd: int | None = None,
    allow_uac_prompt: bool = False,
) -> dict[str, Any]:
    """Send an MFC `WM_COMMAND` message directly to a specific `eNSP_Client.exe` main window."""
    if os.name != "nt":
        raise RuntimeError("Controlling eNSP GUI is only supported on Windows.")

    import win32api

    mains, _ = find_ensp_windows()
    target_win = select_ensp_window(mains, hwnd=hwnd)
    if target_win is None:
        raise RuntimeError(
            "No running eNSP_Client.exe window found. Open eNSP or pass `topo_path` to launch it."
        )

    target_hwnd = target_win["hwnd"]
    elevated_via_uac = False
    try:
        win32api.PostMessage(target_hwnd, WM_COMMAND, cmd_id, 0)
    except Exception as exc:
        err_code = getattr(exc, "winerror", None) or (exc.args[0] if exc.args and isinstance(exc.args[0], int) else None)
        if err_code == 5:
            if allow_uac_prompt:
                _post_wm_command_via_uac(target_hwnd, cmd_id)
                elevated_via_uac = True
            else:
                raise PermissionError(
                    "Windows UIPI blocked WM_COMMAND to eNSP_Client.exe (Access Denied / error 5): "
                    "eNSP_Client.exe is running elevated as Administrator while this MCP server is not. "
                    "Options: (1) pass `allow_uac_prompt=True` to trigger a standard Windows UAC prompt, "
                    "(2) run `scripts/start-admin.bat` once for a persistent elevated MCP server, or "
                    "(3) click Start/Stop Devices in eNSP manually "
                    "(Telnet CLI automation on ports 2000-2099 still works without elevation)."
                ) from exc
        else:
            raise
    return {
        "method": "WM_COMMAND_UAC" if elevated_via_uac else "WM_COMMAND",
        "sent": True,
        "elevated_via_uac": elevated_via_uac,
        "hwnd": target_hwnd,
        "pid": target_win.get("pid"),
        "title": target_win.get("title", ""),
        "command_id": cmd_id,
    }


def send_ensp_hotkey(vk_char: str, hwnd: int | None = None) -> dict[str, Any]:
    """Fallback: bring target eNSP window forward, verify foreground HWND, then send Ctrl+Alt+<key>."""
    if os.name != "nt":
        raise RuntimeError("Sending hotkeys is only supported on Windows.")

    import win32api
    import win32con
    import win32gui

    mains, _ = find_ensp_windows()
    target_win = select_ensp_window(mains, hwnd=hwnd)
    if target_win is None:
        raise RuntimeError("No running eNSP_Client.exe window found.")
    target_hwnd = target_win["hwnd"]

    try:
        if win32gui.IsIconic(target_hwnd):
            win32gui.ShowWindow(target_hwnd, win32con.SW_RESTORE)
        win32gui.SetForegroundWindow(target_hwnd)
        time.sleep(0.08)
    except Exception:
        pass

    if win32gui.GetForegroundWindow() != target_hwnd:
        return {
            "method": "hotkey",
            "sent": False,
            "hwnd": target_hwnd,
            "hotkey": f"Ctrl+Alt+{vk_char.upper()}",
            "reason": "Failed to bring target eNSP window to foreground; skipped global hotkey.",
        }

    vk = ord(vk_char.upper())
    KEYEVENTF_KEYUP = 0x0002
    win32api.keybd_event(win32con.VK_CONTROL, 0, 0, 0)
    win32api.keybd_event(win32con.VK_MENU, 0, 0, 0)
    win32api.keybd_event(vk, 0, 0, 0)
    time.sleep(0.05)
    win32api.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)
    win32api.keybd_event(win32con.VK_MENU, 0, KEYEVENTF_KEYUP, 0)
    win32api.keybd_event(win32con.VK_CONTROL, 0, KEYEVENTF_KEYUP, 0)

    return {
        "method": "hotkey",
        "sent": True,
        "hwnd": target_hwnd,
        "hotkey": f"Ctrl+Alt+{vk_char.upper()}",
    }


async def ensure_ensp_ready_window(
    topo_path: str | Path | None = None,
    hwnd: int | None = None,
    launch_timeout: float = 25.0,
    settle_seconds: float = 2.5,
    allow_uac_prompt: bool = False,
) -> dict[str, Any]:
    """Ensure `eNSP_Client.exe` is running with the exact requested topology and return its HWND."""
    mains, dialogs = find_ensp_windows()
    launched = False

    resolved_topo = Path(topo_path).expanduser().resolve() if topo_path else None
    selected = select_ensp_window(mains, topo_path=resolved_topo, hwnd=hwnd)

    if selected is None:
        if resolved_topo is None:
            raise RuntimeError(
                "eNSP_Client.exe is not running. Pass `topo_path` (or load a topology first) so enspMCP can open it."
            )
        launch_info = open_topology_in_ensp(resolved_topo, allow_uac_prompt=allow_uac_prompt)
        launched = True
        launched_pid = launch_info.get("pid")

        deadline = time.monotonic() + launch_timeout
        while time.monotonic() < deadline:
            mains, dialogs = find_ensp_windows()
            # Require exact title match or exact launched PID (never pick an unrelated new window!)
            selected = select_ensp_window(mains, topo_path=resolved_topo)
            if selected is not None:
                break
            by_pid = [w for w in mains if launched_pid and w.get("pid") == launched_pid]
            if by_pid:
                selected = by_pid[0]
                break
            await asyncio.sleep(0.5)

        if selected is None:
            raise RuntimeError(
                f"Launched eNSP_Client.exe with '{resolved_topo.name}', "
                f"but no matching main window appeared within {launch_timeout}s."
            )
        await asyncio.sleep(settle_seconds)
        mains, dialogs = find_ensp_windows()
        # Re-resolve to pick up updated title or handle splash-screen -> main-frame HWND transition
        reselected = next((w for w in mains if w.get("hwnd") == selected["hwnd"]), None)
        if reselected is None:
            reselected = select_ensp_window(mains, topo_path=resolved_topo)
        if reselected is None and launched_pid:
            reselected = next((w for w in mains if w.get("pid") == launched_pid), None)
        if reselected is not None:
            selected = reselected

    return {
        "launched": launched,
        "window": selected,
        "dialogs": dialogs_for_pid(dialogs, selected.get("pid")),
    }


async def _probe_port_state(host: str, port: int, timeout: float = 0.4) -> str:
    """Return `'open'`, `'refused'`, `'timeout'`, or `'error'`."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except asyncio.TimeoutError:
        return "timeout"
    except OSError:
        return "error"


async def _is_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    return (await _probe_port_state(host, port, timeout=timeout)) == "open"


async def probe_discrete_ports(
    targets: list[tuple[str, str, int]],
    timeout: float = 0.3,
    session_pool: TelnetSessionPool | None = None,
) -> list[tuple[str, str, int]]:
    """Return the subset of explicit `(label, host, port)` endpoints currently accepting TCP."""
    async def _check(host: str, port: int) -> bool:
        if session_pool is not None and session_pool.peek_connected(host, port) is not None:
            return True
        return await _is_port_open(host, port, timeout=timeout)

    states = await asyncio.gather(*(_check(host, port) for _, host, port in targets))
    return [t for t, is_open in zip(targets, states) if is_open]


async def wait_single_device_ready(
    device_label: str,
    host: str,
    port: int,
    timeout: float = 120.0,
    poll_interval: float = 1.5,
    username: str | None = None,
    password: str | None = None,
    session_pool: TelnetSessionPool | None = None,
) -> dict[str, Any]:
    """Wait until a single eNSP device finishes booting and passes an active VRP prompt verification."""
    if timeout <= 0:
        raise ValueError(f"timeout must be > 0 (got {timeout}).")
    poll_interval = max(0.05, poll_interval)
    start = time.monotonic()
    deadline = start + timeout
    state = "waiting_port"
    last_snippet = ""
    last_error = ""

    try:
        # Phase 0: Reuse an already-connected pooled session (avoids eNSP single-client console contention)
        if session_pool is not None:
            existing = session_pool.peek_connected(host, port)
            if existing is not None:
                try:
                    verify = await existing.execute(
                        "",
                        timeout=min(2.5, max(0.5, deadline - time.monotonic())),
                        record_audit=False,
                        device_label=device_label,
                    )
                    if verify.completed and verify.prompt:
                        return {
                            "device": device_label,
                            "host": host,
                            "port": port,
                            "ready": True,
                            "state": "ready",
                            "sysname": existing.sysname or extract_sysname(verify.prompt),
                            "prompt": verify.prompt,
                            "view": verify.view,
                            "reused_session": True,
                            "boot_seconds": round(time.monotonic() - start, 2),
                        }
                except Exception as exc:
                    last_error = f"Pooled session probe failed, reconnecting: {exc}"
                await session_pool.close(host, port)

        # Phase 1: Wait for TCP port to open
        while time.monotonic() < deadline:
            if await _is_port_open(host, port, timeout=0.5):
                state = "booting"
                break
            await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))

        if state != "booting":
            return {
                "device": device_label,
                "host": host,
                "port": port,
                "ready": False,
                "state": state,
                "sysname": None,
                "prompt": None,
                "view": None,
                "boot_seconds": round(time.monotonic() - start, 2),
                "error": f"Telnet port {host}:{port} did not open within {timeout}s.",
            }

        # Phase 2: Monitor VRP boot stream -> require active CRLF prompt confirmation
        sess = VRPTelnetSession(
            host=host,
            port=port,
            connect_timeout=3.0,
            username=username,
            password=password,
        )
        buf = ""
        last_rx_time = time.monotonic()
        last_nudge_time = 0.0
        sent_user = False
        sent_pass = False
        try:
            while time.monotonic() < deadline:
                if not sess.is_connected:
                    try:
                        sess._reader, sess._writer = await asyncio.wait_for(
                            asyncio.open_connection(host, port),
                            timeout=min(3.0, max(0.5, deadline - time.monotonic())),
                        )
                        sess._reset_protocol_state()
                        buf = ""
                        sent_user = False
                        sent_pass = False
                        last_rx_time = time.monotonic()
                    except Exception as exc:
                        last_error = str(exc)
                        await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))
                        continue

                try:
                    chunk = await sess._read_chunk(
                        timeout=min(1.0, max(0.2, deadline - time.monotonic()))
                    )
                    buf += chunk
                    last_rx_time = time.monotonic()
                    if len(buf) > 4000:
                        buf = buf[-2000:]
                except asyncio.TimeoutError:
                    pass
                except Exception as exc:
                    last_error = str(exc)
                    await sess._close_unlocked()
                    await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))
                    continue

                clean_tail = ANSI_ESCAPE_RE.sub("", buf[-400:])
                stripped_lines = [ln.strip() for ln in clean_tail.splitlines() if ln.strip()]
                if stripped_lines:
                    last_snippet = stripped_lines[-1][:120]

                if MORE_RE.search(clean_tail):
                    await sess._send_raw(b"q")
                    buf = ""
                    continue

                if USERNAME_RE.search(clean_tail):
                    if username is None or sent_user:
                        return {
                            "device": device_label,
                            "host": host,
                            "port": port,
                            "ready": False,
                            "state": "auth_required",
                            "sysname": None,
                            "prompt": None,
                            "view": None,
                            "boot_seconds": round(time.monotonic() - start, 2),
                            "error": (
                                "Device rejected supplied Username credentials."
                                if sent_user
                                else "Device requires Username credentials to finish boot login."
                            ),
                        }
                    await sess._send_raw((username + sess.line_ending).encode("utf-8"))
                    sent_user = True
                    buf = ""
                    continue

                if PASSWORD_RE.search(clean_tail):
                    if password is None or sent_pass:
                        return {
                            "device": device_label,
                            "host": host,
                            "port": port,
                            "ready": False,
                            "state": "auth_required",
                            "sysname": None,
                            "prompt": None,
                            "view": None,
                            "boot_seconds": round(time.monotonic() - start, 2),
                            "error": (
                                "Device rejected supplied Password credentials."
                                if sent_pass
                                else "Device requires Password credentials to finish boot login."
                            ),
                        }
                    await sess._send_raw((password + sess.line_ending).encode("utf-8"))
                    sent_pass = True
                    buf = ""
                    continue

                if CONFIRM_RE.search(clean_tail):
                    await sess._send_raw(("N" + sess.line_ending).encode("utf-8"))
                    buf = ""
                    continue

                prompt, view = detect_prompt(clean_tail)
                if prompt:
                    # Active responsiveness check: send CR and REQUIRE a fresh prompt with matching sysname
                    initial_sys = extract_sysname(prompt)
                    verified = False
                    verify_buf = ""
                    try:
                        await sess._send_raw(sess.line_ending.encode("utf-8"))
                        v_deadline = min(deadline, time.monotonic() + 2.5)
                        while time.monotonic() < v_deadline:
                            v_chunk = await sess._read_chunk(
                                timeout=max(0.2, v_deadline - time.monotonic())
                            )
                            verify_buf += v_chunk
                            v_prompt, v_view = detect_prompt(verify_buf)
                            if v_prompt and extract_sysname(v_prompt).lower() == initial_sys.lower():
                                prompt, view = v_prompt, v_view
                                verified = True
                                break
                    except Exception as exc:
                        last_error = f"Prompt responsiveness verification failed: {exc}"
                        await sess._close_unlocked()

                    if verified:
                        return {
                            "device": device_label,
                            "host": host,
                            "port": port,
                            "ready": True,
                            "state": "ready",
                            "sysname": extract_sysname(prompt),
                            "prompt": prompt,
                            "view": view,
                            "boot_seconds": round(time.monotonic() - start, 2),
                        }
                    # Verification failed (e.g. premature EOF) — keep polling until deadline
                    buf = ""
                    await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))
                    continue

                now = time.monotonic()
                idle_since_rx = now - last_rx_time
                # Wake console if asked to press enter/key OR if output has gone silent (even after `####`)
                if (
                    PRESS_ENTER_RE.search(clean_tail)
                    or idle_since_rx >= poll_interval
                    or (not BOOTING_HINT_RE.search(clean_tail[-40:]) and now - last_nudge_time >= poll_interval)
                ):
                    if now - last_nudge_time >= min(poll_interval, 0.8):
                        last_nudge_time = now
                        try:
                            await sess._send_raw(sess.line_ending.encode("utf-8"))
                        except Exception:
                            await sess._close_unlocked()

                await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))
        finally:
            await sess.close()
    except Exception as exc:
        last_error = str(exc)

    return {
        "device": device_label,
        "host": host,
        "port": port,
        "ready": False,
        "state": state,
        "sysname": None,
        "prompt": None,
        "view": None,
        "boot_seconds": round(time.monotonic() - start, 2),
        "last_output": last_snippet,
        "error": last_error or f"Device remained in '{state}' state after {timeout}s.",
    }


async def wait_devices_ready(
    targets: list[tuple[str, str, int]],
    timeout: float = 120.0,
    poll_interval: float = 1.5,
    username: str | None = None,
    password: str | None = None,
    target_pid: int | None = None,
    session_pool: TelnetSessionPool | None = None,
) -> dict[str, Any]:
    """Concurrently wait for multiple eNSP devices to reach fully booted VRP prompt state."""
    start = time.monotonic()
    results = list(
        await asyncio.gather(
            *(
                wait_single_device_ready(
                    device_label=label,
                    host=host,
                    port=port,
                    timeout=timeout,
                    poll_interval=poll_interval,
                    username=username,
                    password=password,
                    session_pool=session_pool,
                )
                for label, host, port in targets
            )
        )
    )
    ready_count = sum(1 for r in results if r["ready"])
    _, dialogs = find_ensp_windows()
    return {
        "all_ready": len(results) > 0 and ready_count == len(results),
        "ready_count": ready_count,
        "total_count": len(results),
        "elapsed_seconds": round(time.monotonic() - start, 2),
        "ensp_dialogs": dialogs_for_pid(dialogs, target_pid),
        "devices": results,
    }


async def wait_devices_stopped(
    targets: list[tuple[str, str, int]],
    timeout: float = 30.0,
    poll_interval: float = 0.6,
) -> dict[str, Any]:
    """Wait until all target Telnet ports actively refuse connections (2 consecutive confirmations)."""
    if timeout <= 0:
        raise ValueError(f"timeout must be > 0 (got {timeout}).")
    poll_interval = max(0.05, poll_interval)
    start = time.monotonic()
    deadline = start + timeout

    async def _wait_one(label: str, host: str, port: int) -> dict[str, Any]:
        consecutive_refused = 0
        last_state = "open"
        while time.monotonic() < deadline:
            # Windows localhost TCP RST can take ~1-2s; allow enough time to observe ConnectionRefusedError
            probe_timeout = min(2.5, max(0.35, deadline - time.monotonic()))
            probe_state = await _probe_port_state(host, port, timeout=probe_timeout)
            last_state = probe_state
            if probe_state == "refused":
                consecutive_refused += 1
                if consecutive_refused >= 2:
                    return {
                        "device": label,
                        "host": host,
                        "port": port,
                        "stopped": True,
                        "last_probe": "refused",
                    }
            else:
                consecutive_refused = 0
            await asyncio.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))
        return {
            "device": label,
            "host": host,
            "port": port,
            "stopped": False,
            "last_probe": last_state,
        }

    results = list(await asyncio.gather(*(_wait_one(l, h, p) for l, h, p in targets)))
    stopped_count = sum(1 for r in results if r["stopped"])
    return {
        "all_stopped": stopped_count == len(results),
        "stopped_count": stopped_count,
        "total_count": len(results),
        "elapsed_seconds": round(time.monotonic() - start, 2),
        "devices": results,
    }
