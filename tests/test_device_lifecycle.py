"""Tests for eNSP device startup, slow VRP boot detection (`####` -> `<Huawei>`), and shutdown wait."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from unittest.mock import AsyncMock, patch

from ensp_mcp import server
from ensp_mcp.device_lifecycle import (
    CMD_START_ALL_DEVICES,
    CMD_STOP_ALL_DEVICES,
    wait_devices_ready,
    wait_devices_stopped,
)


def _reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SlowBootVRPServer:
    """Simulates a real Huawei eNSP router booting: closed -> TCP open -> `####` -> `<Huawei>`."""

    def __init__(self, port: int, open_delay: float = 0.6, boot_ticks: int = 3, sysname: str = "Huawei") -> None:
        self.port = port
        self.open_delay = open_delay
        self.boot_ticks = boot_ticks
        self.sysname = sysname
        self.server: asyncio.AbstractServer | None = None
        self._start_task: asyncio.Task[None] | None = None

    def schedule_start(self) -> None:
        self._start_task = asyncio.create_task(self._delayed_start())

    async def _delayed_start(self) -> None:
        await asyncio.sleep(self.open_delay)
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def stop(self) -> None:
        if self._start_task and not self._start_task.done():
            self._start_task.cancel()
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # Phase 1: Stream Huawei boot hashes `####`
            writer.write(b"\r\nThe device is running!\r\n")
            await writer.drain()
            for _ in range(self.boot_ticks):
                writer.write(b"##########")
                await writer.drain()
                await asyncio.sleep(0.15)
            writer.write(b"\r\nPlease press enter to start cmd line!\r\n")
            await writer.drain()

            # Phase 2: Wait for Enter before printing `<Huawei>` prompt
            while True:
                data = await reader.read(256)
                if not data:
                    break
                if b"\r" in data or b"\n" in data:
                    writer.write(f"\r\n<{self.sysname}>".encode())
                    await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def test_wait_devices_ready_through_slow_boot_and_stop() -> None:
    p1 = _reserve_free_port()
    p2 = _reserve_free_port()
    dev1 = SlowBootVRPServer(port=p1, open_delay=0.4, boot_ticks=3, sysname="R1")
    dev2 = SlowBootVRPServer(port=p2, open_delay=0.7, boot_ticks=4, sysname="LSW1")

    dev1.schedule_start()
    dev2.schedule_start()
    try:
        report = await wait_devices_ready(
            targets=[("R1", "127.0.0.1", p1), ("LSW1", "127.0.0.1", p2)],
            timeout=15.0,
            poll_interval=0.25,
        )
        assert report["all_ready"] is True
        assert report["ready_count"] == 2
        by_dev = {d["device"]: d for d in report["devices"]}
        assert by_dev["R1"]["sysname"] == "R1"
        assert by_dev["R1"]["prompt"] == "<R1>"
        assert by_dev["LSW1"]["sysname"] == "LSW1"
        assert by_dev["LSW1"]["state"] == "ready"
    finally:
        await dev1.stop()
        await dev2.stop()

    stopped = await wait_devices_stopped(
        targets=[("R1", "127.0.0.1", p1), ("LSW1", "127.0.0.1", p2)],
        timeout=8.0,
        poll_interval=0.2,
    )
    assert stopped["all_stopped"] is True
    assert stopped["stopped_count"] == 2


async def test_ensp_start_and_stop_tools_with_mocked_win32(tmp_path: Path) -> None:
    p1 = _reserve_free_port()
    booter = SlowBootVRPServer(port=p1, open_delay=0.3, boot_ticks=2, sysname="R1")

    topo_path = tmp_path / "boot_lab.topo"
    await server.ensp_create_topology(
        output_path=str(topo_path),
        devices=[{"name": "R1", "model": "AR1220", "com_port": p1}],
    )

    def _fake_post_cmd(cmd_id: int, hwnd: int | None = None, allow_uac_prompt: bool = False):
        if cmd_id == CMD_START_ALL_DEVICES:
            booter.schedule_start()
        elif cmd_id == CMD_STOP_ALL_DEVICES:
            asyncio.create_task(booter.stop())
        return {"method": "WM_COMMAND", "sent": True, "hwnd": hwnd or 12345, "command_id": cmd_id}

    try:
        with (
            patch(
                "ensp_mcp.server.ensure_ensp_ready_window",
                new=AsyncMock(
                    return_value={
                        "launched": True,
                        "window": {"hwnd": 12345, "pid": 999, "title": "eNSP - boot_lab"},
                        "dialogs": [],
                    }
                ),
            ),
            patch("ensp_mcp.server.post_ensp_wm_command", side_effect=_fake_post_cmd),
            patch(
                "ensp_mcp.server.find_ensp_windows",
                return_value=([{"hwnd": 12345, "pid": 999, "title": "eNSP - boot_lab"}], []),
            ),
        ):
            res = await server.ensp_start_devices(
                topo_path=str(topo_path),
                wait_ready=True,
                timeout=15.0,
                auto_retry_hotkey=False,
            )
            assert res["started_command_sent"] is True
            assert res["all_ready"] is True
            assert res["devices"][0]["sysname"] == "R1"

            # Mock only stops when CMD_STOP_ALL_DEVICES is actually posted!
            stop_res = await server.ensp_stop_devices(wait_stopped=True, timeout=8.0)
            assert stop_res["stopped_command_sent"] is True
            assert stop_res["trigger"]["command_id"] == CMD_STOP_ALL_DEVICES
            assert stop_res["stop_verification"]["all_stopped"] is True
    finally:
        await booter.stop()
        server.registry.active = None
