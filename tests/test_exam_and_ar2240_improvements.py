"""Tests for real-world eNSP improvements discovered in 10-device exam lab:
1. AR2240 pure CR (`\\r`) line endings preventing double-Enter prompt desync
2. Stale `---- More ----` pager & console idle timeout recovery on connect/wait
3. `push_config` automatic system-view recovery after failed sub-view entry
4. `.topo` trailing `<paper>...</paper>` XML parsing & `.paper` binary archive extraction
5. eNSP exam grading report (`result.html`) structured parser
6. Windows UAC `WinError 740` & UIPI diagnostics
"""

from __future__ import annotations

import asyncio
import os
import struct
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from ensp_mcp import discovery, server
from ensp_mcp.device_lifecycle import wait_devices_ready
from ensp_mcp.telnet_client import VRPTelnetSession
from ensp_mcp.topo_manager import (
    extract_paper_file,
    parse_exam_result_html,
    parse_topo_file,
)


class MockAR2240StrictCRServer:
    """Faithfully mimics Huawei eNSP AR2240: `\\r\\n` emits TWO prompts (CR + LF blank Enter)!"""

    def __init__(self, sysname: str = "R4") -> None:
        self.sysname = sysname
        self.view = "user"
        self.subview = ""
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.saw_lf: bool = False
        self.executed_in_system: list[str] = []

    def _prompt(self) -> str:
        if self.view == "user":
            return f"<{self.sysname}>"
        if self.subview:
            return f"[{self.sysname}-{self.subview}]"
        return f"[{self.sysname}]"

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(f"\r\n{self._prompt()}".encode())
            await writer.drain()
            buf = bytearray()
            while True:
                chunk = await reader.read(1024)
                if not chunk:
                    break
                for b in chunk:
                    if b == 10:  # LF triggers an extra blank Enter -> delayed duplicate prompt!
                        self.saw_lf = True
                        writer.write(f"\r\n{self._prompt()}".encode())
                        await writer.drain()
                        continue
                    if b == 13:  # CR executes buffered command
                        cmd = buf.decode("utf-8", errors="replace").strip()
                        buf.clear()
                        if not cmd:
                            writer.write(f"\r\n{self._prompt()}".encode())
                            await writer.drain()
                            continue
                        low = cmd.lower()
                        if low in ("system-view", "sys"):
                            self.view = "system"
                            self.subview = ""
                            writer.write(f"{cmd}\r\n{self._prompt()}".encode())
                        elif low == "return":
                            self.view = "user"
                            self.subview = ""
                            writer.write(f"{cmd}\r\n{self._prompt()}".encode())
                        elif low == "quit":
                            if self.subview:
                                self.subview = ""
                            elif self.view == "system":
                                self.view = "user"
                            writer.write(f"{cmd}\r\n{self._prompt()}".encode())
                        elif self.view == "user":
                            writer.write(
                                f"{cmd}\r\n    ^\r\nError: Unrecognized command found at '^' position.\r\n{self._prompt()}".encode()
                            )
                        elif low.startswith("bfd 100 bind"):
                            # Simulate already-existing BFD view error (stays at root system-view!)
                            writer.write(
                                f"{cmd}\r\nError: The specified BFD configuration view has been created.\r\n{self._prompt()}".encode()
                            )
                        else:
                            self.executed_in_system.append(cmd)
                            writer.write(f"{cmd}\r\n{self._prompt()}".encode())
                        await writer.drain()
                    else:
                        buf.append(b)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def test_ar2240_cr_line_ending_and_push_config_view_recovery() -> None:
    srv = MockAR2240StrictCRServer(sysname="R4")
    port = await srv.start()
    sess = VRPTelnetSession(host="127.0.0.1", port=port)
    try:
        res = await sess.push_config(
            commands=[
                "bfd 100 bind peer-ip 5.5.5.2",
                "quit",  # drops to <R4> because bfd view entry errored!
                "ip route-static 172.16.0.0 255.255.0.0 3.3.3.2",
                "ip route-static 0.0.0.0 0.0.0.0 100.0.0.129",
            ],
            stop_on_error=False,
            save=False,
        )
        # Never sent LF so AR2240 never emitted duplicate prompts
        assert srv.saw_lf is False
        # Only the 1st command errored; auto_recover_system_view re-entered [R4] so the static routes succeeded!
        assert len(res.errors) == 1
        assert res.errors[0]["command"] == "bfd 100 bind peer-ip 5.5.5.2"
        assert "ip route-static 172.16.0.0 255.255.0.0 3.3.3.2" in srv.executed_in_system
        assert "ip route-static 0.0.0.0 0.0.0.0 100.0.0.129" in srv.executed_in_system
        assert sess.view == "user"
    finally:
        await sess.close()
        await srv.stop()


async def test_connect_recovers_from_stale_more_pager_and_idle_timeout() -> None:
    async def _pager_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(b"  ---- More ----")
            await writer.drain()
            while True:
                data = await reader.read(256)
                if not data:
                    break
                if b"q" in data:
                    writer.write(b"\r\n<R1>")
                    await writer.drain()
                elif b"\r" in data:
                    writer.write(b"\r\n<R1>")
                    await writer.drain()
        finally:
            writer.close()

    async def _timeout_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(
                b"\r\n  Configuration console time out, please press any key to log on\r\n"
            )
            await writer.drain()
            while True:
                data = await reader.read(256)
                if not data:
                    break
                writer.write(b"\r\n<R2>")
                await writer.drain()
        finally:
            writer.close()

    s_pager = await asyncio.start_server(_pager_handler, "127.0.0.1", 0)
    s_timeout = await asyncio.start_server(_timeout_handler, "127.0.0.1", 0)
    p_pager = s_pager.sockets[0].getsockname()[1]
    p_timeout = s_timeout.sockets[0].getsockname()[1]
    try:
        sess1 = VRPTelnetSession(host="127.0.0.1", port=p_pager)
        await sess1.connect()
        assert sess1.sysname == "R1"
        assert sess1.prompt == "<R1>"
        await sess1.close()

        ready = await wait_devices_ready(
            targets=[("R1", "127.0.0.1", p_pager), ("R2", "127.0.0.1", p_timeout)],
            timeout=10.0,
            poll_interval=0.2,
        )
        assert ready["all_ready"] is True
        by_dev = {d["device"]: d for d in ready["devices"]}
        assert by_dev["R1"]["sysname"] == "R1"
        assert by_dev["R2"]["sysname"] == "R2"
    finally:
        s_pager.close()
        s_timeout.close()
        await s_pager.wait_closed()
        await s_timeout.wait_closed()


def _build_synthetic_paper(entries: list[tuple[str, str, bytes]]) -> bytes:
    header = bytearray(struct.pack("<II", len(entries), 1))
    payloads = bytearray()
    for guid, name, data in entries:
        g_b = guid.encode("gb18030")[:40].ljust(40, b"\x00")
        n_b = name.encode("gb18030")[:260].ljust(260, b"\x00")
        header.extend(struct.pack("<I", len(data)))
        header.extend(g_b)
        header.extend(n_b)
        payloads.extend(data)
    return bytes(header + payloads)


async def test_topo_trailing_paper_block_and_extract_paper_tool(tmp_path: Path) -> None:
    dev_guid = "DDF585F3-7BE0-4d21-9F98-550E83FED6DE"
    topo_xml = (
        '<?xml version="1.0" encoding="UNICODE" ?>\r\n'
        '<topo version="1.3.00.100">\r\n'
        '    <devices>\r\n'
        f'        <dev id="{dev_guid}" name="R1" model="AR2240" settings="" com_port="2000" bootmode="0" cx="100.0" cy="100.0">\r\n'
        '            <slot number="slot17" isMainBoard="1">\r\n'
        '                <interface sztype="Ethernet" interfacename="GE" count="3" />\r\n'
        '            </slot>\r\n'
        '        </dev>\r\n'
        '    </devices>\r\n'
        '    <lines />\r\n'
        '    <txttips>\r\n'
        '        <txttip left="10" top="10" right="100" bottom="30" content="内网公共区 OSPF Area 10" />\r\n'
        '    </txttips>\r\n'
        '</topo>\r\n'
        '<paper>\r\n'
        '    <PaperID>TEST-PAPER-ID</PaperID>\r\n'
        '    <LockPaper>1</LockPaper>\r\n'
        '</paper>\r\n'
    ).encode("gb18030")

    # 1. Direct parse_topo_file must handle trailing <paper> block cleanly
    raw_topo = tmp_path / "with_paper_tag.topo"
    raw_topo.write_bytes(topo_xml)
    parsed_direct = parse_topo_file(raw_topo)
    assert len(parsed_direct.devices) == 1
    assert parsed_direct.devices[0].name == "R1"
    assert parsed_direct.txttips[0].content == "内网公共区 OSPF Area 10"

    # 2. Full .paper binary extraction via MCP tool
    instr_bytes = "考试说明：配置 OSPF 区域 0 和区域 10。".encode("gb18030")
    cfg_bytes = b"undo info-center enable\r\nospf 1\r\n default-route-advertise always\r\n"
    paper_file = tmp_path / "综合模拟试卷.paper"
    paper_file.write_bytes(
        _build_synthetic_paper(
            [
                ("", "instruction.txt", instr_bytes),
                ("", "综合模拟试卷.topo", topo_xml),
                (dev_guid, "vrpcfg.cfg", cfg_bytes),
            ]
        )
    )

    # Calling parse_topo_file on .paper gives an actionable hint
    with pytest.raises(ValueError, match="ensp_extract_paper"):
        parse_topo_file(paper_file)

    out_dir = tmp_path / "unpacked"
    res = await server.ensp_extract_paper(
        paper_path=str(paper_file),
        output_dir=str(out_dir),
        strip_paper_lock=True,
        load_topology=True,
    )
    assert res["loaded_as_active"] is True
    assert res["device_count"] == 1
    assert res["paper_metadata"]["PaperID"] == "TEST-PAPER-ID"
    assert res["paper_metadata"]["LockPaper"] == "1"
    assert "OSPF 区域 0" in (res["instruction_text"] or "")
    assert "default-route-advertise always" in res["initial_configs"]["R1"]

    # Unlocked .topo no longer has <paper> block, and vrpcfg.zip was created automatically
    extracted_topo_text = Path(res["topo_path"]).read_bytes().decode("gb18030")
    assert "<paper>" not in extracted_topo_text
    zip_path = out_dir / dev_guid / "vrpcfg.zip"
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path) as zf:
        assert "default-route-advertise always" in zf.read("vrpcfg.cfg").decode("utf-8")

    # 3. Path traversal in malicious .paper header must be rejected
    bad_paper = tmp_path / "evil.paper"
    bad_paper.write_bytes(_build_synthetic_paper([("../escape", "vrpcfg.cfg", b"x")]))
    with pytest.raises(ValueError, match="Unsafe archive"):
        extract_paper_file(bad_paper, output_dir=tmp_path / "bad_out")


async def test_parse_exam_result_html_tool(tmp_path: Path) -> None:
    sample_html = """<html><head><meta charset="UTF-8"></head><body>
    <table><caption><h2><a name="11233">考生ID: 11233&nbsp;&nbsp;&nbsp;答案文件名: 11233_模拟.ans</h2></caption>
    <tr bgcolor="#C6EFCE">
      <td><ul><li>R1</li><ul><li>sysname R1</li></ul></ul></td>
      <td><ul><li>R1</li><ul><li>sysname R1<br>(Equal : sysname R1)</li></ul></ul></td>
      <td><INPUT VALUE="1"></td><td>1</td><td></td>
    </tr>
    <tr bgcolor="#FFC7CE">
      <td><ul><li>SW1</li></ul></td>
      <td><ul><li>SW1</li><ul><li>ospf 1</li><ul><li>area 0.0.0.10</li><ul><li>network 1.1.1.0 0.0.0.255<br>(Equal : network 1.1.1.0 0.0.0.255)</li></ul></ul></ul></ul></td>
      <td><INPUT VALUE="0"></td><td>1</td><td></td>
    </tr>
    <tr bgcolor="#FFC7CE">
      <td><ul><li>R2</li></ul></td>
      <td><ul><li>R2</li><ul><li>ip route-static 172.16.0.0 255.255.0.0 5.5.5.2</li></ul></ul></td>
      <td><INPUT VALUE="0"></td><td>2</td><td></td>
    </tr>
    </table></body></html>"""
    html_path = tmp_path / "result.html"
    html_path.write_text(sample_html, encoding="utf-8")

    parsed = await server.ensp_parse_exam_result(str(html_path))
    assert parsed["candidate_id"] == "11233"
    assert parsed["score"] == 1
    assert parsed["max_score"] == 4
    assert parsed["lost_score"] == 3
    assert parsed["passed_items"] == 1
    assert parsed["failed_items"] == 2
    assert parsed["deducted_by_device_summary"]["SW1"]["lost_score"] == 1
    assert parsed["deducted_by_device_summary"]["R2"]["lost_score"] == 2


def test_open_topology_winerror_740_uac_handling(tmp_path: Path) -> None:
    fake_home = tmp_path / "eNSP"
    fake_home.mkdir()
    (fake_home / "eNSP_Client.exe").write_bytes(b"MZ")
    topo = tmp_path / "lab.topo"
    topo.write_text("<topo/>", encoding="utf-8")

    err_740 = OSError("Elevation required")
    err_740.winerror = 740  # type: ignore[attr-defined]

    with (
        patch.object(discovery, "find_ensp_home", return_value=fake_home),
        patch.object(discovery.subprocess, "Popen", side_effect=err_740),
        patch.object(discovery.os, "name", "nt"),
    ):
        with pytest.raises(PermissionError, match="WinError 740"):
            discovery.open_topology_in_ensp(topo, allow_uac_prompt=False)

        if os.name == "nt":
            with patch.object(discovery.ctypes.windll.shell32, "ShellExecuteW", return_value=42) as mock_se:
                info = discovery.open_topology_in_ensp(topo, allow_uac_prompt=True)
                assert info["launched"] is True
                assert info["elevated_via_uac"] is True
                mock_se.assert_called_once()


def test_post_wm_command_uipi_error5_triggers_uac_when_allowed() -> None:
    if os.name != "nt":
        pytest.skip("Windows-only UIPI/UAC test")

    import win32api
    from ensp_mcp import device_lifecycle as lc

    fake_wins = [{"hwnd": 55555, "pid": 4321, "title": "eNSP - exam", "class": "Afx:123"}]
    err_5 = OSError("Access is denied")
    err_5.winerror = 5  # type: ignore[attr-defined]

    with (
        patch.object(lc, "find_ensp_windows", return_value=(fake_wins, [])),
        patch.object(win32api, "PostMessage", side_effect=err_5),
    ):
        with pytest.raises(PermissionError, match="allow_uac_prompt=True"):
            lc.post_ensp_wm_command(lc.CMD_START_ALL_DEVICES, hwnd=55555, allow_uac_prompt=False)

        with patch.object(lc, "_post_wm_command_via_uac") as mock_uac:
            res = lc.post_ensp_wm_command(lc.CMD_START_ALL_DEVICES, hwnd=55555, allow_uac_prompt=True)
            assert res["sent"] is True
            assert res["method"] == "WM_COMMAND_UAC"
            assert res["elevated_via_uac"] is True
            mock_uac.assert_called_once_with(55555, lc.CMD_START_ALL_DEVICES)

