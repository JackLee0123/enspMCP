"""Deterministic regression test suite verifying all P0, P1, and P2 audit fixes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch
from xml.etree import ElementTree as ET
import pytest

from ensp_mcp import device_lifecycle as lc
from ensp_mcp import server
from ensp_mcp.explainer import (
    CommandHistoryRecorder,
    explain_command_sequence,
    redact_sensitive_vrp_line,
    render_beginner_markdown,
)
from ensp_mcp.inspector import (
    diagnose_connectivity,
    parse_ip_interface_brief,
    parse_vlan_summary,
    run_ping,
    validate_ip_address,
)
from ensp_mcp.state_store import StateStore
from ensp_mcp.telnet_client import (
    DO,
    IAC,
    OPT_SGA,
    SB,
    SE,
    WILL,
    VRPTelnetSession,
    detect_prompt,
    extract_sysname,
    is_subview_prompt,
    validate_auto_confirm,
)
from ensp_mcp.topo_analyzer import analyze_topology
from ensp_mcp.topo_manager import (
    DeviceInfo,
    LinkInfo,
    TopologyInfo,
    _decode_topo_xml_with_meta,
    create_topo_file,
    modify_topo_file,
    parse_topo_file,
    read_vrpcfg,
    resolve_interface_index,
    write_vrpcfg,
)
from tests.test_telnet_client import MockVRPServer


# --- P0-1, P1-1, P1-2, P1-3, P1-4, P1-5: Telnet hardening ---


async def test_p0_1_silent_timeout_never_reports_saved() -> None:
    s = VRPTelnetSession()
    s._reader = asyncio.StreamReader()
    s._writer = Mock()
    s._writer.is_closing.return_value = False
    s._writer.drain = AsyncMock()
    s._last_view = "user"
    s._last_prompt = "<R1>"
    s._state = "connected"

    res = await s.save_config(timeout=0.05)
    assert res.completed is False
    assert res.timed_out is True
    assert res.has_error is True
    assert s.state == "desynced"


def test_p1_1_version_header_and_hyphenated_sysname() -> None:
    assert detect_prompt("display current-configuration\r\n[V200R003C00]") == ("", "unknown")
    assert detect_prompt("[V200R005C00SPC500]") == ("", "unknown")
    assert extract_sysname("[Core-SW1]") == "Core-SW1"
    assert is_subview_prompt("[Core-SW1]", known_sysname="Core-SW1") is False
    assert extract_sysname("[Core-SW1-GigabitEthernet0/0/0]", known_sysname="Core-SW1") == "Core-SW1"
    assert is_subview_prompt("[Core-SW1-GigabitEthernet0/0/0]", known_sysname="Core-SW1") is True


async def test_p1_2_three_consecutive_short_more_pages() -> None:
    s = VRPTelnetSession()
    s._read_chunk = AsyncMock(
        side_effect=[
            "page1\r\n---- More ----",
            "page2\r\n---- More ----",
            "page3\r\n---- More ----",
            "done\r\n<Huawei>",
        ]
    )
    s._send_raw = AsyncMock()
    _raw, prompt, view, timed_out = await s._read_until_prompt(timeout=5.0)
    assert timed_out is False
    assert prompt == "<Huawei>"
    assert view == "user"
    assert s._send_raw.call_count == 3


def test_p1_3_iac_stateful_sb_escape_and_incremental_utf8() -> None:
    s = VRPTelnetSession()
    # Repeated WILL SGA replies DO SGA only once
    _, r1 = s._strip_and_negotiate_iac(bytes([IAC, WILL, OPT_SGA]))
    _, r2 = s._strip_and_negotiate_iac(bytes([IAC, WILL, OPT_SGA]))
    assert r1 == bytes([IAC, DO, OPT_SGA])
    assert r2 == b""

    # Escaped IAC IAC inside SB does not prematurely end subnegotiation
    sb_seq = bytes([IAC, SB, 24, IAC, IAC, 1, IAC, SE]) + b"OK"
    payload, _ = s._strip_and_negotiate_iac(sb_seq)
    assert payload == b"OK"

    # Incremental UTF-8 decode across split TCP chunks preserves Chinese characters
    zh_bytes = "核心交换机".encode("utf-8")
    part1 = s._decoder.decode(zh_bytes[:4], final=False)
    part2 = s._decoder.decode(zh_bytes[4:], final=False)
    assert part1 + part2 == "核心交换机"


async def test_p1_4_auto_confirm_validation_and_close_clears_state() -> None:
    with pytest.raises(ValueError):
        validate_auto_confirm("YES_PLEASE")
    assert validate_auto_confirm("y") == "Y"

    s = VRPTelnetSession()
    s._last_prompt = "<R1>"
    s._last_view = "user"
    s._known_sysname = "R1"
    s._state = "connected"
    await s.close()
    assert s.prompt == ""
    assert s.view == "unknown"
    assert s.sysname == ""
    assert s.state == "disconnected"


# --- P0-2 & P1-6: Multi-window selection & prompt EOF check ---


async def test_p0_2_multi_window_exact_selection_and_stop_isolation() -> None:
    windows = [
        {"title": "eNSP - Alpha", "hwnd": 101, "pid": 10},
        {"title": "eNSP - Beta", "hwnd": 202, "pid": 20},
    ]
    with (
        patch.object(lc, "find_ensp_windows", return_value=(windows, [])),
        patch.object(server, "find_ensp_windows", return_value=(windows, [])),
    ):
        res = await lc.ensure_ensp_ready_window("Beta.topo")
        assert res["window"]["hwnd"] == 202

        # Ambiguous stop without topo_path/hwnd raises error instead of stopping Alpha
        with pytest.raises(RuntimeError, match="Multiple eNSP windows"):
            await server.ensp_stop_devices(wait_stopped=False)


async def test_p1_6_prompt_then_immediate_eof_is_not_ready() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"\r\n<Huawei>")
    reader.feed_eof()
    writer = Mock()
    writer.is_closing.return_value = False
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    with (
        patch.object(lc, "_is_port_open", new=AsyncMock(return_value=True)),
        patch.object(asyncio, "open_connection", new=AsyncMock(return_value=(reader, writer))),
    ):
        res = await lc.wait_single_device_ready("R1", "127.0.0.1", 2000, timeout=0.6, poll_interval=0.1)
        assert res["ready"] is False


# --- P0-3, P1-9, P1-10, P1-11, P1-12, P1-13: Topology atomicity, encoding, slots, codecs ---


def test_p0_3_modify_topo_failure_leaves_original_file_intact(tmp_path: Path) -> None:
    topo_file = tmp_path / "atomic.topo"
    create_topo_file(
        topo_file,
        devices=[
            {"name": "R1", "model": "AR1220"},
            {"name": "R2", "model": "AR1220"},
        ],
    )
    before_bytes = topo_file.read_bytes()

    with pytest.raises(ValueError, match="not found"):
        modify_topo_file(
            topo_file,
            remove_devices=["R1"],
            add_links=[{"src": "MissingDev", "dst": "R2"}],
        )

    assert topo_file.read_bytes() == before_bytes
    parsed = parse_topo_file(topo_file)
    assert {d.name for d in parsed.devices} == {"R1", "R2"}


def test_p1_10_strict_port_exhaustion_and_uniqueness(tmp_path: Path) -> None:
    pc = DeviceInfo(id="1", name="PC1", model="PC", interfaces=["GigabitEthernet0/0/1"])
    assert resolve_interface_index(pc, "auto", set()) == (0, "GigabitEthernet0/0/1")
    with pytest.raises(ValueError, match="No free interfaces"):
        resolve_interface_index(pc, "auto", {0})
    with pytest.raises(ValueError, match="already connected"):
        resolve_interface_index(pc, 0, {0})

    with pytest.raises(ValueError, match="Duplicate device name"):
        create_topo_file(
            tmp_path / "dup.topo",
            devices=[{"name": "R1"}, {"name": "r1"}],
        )
    with pytest.raises(ValueError, match="Duplicate explicit com_port"):
        create_topo_file(
            tmp_path / "dupport.topo",
            devices=[{"name": "R1", "com_port": 2000}, {"name": "R2", "com_port": 2000}],
        )


def test_p1_11_utf16_bomless_and_gb18030_roundtrip(tmp_path: Path) -> None:
    xml_str = '<?xml version="1.0" encoding="UNICODE" ?>\n<topo><devices><dev id="1" name="核心R1" model="AR1220" com_port="2000"/></devices><lines/></topo>'
    for enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-8", "gb18030"):
        decoded, detected_enc, _bom = _decode_topo_xml_with_meta(xml_str.encode(enc))
        root = ET.fromstring(decoded)
        assert root.find("./devices/dev").attrib["name"] == "核心R1"

    gb_file = tmp_path / "gb.topo"
    gb_file.write_bytes(xml_str.encode("gb18030"))
    modify_topo_file(gb_file, add_devices=[{"name": "汇聚SW1", "model": "S5700"}])
    # Must preserve GB18030 encoding on disk
    re_text = gb_file.read_bytes().decode("gb18030")
    assert "核心R1" in re_text and "汇聚SW1" in re_text


def test_p1_12_and_p1_13_vrpcfg_security_flash_and_terminal_preservation(tmp_path: Path) -> None:
    topo_file = tmp_path / "sec.topo"
    topo = create_topo_file(
        topo_file,
        devices=[
            {"name": "R1", "model": "AR1220"},
            {"name": "LSW1", "model": "S5700"},
            {
                "name": "PC1",
                "model": "PC",
                "settings": " -simpc_ip 10.0.0.1  -simpc_mask 255.255.255.0  -simpc_mc_dstip 239.1.1.1 ",
            },
        ],
    )
    # Non-AP device does not get ap_settings
    r1 = next(d for d in topo.devices if d.name == "R1")
    assert r1.ap_settings is None

    # Writing vrpcfg to unknown device fails cleanly (no orphan directory!)
    with pytest.raises(ValueError, match="not found"):
        write_vrpcfg(topo_file, "../escape", "sysname bad")

    # Writing vrpcfg to a flash.efz switch fails clearly
    lsw1 = next(d for d in topo.devices if d.name == "LSW1")
    efz_dir = topo_file.parent / lsw1.id
    efz_dir.mkdir(parents=True, exist_ok=True)
    (efz_dir / "flash.efz").write_bytes(b"binary-flash")
    with pytest.raises(ValueError, match="flash.efz"):
        write_vrpcfg(topo_file, "LSW1", "sysname LSW1")

    # Updating PC IP preserves multicast flag and rejects applying PC settings to router R1
    updated = modify_topo_file(topo_file, update_pc_settings=[{"name": "PC1", "ip": "10.0.0.9"}])
    pc1 = next(d for d in updated.devices if d.name == "PC1")
    assert "-simpc_mc_dstip 239.1.1.1" in pc1.settings
    assert pc1.pc_settings is not None and pc1.pc_settings.ip == "10.0.0.9"

    with pytest.raises(ValueError, match="Cannot apply terminal IP settings"):
        modify_topo_file(topo_file, update_pc_settings=[{"name": "R1", "ip": "1.1.1.1"}])


def test_p1_9_real_ar_expansion_cards_and_no_false_ap_settings() -> None:
    rip_topo = Path(r"C:\Program Files\Huawei\eNSP\examples\1-1RIPv1&v2\1-1RIPv1&v2.topo")
    if not rip_topo.is_file():
        pytest.skip("Local eNSP examples not installed")
    topo = parse_topo_file(rip_topo)
    by_name = {d.name: d for d in topo.devices}
    assert "Ethernet2/0/0" in by_name["AR2"].interfaces
    assert "GigabitEthernet2/0/0" in by_name["AR2"].interfaces
    assert "GigabitEthernet1/0/0" in by_name["AR1"].interfaces
    assert "Serial2/0/0" in by_name["AR1"].interfaces
    assert len(by_name["CLOUD1"].cloud_maps) == 6
    # AR routers with system_mac must NOT have ap_settings
    assert by_name["AR1"].ap_settings is None
    assert by_name["AR2"].ap_settings is None


# --- P0-4, P1-14, P1-15, P1-17, P1-18, P2-3, P2-4, P2-5, P2-6, P2-8 ---


async def test_p0_4_same_sysname_backups_do_not_overwrite(tmp_path: Path) -> None:
    d1 = MockVRPServer(sysname="Huawei")
    d2 = MockVRPServer(sysname="Huawei")
    p1 = await d1.start()
    p2 = await d2.start()
    try:
        bkp = await server.ensp_backup_configs(
            output_dir=str(tmp_path / "bkps"),
            ports=[p1, p2],
            include_timestamp=False,
        )
        assert bkp["succeeded"] == 2
        files = {b["file"] for b in bkp["backups"]}
        assert len(files) == 2
        for f in files:
            assert Path(f).is_file()
            assert "sysname Huawei" in Path(f).read_text(encoding="utf-8")
    finally:
        await server.session_pool.close_all()
        await d1.stop()
        await d2.stop()


def test_p1_14_and_p2_8_loopback_up_s_and_multiline_vlan() -> None:
    ifaces = parse_ip_interface_brief(
        "Interface IP Address/Mask Physical Protocol\nLoopBack0 1.1.1.1/32 up up(s)\n"
    )
    assert ifaces[0]["up"] is True
    assert ifaces[0]["protocol_base"] == "up"
    assert ifaces[0]["protocol_flag"] == "s"

    vlans = parse_vlan_summary(
        "VID Type Ports\n"
        "----------------------------------------------------------------\n"
        "10  common  UT:GE0/0/1(U) GE0/0/2(U)\n"
        "            UT:GE0/0/3(U) TG:GE0/0/24(U)\n"
    )
    assert len(vlans) == 1
    assert len(vlans[0]["details"]) == 2
    assert "TG:GE0/0/24(U)" in vlans[0]["details"][1]


async def test_p1_15_and_p2_3_validation_before_side_effects(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        validate_ip_address("10.0.0.1\nreboot")

    topo_file = tmp_path / "v.topo"
    await server.ensp_create_topology(
        output_path=str(topo_file),
        devices=[{"name": "R1", "model": "AR1220"}],
    )
    out_md = tmp_path / "should_not_exist.md"
    with pytest.raises(ValueError, match="Unknown report_type"):
        await server.ensp_analyze_topology(report_type="invalid", save_markdown_path=str(out_md))  # type: ignore[arg-type]
    assert not out_md.exists()

    with pytest.raises(ValueError, match="Invalid mode"):
        await server.ensp_batch_exec(commands="display version", mode="confg")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="empty"):
        await server.ensp_batch_exec(commands="display version", devices=[])


def test_p1_17_corrupt_sqlite_quarantine(tmp_path: Path) -> None:
    sdir = tmp_path / "corrupt_state"
    sdir.mkdir()
    (sdir / "state.db").write_bytes(b"NOT A VALID SQLITE DB FILE")
    store = StateStore(sdir)
    assert store.load_state() == {"active_topo_path": None, "port_aliases": []}
    store.save_state(None, [{"name": "R1", "host": "127.0.0.1", "port": 2000, "note": ""}])
    assert len(store.load_state()["port_aliases"]) == 1
    assert any(p.name.startswith("state.db.corrupt.") for p in sdir.iterdir())


def test_p1_18_and_p2_6_redaction_and_view_stack() -> None:
    red_line, changed = redact_sensitive_vrp_line("local-user admin password cipher SuperSecret123")
    assert changed is True
    assert "SuperSecret123" not in red_line
    assert "<REDACTED>" in red_line

    rec = CommandHistoryRecorder()
    entry = rec.record(
        device="R1",
        sysname="R1",
        host="127.0.0.1",
        port=2000,
        mode="config",
        command="snmp-agent community read cipher MyPrivateComm",
    )
    assert entry.redacted is True
    assert "MyPrivateComm" not in entry.command

    # View stack: `ospf cost 10` stays in interface view; `quit` from OSPF area goes back to OSPF process
    cmds = [
        "system-view",
        "interface GigabitEthernet0/0/0",
        "ospf cost 10",
        "quit",
        "ospf 1",
        "area 0.0.0.0",
        "quit",
        "local-user admin password simple TopSecret!",
    ]
    exp = explain_command_sequence(cmds, device_name="R1")
    assert exp[2]["view_after"] == "接口视图 [gigabitethernet0/0/0]"
    assert exp[6]["view_after"] == "OSPF 协议视图 [ospf]"
    assert exp[7]["redacted"] is True
    assert "TopSecret!" not in exp[7]["command"]

    md = render_beginner_markdown({"R1": exp})
    assert "TopSecret!" not in md
    assert "排除 1 条含口令/密钥的脱敏命令" in md


def test_p2_4_and_p2_5_core_sw_hierarchy_dhcp_and_escaping() -> None:
    topo = TopologyInfo(
        path="mem.topo",
        devices=[
            DeviceInfo(id="fw", name="FW|1", model="USG6000V", cx=300, cy=100, interfaces=["GigabitEthernet0/0/0"]),
            DeviceInfo(id="core", name="Core-SW", model="S5700", cx=300, cy=250, interfaces=["GigabitEthernet0/0/1", "GigabitEthernet0/0/2", "GigabitEthernet0/0/3"]),
            DeviceInfo(id="acc", name="Acc-SW", model="S3700", cx=200, cy=420, interfaces=["Ethernet0/0/1", "Ethernet0/0/2"]),
            DeviceInfo(id="ap", name="AP1", model="AP6050", cx=450, cy=420, interfaces=["GigabitEthernet0/0/0"]),
            DeviceInfo(
                id="pc",
                name="PC1",
                model="PC",
                cx=200,
                cy=560,
                settings=" -simpc_ip 192.168.99.9 -simpc_mask 255.255.255.0 -simpc_dhcp_state 1 ",
                interfaces=["GigabitEthernet0/0/1"],
            ),
        ],
        links=[
            LinkInfo(src_device_id="fw", src_device_name="FW|1", src_index=0, src_interface="GigabitEthernet0/0/0", dest_device_id="core", dest_device_name="Core-SW", dest_index=0, dest_interface="GigabitEthernet0/0/1"),
            LinkInfo(src_device_id="core", src_device_name="Core-SW", src_index=1, src_interface="GigabitEthernet0/0/2", dest_device_id="acc", dest_device_name="Acc-SW", dest_index=0, dest_interface="Ethernet0/0/1"),
            LinkInfo(src_device_id="core", src_device_name="Core-SW", src_index=2, src_interface="GigabitEthernet0/0/3", dest_device_id="ap", dest_device_name="AP1", dest_index=0, dest_interface="GigabitEthernet0/0/0"),
            LinkInfo(src_device_id="core", src_device_name="Core-SW", src_index=9, src_interface="port[9]", dest_device_id="missing-id", dest_device_name="Ghost", dest_index=0, dest_interface="port[0]"),
        ],
    )
    # Hydrate pc_settings for dhcp test
    from ensp_mcp.topo_manager import parse_pc_settings
    topo.devices[-1].pc_settings = parse_pc_settings(topo.devices[-1].settings)

    res = analyze_topology(topo)
    core_names = {d["name"] for d in res["layers"]["core"]}
    assert "Core-SW" in core_names
    assert res["subnets"] == []  # DHCP PC's stale static IP must NOT be counted as static subnet
    assert len(res["dhcp_terminals"]) == 1
    assert len(res["skipped_links"]) == 1
    assert r"FW\|1" in res["markdown"]


# --- GPT-6.3 Astra Work Mode second-pass edge-case regressions ---


def test_gpt63_window_boundary_match_does_not_confuse_lab1_with_lab10() -> None:
    mains = [
        {"title": "eNSP - lab10", "hwnd": 1001, "pid": 10},
        {"title": "eNSP - lab1-old.topo", "hwnd": 1003, "pid": 30},
        {"title": "eNSP - lab1.topo*", "hwnd": 1002, "pid": 20},
    ]
    selected = lc.select_ensp_window(mains, topo_path="lab1.topo")
    assert selected is not None and selected["hwnd"] == 1002
    assert lc.select_ensp_window([mains[0], mains[1]], topo_path="lab1.topo") is None


def test_gpt63_save_verification_rejects_non_empty_cancel_notice() -> None:
    from ensp_mcp.models import CommandExecutionResult

    s = VRPTelnetSession()
    cancelled = CommandExecutionResult(
        command="save",
        output="The current configuration will not be saved.",
        prompt="<R1>",
        view="user",
        completed=True,
        has_error=False,
    )
    could_not = CommandExecutionResult(
        command="save",
        output="The configuration could not be saved to the device.",
        prompt="<R1>",
        view="user",
        completed=True,
        has_error=False,
    )
    ambiguous = CommandExecutionResult(
        command="save",
        output="Info: Operation cancelled by user.",
        prompt="<R1>",
        view="user",
        completed=True,
        has_error=False,
    )
    ok = CommandExecutionResult(
        command="save",
        output="Save the configuration successfully.",
        prompt="<R1>",
        view="user",
        completed=True,
        has_error=False,
    )
    assert s._verify_save_result(cancelled) is False
    assert s._verify_save_result(could_not) is False
    assert s._verify_save_result(ambiguous) is False
    assert s._verify_save_result(ok) is True


def test_gpt63_topo_commit_failure_restores_preexisting_vrpcfg(tmp_path: Path) -> None:
    from ensp_mcp import topo_manager as tm

    topo_file = tmp_path / "restore.topo"
    id1 = "AAAAAAAA-BBBB-CCCC-DDDD-111111111111"
    id2 = "AAAAAAAA-BBBB-CCCC-DDDD-222222222222"
    create_topo_file(
        topo_file,
        devices=[
            {"name": "R1", "id": id1, "model": "AR1220", "startup_config": "sysname R1_ORIG"},
            {"name": "R2", "id": id2, "model": "AR1220", "startup_config": "sysname R2_ORIG"},
        ],
    )
    orig_zip1 = (tmp_path / id1 / "vrpcfg.zip").read_bytes()
    orig_zip2 = (tmp_path / id2 / "vrpcfg.zip").read_bytes()

    # Fail on the SECOND device write mid-loop — FIRST device must still roll back!
    real_write = tm._write_vrpcfg_raw
    call_count = 0

    def _fail_second(p: Path, dev_id: str, content: str) -> Path:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise OSError("disk full on device 2")
        return real_write(p, dev_id, content)

    with patch("ensp_mcp.topo_manager._write_vrpcfg_raw", side_effect=_fail_second):
        with pytest.raises(OSError, match="disk full on device 2"):
            create_topo_file(
                topo_file,
                devices=[
                    {"name": "R1", "id": id1, "model": "AR1220", "startup_config": "sysname R1_NEW"},
                    {"name": "R2", "id": id2, "model": "AR1220", "startup_config": "sysname R2_NEW"},
                ],
            )

    assert (tmp_path / id1 / "vrpcfg.zip").read_bytes() == orig_zip1
    assert (tmp_path / id2 / "vrpcfg.zip").read_bytes() == orig_zip2
    assert "sysname R1_ORIG" in read_vrpcfg(topo_file, "R1")["content"]
    assert "sysname R2_ORIG" in read_vrpcfg(topo_file, "R2")["content"]


async def test_gpt63_empty_echo_backup_does_not_overwrite_valid_copy(tmp_path: Path) -> None:
    from ensp_mcp.models import CommandExecutionResult

    bkp_dir = tmp_path / "safe_bkps"
    bkp_dir.mkdir()
    existing_file = bkp_dir / "127.0.0.1_2099_127.0.0.1_2099.cfg"
    existing_file.write_text("sysname VALID_BACKUP\n", encoding="utf-8")

    fake_sess = Mock()
    fake_sess.sysname = "R1"
    fake_sess.execute = AsyncMock(
        return_value=CommandExecutionResult(
            command="display current-configuration",
            output="   \n  ",
            prompt="<R1>",
            view="user",
            completed=True,
            has_error=False,
        )
    )
    with patch.object(server.session_pool, "get_session", return_value=fake_sess):
        res = await server.ensp_backup_configs(
            output_dir=str(bkp_dir),
            ports=[2099],
            include_timestamp=False,
        )
    assert res["succeeded"] == 0
    assert res["failed"] == 1
    assert "empty" in res["backups"][0]["error"].lower()
    assert existing_file.read_text(encoding="utf-8") == "sysname VALID_BACKUP\n"


# --- Final Polish Pass: Closing all remaining GPT-6.3 Work Mode findings ---


async def test_final_push_config_does_not_save_on_error_by_default() -> None:
    srv = MockVRPServer(sysname="R1")
    port = await srv.start()
    try:
        sess = VRPTelnetSession(host="127.0.0.1", port=port)
        res = await sess.push_config(
            commands=["sysname R1", "invalid-unknown-cmd"],
            save=True,
            stop_on_error=False,
        )
        assert res.success is False
        assert res.saved is False
        assert len(res.errors) >= 1
        await sess.close()
    finally:
        await srv.stop()


async def test_final_split_packet_confirm_sends_y_only_once() -> None:
    s = VRPTelnetSession()
    s._read_chunk = AsyncMock(
        side_effect=[
            "The current configuration will be written to the device. Continue? [Y/N]:",
            " ",
            "\r\nSave the configuration successfully.\r\n<R1>",
        ]
    )
    s._send_raw = AsyncMock()
    _raw, prompt, view, timed_out = await s._read_until_prompt(timeout=5.0, auto_confirm="Y")
    assert timed_out is False
    assert prompt == "<R1>"
    assert view == "user"
    assert s._send_raw.call_count == 1
    s._send_raw.assert_called_once_with(b"Y\r")


def test_final_non_prompt_brackets_and_expected_sysname_filtering() -> None:
    assert detect_prompt("[OK]") == ("", "unknown")
    assert detect_prompt("[Configuration]") == ("", "unknown")
    assert detect_prompt("[FAIL]") == ("", "unknown")
    assert detect_prompt("<html>") == ("", "unknown")
    # Established session ignores unrelated bracket headers in mid-output
    assert detect_prompt("[CustomSection]", expected_sysname="R1") == ("", "unknown")
    assert detect_prompt("[R1-GigabitEthernet0/0/0]", expected_sysname="R1") == (
        "[R1-GigabitEthernet0/0/0]",
        "system",
    )


def test_final_overlong_sb_stays_in_discard_mode_until_se() -> None:
    s = VRPTelnetSession()
    huge_chunk1 = bytes([IAC, SB, 24]) + (b"X" * 5000)
    huge_chunk2 = (b"Y" * 100) + bytes([IAC, SE]) + b"<R1>"
    out1, _ = s._strip_and_negotiate_iac(huge_chunk1)
    assert out1 == b""
    assert s._in_sb_discard is True
    out2, _ = s._strip_and_negotiate_iac(huge_chunk2)
    assert out2 == b"<R1>"
    assert s._in_sb_discard is False


async def test_final_localhost_normalization_per_call_label_and_embedded_newline() -> None:
    pool = server.TelnetSessionPool()
    s1 = pool.get_session(host="localhost", port=2055, device_label="R1")
    s2 = pool.get_session(host="127.0.0.1", port=2055, device_label="R2")
    assert s1 is s2
    assert s1.host == "127.0.0.1"
    # Second get_session must NOT mutate s1.device_label outside lock
    assert s1.device_label == "R1"

    # Embedded newline rejected before sending on the wire
    with pytest.raises(ValueError, match="must not contain embedded newline"):
        await s1.execute("display version\nreboot")


async def test_final_connection_reset_and_cancel_emit_audit() -> None:
    events: list[dict] = []
    s = VRPTelnetSession(host="127.0.0.1", port=2098, on_command=events.append)
    s._reader = asyncio.StreamReader()
    s._writer = Mock()
    s._writer.is_closing.return_value = False
    s._writer.drain = AsyncMock(side_effect=ConnectionResetError("peer reset"))
    s._writer.wait_closed = AsyncMock()
    s._state = "connected"
    s._last_prompt = "<R1>"
    s._last_view = "user"

    from ensp_mcp.telnet_client import VRPTelnetError

    with pytest.raises(VRPTelnetError, match="peer reset"):
        await s.execute("display version", device_label="R1-audit")
    assert s.state == "disconnected"
    assert len(events) == 1
    assert events[0]["completed"] is False
    assert events[0]["has_error"] is True
    assert events[0]["device"] == "R1-audit"


def test_final_cross_host_aliases_and_strict_resolve_target(tmp_path: Path) -> None:
    # 1. Cross-host aliases with same port must NOT be collapsed or rewritten to 127.0.0.1
    server.registry.active = None
    server.registry.clear_aliases()
    server.registry.set_alias("A", 2000, host="192.0.2.1")
    server.registry.set_alias("B", 2000, host="192.0.2.2")
    targets = server._collect_targets_strict()
    assert targets == [("A", "192.0.2.1", 2000), ("B", "192.0.2.2", 2000)]

    # 2. Device + mismatched port raises explicit conflict error
    topo_file = tmp_path / "strict_res.topo"
    topo = create_topo_file(
        topo_file,
        devices=[
            {"name": "R1", "model": "AR1220", "com_port": 2000},
            {"name": "1", "model": "PC"},
        ],
    )
    server.registry.active = topo
    with pytest.raises(ValueError, match="Target conflict"):
        server.registry.resolve_target(device="R1", port=2001)

    # 3. Numeric PC named "1" matches topology device FIRST and fails with com_port=0 (not TCP port 1!)
    with pytest.raises(ValueError, match="com_port=0"):
        server.registry.resolve_target(device="1")


def test_final_xml_control_char_port_overflow_zero_iface_and_empty_flag(tmp_path: Path) -> None:
    # Illegal XML control char must fail BEFORE creating or replacing .topo
    bad_topo = tmp_path / "bad_ctrl.topo"
    with pytest.raises(ValueError, match="XML failed validation"):
        create_topo_file(
            bad_topo,
            devices=[{"name": "R1", "model": "AR1220"}],
            txttips=[{"content": "bad\x01ctrl"}],
        )
    assert not bad_topo.exists()

    # Auto-assigned com_port overflow > 65535 raises ValueError
    with pytest.raises(ValueError, match="overflow"):
        create_topo_file(
            tmp_path / "overflow.topo",
            devices=[{"name": "R1", "model": "AR1220"}, {"name": "R2", "model": "AR1220"}],
            start_com_port=65535,
        )

    # Zero-interface wireless STA rejects -1, 0, and "auto"
    sta = DeviceInfo(id="sta1", name="STA1", model="STA", interfaces=[])
    for spec in (-1, 0, "auto"):
        with pytest.raises(ValueError, match="no wired interfaces"):
            resolve_interface_index(sta, spec)

    # Empty flag value followed by another -flag must NOT swallow -simpc_mask
    from ensp_mcp.topo_manager import _upsert_flag

    fixed = _upsert_flag(" -simpc_ip   -simpc_mask 255.255.255.0 ", "-simpc_ip", "10.0.0.5")
    assert "-simpc_ip 10.0.0.5" in fixed
    assert "-simpc_mask 255.255.255.0" in fixed


def test_final_sqlite_busy_no_quarantine_and_per_row_alias_upsert(tmp_path: Path) -> None:
    import sqlite3

    sdir = tmp_path / "busy_state"
    store = StateStore(sdir)
    store.upsert_alias({"name": "R1", "host": "127.0.0.1", "port": 2000, "note": "a"})
    store.upsert_alias({"name": "R2", "host": "127.0.0.1", "port": 2001, "note": "b"})
    aliases = {a["name"]: a["port"] for a in store.load_state()["port_aliases"]}
    assert aliases == {"R1": 2000, "R2": 2001}

    # Transient SQLITE_BUSY during init must NOT quarantine a healthy state.db
    with patch.object(StateStore, "_connect", side_effect=sqlite3.OperationalError("database is locked")):
        store2 = StateStore(sdir)
    assert not any(p.name.startswith("state.db.corrupt.") for p in sdir.iterdir())
    assert store2.last_error is not None
    assert (sdir / "state.db").is_file()


def test_final_snmpv3_bare_password_redaction_aaa_view_and_static_label() -> None:
    samples = [
        ("snmp-agent usm-user v3 u1 authentication-mode sha cipher AuthPass99", "AuthPass99"),
        ("snmp-agent usm-user v3 u1 privacy-mode aes128 cipher PrivPass88", "PrivPass88"),
        ("snmp-agent target-host trap address udp-domain 1.1.1.1 params securityname cipher TrapSec77", "TrapSec77"),
        ("local-user admin password PlainSecret66", "PlainSecret66"),
    ]
    for line, secret in samples:
        red, changed = redact_sensitive_vrp_line(line)
        assert changed is True
        assert secret not in red
        assert "<REDACTED>" in red

    # `aaa` view stack and static config label
    exp = explain_command_sequence(["system-view", "aaa", "quit"], device_name="R1")
    assert exp[1]["view_after"] == "AAA 视图 [aaa]"
    assert exp[2]["view_after"] == "系统视图 [设备名]"

    md_static = render_beginner_markdown({"R1": exp}, is_static_config=True)
    assert "原始配置快照（静态配置，非逐行交互脚本）" in md_static


def test_final_ipv6_scope_validation_empty_vlan_and_route_parse_mismatch() -> None:
    from ensp_mcp.inspector import parse_routing_table

    with pytest.raises(ValueError, match="whitespace"):
        validate_ip_address("fe80::1%eth0 reboot")
    with pytest.raises(ValueError, match="control/separator"):
        validate_ip_address("fe80::1%eth0;bad")
    with pytest.raises(ValueError, match="scope identifier"):
        validate_ip_address("fe80::1%eth0$bad")
    assert validate_ip_address("fe80::1%GE0/0/0".replace("/", ".")) == "fe80::1%GE0.0.0"

    vlans = parse_vlan_summary(
        "VID Type Ports\n"
        "----------------------------------------------------------------\n"
        "20  common\n"
        "30  common  UT: GE0/0/1(U)\n"
        "            TG: GE0/0/24(U)\n"
    )
    assert [v["vlan_id"] for v in vlans] == [20, 30]
    assert vlans[0]["details"] == []
    assert len(vlans[1]["details"]) == 2

    # Route table with empty Flags column parses cleanly, and mismatch is flagged when rows unparsed
    rt_ok = parse_routing_table(
        "Destinations : 1        Routes : 1\n"
        "10.0.0.0/24  Direct  0  0  10.0.0.1  GigabitEthernet0/0/0\n"
    )
    assert len(rt_ok["routes"]) == 1
    assert rt_ok["parse_mismatch"] is False

    rt_bad = parse_routing_table("Destinations : 3        Routes : 3\nunparseable custom format\n")
    assert rt_bad["parse_mismatch"] is True


async def test_final_backup_does_not_clobber_existing_file_when_overwrite_false(tmp_path: Path) -> None:
    from ensp_mcp.models import CommandExecutionResult

    bkp_dir = tmp_path / "no_clobber"
    bkp_dir.mkdir()
    existing = bkp_dir / "127.0.0.1_2088_127.0.0.1_2088.cfg"
    existing.write_text("sysname OLD_SNAPSHOT\n", encoding="utf-8")

    fake_sess = Mock()
    fake_sess.sysname = "R1"
    fake_sess.execute = AsyncMock(
        return_value=CommandExecutionResult(
            command="display current-configuration",
            output="sysname NEW_SNAPSHOT",
            prompt="<R1>",
            view="user",
            completed=True,
            has_error=False,
        )
    )
    with patch.object(server.session_pool, "get_session", return_value=fake_sess):
        res = await server.ensp_backup_configs(
            output_dir=str(bkp_dir),
            ports=[2088],
            include_timestamp=False,
            overwrite=False,
        )
    assert res["succeeded"] == 1
    new_path = Path(res["backups"][0]["file"])
    assert new_path != existing
    assert existing.read_text(encoding="utf-8") == "sysname OLD_SNAPSHOT\n"
    assert "NEW_SNAPSHOT" in new_path.read_text(encoding="utf-8")


def test_final_select_window_verifies_hwnd_matches_topo_path() -> None:
    mains = [
        {"title": "eNSP - LabA", "hwnd": 111, "pid": 10},
        {"title": "eNSP - LabB", "hwnd": 222, "pid": 20},
    ]
    assert lc.select_ensp_window(mains, topo_path="LabA.topo", hwnd=111)["hwnd"] == 111
    with pytest.raises(RuntimeError, match="does not match topology"):
        lc.select_ensp_window(mains, topo_path="LabB.topo", hwnd=111)


async def test_final_wait_ready_reuses_connected_session_pool() -> None:
    srv = MockVRPServer(sysname="R-Reuse")
    port = await srv.start()
    pool = server.TelnetSessionPool()
    try:
        sess = pool.get_session(host="127.0.0.1", port=port, device_label="R-Reuse")
        await sess.connect()

        with patch.object(asyncio, "open_connection", side_effect=AssertionError("Must not open second TCP socket!")):
            res = await lc.wait_single_device_ready(
                device_label="R-Reuse",
                host="127.0.0.1",
                port=port,
                timeout=5.0,
                session_pool=pool,
            )
        assert res["ready"] is True
        assert res["reused_session"] is True
        assert res["sysname"] == "R-Reuse"
    finally:
        await pool.close_all()
        await srv.stop()


async def test_final_wait_ready_stops_immediately_on_wrong_credentials() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"Username:")
    written: list[bytes] = []

    writer = Mock()
    writer.is_closing.return_value = False
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    def _capture_write(data: bytes) -> None:
        written.append(data)
        if data in (b"admin\r", b"admin\r\n"):
            reader.feed_data(b"\r\nPassword:")
        elif data in (b"wrongpass\r", b"wrongpass\r\n"):
            reader.feed_data(b"\r\nError: Wrong password.\r\nPassword:")

    writer.write.side_effect = _capture_write

    with (
        patch.object(lc, "_is_port_open", new=AsyncMock(return_value=True)),
        patch.object(asyncio, "open_connection", new=AsyncMock(return_value=(reader, writer))),
    ):
        res = await lc.wait_single_device_ready(
            device_label="FW1",
            host="127.0.0.1",
            port=2097,
            timeout=10.0,
            poll_interval=0.1,
            username="admin",
            password="wrongpass",
        )
    assert res["ready"] is False
    assert res["state"] == "auth_required"
    assert "rejected" in res["error"].lower()
    assert written == [b"admin\r", b"wrongpass\r"]


# --- Optimization & Bug-Hunt Pass Regressions ---


async def test_opt_undo_sysname_leading_comment_push_clean_output_and_iac_escape() -> None:
    from ensp_mcp.telnet_client import clean_vrp_output

    # 1. clean_vrp_output must NOT strip real output lines that happen to end with a short command
    assert clean_vrp_output("Status: okq\r\n<R1>", command="q", prompt="<R1>") == "Status: okq"
    assert clean_vrp_output("<R1>display version\r\nVRP 5.130\r\n<R1>", command="display version", prompt="<R1>") == "VRP 5.130"

    # 2. Overlong SB ending with escaped IAC IAC must NOT prematurely end discard on leading SE
    s_iac = VRPTelnetSession()
    chunk1 = bytes([IAC, SB, 24]) + (b"A" * 5000) + bytes([IAC, IAC])
    chunk2 = bytes([SE]) + b"STILL_SB" + bytes([IAC, SE]) + b"<R1>"
    out1, _ = s_iac._strip_and_negotiate_iac(chunk1)
    assert out1 == b""
    assert s_iac._in_sb_discard is True
    out2, _ = s_iac._strip_and_negotiate_iac(chunk2)
    assert out2 == b"<R1>"
    assert s_iac._in_sb_discard is False

    # 3. `undo sysname` updates _known_sysname cleanly without timing out, and leading `#` before `system-view` is skipped
    srv = MockVRPServer(sysname="R9")
    orig_handle = srv._handle

    async def _undo_sysname_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sysname = "R9"
            view = "user"
            writer.write(f"\r\n<{sysname}>".encode())
            await writer.drain()
            while True:
                data = await reader.read(1024)
                if not data:
                    break
                for part in data.decode("utf-8", errors="replace").replace("\r\n", "\r").split("\r")[:-1]:
                    cmd = part.strip()
                    low = cmd.lower()
                    if low in ("system-view", "sys"):
                        if view == "system":
                            writer.write(f"{cmd}\r\nError: Unrecognized command.\r\n[{sysname}]".encode())
                        else:
                            view = "system"
                            writer.write(f"{cmd}\r\n[{sysname}]".encode())
                    elif low == "undo sysname":
                        sysname = "Huawei"
                        writer.write(f"{cmd}\r\n[{sysname}]".encode())
                    elif low == "return":
                        view = "user"
                        writer.write(f"{cmd}\r\n<{sysname}>".encode())
                    else:
                        prompt = f"<{sysname}>" if view == "user" else f"[{sysname}]"
                        writer.write(f"{cmd}\r\n{prompt}".encode())
                    await writer.drain()
        finally:
            writer.close()

    _ = orig_handle
    custom_srv = await asyncio.start_server(_undo_sysname_server, "127.0.0.1", 0)
    port = custom_srv.sockets[0].getsockname()[1]
    sess = VRPTelnetSession(host="127.0.0.1", port=port)
    try:
        res = await sess.push_config(
            commands=["# banner comment", "", "system-view", "undo sysname"],
            save=False,
        )
        assert res.success is True
        assert sess.sysname == "Huawei"
        with pytest.raises(ValueError, match="timeout must be > 0"):
            await sess.execute("display version", timeout=0)
    finally:
        await sess.close()
        custom_srv.close()
        await custom_srv.wait_closed()


async def test_opt_inspector_footer_ipv6_route_and_dedup_checks() -> None:
    from ensp_mcp.inspector import extract_config_section, inspect_device
    from ensp_mcp.models import CommandExecutionResult

    # 1. Trailing VRP summary lines must NOT be parsed as interfaces, and ^down is handled
    out = (
        "Interface                         IP Address/Mask      Physical   Protocol\n"
        "GigabitEthernet0/0/0              10.0.1.1/24          up         up\n"
        "GigabitEthernet0/0/1              10.0.2.1/24          ^down      down\n"
        "The number of interface that is UP in Physical is 1\n"
        "The number of interface that is DOWN in Physical is 1\n"
    )
    ifaces = parse_ip_interface_brief(out)
    assert [i["interface"] for i in ifaces] == ["GigabitEthernet0/0/0", "GigabitEthernet0/0/1"]
    assert ifaces[1]["physical_base"] == "down"
    assert ifaces[1]["physical_flag"] == "^"

    # 2. extract_config_section handles whitespace around `#`
    cfg = "# \nospf 1\n area 0\n # \ninterface GE0/0/0\n#"
    assert "ospf 1" in extract_config_section(cfg, "ospf")
    assert "GE0/0/0" not in extract_config_section(cfg, "ospf")

    # 3. inspect_device deduplicates repeated checks; diagnose_connectivity includes raw_ipv6_route
    fake_sess = Mock()
    fake_sess.host = "127.0.0.1"
    fake_sess.port = 2000
    fake_sess.sysname = "R1"
    fake_sess.execute = AsyncMock(
        return_value=CommandExecutionResult(
            command="display ospf peer brief",
            output="0.0.0.0 GigabitEthernet0/0/0 2.2.2.2 Full",
            prompt="<R1>",
            view="user",
            completed=True,
            has_error=False,
        )
    )
    report = await inspect_device(fake_sess, "R1", checks=["ospf", "OSPF"])
    assert fake_sess.execute.call_count == 1
    assert "ospf" in report["checks"]

    fake_sess.execute = AsyncMock(
        side_effect=[
            CommandExecutionResult(
                command="ping ipv6 -c 3 2001:db8::2",
                output="3 packet(s) transmitted\n0 packet(s) received\n100.00% packet loss",
                prompt="<R1>",
                view="user",
                completed=True,
            ),
            CommandExecutionResult(
                command="display ipv6 routing-table 2001:db8::2",
                output="Routing Table : Public\nDestinations : 1 Routes : 1\n2001:db8::/64 Direct",
                prompt="<R1>",
                view="user",
                completed=True,
            ),
            CommandExecutionResult(
                command="display ip interface brief",
                output="Interface IP Address/Mask Physical Protocol\n",
                prompt="<R1>",
                view="user",
                completed=True,
            ),
            CommandExecutionResult(
                command="display ospf peer brief",
                output="",
                prompt="<R1>",
                view="user",
                completed=True,
            ),
        ]
    )
    diag6 = await diagnose_connectivity(fake_sess, "R1", "2001:db8::2")
    assert "raw_ipv6_route" in diag6
    assert "2001:db8::/64" in diag6["raw_ipv6_route"]


def test_opt_state_store_keeps_newest_history_rows(tmp_path: Path) -> None:
    from ensp_mcp import state_store as ss

    store = StateStore(tmp_path / "hist_prune")
    with patch.object(ss, "MAX_HISTORY_ROWS", 3):
        for i in range(1, 6):
            store.append_history(
                {
                    "seq": i,
                    "timestamp": f"2026-01-01 00:00:0{i}",
                    "device": "R1",
                    "sysname": "R1",
                    "host": "127.0.0.1",
                    "port": 2000,
                    "mode": "exec",
                    "command": f"cmd-{i}",
                }
            )
        rows = store.load_history()
    assert [r["command"] for r in rows] == ["cmd-3", "cmd-4", "cmd-5"]


async def test_opt_topo_utf16_paper_mixed_case_remove_backup_and_ping_validation(tmp_path: Path) -> None:
    from ensp_mcp.topo_manager import _extract_paper_xml_metadata

    # 1. BOM-less UTF-16-LE .topo with trailing <paper> block decodes & strips cleanly
    raw_u16 = (
        '<?xml version="1.0" encoding="UNICODE" ?>\r\n'
        '<topo><devices /><lines /></topo>\r\n'
        '<paper><PaperID>U16-ID</PaperID></paper>\r\n'
    ).encode("utf-16-le")
    meta, stripped = _extract_paper_xml_metadata(raw_u16)
    assert meta["PaperID"] == "U16-ID"
    assert "<paper>" not in stripped.decode("utf-16-le")

    # 2. Mixed-case UUID removal strips connected links
    topo_path = tmp_path / "mixed_case.topo"
    topo_path.write_text(
        '<?xml version="1.0" encoding="UNICODE" ?>\n'
        '<topo>\n'
        '  <devices>\n'
        '    <dev id="AAAA-1111" name="R1" model="AR1220" com_port="2000" cx="100" cy="100">'
        '      <slot number="slot17" isMainBoard="1"><interface sztype="Ethernet" interfacename="GE" count="2"/></slot>'
        '    </dev>\n'
        '    <dev id="BBBB-2222" name="R2" model="AR1220" com_port="2001" cx="300" cy="100">'
        '      <slot number="slot17" isMainBoard="1"><interface sztype="Ethernet" interfacename="GE" count="2"/></slot>'
        '    </dev>\n'
        '  </devices>\n'
        '  <lines>\n'
        '    <line srcDeviceID="aaaa-1111" destDeviceID="bbbb-2222"><interfacePair lineName="Copper" srcIndex="0" tarIndex="0"/></line>\n'
        '  </lines>\n'
        '</topo>\n',
        encoding="utf-8",
    )
    updated = modify_topo_file(topo_path, remove_devices=["R1"])
    assert len(updated.devices) == 1
    assert len(updated.links) == 0

    # 3. ensp_backup_configs fails validation BEFORE creating output_dir
    server.registry.active = None
    server.registry.clear_aliases()
    nonexistent_dir = tmp_path / "should_not_be_created"
    with pytest.raises(ValueError, match="empty"):
        await server.ensp_backup_configs(output_dir=str(nonexistent_dir), devices=[])
    assert not nonexistent_dir.exists()

    # 4. ensp_ping_test rejects multi-device + port combination
    with pytest.raises(ValueError, match="Cannot combine multiple"):
        await server.ensp_ping_test(targets=["10.0.0.1"], devices=["R1", "R2"], port=2000)

    # 5. ensp_diff_configs decodes GB18030 files cleanly without mojibake
    fa = tmp_path / "a.cfg"
    fb = tmp_path / "b.cfg"
    fa.write_bytes("description 核心上联口\n".encode("gb18030"))
    fb.write_bytes("description 核心下联口\n".encode("gb18030"))
    diff = await server.ensp_diff_configs(baseline_path=str(fa), compare_path=str(fb))
    assert "核心上联口" in diff["diff"]
    assert "核心下联口" in diff["diff"]


def test_opt_explainer_prompt_context_bfd_stack_and_interface_name() -> None:
    from ensp_mcp.explainer import _describe_interface

    # Actual prompt_before `[R1-bgp]` classifies `network` as BGP even without prior `bgp` command
    exp = explain_command_sequence(
        ["network 10.0.0.0 24"],
        device_name="R1",
        statuses=[{"prompt_before": "[R1-bgp]", "prompt_after": "[R1-bgp]"}],
    )
    assert exp[0]["category"] == "BGP 动态路由"

    # BFD view stack tracks `quit` back to system-view instead of dropping to user-view
    bfd_exp = explain_command_sequence(
        ["system-view", "bfd 100 bind peer-ip 5.5.5.2", "quit", "ip route-static 0.0.0.0 0 1.1.1.1"],
        device_name="R4",
    )
    assert bfd_exp[2]["view_after"] == "系统视图 [设备名]"
    assert bfd_exp[3]["view_before"] == "系统视图 [设备名]"

    # Stack-Port must not be mislabeled as Serial WAN interface
    assert "串行" not in _describe_interface("Stack-Port0/1")
    assert "串行" in _describe_interface("S2/0/0")




