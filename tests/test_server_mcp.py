"""End-to-end tests for FastMCP tool/resource/prompt registration and execution."""

from __future__ import annotations

from pathlib import Path

from ensp_mcp import server
from tests.test_telnet_client import MockVRPServer


async def test_mcp_surface_registration() -> None:
    tools = await server.mcp.list_tools()
    tool_names = {t.name for t in tools}
    expected = {
        "ensp_status",
        "ensp_scan_devices",
        "ensp_open_topology",
        "ensp_list_examples",
        "ensp_start_devices",
        "ensp_stop_devices",
        "ensp_wait_devices_ready",
        "ensp_manage_aliases",
        "ensp_load_topology",
        "ensp_extract_paper",
        "ensp_create_topology",
        "ensp_modify_topology",
        "ensp_analyze_topology",
        "ensp_read_startup_config",
        "ensp_write_startup_config",
        "ensp_parse_exam_result",
        "ensp_exec_command",
        "ensp_push_config",
        "ensp_batch_exec",
        "ensp_save_config",
        "ensp_get_running_config",
        "ensp_manage_sessions",
        "ensp_inspect_device",
        "ensp_ping_test",
        "ensp_backup_configs",
        "ensp_diff_configs",
        "ensp_diagnose_connectivity",
        "ensp_explain_commands",
        "ensp_command_history",
    }
    assert expected.issubset(tool_names)

    resources = await server.mcp.list_resources()
    res_uris = {str(r.uri) for r in resources}
    assert {
        "ensp://status",
        "ensp://topology/active",
        "ensp://topology/analysis",
        "ensp://models",
        "ensp://history",
    }.issubset(res_uris)

    prompts = await server.mcp.list_prompts()
    prompt_names = {p.name for p in prompts}
    assert {
        "ensp_lab_build",
        "ensp_exam_paper",
        "ensp_ospf_troubleshoot",
        "ensp_network_audit",
    }.issubset(prompt_names)


async def test_mcp_tools_end_to_end(tmp_path: Path) -> None:
    r1 = MockVRPServer(sysname="R1")
    r2 = MockVRPServer(sysname="R2")
    p1 = await r1.start()
    p2 = await r2.start()

    try:
        # 1. Create a topology pointing at the two live mock ports
        topo_path = tmp_path / "live_test.topo"
        created = await server.ensp_create_topology(
            output_path=str(topo_path),
            devices=[
                {
                    "name": "R1",
                    "model": "AR1220",
                    "com_port": p1,
                    "startup_config": "#\n sysname R1\n#\nreturn",
                },
                {"name": "R2", "model": "AR1220", "com_port": p2},
            ],
            links=[{"src": "R1", "dst": "R2"}],
        )
        assert len(created["devices"]) == 2

        # 2. Scan each allocated mock port deterministically (never skipped even if ports are >200 apart)
        for p_target, expected_name in ((p1, "R1"), (p2, "R2")):
            scan = await server.ensp_scan_devices(start_port=p_target, end_port=p_target, probe_vrp=True)
            assert scan["discovered_count"] == 1
            assert scan["verified_count"] == 1
            dev_found = scan["devices"][0]
            assert dev_found["sysname"] == expected_name
            assert dev_found["matched_device_name"] == expected_name
            assert dev_found["vrp_verified"] is True

        # 3. Batch exec across all CLI devices in active topology
        batch = await server.ensp_batch_exec(commands="display version")
        assert batch["total"] == 2
        assert batch["succeeded"] == 2

        # 4. Push config & save on R1
        push = await server.ensp_push_config(
            device="R1",
            commands=["interface GigabitEthernet0/0/0", "ip address 10.0.1.1 24", "quit"],
            save=True,
        )
        assert push["success"] is True
        assert push["saved"] is True

        # 5. Get running config filtered by section
        running = await server.ensp_get_running_config(device="R1", section="interface")
        assert "GigabitEthernet0/0/0" in running["config"]

        # 6. Backup configs & diff against offline vrpcfg.zip
        bkp = await server.ensp_backup_configs(output_dir=str(tmp_path / "backups"))
        assert bkp["succeeded"] == 2

        diff = await server.ensp_diff_configs(device="R1", compare_with_startup_vrpcfg=True)
        assert diff["identical"] is False
        assert "GigabitEthernet0/0/0" in diff["diff"]

        # 7. Inspect & batch ping
        insp = await server.ensp_inspect_device(device="R1", checks=["interfaces", "ospf"])
        assert insp["sysname"] == "R1"

        ping = await server.ensp_ping_test(devices=["R1", "R2"], targets=["10.0.2.2"])
        assert ping["total_tests"] == 2
        assert ping["passed"] == 2

        # 8. Zero-basis line-by-line explanation from recorded session history + export to .md
        guide_file = tmp_path / "lab_beginner_guide.md"
        explained = await server.ensp_explain_commands(
            source="history",
            save_markdown_path=str(guide_file),
        )
        assert explained["total_devices"] >= 2
        assert explained["total_commands"] >= 6
        assert "0 基础前置小贴士" in explained["markdown"]
        assert "system-view" in explained["markdown"]
        assert "GigabitEthernet0/0/0" in explained["markdown"]
        assert guide_file.is_file()

        # Also test explaining offline startup config (vrpcfg.zip) & clearing history
        startup_exp = await server.ensp_explain_commands(source="startup_config", device="R1")
        assert startup_exp["total_commands"] >= 1
        cleared = await server.ensp_command_history(action="clear")
        assert cleared["cleared_count"] >= 6

        # 9. Close all sessions cleanly
        closed = await server.ensp_manage_sessions(action="close_all")
        assert closed["closed_count"] == 2
    finally:
        await server.session_pool.close_all()
        server.history_recorder.clear()
        server.registry.active = None
        await r1.stop()
        await r2.stop()


def test_cli_args_and_http_transport_security() -> None:
    import pytest

    # Defaults to stdio
    args_default = server.parse_cli_args([])
    assert args_default.transport == "stdio"

    # Local streamable-http and sse parse cleanly
    args_http = server.parse_cli_args(["--transport", "streamable-http", "--port", "8765"])
    assert args_http.transport == "streamable-http"
    assert args_http.host == "127.0.0.1"
    assert args_http.port == 8765

    args_sse = server.parse_cli_args(["--transport", "sse", "--host", "localhost", "--port", "9001"])
    assert args_sse.transport == "sse"
    assert args_sse.port == 9001

    # Non-loopback host rejected by default unless --allow-remote is passed
    with pytest.raises(ValueError, match="non-loopback"):
        server.parse_cli_args(["--transport", "streamable-http", "--host", "0.0.0.0"])

    args_remote = server.parse_cli_args(
        ["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"]
    )
    assert args_remote.host == "0.0.0.0"

    # Invalid port rejected
    with pytest.raises(ValueError, match="Invalid --port"):
        server.parse_cli_args(["--transport", "streamable-http", "--port", "70000"])

    # Verify MCPServer ASGI apps build cleanly for both HTTP transports
    assert server.mcp.streamable_http_app(streamable_http_path="/mcp", host="127.0.0.1") is not None
    assert server.mcp.sse_app(sse_path="/sse", host="127.0.0.1") is not None

