"""Tests for topology hierarchy analysis, Mermaid generation, Server/STA/AP codecs, aliases, and persistence."""

from __future__ import annotations

from pathlib import Path
import pytest

from ensp_mcp import server
from ensp_mcp.state_store import StateStore
from ensp_mcp.topo_analyzer import analyze_topology
from ensp_mcp.topo_manager import create_topo_file, parse_topo_file


def test_server_sta_ap_codecs_and_campus_analysis(tmp_path: Path) -> None:
    topo_file = tmp_path / "campus_wlan.topo"
    topo = create_topo_file(
        output_path=topo_file,
        devices=[
            {"name": "ISP-Cloud", "model": "Cloud", "cx": 400, "cy": 60},
            {"name": "FW1", "model": "USG6000V", "cx": 400, "cy": 160},
            {"name": "Core-SW", "model": "S5700", "cx": 400, "cy": 280},
            {"name": "AC1", "model": "AC6005", "cx": 620, "cy": 280},
            {"name": "Acc-SW1", "model": "S3700", "cx": 260, "cy": 440},
            {"name": "AP1", "model": "AP6050", "cx": 560, "cy": 440, "ap_mac": "00-E0-FC-11-22-33"},
            {"name": "PC1", "model": "PC", "cx": 160, "cy": 580, "ip": "192.168.10.10", "gateway": "192.168.10.1"},
            {"name": "WebSrv", "model": "Server", "cx": 360, "cy": 580, "ip": "192.168.20.100", "gateway": "192.168.20.1", "dns1": "8.8.8.8"},
            {"name": "STA1", "model": "STA", "cx": 560, "cy": 580, "dhcp": True},
        ],
        links=[
            {"src": "ISP-Cloud", "dst": "FW1"},
            {"src": "FW1", "dst": "Core-SW"},
            {"src": "Core-SW", "dst": "AC1"},
            {"src": "Core-SW", "dst": "Acc-SW1"},
            {"src": "Core-SW", "dst": "AP1"},
            {"src": "Acc-SW1", "dst": "PC1"},
            {"src": "Acc-SW1", "dst": "WebSrv"},
            {"src": "AP1", "dst": "STA1"},
        ],
        txttips=[{"content": "VLAN10: Office | VLAN20: Server"}],
    )

    by_name = {d.name: d for d in topo.devices}
    assert by_name["FW1"].role == "防火墙"
    assert by_name["Core-SW"].role == "三层交换机"
    assert by_name["WebSrv"].server_settings is not None
    assert by_name["WebSrv"].server_settings.ipaddr == "192.168.20.100"
    assert by_name["WebSrv"].server_settings.ipv4dns == "8.8.8.8"
    assert by_name["STA1"].sta_settings is not None
    assert by_name["STA1"].sta_settings.dhcp is True
    assert by_name["AP1"].ap_settings is not None
    assert by_name["AP1"].ap_settings.ap_mac == "00-E0-FC-11-22-33"
    assert by_name["AP1"].ap_settings.ap_sn.startswith("2102354483")

    report_md = tmp_path / "topo_report.md"
    analysis = analyze_topology(topo, save_markdown_path=str(report_md))

    assert report_md.is_file()
    assert "flowchart TD" in analysis["mermaid"]
    assert "subgraph edge" in analysis["mermaid"]
    assert "subgraph terminal" in analysis["mermaid"]
    assert "00-E0-FC-11-22-33" in analysis["markdown"]
    assert "192.168.10.0/24" in analysis["markdown"]
    assert "192.168.20.0/24" in analysis["markdown"]
    assert "Topology:" in analysis["ai_context"]
    assert "VLAN10: Office" in analysis["ai_context"]

    # Check inferred layers
    edge_names = {d["name"] for d in analysis["layers"]["edge"]}
    core_names = {d["name"] for d in analysis["layers"]["core"]}
    acc_names = {d["name"] for d in analysis["layers"]["access"]}
    term_names = {d["name"] for d in analysis["layers"]["terminal"]}
    assert {"ISP-Cloud", "FW1"}.issubset(edge_names)
    assert "Core-SW" in core_names
    assert {"Acc-SW1", "AP1"}.issubset(acc_names)
    assert {"PC1", "WebSrv", "STA1"} == term_names


def test_parse_real_local_wlan_example_if_installed() -> None:
    wlan_dir = Path(r"C:\Program Files\Huawei\eNSP\examples")
    if not wlan_dir.is_dir():
        pytest.skip("Local eNSP examples not installed")
    matches = list(wlan_dir.rglob("*Security Authentication.topo"))
    if not matches:
        pytest.skip("WLAN example not present")
    topo = parse_topo_file(matches[0])
    aps = [d for d in topo.devices if d.model.startswith("AP")]
    assert aps and aps[0].ap_settings is not None and aps[0].ap_settings.ap_mac


async def test_aliases_and_persistent_state_restore(tmp_path: Path) -> None:
    state_dir = tmp_path / "persist_box"
    store1 = StateStore(state_dir)
    server.init_persistent_state(store1)

    topo_file = tmp_path / "persisted.topo"
    await server.ensp_create_topology(
        output_path=str(topo_file),
        devices=[{"name": "R1", "model": "AR1220", "com_port": 2000}],
    )
    await server.ensp_manage_aliases(action="set", name="LAB-CORE", port=2055, note="Standalone switch")
    server.history_recorder.record(
        device="R1",
        sysname="R1",
        host="127.0.0.1",
        port=2000,
        mode="config",
        command="sysname R1",
    )

    # Verify alias resolves even without explicit port
    assert server.registry.resolve_target(device="LAB-CORE") == ("127.0.0.1", 2055, "LAB-CORE")

    # Simulate fresh process restart: wipe in-memory objects and re-init from same state_dir
    server.registry.active = None
    server.registry.clear_aliases()
    server.history_recorder.set_persistence_hooks(on_append=None, on_clear=None)
    server.history_recorder.clear()

    store2 = StateStore(state_dir)
    server.init_persistent_state(store2)

    assert server.registry.active is not None
    assert Path(server.registry.active.path) == topo_file.resolve()
    assert server.registry.resolve_target(device="LAB-CORE") == ("127.0.0.1", 2055, "LAB-CORE")
    restored_hist = server.history_recorder.list_entries()
    assert len(restored_hist) == 1
    assert restored_hist[0].command == "sysname R1"

    # Analyze tool works against restored active topology
    mermaid_only = await server.ensp_analyze_topology(report_type="mermaid", direction="LR")
    assert "flowchart LR" in mermaid_only["mermaid"]
