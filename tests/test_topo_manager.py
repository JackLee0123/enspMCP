"""Unit tests for eNSP `.topo` XML parsing, generation, modification, and `vrpcfg.zip`."""

from __future__ import annotations

from pathlib import Path
import pytest

from ensp_mcp.topo_manager import (
    TopologyRegistry,
    create_topo_file,
    modify_topo_file,
    parse_topo_file,
    read_vrpcfg,
    write_vrpcfg,
)


def test_create_parse_modify_topo_and_vrpcfg(tmp_path: Path) -> None:
    topo_file = tmp_path / "ospf_lab.topo"
    created = create_topo_file(
        output_path=topo_file,
        devices=[
            {
                "name": "R1",
                "model": "AR1220",
                "startup_config": "#\nsysname R1\n#\ninterface GigabitEthernet0/0/0\n ip address 10.0.12.1 24\n#\nreturn",
            },
            {"name": "R2", "model": "AR2220"},
            {"name": "LSW1", "model": "S5700"},
            {
                "name": "PC1",
                "model": "PC",
                "ip": "192.168.10.10",
                "mask": "255.255.255.0",
                "gateway": "192.168.10.1",
            },
        ],
        links=[
            {"src": "R1", "dst": "R2", "src_interface": "GE0/0/0", "dst_interface": "GE0/0/0"},
            {"src": "R2", "dst": "LSW1", "src_interface": "auto", "dst_interface": "GE0/0/1"},
            {"src": "LSW1", "dst": "PC1", "src_interface": "GE0/0/2", "dst_interface": "auto"},
        ],
        txttips=[{"content": "Area 0 Backbone"}],
        layout="ring",
    )

    assert topo_file.is_file()
    raw_head = topo_file.read_bytes()[:40]
    assert raw_head.startswith(b'<?xml version="1.0" encoding="UNICODE"')

    assert len(created.devices) == 4
    assert len(created.links) == 3
    assert len(created.txttips) == 1

    r1 = next(d for d in created.devices if d.name == "R1")
    r2 = next(d for d in created.devices if d.name == "R2")
    lsw1 = next(d for d in created.devices if d.name == "LSW1")
    pc1 = next(d for d in created.devices if d.name == "PC1")

    assert r1.com_port == 2000
    assert r2.com_port == 2001
    assert lsw1.com_port == 2002
    assert pc1.com_port == 0
    assert pc1.pc_settings is not None
    assert pc1.pc_settings.ip == "192.168.10.10"
    assert pc1.pc_settings.gateway == "192.168.10.1"
    assert r1.has_vrpcfg is True

    # Read & write vrpcfg.zip
    cfg = read_vrpcfg(topo_file, "R1")
    assert "sysname R1" in cfg["content"]
    write_vrpcfg(topo_file, "R2", "#\nsysname R2\n#\nreturn\n")
    cfg2 = read_vrpcfg(topo_file, "R2")
    assert "sysname R2" in cfg2["content"]

    # Modify topology: add PC2, link LSW1->PC2, update PC1 IP, then remove R1
    updated = modify_topo_file(
        topo_file,
        add_devices=[{"name": "PC2", "model": "PC", "ip": "192.168.10.20", "gateway": "192.168.10.1"}],
        add_links=[{"src": "LSW1", "dst": "PC2", "src_interface": "GE0/0/3", "dst_interface": "auto"}],
        update_pc_settings=[{"name": "PC1", "ip": "192.168.10.11"}],
        remove_devices=["R1"],
    )
    names = {d.name for d in updated.devices}
    assert "R1" not in names
    assert "PC2" in names
    pc1_new = next(d for d in updated.devices if d.name == "PC1")
    assert pc1_new.pc_settings is not None and pc1_new.pc_settings.ip == "192.168.10.11"
    # Link R1-R2 was removed, LSW1-PC2 was added -> 3 links remain
    assert len(updated.links) == 3

    # Registry target resolution
    reg = TopologyRegistry()
    reg.load(topo_file)
    assert reg.resolve_target(device="R2") == ("127.0.0.1", 2001, "R2")
    assert reg.resolve_target(port=2002) == ("127.0.0.1", 2002, "LSW1")
    assert reg.resolve_target(device="127.0.0.1:2099") == ("127.0.0.1", 2099, "127.0.0.1:2099")
    with pytest.raises(ValueError, match="com_port=0"):
        reg.resolve_target(device="PC1")


def test_parse_real_local_ensp_example_if_installed() -> None:
    sample = Path(r"C:\Program Files\Huawei\eNSP\examples\2-1Single-Area OSPF\2-1Single-Area OSPF.topo")
    if not sample.is_file():
        pytest.skip("Local Huawei eNSP examples not installed")
    topo = parse_topo_file(sample)
    assert len(topo.devices) == 4
    assert len(topo.links) == 3
    r1 = next(d for d in topo.devices if d.name == "R1")
    assert r1.com_port == 2000
    assert r1.has_vrpcfg is True
    cfg = read_vrpcfg(sample, "R1")
    assert "sysname R1" in cfg["content"]
