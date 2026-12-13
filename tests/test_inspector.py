"""Unit tests for Huawei VRP parsers, config diffing, and automated diagnostics."""

from __future__ import annotations

from ensp_mcp.inspector import (
    diagnose_connectivity,
    diff_config_texts,
    extract_config_section,
    inspect_device,
    parse_bgp_peer,
    parse_ip_interface_brief,
    parse_ospf_peer_brief,
    parse_ping_output,
    parse_routing_table,
    parse_version,
    parse_vlan_summary,
    run_ping,
)
from ensp_mcp.telnet_client import VRPTelnetSession
from tests.test_telnet_client import MockVRPServer


def test_vrp_parsers() -> None:
    if_out = """
Interface                         IP Address/Mask      Physical   Protocol
GigabitEthernet0/0/0              10.0.1.1/24          up         up
GigabitEthernet0/0/1              10.0.2.1/24          down       down
NULL0                             unassigned           up         up(s)
"""
    ifaces = parse_ip_interface_brief(if_out)
    assert len(ifaces) == 3
    assert ifaces[0]["up"] is True
    assert ifaces[1]["up"] is False

    rt_out = """
Routing Tables: Public
         Destinations : 2        Routes : 3
Destination/Mask    Proto   Pre  Cost      Flags NextHop         Interface
       10.0.1.0/24  Direct  0    0           D   10.0.1.1        GigabitEthernet0/0/0
       10.0.9.0/24  OSPF    10   2           D   10.0.1.2        GigabitEthernet0/0/0
                    OSPF    10   2           D   10.0.2.2        GigabitEthernet0/0/1
"""
    rt = parse_routing_table(rt_out)
    assert rt["summary"] == {"destinations": 2, "routes": 3}
    assert len(rt["routes"]) == 3
    assert rt["routes"][2]["destination"] == "10.0.9.0/24"

    ospf_out = """
 Area Id          Interface                        Neighbor id      State
 0.0.0.0          GigabitEthernet0/0/0             2.2.2.2          Full
 0.0.0.0          GigabitEthernet0/0/1             3.3.3.3          Init
"""
    peers = parse_ospf_peer_brief(ospf_out)
    assert len(peers) == 2
    assert peers[0]["state"] == "Full"
    assert peers[1]["state"] == "Init"

    bgp_out = """
 BGP local router ID : 1.1.1.1
 Local AS number : 65001
 Total number of peers : 1                 Peers in established state : 1

  Peer            V          AS  MsgRcvd  MsgSent  OutQ  Up/Down       State PrefRcv
  10.0.12.2       4       65002       15       16     0 00:12:34 Established       5
"""
    bgp = parse_bgp_peer(bgp_out)
    assert bgp["local_as"] == "65001"
    assert len(bgp["peers"]) == 1
    assert bgp["peers"][0]["state"] == "Established"
    assert bgp["peers"][0]["pref_rcvd"] == 5

    vlan_out = """
VID  Type    Ports
--------------------------------------------------------------------------------
1    common  UT:GE0/0/1(U)      GE0/0/2(D)
10   common  UT:GE0/0/3(U)      TG:GE0/0/24(U)
"""
    vlans = parse_vlan_summary(vlan_out)
    assert [v["vlan_id"] for v in vlans] == [1, 10]

    ver = parse_version(
        "VRP (R) software, Version 5.130 (AR1220 V200R003C00)\nHuawei AR1220 Router uptime is 1 day"
    )
    assert "5.130" in ver["vrp_version"]
    assert ver["uptime"] == "1 day"

    ping_ok = parse_ping_output(
        "  4 packet(s) transmitted\n  4 packet(s) received\n  0.00% packet loss\n"
        "  round-trip min/avg/max = 10/12/15 ms",
        source_device="R1",
        target_ip="10.0.2.2",
    )
    assert ping_ok.reachable is True
    assert ping_ok.rtt_avg_ms == 12.0


def test_section_extract_and_diff() -> None:
    cfg_a = "#\nsysname R1\n#\nospf 1\n area 0.0.0.0\n#\ninterface GigabitEthernet0/0/0\n ip address 10.0.1.1 24\n#"
    cfg_b = "#\nsysname R1\n#\nospf 1\n area 0.0.0.0\n  network 10.0.1.0 0.0.0.255\n#\ninterface GigabitEthernet0/0/0\n ip address 10.0.1.1 24\n#"
    ospf_only = extract_config_section(cfg_b, "ospf")
    assert "ospf 1" in ospf_only
    assert "GigabitEthernet0/0/0" not in ospf_only

    diff = diff_config_texts(cfg_a, cfg_b, "before", "after")
    assert diff["identical"] is False
    assert diff["added_lines"] == 1
    assert "+  network 10.0.1.0 0.0.0.255" in diff["diff"]


async def test_inspect_ping_and_diagnose_with_mock_server() -> None:
    mock = MockVRPServer(sysname="R1")
    port = await mock.start()
    sess = VRPTelnetSession(host="127.0.0.1", port=port)
    try:
        report = await inspect_device(sess, "R1", checks=["version", "interfaces", "routes", "ospf"])
        assert report["sysname"] == "R1"
        assert len(report["checks"]["interfaces"]["data"]) == 3
        assert report["checks"]["ospf"]["data"][0]["state"] == "Full"

        ok_ping = await run_ping(sess, "R1", "10.0.2.2")
        assert ok_ping.reachable is True
        assert ok_ping.loss_percent == 0.0

        diag = await diagnose_connectivity(sess, "R1", "192.0.2.99")
        assert diag["reachable"] is False
        assert any("UNREACHABLE" in f for f in diag["findings"])
    finally:
        await sess.close()
        await mock.stop()
