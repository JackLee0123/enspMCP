"""Unit tests for the zero-basis Huawei VRP command explainer and history recorder."""

from __future__ import annotations

from pathlib import Path

from ensp_mcp.explainer import (
    CommandHistoryRecorder,
    explain_command_sequence,
    render_beginner_markdown,
    save_markdown_guide,
)


def test_explain_full_ospf_and_vlan_commands() -> None:
    cmds = [
        "system-view",
        "undo info-center enable",
        "sysname R1",
        "vlan batch 10 20",
        "interface GigabitEthernet0/0/0",
        "ip address 10.0.12.1 255.255.255.0",
        "undo shutdown",
        "quit",
        "ospf 1 router-id 1.1.1.1",
        "area 0.0.0.0",
        "network 10.0.12.0 0.0.0.255",
        "return",
        "display ospf peer brief",
        "ping -c 4 10.0.12.2",
        "save",
    ]
    explained = explain_command_sequence(cmds, device_name="R1")
    assert len(explained) == len(cmds)

    # Verify view tracking
    assert explained[0]["view_after"] == "系统视图 [设备名]"
    assert explained[4]["view_after"] == "接口视图 [gigabitethernet0/0/0]"
    assert explained[11]["view_after"] == "用户视图 <设备名>"

    # Verify beginner-friendly parameter translation (CIDR + wildcard mask!)
    ip_item = next(x for x in explained if x["command"].startswith("ip address"))
    assert "/24" in ip_item["beginner_explanation"]

    net_item = next(x for x in explained if x["command"].startswith("network 10.0.12.0"))
    assert "反掩码" in net_item["beginner_explanation"]
    assert "10.0.12.0/24" in net_item["beginner_explanation"]

    # Verify undo generic recursion works on arbitrary commands
    undo_exp = explain_command_sequence(["undo ip route-static 192.168.1.0 24 10.0.0.2"], device_name="R1")
    assert "撤销" in undo_exp[0]["beginner_explanation"]

    md = render_beginner_markdown({"R1": explained})
    assert "0 基础前置小贴士" in md
    assert "第 1 步：`system-view`" in md
    assert "完整可复制指令汇总" in md


def test_history_recorder_and_markdown_export(tmp_path: Path) -> None:
    rec = CommandHistoryRecorder()
    rec.record(
        device="R1",
        sysname="R1",
        host="127.0.0.1",
        port=2000,
        mode="config",
        command="system-view",
    )
    rec.record(
        device="R1",
        sysname="R1",
        host="127.0.0.1",
        port=2000,
        mode="config",
        command="bad-cmd",
        has_error=True,
        error_lines=["Error: Unrecognized command"],
    )
    rec.record(
        device="R1",
        sysname="R1",
        host="127.0.0.1",
        port=2000,
        mode="exec",
        command="display ip interface brief",
    )

    assert len(rec.list_entries()) == 3
    assert len(rec.list_entries(include_failed=False)) == 2
    assert len(rec.list_entries(include_failed=False, include_display=False)) == 1

    out_md = tmp_path / "guide.md"
    saved = save_markdown_guide(out_md, "# test\n")
    assert Path(saved).read_text(encoding="utf-8") == "# test\n"
    assert rec.clear("R1") == 3
    assert len(rec.list_entries()) == 0
