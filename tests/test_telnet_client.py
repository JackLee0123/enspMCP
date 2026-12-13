"""Async unit tests for the pure-Python Huawei VRP Telnet client."""

from __future__ import annotations

import asyncio
import pytest

from ensp_mcp.telnet_client import (
    DO,
    IAC,
    OPT_ECHO,
    OPT_SGA,
    SB,
    SE,
    WILL,
    TelnetSessionPool,
    VRPTelnetSession,
    clean_vrp_output,
    detect_prompt,
    detect_vrp_errors,
    extract_sysname,
)


class MockVRPServer:
    """Lightweight asyncio Telnet server emulating a Huawei eNSP VRP router."""

    def __init__(self, sysname: str = "R1") -> None:
        self.sysname = sysname
        self.view = "user"  # "user", "system", "interface"
        self.iface = ""
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.saved_count: int = 0
        self.received_commands: list[str] = []

    def _prompt(self) -> str:
        if self.view == "user":
            return f"<{self.sysname}>"
        if self.view == "interface":
            return f"[{self.sysname}-{self.iface}]"
        return f"[{self.sysname}]"

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sock = self.server.sockets[0]
        self.port = sock.getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # Send RFC 854 IAC negotiation + initial wake banner
            writer.write(
                bytes([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, DO, OPT_SGA, IAC, SB, 24, 1, IAC, SE])
                + b"\r\nPlease Press ENTER.\r\n"
            )
            await writer.drain()

            buf = bytearray()
            woke = False
            awaiting_save_confirm = False
            awaiting_save_filename = False
            awaiting_more_page = False

            while True:
                chunk = await reader.read(1024)
                if not chunk:
                    break

                # Strip incoming IAC bytes
                i = 0
                clean = bytearray()
                while i < len(chunk):
                    if chunk[i] == IAC and i + 2 < len(chunk):
                        i += 3
                    else:
                        clean.append(chunk[i])
                        i += 1

                if awaiting_more_page and b" " in clean:
                    awaiting_more_page = False
                    writer.write(
                        b"\x1b[42D                                          \x1b[42D"
                        b"interface GigabitEthernet0/0/1\r\n"
                        b" ip address 10.0.2.1 255.255.255.0\r\n"
                        b"#\r\nreturn\r\n"
                        + self._prompt().encode()
                    )
                    await writer.drain()
                    continue

                buf.extend(clean)
                while b"\n" in buf or b"\r" in buf:
                    # Extract a line
                    sep_idx = min(
                        (idx for idx in (buf.find(b"\r"), buf.find(b"\n")) if idx != -1)
                    )
                    line = bytes(buf[:sep_idx]).decode("utf-8", errors="replace").strip()
                    # Consume \r\n
                    drop = sep_idx + 1
                    if drop < len(buf) and buf[sep_idx] == 13 and buf[drop] == 10:
                        drop += 1
                    del buf[:drop]

                    if not woke:
                        woke = True
                        writer.write(b"\r\n" + self._prompt().encode())
                        await writer.drain()
                        continue

                    if awaiting_save_confirm:
                        awaiting_save_confirm = False
                        if line.lower().startswith("y"):
                            awaiting_save_filename = True
                            writer.write(
                                f"{line}\r\nPlease input the file name(*.cfg, *.zip)[vrpcfg.zip]:".encode()
                            )
                        else:
                            writer.write(b"\r\n" + self._prompt().encode())
                        await writer.drain()
                        continue

                    if awaiting_save_filename:
                        awaiting_save_filename = False
                        self.saved_count += 1
                        writer.write(
                            b"\r\nSave the configuration successfully.\r\n"
                            + self._prompt().encode()
                        )
                        await writer.drain()
                        continue

                    if not line:
                        writer.write(b"\r\n" + self._prompt().encode())
                        await writer.drain()
                        continue

                    self.received_commands.append(line)
                    resp, more = self._dispatch(line)
                    if resp == "__SAVE__":
                        awaiting_save_confirm = True
                        writer.write(
                            b"save\r\nThe current configuration will be written to the device.\r\n"
                            b"Are you sure to continue?[Y/N]:"
                        )
                        await writer.drain()
                    elif more:
                        awaiting_more_page = True
                        writer.write(resp.encode())
                        await writer.drain()
                    else:
                        writer.write(resp.encode() + self._prompt().encode())
                        await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _dispatch(self, cmd: str) -> tuple[str, bool]:
        low = cmd.lower()
        if low in ("system-view", "sys"):
            self.view = "system"
            return f"{cmd}\r\nEnter system view, return user view with Ctrl+Z.\r\n", False
        if low == "return":
            self.view = "user"
            self.iface = ""
            return f"{cmd}\r\n", False
        if low == "quit":
            if self.view == "interface":
                self.view = "system"
                self.iface = ""
            elif self.view == "system":
                self.view = "user"
            return f"{cmd}\r\n", False
        if low.startswith("sysname ") and self.view == "system":
            self.sysname = cmd.split(None, 1)[1].strip()
            return f"{cmd}\r\n", False
        if low.startswith("interface ") and self.view in ("system", "interface"):
            self.view = "interface"
            self.iface = cmd.split(None, 1)[1].strip()
            return f"{cmd}\r\n", False
        if low.startswith("ip address ") and self.view == "interface":
            return f"{cmd}\r\n", False
        if low == "save":
            return "__SAVE__", False
        if low == "display current-configuration":
            page1 = (
                f"{cmd}\r\n"
                "#\r\n"
                f" sysname {self.sysname}\r\n"
                "#\r\n"
                "interface GigabitEthernet0/0/0\r\n"
                " ip address 10.0.1.1 255.255.255.0\r\n"
                "#\r\n"
                "  ---- More ----"
            )
            return page1, True
        if low == "display version":
            return (
                f"{cmd}\r\n"
                "Huawei Versatile Routing Platform Software\r\n"
                "VRP (R) software, Version 5.130 (AR2220 V200R003C00)\r\n"
                "Huawei AR2220 Router uptime is 0 week, 0 day, 1 hour, 15 minutes\r\n",
                False,
            )
        if low == "display ip interface brief":
            return (
                f"{cmd}\r\n"
                "Interface                         IP Address/Mask      Physical   Protocol\r\n"
                "GigabitEthernet0/0/0              10.0.1.1/24          up         up\r\n"
                "GigabitEthernet0/0/1              10.0.2.1/24          up         up\r\n"
                "LoopBack0                         1.1.1.1/32           up         up(s)\r\n",
                False,
            )
        if low.startswith("display ip routing-table"):
            return (
                f"{cmd}\r\n"
                "Route Flags: R - relay, D - download to fib\r\n"
                "Routing Tables: Public\r\n"
                "         Destinations : 3        Routes : 3\r\n"
                "Destination/Mask    Proto   Pre  Cost      Flags NextHop         Interface\r\n"
                "       10.0.1.0/24  Direct  0    0           D   10.0.1.1        GigabitEthernet0/0/0\r\n"
                "       10.0.2.0/24  Direct  0    0           D   10.0.2.1        GigabitEthernet0/0/1\r\n"
                "       10.0.3.0/24  OSPF    10   2           D   10.0.2.2        GigabitEthernet0/0/1\r\n",
                False,
            )
        if low == "display ospf peer brief":
            return (
                f"{cmd}\r\n"
                "  OSPF Process 1 with Router ID 1.1.1.1\r\n"
                "                   Peer Statistic Information\r\n"
                " Area Id          Interface                        Neighbor id      State\r\n"
                " 0.0.0.0          GigabitEthernet0/0/1             2.2.2.2          Full\r\n",
                False,
            )
        if low.startswith("ping "):
            target = cmd.split()[-1]
            if target == "192.0.2.99":
                return (
                    f"{cmd}\r\n"
                    f"  PING {target}: 56  data bytes, press CTRL_C to break\r\n"
                    "    Request time out\r\n"
                    f"  --- {target} ping statistics ---\r\n"
                    "    3 packet(s) transmitted\r\n"
                    "    0 packet(s) received\r\n"
                    "    100.00% packet loss\r\n",
                    False,
                )
            return (
                f"{cmd}\r\n"
                f"  PING {target}: 56  data bytes, press CTRL_C to break\r\n"
                f"    Reply from {target}: bytes=56 Sequence=1 ttl=255 time=10 ms\r\n"
                f"  --- {target} ping statistics ---\r\n"
                "    4 packet(s) transmitted\r\n"
                "    4 packet(s) received\r\n"
                "    0.00% packet loss\r\n"
                "    round-trip min/avg/max = 10/12/15 ms\r\n",
                False,
            )
        return (
            f"{cmd}\r\n"
            "                 ^\r\n"
            "Error: Unrecognized command found at '^' position.\r\n",
            False,
        )


def test_prompt_and_error_helpers() -> None:
    assert detect_prompt("\r\n<R1>") == ("<R1>", "user")
    assert detect_prompt("\r\n[R1-GigabitEthernet0/0/0]") == ("[R1-GigabitEthernet0/0/0]", "system")
    assert detect_prompt("Are you sure?[Y/N]") == ("", "unknown")
    assert extract_sysname("<R1>") == "R1"
    assert extract_sysname("[~CE1-ospf-1]") == "CE1"
    assert detect_vrp_errors("Error: Unrecognized command found at '^' position.")
    assert not detect_vrp_errors("Info: The max number of VTY users is 5.")
    cleaned = clean_vrp_output(
        "display version\r\n\x1b[32mVRP 5.130\x1b[0m\r\n<R1>",
        command="display version",
        prompt="<R1>",
    )
    assert cleaned == "VRP 5.130"


async def test_vrp_telnet_session_full_flow() -> None:
    mock = MockVRPServer(sysname="R1")
    port = await mock.start()
    pool = TelnetSessionPool()
    try:
        sess = pool.get_session("127.0.0.1", port)
        await sess.connect()
        assert sess.sysname == "R1"
        assert sess.view == "user"

        # Multi-page command with ---- More ----
        cfg_res = await sess.execute("display current-configuration")
        assert not cfg_res.has_error
        assert "GigabitEthernet0/0/0" in cfg_res.output
        assert "GigabitEthernet0/0/1" in cfg_res.output
        assert "More" not in cfg_res.output

        # Push config + rename + save
        push_res = await sess.push_config(
            commands=[
                "sysname CORE-R1",
                "interface GigabitEthernet0/0/0",
                "ip address 10.10.10.1 255.255.255.0",
                "quit",
            ],
            target_label="R1",
            save=True,
        )
        assert push_res.success
        assert push_res.saved
        assert push_res.sysname == "CORE-R1"
        assert mock.saved_count == 1

        # Error detection on bad command
        bad_res = await sess.execute("display invalid-xyz")
        assert bad_res.has_error
        assert any("Unrecognized command" in e for e in bad_res.error_lines)

        assert len(pool.list_sessions()) == 1
        assert await pool.close_all() == 1
        assert len(pool.list_sessions()) == 0
    finally:
        await mock.stop()
