"""Pure-Python asyncio Telnet client tailored for Huawei eNSP VRP devices.

Implements:
- Stateful RFC 854 IAC option negotiation (no duplicate replies, handles escaped IAC IAC in SB)
- Incremental UTF-8/configurable console decoding across TCP packet boundaries
- Strict Huawei VRP prompt detection (excludes `[V200R003C00]` headers, supports hyphenated sysnames)
- Cursor-based pagination (`---- More ----`) for arbitrarily many short pages
- Strict completion/timeout detection (never reports timeout as success)
- Per-endpoint serialized locks across session close/recreate and multi-command batches
- Real-time command execution audit hook for accurate history recording
"""

from __future__ import annotations

import asyncio
import codecs
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from ensp_mcp.models import CommandExecutionResult, ConfigPushResult

# Telnet RFC 854 constants
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
OPT_ECHO = 1
OPT_SGA = 3
MAX_IAC_BUF = 4096

# Huawei VRP prompt & interactive patterns
USER_PROMPT_RE = re.compile(r"(?:^|\n)[ \t]*((?:HRP_[MS])?<[^<>\r\n]{1,64}>)\s*$")
SYS_PROMPT_RE = re.compile(r"(?:^|\n)[ \t]*((?:HRP_[MS])?\[[^\[\]\r\n]{1,80}\])\s*$")
VRP_VERSION_HEADER_RE = re.compile(r"^\[V\d+R\d+[A-Z0-9_-]*\]$", re.IGNORECASE)
NON_PROMPT_BRACKET_RE = re.compile(
    r"^\[(?:[Yy]/[Nn]|OK|FAIL|FAILED|ERROR|INFO|WARN|WARNING|DONE|PASS|TRUE|FALSE|"
    r"Configuration|Config|Notice|Debug|Alert|Critical|.*\.(?:cfg|zip|cc|bin|pat|txt|log))\]$",
    re.IGNORECASE,
)
NON_PROMPT_ANGLE_RE = re.compile(
    r"^<(?:/?(?:html|head|body|div|span|p|br|xml|topo|dev|script|style|table|tr|td)|!--.*--|\?xml.*)>$",
    re.IGNORECASE,
)
SUBVIEW_SUFFIX_RE = re.compile(
    r"^(?:GigabitEthernet|Ethernet|XGigabitEthernet|10GE|40GE|100GE|Serial|LoopBack|Vlanif|"
    r"Eth-Trunk|Ip-Trunk|Null|Tunnel|Cellular|Dialer|Virtual-Template|MEth|GE|Eth|"
    r"ospf|bgp|rip|isis|vlan|acl|aaa|ui-|ip-pool|pool|port-group|zone|policy|wlan|ap-|vrrp|diagnose|"
    r"l2vpn|mpls|bfd|nat|ike|ipsec|route-policy|traffic|qos|stp|mst-region|igmp|pim|"
    r"dhcp|radius|hwtacacs|pki|ssh|snmp|security-policy|cpu-defend|nqa|efm|cfm|e-trunk|"
    r"multicast|dns|ntp|netstream|info-center|l2-topology|vsi|bridge-domain|evpn)(?:[-/\d.].*|$)",
    re.IGNORECASE,
)

MORE_RE = re.compile(r"-{2,}\s*More\s*-{2,}", re.IGNORECASE)
CONFIRM_RE = re.compile(
    r"(?:\[Y/N\]|\[y/n\]|\(y/n\)|Are you sure to continue\??|Change now\?\s*\[Y/N\])\s*:?\s*$",
    re.IGNORECASE,
)
FILENAME_PROMPT_RE = re.compile(
    r"Please input the file name\([^)]+\)\s*(?:\[[^\]]+\])?\s*:?\s*$",
    re.IGNORECASE,
)
PRESS_ENTER_RE = re.compile(
    r"Please Press ENTER|Press ENTER to get started|press any key to log on|console time out",
    re.IGNORECASE,
)
USERNAME_RE = re.compile(r"(?:^|\n)\s*Username\s*:\s*$", re.IGNORECASE)
PASSWORD_RE = re.compile(r"(?:^|\n)\s*Password\s*:\s*$", re.IGNORECASE)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[=>]")

VRP_ERROR_PATTERNS = (
    re.compile(r"^\s*Error\s*:", re.IGNORECASE),
    re.compile(r"Unrecognized command found at", re.IGNORECASE),
    re.compile(r"Wrong parameter found at", re.IGNORECASE),
    re.compile(r"Incomplete command found at", re.IGNORECASE),
    re.compile(r"Too many parameters found at", re.IGNORECASE),
    re.compile(r"Ambiguous command found at", re.IGNORECASE),
)

SAVE_FAIL_PATTERNS = (
    re.compile(r"Error\s*:", re.IGNORECASE),
    re.compile(r"Failed\s+to\s+save|Save.*failed", re.IGNORECASE),
    re.compile(
        r"\bnot\s+(?:be\s+)?saved\b|could\s+not\s+be\s+saved|cannot\s+(?:be\s+)?saved|"
        r"unable\s+to\s+save|cancel(?:led|ed)?|abort(?:ed)?",
        re.IGNORECASE,
    ),
)

SAVE_SUCCESS_PATTERNS = (
    re.compile(r"Save\s+the\s+configuration\s+successfully", re.IGNORECASE),
    re.compile(r"Configuration\s+(?:has\s+been\s+|is\s+)?saved\s+successfully", re.IGNORECASE),
    re.compile(r"Saved\s+the\s+current\s+configuration\s+to\s+mainboard\s+device\s+successfully", re.IGNORECASE),
)

VALID_AUTO_CONFIRM = {"Y", "N", "y", "n"}

CommandAuditCallback = Callable[[dict[str, Any]], None]


class VRPTelnetError(RuntimeError):
    """Raised when a VRP Telnet connection or command fails."""


def validate_auto_confirm(auto_confirm: str | None) -> str | None:
    """Validate `auto_confirm` strictly to None or Y/N."""
    if auto_confirm is None:
        return None
    val = auto_confirm.strip()
    if val not in VALID_AUTO_CONFIRM:
        raise ValueError(
            f"Invalid auto_confirm value '{auto_confirm}'. Must be 'Y', 'N', or None."
        )
    return val.upper()


def _strip_prompt_wrappers(prompt: str) -> tuple[str, Literal["user", "system", "unknown"]]:
    p = prompt.strip()
    m = re.search(r"<([^<>]+)>", p)
    if m:
        return m.group(1).strip(), "user"
    m = re.search(r"\[([^\[\]]+)\]", p)
    if m:
        return m.group(1).strip().lstrip("~*"), "system"
    return "", "unknown"


def extract_sysname(prompt: str, known_sysname: str = "") -> str:
    """Extract the base sysname from a Huawei VRP prompt, preserving hyphenated hostnames.

    Examples:
        `<Core-SW1>` -> `Core-SW1`
        `[Core-SW1]` -> `Core-SW1`
        `[Core-SW1-GigabitEthernet0/0/0]` -> `Core-SW1`
        `[~CE1-ospf-1]` -> `CE1`
        `HRP_M<USG6000V1>` -> `USG6000V1`
    """
    inner, view = _strip_prompt_wrappers(prompt)
    if not inner:
        return ""
    if view == "user":
        return inner

    # In system/sub-view: prefer matching known_sysname first
    if known_sysname:
        if inner == known_sysname:
            return known_sysname
        if inner.startswith(known_sysname + "-"):
            return known_sysname

    # Scan hyphen split points to see if the trailing segment is a known VRP sub-view keyword
    idx = inner.find("-")
    while idx != -1:
        suffix = inner[idx + 1 :]
        if SUBVIEW_SUFFIX_RE.match(suffix):
            return inner[:idx]
        idx = inner.find("-", idx + 1)

    return inner


def is_subview_prompt(prompt: str, known_sysname: str = "") -> bool:
    """Return True if a system-view prompt represents a nested sub-view (e.g. interface/ospf)."""
    inner, view = _strip_prompt_wrappers(prompt)
    if view != "system" or not inner:
        return False
    base = extract_sysname(prompt, known_sysname=known_sysname)
    return bool(base) and inner != base


def detect_prompt(
    text: str,
    expected_sysname: str = "",
    allowed_sysnames: set[str] | None = None,
) -> tuple[str, Literal["user", "system", "unknown"]]:
    """Detect whether the trailing buffer ends with a genuine Huawei VRP user or system prompt.

    When `expected_sysname` or `allowed_sysnames` is provided on an already-established session,
    brackets whose base does not match the known device identity (e.g. `[SomeHeader]`) are rejected.
    """
    tail = text[-300:] if len(text) > 300 else text
    tail_clean = ANSI_ESCAPE_RE.sub("", tail).replace("\r", "")

    allowed: set[str] = set()
    if expected_sysname:
        allowed.add(expected_sysname.lower())
    if allowed_sysnames:
        allowed.update(s.lower() for s in allowed_sysnames if s)

    m_user = USER_PROMPT_RE.search(tail_clean)
    if m_user:
        candidate = m_user.group(1).strip()
        if NON_PROMPT_ANGLE_RE.match(candidate):
            return "", "unknown"
        if allowed:
            base = extract_sysname(candidate).lower()
            if base not in allowed:
                return "", "unknown"
        return candidate, "user"

    m_sys = SYS_PROMPT_RE.search(tail_clean)
    if m_sys:
        candidate = m_sys.group(1).strip()
        if NON_PROMPT_BRACKET_RE.match(candidate):
            return "", "unknown"
        if VRP_VERSION_HEADER_RE.match(candidate):
            return "", "unknown"
        if allowed:
            base = extract_sysname(candidate, known_sysname=expected_sysname).lower()
            if base not in allowed:
                return "", "unknown"
        return candidate, "system"

    return "", "unknown"


def apply_backspaces(text: str) -> str:
    """Apply ASCII backspace characters (`\\x08`) to reconstruct terminal text."""
    out: list[str] = []
    for ch in text:
        if ch == "\x08":
            if out and out[-1] != "\n":
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def clean_vrp_output(raw: str, command: str = "", prompt: str = "") -> str:
    """Clean raw VRP Telnet output: strip ANSI, pager noise, echoed command, and trailing prompt."""
    text = ANSI_ESCAPE_RE.sub("", raw)
    text = MORE_RE.sub("", text)
    text = apply_backspaces(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    lines = text.split("\n")

    cmd_stripped = command.strip()
    while lines and not lines[0].strip():
        lines.pop(0)
    if cmd_stripped and lines:
        first = lines[0].strip()
        if first == cmd_stripped:
            lines.pop(0)
        elif first.endswith(cmd_stripped):
            prefix = first[: -len(cmd_stripped)].rstrip()
            if prefix and detect_prompt(prefix)[1] != "unknown":
                lines.pop(0)

    while lines and not lines[-1].strip():
        lines.pop()
    if lines:
        last = lines[-1].strip()
        if (prompt and last == prompt) or detect_prompt(last)[1] != "unknown":
            lines.pop()

    while lines and not lines[-1].strip():
        lines.pop()

    return "\n".join(line.rstrip() for line in lines)


def detect_vrp_errors(output: str) -> list[str]:
    """Return lines in VRP output that indicate command syntax or execution errors."""
    errors: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if any(pat.search(stripped) for pat in VRP_ERROR_PATTERNS):
            errors.append(stripped)
    return errors


@dataclass
class VRPTelnetSession:
    """Async Telnet session for a single Huawei eNSP VRP device console."""

    host: str = "127.0.0.1"
    port: int = 2000
    connect_timeout: float = 5.0
    username: str | None = None
    password: str | None = None
    encoding: str = "utf-8"
    line_ending: str = "\r"
    device_label: str = ""
    on_command: CommandAuditCallback | None = field(default=None, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    _reader: asyncio.StreamReader | None = field(default=None, init=False, repr=False)
    _writer: asyncio.StreamWriter | None = field(default=None, init=False, repr=False)
    _iac_buf: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _in_sb_discard: bool = field(default=False, init=False, repr=False)
    _remote_will: set[int] = field(default_factory=set, init=False, repr=False)
    _local_will: set[int] = field(default_factory=set, init=False, repr=False)
    _decoder: codecs.IncrementalDecoder = field(init=False, repr=False)
    _last_prompt: str = field(default="", init=False)
    _last_view: Literal["user", "system", "unknown"] = field(default="unknown", init=False)
    _known_sysname: str = field(default="", init=False)
    _state: Literal["disconnected", "connected", "auth_required", "desynced"] = field(
        default="disconnected", init=False
    )
    _connected_at: float = field(default=0.0, init=False)
    _last_used_at: float = field(default=0.0, init=False)

    def __post_init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")

    @property
    def is_connected(self) -> bool:
        return (
            self._writer is not None
            and not self._writer.is_closing()
            and self._reader is not None
            and not self._reader.at_eof()
        )

    @property
    def sysname(self) -> str:
        return self._known_sysname or extract_sysname(self._last_prompt)

    @property
    def prompt(self) -> str:
        return self._last_prompt

    @property
    def view(self) -> Literal["user", "system", "unknown"]:
        return self._last_view

    @property
    def state(self) -> str:
        return self._state

    def _update_prompt_state(self, prompt: str, view: Literal["user", "system", "unknown"]) -> None:
        self._last_prompt = prompt
        self._last_view = view
        if prompt:
            if view == "user":
                self._known_sysname = extract_sysname(prompt)
            else:
                extracted = extract_sysname(prompt, known_sysname=self._known_sysname)
                if extracted:
                    self._known_sysname = extracted

    def _strip_and_negotiate_iac(self, data: bytes) -> tuple[bytes, bytes]:
        """Stateful RFC 854 IAC parser (tracks option states & handles escaped IAC IAC in SB)."""
        buf = bytes(self._iac_buf) + data
        self._iac_buf.clear()

        payload = bytearray()
        replies = bytearray()
        i = 0
        n = len(buf)

        while i < n:
            if self._in_sb_discard:
                # Stay in discard mode across chunks until unescaped IAC SE arrives
                found_se = False
                while i < n:
                    if buf[i] == IAC:
                        if i + 1 >= n:
                            self._iac_buf.append(IAC)
                            i = n
                            break
                        if buf[i + 1] == IAC:
                            i += 2
                            continue
                        if buf[i + 1] == SE:
                            i += 2
                            self._in_sb_discard = False
                            found_se = True
                            break
                    i += 1
                if not found_se:
                    break
                continue

            b = buf[i]
            if b != IAC:
                payload.append(b)
                i += 1
                continue

            if i + 1 >= n:
                self._iac_buf.extend(buf[i:])
                break

            cmd = buf[i + 1]
            if cmd == IAC:
                payload.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= n:
                    self._iac_buf.extend(buf[i:])
                    break
                opt = buf[i + 2]
                if cmd == DO:
                    if opt == OPT_SGA:
                        if opt not in self._local_will:
                            self._local_will.add(opt)
                            replies.extend((IAC, WILL, opt))
                    else:
                        if opt in self._local_will:
                            self._local_will.discard(opt)
                        replies.extend((IAC, WONT, opt))
                elif cmd == DONT:
                    if opt in self._local_will:
                        self._local_will.discard(opt)
                        replies.extend((IAC, WONT, opt))
                elif cmd == WILL:
                    if opt in (OPT_ECHO, OPT_SGA):
                        if opt not in self._remote_will:
                            self._remote_will.add(opt)
                            replies.extend((IAC, DO, opt))
                    else:
                        if opt in self._remote_will:
                            self._remote_will.discard(opt)
                        replies.extend((IAC, DONT, opt))
                elif cmd == WONT:
                    if opt in self._remote_will:
                        self._remote_will.discard(opt)
                        replies.extend((IAC, DONT, opt))
                i += 3
            elif cmd == SB:
                end_idx = -1
                j = i + 2
                while j < n:
                    if buf[j] == IAC:
                        if j + 1 >= n:
                            break
                        if buf[j + 1] == IAC:
                            j += 2
                            continue
                        if buf[j + 1] == SE:
                            end_idx = j + 2
                            break
                    j += 1
                if end_idx == -1:
                    rem = buf[i:]
                    if len(rem) <= MAX_IAC_BUF:
                        self._iac_buf.extend(rem)
                    else:
                        # Overlong SB: enter persistent discard mode until IAC SE arrives.
                        # Only carry a trailing IAC if an odd number of IAC bytes terminate the chunk
                        # (even count means escaped IAC IAC data, not a pending IAC SE prefix).
                        self._in_sb_discard = True
                        trailing_iacs = 0
                        k = len(rem) - 1
                        while k >= 0 and rem[k] == IAC:
                            trailing_iacs += 1
                            k -= 1
                        if trailing_iacs % 2 == 1:
                            self._iac_buf.append(IAC)
                    break
                i = end_idx
            else:
                i += 2

        return bytes(payload), bytes(replies)

    async def _send_raw(self, data: bytes) -> None:
        if not self._writer or self._writer.is_closing():
            self._state = "disconnected"
            raise VRPTelnetError(f"Telnet session to {self.host}:{self.port} is closed.")
        self._writer.write(data)
        await self._writer.drain()

    async def _read_chunk(self, timeout: float) -> str:
        if not self._reader:
            self._state = "disconnected"
            raise VRPTelnetError(f"Telnet session to {self.host}:{self.port} is not connected.")
        raw = await asyncio.wait_for(self._reader.read(4096), timeout=timeout)
        if not raw:
            self._state = "disconnected"
            raise VRPTelnetError(f"Telnet connection closed by {self.host}:{self.port}.")
        payload, replies = self._strip_and_negotiate_iac(raw)
        if replies and self._writer and not self._writer.is_closing():
            self._writer.write(replies)
            await self._writer.drain()
        return self._decoder.decode(payload, final=False)

    async def connect(self) -> None:
        """Establish TCP connection and wake up the VRP console until a prompt appears."""
        async with self._lock:
            await self._connect_unlocked()

    async def _connect_unlocked(self) -> None:
        if self.is_connected and self._state == "connected" and self._last_prompt:
            return
        await self._close_unlocked()

        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
        except OSError as exc:
            raise VRPTelnetError(
                f"Failed to connect to eNSP Telnet console at {self.host}:{self.port}: {exc}"
            ) from exc
        except asyncio.TimeoutError as exc:
            raise VRPTelnetError(
                f"Timed out connecting to eNSP Telnet console at {self.host}:{self.port}"
            ) from exc

        self._connected_at = time.time()
        self._last_used_at = self._connected_at

        buf = ""
        sent_user = False
        sent_pass = False
        try:
            for attempt in range(5):
                try:
                    chunk = await self._read_chunk(timeout=0.4 if attempt == 0 else 1.2)
                    buf += chunk
                except asyncio.TimeoutError:
                    pass

                prompt, view = detect_prompt(buf)
                if prompt:
                    self._update_prompt_state(prompt, view)
                    self._state = "connected"
                    return

                tail = ANSI_ESCAPE_RE.sub("", buf[-240:])
                if MORE_RE.search(tail):
                    # Console was left paused in pagination from an earlier interrupted session
                    await self._send_raw(b"q")
                    buf = ""
                    continue
                if USERNAME_RE.search(tail):
                    if self.username is None or sent_user:
                        self._state = "auth_required"
                        raise VRPTelnetError(
                            f"Device {self.host}:{self.port} requires Username login credentials."
                        )
                    await self._send_raw((self.username + self.line_ending).encode("utf-8"))
                    sent_user = True
                    buf = ""
                    continue
                if PASSWORD_RE.search(tail):
                    if self.password is None or sent_pass:
                        self._state = "auth_required"
                        raise VRPTelnetError(
                            f"Device {self.host}:{self.port} requires Password login credentials."
                        )
                    await self._send_raw((self.password + self.line_ending).encode("utf-8"))
                    sent_pass = True
                    buf = ""
                    continue
                if CONFIRM_RE.search(tail):
                    await self._send_raw(("N" + self.line_ending).encode("utf-8"))
                    buf = ""
                    continue
                if PRESS_ENTER_RE.search(tail) or attempt < 4:
                    await self._send_raw(self.line_ending.encode("utf-8"))

            prompt, view = detect_prompt(buf)
            if prompt:
                self._update_prompt_state(prompt, view)
                self._state = "connected"
                return

            self._state = "desynced"
            raise VRPTelnetError(
                f"Connected to {self.host}:{self.port}, but no Huawei VRP prompt appeared during handshake."
            )
        except Exception:
            await self._close_unlocked()
            raise

    def _reset_protocol_state(self) -> None:
        """Reset Telnet IAC negotiation and incremental decoder state for a fresh TCP stream."""
        self._iac_buf.clear()
        self._in_sb_discard = False
        self._remote_will.clear()
        self._local_will.clear()
        self._decoder.reset()

    async def close(self) -> None:
        """Close the Telnet session and clear all cached console state."""
        async with self._lock:
            await self._close_unlocked()

    async def _close_unlocked(self) -> None:
        writer = self._writer
        self._reader = None
        self._writer = None
        self._reset_protocol_state()
        self._last_prompt = ""
        self._last_view = "unknown"
        self._known_sysname = ""
        self._state = "disconnected"
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_until_prompt(
        self,
        timeout: float = 15.0,
        auto_confirm: str | None = None,
        handle_more: bool = True,
        expected_sysname: str = "",
        allowed_sysnames: set[str] | None = None,
    ) -> tuple[str, str, Literal["user", "system", "unknown"], bool]:
        """Read from Telnet stream until a genuine VRP prompt is detected or timeout elapses."""
        deadline = time.monotonic() + timeout
        raw_buf = ""
        clean_buf = ""
        more_cursor = 0
        confirm_cursor = 0
        filename_cursor = 0
        # Track whether we already answered a confirmation prompt on the current line
        confirm_answered_line_start = -1

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            try:
                chunk = await self._read_chunk(timeout=min(remaining, 1.0))
                raw_buf += chunk
                clean_buf += ANSI_ESCAPE_RE.sub("", chunk)
            except asyncio.TimeoutError:
                prompt, view = detect_prompt(
                    clean_buf,
                    expected_sysname=expected_sysname,
                    allowed_sysnames=allowed_sysnames,
                )
                if prompt:
                    self._update_prompt_state(prompt, view)
                    return raw_buf, prompt, view, False
                continue

            if handle_more:
                m_more = MORE_RE.search(clean_buf, more_cursor)
                if m_more:
                    more_cursor = m_more.end()
                    await self._send_raw(b" ")
                    continue

            if auto_confirm is not None:
                m_fn = FILENAME_PROMPT_RE.search(clean_buf, filename_cursor)
                if m_fn:
                    filename_cursor = len(clean_buf)
                    confirm_cursor = len(clean_buf)
                    await self._send_raw(self.line_ending.encode("utf-8"))
                    continue

                m_conf = CONFIRM_RE.search(clean_buf, confirm_cursor)
                if m_conf:
                    line_start = clean_buf.rfind("\n", 0, m_conf.end()) + 1
                    if line_start > confirm_answered_line_start:
                        confirm_answered_line_start = line_start
                        confirm_cursor = len(clean_buf)
                        await self._send_raw((auto_confirm + self.line_ending).encode("utf-8"))
                        continue
                    confirm_cursor = len(clean_buf)

            prompt, view = detect_prompt(
                clean_buf,
                expected_sysname=expected_sysname,
                allowed_sysnames=allowed_sysnames,
            )
            if prompt:
                self._update_prompt_state(prompt, view)
                return raw_buf, prompt, view, False

        return raw_buf, "", "unknown", True

    def _emit_audit(
        self,
        *,
        command: str,
        mode: str,
        prompt_before: str,
        res: CommandExecutionResult,
        device_label: str = "",
    ) -> None:
        if self.on_command is None or not command.strip():
            return
        try:
            self.on_command(
                {
                    "device": device_label or self.device_label or self.sysname or f"{self.host}:{self.port}",
                    "sysname": self.sysname,
                    "host": self.host,
                    "port": self.port,
                    "mode": mode,
                    "command": command.strip(),
                    "prompt_before": prompt_before,
                    "prompt_after": res.prompt,
                    "view_after": res.view,
                    "completed": res.completed,
                    "has_error": res.has_error,
                    "error_lines": res.error_lines,
                }
            )
        except Exception:
            pass

    async def apply_credentials(
        self,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        """Safely update credentials under the endpoint lock and mark for re-auth if changed."""
        async with self._lock:
            changed = (
                (username is not None and username != self.username)
                or (password is not None and password != self.password)
            )
            if username is not None:
                self.username = username
            if password is not None:
                self.password = password
            if changed and self.is_connected:
                self._state = "desynced"

    async def execute(
        self,
        command: str,
        timeout: float = 15.0,
        auto_confirm: str | None = None,
        mode: str = "exec",
        record_audit: bool = True,
        device_label: str = "",
    ) -> CommandExecutionResult:
        """Execute a single CLI command and return cleaned output and strict completion status."""
        validated_confirm = validate_auto_confirm(auto_confirm)
        async with self._lock:
            return await self._execute_unlocked(
                command=command,
                timeout=timeout,
                auto_confirm=validated_confirm,
                mode=mode,
                record_audit=record_audit,
                device_label=device_label,
            )

    async def execute_batch(
        self,
        commands: list[str],
        timeout: float = 15.0,
        auto_confirm: str | None = None,
        mode: str = "exec",
        record_audit: bool = True,
        device_label: str = "",
    ) -> list[CommandExecutionResult]:
        """Execute multiple CLI commands atomically while holding the endpoint lock."""
        validated_confirm = validate_auto_confirm(auto_confirm)
        async with self._lock:
            results: list[CommandExecutionResult] = []
            for cmd in commands:
                res = await self._execute_unlocked(
                    command=cmd,
                    timeout=timeout,
                    auto_confirm=validated_confirm,
                    mode=mode,
                    record_audit=record_audit,
                    device_label=device_label,
                )
                results.append(res)
                if not res.completed:
                    break
            return results

    async def _execute_unlocked(
        self,
        command: str,
        timeout: float = 15.0,
        auto_confirm: str | None = None,
        mode: str = "exec",
        record_audit: bool = True,
        device_label: str = "",
    ) -> CommandExecutionResult:
        cleaned_cmd = command.rstrip("\r\n")
        if timeout <= 0:
            raise ValueError(f"Command timeout must be > 0 (got {timeout}).")
        if "\r" in cleaned_cmd or "\n" in cleaned_cmd:
            raise ValueError(
                "Single CLI command must not contain embedded newline characters; pass a list of commands instead."
            )

        if not self.is_connected or self._state != "connected":
            await self._connect_unlocked()

        # Drain any unsolicited stale bytes; if peer already closed TCP, reconnect cleanly first.
        while self._reader and getattr(self._reader, "_buffer", None):
            try:
                await self._read_chunk(timeout=0.05)
            except asyncio.TimeoutError:
                break
            except (VRPTelnetError, ConnectionError, OSError):
                await self._connect_unlocked()
                break
        if not self.is_connected:
            await self._connect_unlocked()

        start = time.monotonic()
        self._last_used_at = time.time()
        prompt_before = self._last_prompt

        m_rename = re.match(r"^\s*sysn(?:a|am|ame)?\s+(\S+)\s*$", cleaned_cmd, re.IGNORECASE)
        is_undo_sysname = bool(re.match(r"^\s*undo\s+sysn(?:a|am|ame)?\b", cleaned_cmd, re.IGNORECASE))
        expected_name = "" if is_undo_sysname else self._known_sysname
        allowed_names: set[str] | None = None
        if not is_undo_sysname and self._known_sysname:
            allowed_names = {self._known_sysname}
            if m_rename:
                allowed_names.add(m_rename.group(1).strip())

        try:
            await self._send_raw((cleaned_cmd + self.line_ending).encode("utf-8"))
            raw, prompt, view, timed_out = await self._read_until_prompt(
                timeout=timeout,
                auto_confirm=auto_confirm,
                handle_more=True,
                expected_sysname=expected_name,
                allowed_sysnames=allowed_names,
            )
        except asyncio.CancelledError:
            duration_ms = int((time.monotonic() - start) * 1000)
            self._state = "desynced"
            res = CommandExecutionResult(
                command=cleaned_cmd,
                output="",
                prompt="",
                view="unknown",
                completed=False,
                timed_out=False,
                status="disconnected",
                has_error=True,
                error_lines=["Command execution was cancelled; session marked desynced."],
                duration_ms=duration_ms,
            )
            if record_audit:
                self._emit_audit(
                    command=cleaned_cmd,
                    mode=mode,
                    prompt_before=prompt_before,
                    res=res,
                    device_label=device_label,
                )
            raise
        except (VRPTelnetError, ConnectionError, OSError) as exc:
            duration_ms = int((time.monotonic() - start) * 1000)
            self._state = "disconnected"
            res = CommandExecutionResult(
                command=cleaned_cmd,
                output="",
                prompt="",
                view="unknown",
                completed=False,
                timed_out=False,
                status="disconnected",
                has_error=True,
                error_lines=[str(exc)],
                duration_ms=duration_ms,
            )
            if record_audit:
                self._emit_audit(
                    command=cleaned_cmd,
                    mode=mode,
                    prompt_before=prompt_before,
                    res=res,
                    device_label=device_label,
                )
            if isinstance(exc, VRPTelnetError):
                raise
            raise VRPTelnetError(f"Telnet transport error on {self.host}:{self.port}: {exc}") from exc

        duration_ms = int((time.monotonic() - start) * 1000)
        cleaned = clean_vrp_output(raw, command=cleaned_cmd, prompt=prompt)
        errors = detect_vrp_errors(cleaned)

        if timed_out or not prompt:
            self._state = "desynced"
            timeout_msg = (
                f"Command '{cleaned_cmd.strip()}' timed out after {timeout}s without receiving a VRP prompt "
                "(execution result unknown; session marked for resync)."
            )
            errors.append(timeout_msg)
            res = CommandExecutionResult(
                command=cleaned_cmd,
                output=cleaned,
                prompt="",
                view="unknown",
                completed=False,
                timed_out=True,
                status="timed_out",
                has_error=True,
                error_lines=errors,
                duration_ms=duration_ms,
            )
        else:
            if m_rename and not errors:
                self._known_sysname = m_rename.group(1).strip()
            elif is_undo_sysname and not errors:
                self._known_sysname = extract_sysname(prompt)
            res = CommandExecutionResult(
                command=cleaned_cmd,
                output=cleaned,
                prompt=prompt,
                view=view,
                completed=True,
                timed_out=False,
                status="error" if errors else "completed",
                has_error=bool(errors),
                error_lines=errors,
                duration_ms=duration_ms,
            )

        if record_audit:
            self._emit_audit(
                command=cleaned_cmd,
                mode=mode,
                prompt_before=prompt_before,
                res=res,
                device_label=device_label,
            )
        return res

    async def _ensure_view_unlocked(
        self,
        target_view: Literal["user", "system"],
        timeout: float = 10.0,
        record_audit: bool = True,
        device_label: str = "",
    ) -> None:
        if not self.is_connected or self._state != "connected":
            await self._connect_unlocked()

        if self._last_view == "unknown":
            probe = await self._execute_unlocked(
                "", timeout=5.0, record_audit=False, device_label=device_label
            )
            if not probe.completed:
                raise VRPTelnetError("Failed to determine current VRP CLI view.")

        if target_view == "user":
            if self._last_view != "user":
                res = await self._execute_unlocked(
                    "return",
                    timeout=timeout,
                    mode="config",
                    record_audit=record_audit,
                    device_label=device_label,
                )
                if not res.completed or self._last_view != "user":
                    # Fallback: send Ctrl+Z directly in case a sub-view rejected or delayed `return`
                    try:
                        await self._send_raw(b"\x1a")
                        _, p_z, v_z, to_z = await self._read_until_prompt(
                            timeout=min(timeout, 4.0),
                            handle_more=True,
                            expected_sysname=self._known_sysname,
                            allowed_sysnames={self._known_sysname} if self._known_sysname else None,
                        )
                        if not to_z and p_z and v_z == "user":
                            return
                    except Exception:
                        pass
                    raise VRPTelnetError(
                        f"Failed to return to user-view (current prompt: '{self._last_prompt}')."
                    )
        elif target_view == "system":
            if self._last_view == "user":
                res = await self._execute_unlocked(
                    "system-view",
                    timeout=timeout,
                    mode="config",
                    record_audit=record_audit,
                    device_label=device_label,
                )
                if not res.completed or self._last_view != "system":
                    raise VRPTelnetError(
                        f"Failed to enter system-view (current prompt: '{self._last_prompt}')."
                    )
            elif self._last_view == "system" and is_subview_prompt(
                self._last_prompt, known_sysname=self._known_sysname
            ):
                await self._ensure_view_unlocked(
                    "user",
                    timeout=timeout,
                    record_audit=record_audit,
                    device_label=device_label,
                )
                res_sys = await self._execute_unlocked(
                    "system-view",
                    timeout=timeout,
                    mode="config",
                    record_audit=record_audit,
                    device_label=device_label,
                )
                if not res_sys.completed or self._last_view != "system":
                    raise VRPTelnetError("Failed to re-enter root system-view.")

    def _verify_save_result(self, save_res: CommandExecutionResult) -> bool:
        """Return True only if `save` completed with explicit positive confirmation and no cancel/error."""
        if not save_res.completed or save_res.has_error:
            return False
        if any(p.search(save_res.output) for p in SAVE_FAIL_PATTERNS):
            return False
        return any(p.search(save_res.output) for p in SAVE_SUCCESS_PATTERNS)

    async def push_config(
        self,
        commands: list[str],
        target_label: str = "",
        save: bool = False,
        save_on_error: bool = False,
        stop_on_error: bool = False,
        return_to_user_view: bool = True,
        command_timeout: float = 15.0,
        auto_confirm: str | None = None,
        auto_recover_system_view: bool = True,
    ) -> ConfigPushResult:
        """Enter system-view, execute configuration lines sequentially, and save only if verified."""
        if command_timeout <= 0:
            raise ValueError(f"command_timeout must be > 0 (got {command_timeout}).")
        validated_confirm = validate_auto_confirm(auto_confirm)
        async with self._lock:
            eff_label = target_label or self.device_label or f"{self.host}:{self.port}"
            if not self.is_connected or self._state != "connected":
                await self._connect_unlocked()

            await self._ensure_view_unlocked(
                "system", timeout=command_timeout, record_audit=True, device_label=eff_label
            )

            results: list[CommandExecutionResult] = []
            errors: list[dict[str, object]] = []
            aborted = False

            effective_cmds: list[tuple[int, str]] = []
            for idx, raw_cmd in enumerate(commands):
                cmd = raw_cmd.strip()
                if not cmd or cmd.startswith("#"):
                    continue
                if not effective_cmds and cmd.lower() in ("system-view", "sys"):
                    continue
                effective_cmds.append((idx, cmd))

            for pos, (idx, cmd) in enumerate(effective_cmds):
                res = await self._execute_unlocked(
                    cmd,
                    timeout=command_timeout,
                    auto_confirm=validated_confirm,
                    mode="config",
                    record_audit=True,
                    device_label=eff_label,
                )
                results.append(res)
                if not res.completed:
                    aborted = True
                    errors.append(
                        {
                            "index": idx,
                            "command": cmd,
                            "errors": res.error_lines,
                            "output": res.output,
                            "status": res.status,
                        }
                    )
                    break

                if res.has_error:
                    errors.append(
                        {
                            "index": idx,
                            "command": cmd,
                            "errors": res.error_lines,
                            "output": res.output,
                            "status": res.status,
                        }
                    )
                    if stop_on_error:
                        aborted = True
                        break

                # Guard against cascade failures when a prior sub-view command failed and a subsequent
                # `quit` unexpectedly exited system-view back to user-view while config commands remain.
                if (
                    auto_recover_system_view
                    and not stop_on_error
                    and cmd.lower() in ("quit", "q")
                    and self._last_view == "user"
                    and pos + 1 < len(effective_cmds)
                ):
                    next_cmd_low = effective_cmds[pos + 1][1].lower()
                    if not next_cmd_low.startswith(
                        ("system-view", "sys", "return", "save", "display", "dis ", "ping", "tracert")
                    ):
                        await self._ensure_view_unlocked(
                            "system",
                            timeout=command_timeout,
                            record_audit=False,
                            device_label=eff_label,
                        )

            if not aborted and (return_to_user_view or save):
                await self._ensure_view_unlocked(
                    "user", timeout=command_timeout, record_audit=True, device_label=eff_label
                )

            saved = False
            should_save = save and not aborted and (save_on_error or len(errors) == 0)
            if should_save:
                prompt_before_save = self._last_prompt
                save_res = await self._execute_unlocked(
                    "save",
                    timeout=30.0,
                    auto_confirm="Y",
                    mode="save",
                    record_audit=False,
                    device_label=eff_label,
                )
                results.append(save_res)
                saved = self._verify_save_result(save_res)
                if not saved:
                    err_lines = list(save_res.error_lines) or [
                        "Save did not return a verified completion confirmation."
                    ]
                    save_res.has_error = True
                    save_res.error_lines = err_lines
                    if save_res.status == "completed":
                        save_res.status = "error"
                    errors.append(
                        {
                            "index": len(commands),
                            "command": "save",
                            "errors": err_lines,
                            "output": save_res.output,
                            "status": save_res.status,
                        }
                    )
                self._emit_audit(
                    command="save",
                    mode="save",
                    prompt_before=prompt_before_save,
                    res=save_res,
                    device_label=eff_label,
                )

            return ConfigPushResult(
                target=eff_label,
                host=self.host,
                port=self.port,
                sysname=self.sysname,
                success=len(errors) == 0 and not aborted,
                saved=saved,
                aborted=aborted,
                commands_executed=len(results),
                errors=errors,
                results=results,
            )

    async def save_config(
        self, timeout: float = 30.0, device_label: str = ""
    ) -> CommandExecutionResult:
        """Return to user-view (if needed) and execute `save` with post-verification audit."""
        if timeout <= 0:
            raise ValueError(f"Save timeout must be > 0 (got {timeout}).")
        async with self._lock:
            eff_label = device_label or self.device_label or f"{self.host}:{self.port}"
            if not self.is_connected or self._state != "connected":
                await self._connect_unlocked()
            await self._ensure_view_unlocked(
                "user", timeout=10.0, record_audit=True, device_label=eff_label
            )
            prompt_before_save = self._last_prompt
            res = await self._execute_unlocked(
                "save",
                timeout=timeout,
                auto_confirm="Y",
                mode="save",
                record_audit=False,
                device_label=eff_label,
            )
            if not self._verify_save_result(res):
                res.has_error = True
                if not res.error_lines:
                    res.error_lines.append("Save did not return a verified completion confirmation.")
                if res.status == "completed":
                    res.status = "error"
            self._emit_audit(
                command="save",
                mode="save",
                prompt_before=prompt_before_save,
                res=res,
                device_label=eff_label,
            )
            return res

    def info(self) -> dict[str, object]:
        return {
            "host": self.host,
            "port": self.port,
            "connected": self.is_connected,
            "state": self._state,
            "sysname": self.sysname,
            "prompt": self._last_prompt,
            "view": self._last_view,
            "connected_at": self._connected_at,
            "last_used_at": self._last_used_at,
        }


def normalize_endpoint_host(host: str) -> str:
    """Normalize local loopback aliases (`localhost` -> `127.0.0.1`) so they share one lock/session."""
    h = host.strip()
    if h.lower() == "localhost":
        return "127.0.0.1"
    return h


class TelnetSessionPool:
    """Manages reusable `VRPTelnetSession` instances with normalized per-endpoint locks."""

    def __init__(self, on_command: CommandAuditCallback | None = None) -> None:
        self._sessions: dict[tuple[str, int], VRPTelnetSession] = {}
        self._endpoint_locks: dict[tuple[str, int], asyncio.Lock] = {}
        self._on_command: CommandAuditCallback | None = on_command

    def set_on_command(self, callback: CommandAuditCallback | None) -> None:
        self._on_command = callback
        for sess in self._sessions.values():
            sess.on_command = callback

    def _key(self, host: str, port: int) -> tuple[str, int]:
        return (normalize_endpoint_host(host), int(port))

    def _get_lock(self, key: tuple[str, int]) -> asyncio.Lock:
        lock = self._endpoint_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._endpoint_locks[key] = lock
        return lock

    def peek_connected(self, host: str, port: int) -> VRPTelnetSession | None:
        """Return an existing connected session without creating or connecting a new one."""
        sess = self._sessions.get(self._key(host, port))
        if sess is not None and sess.is_connected and sess.state == "connected":
            return sess
        return None

    def get_session(
        self,
        host: str = "127.0.0.1",
        port: int = 2000,
        username: str | None = None,
        password: str | None = None,
        connect_timeout: float = 5.0,
        device_label: str = "",
    ) -> VRPTelnetSession:
        key = self._key(host, port)
        norm_host, norm_port = key
        sess = self._sessions.get(key)
        if sess is None:
            sess = VRPTelnetSession(
                host=norm_host,
                port=norm_port,
                connect_timeout=connect_timeout,
                username=username,
                password=password,
                device_label=device_label,
                on_command=self._on_command,
                _lock=self._get_lock(key),
            )
            self._sessions[key] = sess
        return sess

    async def close(self, host: str, port: int) -> bool:
        key = self._key(host, port)
        lock = self._get_lock(key)
        async with lock:
            sess = self._sessions.pop(key, None)
            if sess is None:
                return False
            await sess._close_unlocked()
            return True

    async def close_ports(self, endpoints: list[tuple[str, int]]) -> int:
        """Close only the specified `(host, port)` sessions."""
        closed = 0
        for host, port in set(endpoints):
            if await self.close(host, port):
                closed += 1
        return closed

    async def close_all(self) -> int:
        keys = list(self._sessions.keys())
        closed = 0
        for host, port in keys:
            if await self.close(host, port):
                closed += 1
        return closed

    def list_sessions(self) -> list[dict[str, object]]:
        return [sess.info() for sess in self._sessions.values()]
