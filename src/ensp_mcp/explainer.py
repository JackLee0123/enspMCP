"""Zero-basis (beginner-friendly) Huawei VRP command explainer & execution history recorder.

Records every CLI command executed through enspMCP during a session and converts
either the recorded execution history, a running/startup configuration, or an
arbitrary command list into a crystal-clear line-by-line beginner guide.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # local-user ... password cipher/simple/irreversible-cipher <secret>
    (
        re.compile(
            r"(\bpassword\s+(?:irreversible-cipher|cipher|simple)\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # set authentication password cipher/simple <secret>
    (
        re.compile(
            r"(\bset\s+authentication\s+password\s+(?:cipher|simple)\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # super password [level N] cipher/simple <secret>
    (
        re.compile(
            r"(\bsuper\s+password(?:\s+level\s+\d+)?\s+(?:cipher|simple)\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # authentication-mode simple/md5/sha/sha2-256/sha2-512/hmac-sha256 [key-id] [cipher|plain] <secret>
    (
        re.compile(
            r"(\bauthentication-mode\s+(?:simple|md5|sha2-256|sha2-512|sha|hmac-sha256)(?:\s+\d+)?(?:\s+(?:cipher|plain))?\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # SNMPv3 privacy-mode aes128/aes192/aes256/des56/3des [cipher|plain] <secret>
    (
        re.compile(
            r"(\bprivacy-mode\s+(?:aes128|aes192|aes256|des56|3des)(?:\s+(?:cipher|plain))?\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # snmp-agent target-host ... securityname [cipher] <secret>
    (
        re.compile(
            r"(\bsnmp-agent\s+target-host\b[^\r\n]*?\bsecurityname\s+(?:cipher\s+)?)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # snmp-agent community read/write [cipher] <secret>
    (
        re.compile(
            r"(\bsnmp-agent\s+community\s+(?:read|write)(?:\s+cipher)?\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # pre-shared-key [cipher|simple] <secret> / shared-key [cipher] <secret> / key-string [cipher] <secret>
    (
        re.compile(
            r"(\b(?:pre-shared-key|shared-key|key-string)(?:\s+(?:cipher|simple|plain))?\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # peer <ip> password cipher/simple <secret>
    (
        re.compile(
            r"(\bpeer\s+\S+\s+password\s+(?:cipher|simple)\s+)(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # Bare password <secret> (without cipher/simple keyword) for local-user/peer/super/set authentication
    (
        re.compile(
            r"(\b(?:local-user\s+\S+\s+|peer\s+\S+\s+|set\s+authentication\s+|super\s+)password"
            r"(?:\s+level\s+\d+)?\s+(?!(?:irreversible-cipher|cipher|simple|expire|change|min-length)\b))(\S+)",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
)


def redact_sensitive_vrp_line(text: str) -> tuple[str, bool]:
    """Redact passwords, shared keys, and SNMP communities from a Huawei VRP command/config line."""
    redacted = text
    changed = False
    for pat, repl in SENSITIVE_PATTERNS:
        new_text, count = pat.subn(repl, redacted)
        if count:
            redacted = new_text
            changed = True
    return redacted, changed


@dataclass
class CommandHistoryEntry:
    """A single CLI command executed during the current MCP session."""

    seq: int
    timestamp: str
    device: str
    sysname: str
    host: str
    port: int
    mode: str  # "exec" | "config" | "save" | "ping" | "inspect"
    command: str
    prompt_before: str = ""
    prompt_after: str = ""
    view_after: str = "unknown"
    completed: bool = True
    has_error: bool = False
    redacted: bool = False
    error_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "device": self.device,
            "sysname": self.sysname,
            "host": self.host,
            "port": self.port,
            "mode": self.mode,
            "command": self.command,
            "prompt_before": self.prompt_before,
            "prompt_after": self.prompt_after,
            "view_after": self.view_after,
            "completed": self.completed,
            "has_error": self.has_error,
            "redacted": self.redacted,
            "error_lines": self.error_lines,
        }


class CommandHistoryRecorder:
    """In-memory + O(1) append-only persistent recorder for VRP CLI commands (with secret redaction)."""

    def __init__(
        self,
        max_entries: int = 5000,
        on_append: Any = None,
        on_clear: Any = None,
    ) -> None:
        self._entries: list[CommandHistoryEntry] = []
        self._seq: int = 0
        self._max_entries = max_entries
        self._on_append = on_append
        self._on_clear = on_clear

    def set_persistence_hooks(self, *, on_append: Any = None, on_clear: Any = None) -> None:
        self._on_append = on_append
        self._on_clear = on_clear

    def load_entries(self, raw_entries: list[dict[str, Any]]) -> int:
        self._entries.clear()
        max_seq = 0
        for item in raw_entries[-self._max_entries :]:
            try:
                seq = int(item.get("seq", max_seq + 1))
                max_seq = max(max_seq, seq)
                raw_cmd = str(item.get("command", ""))
                clean_cmd, was_redacted = redact_sensitive_vrp_line(raw_cmd)
                raw_errs = [str(x) for x in (item.get("error_lines") or [])]
                clean_errs = [redact_sensitive_vrp_line(e)[0] for e in raw_errs]
                self._entries.append(
                    CommandHistoryEntry(
                        seq=seq,
                        timestamp=str(item.get("timestamp", "")),
                        device=str(item.get("device", "")),
                        sysname=str(item.get("sysname", "")),
                        host=str(item.get("host", "127.0.0.1")),
                        port=int(item.get("port", 0)),
                        mode=str(item.get("mode", "exec")),
                        command=clean_cmd,
                        prompt_before=str(item.get("prompt_before", "")),
                        prompt_after=str(item.get("prompt_after", "")),
                        view_after=str(item.get("view_after", "unknown")),
                        completed=bool(item.get("completed", True)),
                        has_error=bool(item.get("has_error", False)),
                        redacted=bool(item.get("redacted", False)) or was_redacted,
                        error_lines=clean_errs,
                    )
                )
            except Exception:
                continue
        self._seq = max_seq
        return len(self._entries)

    def record(
        self,
        *,
        device: str,
        sysname: str,
        host: str,
        port: int,
        mode: str,
        command: str,
        prompt_before: str = "",
        prompt_after: str = "",
        view_after: str = "unknown",
        completed: bool = True,
        has_error: bool = False,
        error_lines: list[str] | None = None,
    ) -> CommandHistoryEntry:
        clean_cmd, was_redacted = redact_sensitive_vrp_line(command.strip())
        clean_errs: list[str] = []
        for err in error_lines or []:
            red_err, err_redacted = redact_sensitive_vrp_line(str(err))
            if err_redacted:
                was_redacted = True
            clean_errs.append(red_err)

        self._seq += 1
        entry = CommandHistoryEntry(
            seq=self._seq,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            device=device,
            sysname=sysname or device,
            host=host,
            port=port,
            mode=mode,
            command=clean_cmd,
            prompt_before=prompt_before,
            prompt_after=prompt_after,
            view_after=view_after,
            completed=completed,
            has_error=has_error,
            redacted=was_redacted,
            error_lines=clean_errs,
        )
        self._entries.append(entry)
        if len(self._entries) > self._max_entries:
            self._entries = self._entries[-self._max_entries :]
        if self._on_append is not None:
            try:
                self._on_append(entry.to_dict())
            except Exception:
                pass
        return entry

    def list_entries(
        self,
        device: str | None = None,
        include_failed: bool = True,
        include_display: bool = True,
    ) -> list[CommandHistoryEntry]:
        needle = device.strip().lower() if device else ""
        out: list[CommandHistoryEntry] = []
        for e in self._entries:
            if needle and e.device.lower() != needle and e.sysname.lower() != needle:
                continue
            if not include_failed and (e.has_error or not e.completed):
                continue
            low = e.command.lower()
            if not include_display and (
                low.startswith("display ")
                or low.startswith("dis ")
                or low.startswith("ping ")
                or low.startswith("tracert ")
            ):
                continue
            out.append(e)
        return out

    def clear(self, device: str | None = None) -> int:
        if not device:
            count = len(self._entries)
            self._entries.clear()
            if self._on_clear is not None:
                try:
                    self._on_clear(None)
                except Exception:
                    pass
            return count
        needle = device.strip().lower()
        before = len(self._entries)
        self._entries = [
            e for e in self._entries if e.device.lower() != needle and e.sysname.lower() != needle
        ]
        removed = before - len(self._entries)
        if removed and self._on_clear is not None:
            try:
                self._on_clear(device)
            except Exception:
                pass
        return removed


# ---------------------------------------------------------------------------
# Helpers for translating masks, wildcards, and Huawei interface names
# ---------------------------------------------------------------------------


def _describe_mask(mask_or_prefix: str) -> str:
    """Turn `255.255.255.0` or `24` into a beginner-readable mask explanation."""
    s = mask_or_prefix.strip().lstrip("/")
    try:
        if s.isdigit():
            prefix = int(s)
            net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}")
            return f"/{prefix}（子网掩码 {net.netmask}）"
        net = ipaddress.IPv4Network(f"0.0.0.0/{s}")
        return f"{s}（即 /{net.prefixlen}）"
    except Exception:
        return mask_or_prefix


def _describe_wildcard(ip_str: str, wildcard: str) -> str:
    """Explain an OSPF/ACL wildcard mask (反掩码) in plain Chinese for beginners."""
    try:
        w_parts = [int(x) for x in wildcard.split(".")]
        if len(w_parts) == 4 and all(0 <= x <= 255 for x in w_parts):
            mask_parts = [255 - x for x in w_parts]
            mask_str = ".".join(str(x) for x in mask_parts)
            net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
            if wildcard == "0.0.0.0":
                return f"精确匹配单个地址 {ip_str}（反掩码 0.0.0.0 表示 4 段数字必须完全一致）"
            return (
                f"匹配网段 {net.with_prefixlen}（反掩码 {wildcard} 是子网掩码 {mask_str} 的按位取反，"
                f"0 表示严格匹配，255 表示任意匹配）"
            )
    except Exception:
        pass
    return f"网段 {ip_str}，反掩码 {wildcard}"


def _describe_interface(iface: str) -> str:
    """Translate Huawei interface names like GE0/0/0, LoopBack0, Vlanif10 into plain Chinese."""
    raw = iface.strip()
    low = raw.lower()
    m_sub = re.match(r"^(gigabitethernet|ge|ethernet|eth)(\d+/\d+/\d+)\.(\d+)$", low)
    if m_sub:
        return (
            f"物理口的逻辑子接口 {raw}（常用于单臂路由，子接口号 .{m_sub.group(3)} 只是逻辑编号，"
            "实际承载哪个 VLAN 由接口内的 `dot1q termination vid` 命令决定）"
        )
    if low.startswith("gigabitethernet") or re.match(r"^ge\d", low):
        return f"千兆以太网接口 {raw}"
    if low.startswith(("ethernet", "eth-trunk")):
        if low.startswith("eth-trunk"):
            return f"链路聚合逻辑口 {raw}（把多根物理网线捆绑成一条高带宽/高可靠通道）"
        return f"百兆以太网接口 {raw}"
    if low.startswith("loopback") or re.match(r"^lo\d", low):
        return f"环回逻辑接口 {raw}（永不宕机的虚拟接口，常用于 Router-ID、管理地址或测试）"
    if low.startswith("vlanif"):
        vid = re.sub(r"\D+", "", raw)
        return f"VLAN {vid} 的三层虚接口 {raw}（充当 VLAN {vid} 内主机的默认网关）"
    if low.startswith("serial") or re.match(r"^s\d", low):
        return f"串行广域网接口 {raw}"
    if low.startswith("null"):
        return f"黑洞接口 {raw}（进入该接口的流量会被直接丢弃，常用于防环）"
    return f"接口 {raw}"


OSPF_PROCESS_CMD_RE = re.compile(
    r"^ospf(?:\s+\d+)?(?:\s+router-id\s+\d+\.\d+\.\d+\.\d+)?(?:\s+vpn-instance\s+\S+)?$",
    re.IGNORECASE,
)
RIP_PROCESS_CMD_RE = re.compile(r"^rip(?:\s+\d+)?(?:\s+vpn-instance\s+\S+)?$", re.IGNORECASE)
ISIS_PROCESS_CMD_RE = re.compile(r"^isis(?:\s+\d+)?(?:\s+vpn-instance\s+\S+)?$", re.IGNORECASE)


def _advance_view_stack(cmd_low: str, stack: list[str]) -> list[str]:
    """Maintain an accurate Huawei VRP CLI view stack across nested sub-views."""
    st = list(stack) if stack else ["用户视图 <设备名>"]
    if cmd_low in ("system-view", "sys"):
        return ["用户视图 <设备名>", "系统视图 [设备名]"]
    if cmd_low == "return":
        return ["用户视图 <设备名>"]
    if cmd_low in ("quit", "q"):
        if len(st) > 1:
            st.pop()
        return st

    # Enter top-level sub-views from system-view
    if cmd_low.startswith(("interface ", "int ")):
        iface = cmd_low.split(None, 1)[1]
        return ["用户视图 <设备名>", "系统视图 [设备名]", f"接口视图 [{iface}]"]
    if OSPF_PROCESS_CMD_RE.match(cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "OSPF 协议视图 [ospf]"]
    if cmd_low.startswith("area ") and any("OSPF" in v for v in st):
        base = st[:3] if len(st) >= 3 else ["用户视图 <设备名>", "系统视图 [设备名]", "OSPF 协议视图 [ospf]"]
        return base + ["OSPF 区域视图 [ospf-area]"]
    if re.match(r"^bgp\s+\d+", cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "BGP 协议视图 [bgp]"]
    if RIP_PROCESS_CMD_RE.match(cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "RIP 协议视图 [rip]"]
    if ISIS_PROCESS_CMD_RE.match(cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "IS-IS 协议视图 [isis]"]
    if re.match(r"^vlan\s+\d+$", cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "VLAN 视图 [vlan]"]
    if cmd_low.startswith("acl "):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "ACL 视图 [acl]"]
    if cmd_low.startswith("ip pool "):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "DHCP 地址池视图 [ip-pool]"]
    if cmd_low.startswith("user-interface "):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "用户界面视图 [ui]"]
    if cmd_low == "aaa":
        return ["用户视图 <设备名>", "系统视图 [设备名]", "AAA 视图 [aaa]"]
    if re.match(r"^bfd\s+\S+\s+bind\b", cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "BFD 会话视图 [bfd-session]"]
    if cmd_low == "stp region-configuration":
        return ["用户视图 <设备名>", "系统视图 [设备名]", "MSTP 域视图 [mst-region]"]
    if cmd_low.startswith("port-group "):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "端口组视图 [port-group]"]
    if re.match(r"^route-policy\s+\S+\s+(?:permit|deny)\s+node\s+\d+", cmd_low):
        return ["用户视图 <设备名>", "系统视图 [设备名]", "路由策略视图 [route-policy]"]
    return st


def _explain_single_rule(cmd: str, current_view: str) -> dict[str, str]:
    """Match a single Huawei VRP command and return category, summary, explanation, why_needed."""
    s = cmd.strip()
    low = s.lower()

    # --- 1. 基础视图与系统管理 ---
    if low in ("system-view", "sys"):
        return {
            "category": "视图切换",
            "summary": "进入系统视图",
            "beginner_explanation": (
                "把命令行工作界面从「用户视图 <Huawei>」（以查看、测试、保存为主）切换到「系统视图 [Huawei]」（全局配置入口）。"
                "提示符会从尖括号 `< >` 变成方括号 `[ ]`（注意这是命令行视图切换，不同于账号登录鉴权级别）。"
            ),
            "why_needed": "华为设备几乎所有配置修改都必须先进入系统视图。",
        }
    if low in ("quit", "q"):
        return {
            "category": "视图切换",
            "summary": "返回上一级视图",
            "beginner_explanation": (
                "退出当前所在的子配置界面（例如从接口视图退回系统视图，或从系统视图退回用户视图），相当于按一次“返回上一级”。"
            ),
            "why_needed": "配完一个接口或协议后退回上一层，再去配置其他模块。",
        }
    if low == "return":
        return {
            "category": "视图切换",
            "summary": "一键回到用户视图",
            "beginner_explanation": (
                "不管当前嵌套在多深的配置界面里，直接一步跳回最外层的用户视图 `<设备名>`（效果等同于按快捷键 Ctrl+Z）。"
            ),
            "why_needed": "方便马上执行 `save` 保存配置或进行查看测试。",
        }
    if low == "save" or low.startswith("save "):
        return {
            "category": "设备管理",
            "summary": "保存当前配置到闪存",
            "beginner_explanation": (
                "把当前内存中正在运行的配置写入设备的存储文件（`vrpcfg.zip`），期间提示 `[Y/N]` 输入 `Y` 确认。"
                "如果不保存，设备重启后刚才配的内容会全部丢失！"
            ),
            "why_needed": "防止 eNSP 关闭或设备重启后配置白配。",
        }
    m = re.match(r"^sysname\s+(\S+)$", s, re.IGNORECASE)
    if m:
        name = m.group(1)
        return {
            "category": "设备管理",
            "summary": f"将设备命名为 {name}",
            "beginner_explanation": (
                f"把这台设备的命令行提示符名字改为 `{name}`（例如从 `[Huawei]` 变成 `[{name}]`）。"
            ),
            "why_needed": "实验里通常有多台设备，改名能一眼分清自己正在操作哪台机器，避免配错设备。",
        }
    if low == "aaa":
        return {
            "category": "安全与账号认证",
            "summary": "进入 AAA 认证授权计费视图",
            "beginner_explanation": (
                "进入 AAA（认证 Authentication、授权 Authorization、计费 Accounting）配置界面，"
                "在这里创建本地登录账号、设置密码、权限级别和允许登录的协议（如 Telnet/SSH）。"
            ),
            "why_needed": "管理设备登录账号与远程运维安全时必须进入 AAA 视图。",
        }
    if low in ("undo info-center enable", "info-center enable"):
        en = not low.startswith("undo ")
        return {
            "category": "设备管理",
            "summary": "开启全局信息中心" if en else "关闭全局信息中心（停止日志输出）",
            "beginner_explanation": (
                "开启设备全局信息中心（info-center），允许记录并向控制台、日志缓存和日志服务器输出系统日志。"
                if en
                else "关闭设备全局信息中心（注意：这会同时停用控制台日志输出、日志缓存和外发日志；"
                "若只想关闭当前终端刷屏而保留日志记录，生产环境推荐在用户视图用 `undo terminal monitor`）。"
            ),
            "why_needed": "实验环境常用于防止接口 UP/DOWN 等日志打断敲命令，但生产网慎用全局关闭。",
        }

    # --- 2. 接口与 IP 配置 ---
    m = re.match(r"^(?:interface|int)\s+(.+)$", s, re.IGNORECASE)
    if m:
        iface = m.group(1).strip()
        return {
            "category": "接口配置",
            "summary": f"进入接口 {iface}",
            "beginner_explanation": (
                f"选中并进入{_describe_interface(iface)}的专属配置界面。接下来敲的 IP、VLAN 等命令都只对这个口生效。"
            ),
            "why_needed": "网络设备有很多网口，必须先指明要配哪一个口。",
        }
    m = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(.*)$", s, re.IGNORECASE)
    if m:
        ip_str, mask_str, extra = m.group(1), m.group(2), m.group(3).strip()
        extra_note = "（作为辅助/第二个 IP 地址）" if "sub" in extra.lower() else ""
        return {
            "category": "IP 地址",
            "summary": f"给当前接口配置 IP {ip_str} {mask_str}",
            "beginner_explanation": (
                f"给当前进入的接口分配 IPv4 地址 `{ip_str}`，掩码为 {_describe_mask(mask_str)}{extra_note}。"
                "就像给这根网线插口分配一个独一无二的门牌号，同网段设备才能互通。"
            ),
            "why_needed": "三层接口必须配置 IP 地址才能转发 IP 数据包和建立路由邻居。",
        }
    if low == "undo shutdown":
        return {
            "category": "接口配置",
            "summary": "启用（打开）当前接口",
            "beginner_explanation": (
                "把当前接口从关闭状态打开（`shutdown` 是关闭，前面加 `undo` 就是“取消关闭”即开启）。"
            ),
            "why_needed": "确保网口处于物理开启状态，数据包才能收发。",
        }
    if low == "shutdown":
        return {
            "category": "接口配置",
            "summary": "手动关闭当前接口",
            "beginner_explanation": "逻辑上关闭（禁用）当前网口，相当于把这根网线拔掉，常用于故障模拟或安全隔离。",
            "why_needed": "测试链路冗余切换或关闭闲置端口时使用。",
        }
    m = re.match(r"^description\s+(.+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "接口配置",
            "summary": f"添加接口备注：{m.group(1).strip()}",
            "beginner_explanation": f"给当前接口写一句中文/英文备忘录（`{m.group(1).strip()}`），不影响网络转发，只方便人看。",
            "why_needed": "线多的时候，看备注就知道这根线连着对端哪台设备。",
        }
    m = re.match(r"^dot1q\s+termination\s+vid\s+(\d+)$", s, re.IGNORECASE)
    if m:
        vid = m.group(1)
        return {
            "category": "单臂路由",
            "summary": f"子接口终结 VLAN {vid} 标签",
            "beginner_explanation": (
                f"告诉这个路由器子接口：专门处理带着 `VLAN {vid}` 标签的 802.1Q 数据帧，收包时撕掉标签、发包时打上 VLAN {vid} 标签。"
            ),
            "why_needed": "单臂路由实现不同 VLAN 之间互通的核心配置。",
        }
    if low == "arp broadcast enable":
        return {
            "category": "单臂路由",
            "summary": "开启子接口 ARP 广播功能",
            "beginner_explanation": (
                "华为路由器子接口默认不会主动发 ARP 广播包去问对端 MAC 地址，加上这句才能正常解析主机 MAC。"
            ),
            "why_needed": "配完 `dot1q termination vid` 后如果漏了这句，PC 将无法 Ping 通网关！",
        }

    # --- 3. 二层交换 / VLAN / STP / 链路聚合 ---
    m = re.match(r"^vlan\s+batch\s+(.+)$", s, re.IGNORECASE)
    if m:
        vlist = m.group(1).strip()
        return {
            "category": "VLAN 交换",
            "summary": f"批量创建 VLAN：{vlist}",
            "beginner_explanation": (
                f"一次性创建多个虚拟局域网（VLAN `{vlist}`，其中 `to` 表示连续范围，空格表示逐个列举）。"
                "VLAN 相当于把一台物理交换机逻辑切分成多个互不干扰的小交换机。"
            ),
            "why_needed": "先把 VLAN 建出来，后面才能把网口划进对应的 VLAN 里。",
        }
    m = re.match(r"^vlan\s+(\d+)$", s, re.IGNORECASE)
    if m:
        vid = m.group(1)
        return {
            "category": "VLAN 交换",
            "summary": f"创建并进入 VLAN {vid}",
            "beginner_explanation": f"如果 VLAN {vid} 还没建就新建它，并进入 VLAN {vid} 的配置视图。",
            "why_needed": "隔离广播域、按部门/业务划分局域网。",
        }
    m = re.match(r"^port\s+link-type\s+(access|trunk|hybrid)$", s, re.IGNORECASE)
    if m:
        ltype = m.group(1).lower()
        desc_map = {
            "access": "接入模式（Access）：通常连接电脑/服务器，一个口只属于 1 个 VLAN，发出数据不带标签。",
            "trunk": "干道模式（Trunk）：通常连接交换机与交换机（或路由器），允许多个 VLAN 的流量带着标签一起通过。",
            "hybrid": "混杂模式（Hybrid）：华为交换机默认模式，可灵活指定哪些 VLAN 带标签、哪些不带标签通过。",
        }
        return {
            "category": "VLAN 交换",
            "summary": f"设置接口链路类型为 {ltype.upper()}",
            "beginner_explanation": f"把当前交换机网口的工作模式设为 {desc_map[ltype]}",
            "why_needed": "必须先确定网口是连终端（Access）还是连设备互联（Trunk），才能放行对应 VLAN。",
        }
    m = re.match(r"^port\s+default\s+vlan\s+(\d+)$", s, re.IGNORECASE)
    if m:
        vid = m.group(1)
        return {
            "category": "VLAN 交换",
            "summary": f"将 Access 接口划入 VLAN {vid}",
            "beginner_explanation": f"把当前网口（及接在它上面的电脑）归属到 VLAN {vid} 中。",
            "why_needed": "让终端设备加入指定业务网段。",
        }
    m = re.match(r"^port\s+trunk\s+allow-pass\s+vlan\s+(.+)$", s, re.IGNORECASE)
    if m:
        vlist = m.group(1).strip()
        return {
            "category": "VLAN 交换",
            "summary": f"Trunk 接口放行 VLAN：{vlist}",
            "beginner_explanation": (
                f"允许 VLAN `{vlist}`（`all` 代表所有 VLAN 1~4094）的数据包从这条 Trunk 干道链路通过。"
            ),
            "why_needed": "Trunk 口默认只放行 VLAN 1，不加这句的话，新建的业务 VLAN 流量过不去！",
        }
    m = re.match(r"^port\s+trunk\s+pvid\s+vlan\s+(\d+)$", s, re.IGNORECASE)
    if m:
        vid = m.group(1)
        return {
            "category": "VLAN 交换",
            "summary": f"设置 Trunk 接口缺省 VLAN (PVID) 为 {vid}",
            "beginner_explanation": f"当这个 Trunk 口收到不带 VLAN 标签的数据帧时，默认打上 VLAN {vid} 标签。",
            "why_needed": "常用于对接 AP 或特定无线管理 VLAN 场景。",
        }
    if low in ("stp enable", "stp disable"):
        en = low == "stp enable"
        return {
            "category": "生成树 STP",
            "summary": "开启生成树协议 STP" if en else "关闭生成树协议 STP",
            "beginner_explanation": (
                "开启生成树协议，自动检测并阻塞二层冗余环路，防止广播风暴把交换机瘫痪。"
                if en
                else "关闭生成树协议（仅建议在确认无二层环路的简单实验中使用）。"
            ),
            "why_needed": "二层交换网络一旦形成物理环路，必须依靠 STP 防环。",
        }
    m = re.match(r"^stp\s+mode\s+(\S+)$", s, re.IGNORECASE)
    if m:
        mode = m.group(1).upper()
        return {
            "category": "生成树 STP",
            "summary": f"设置生成树模式为 {mode}",
            "beginner_explanation": f"指定交换机运行 `{mode}` 生成树标准（常见：STP 传统、RSTP 快速收敛、MSTP 多实例负载均衡）。",
            "why_needed": "确保全网交换机生成树工作模式一致且收敛更快。",
        }
    m = re.match(r"^stp\s+root\s+(primary|secondary)$", s, re.IGNORECASE)
    if m:
        role = "主根桥（优先级自动降为 0）" if m.group(1).lower() == "primary" else "备份根桥（优先级自动设为 4096）"
        return {
            "category": "生成树 STP",
            "summary": f"指定本交换机为 STP {role}",
            "beginner_explanation": f"人为指定这台核心交换机担任生成树的{role}，掌控整张二层网络的转发中心位置。",
            "why_needed": "避免接入层小交换机意外当选根桥导致流量绕路。",
        }
    m = re.match(r"^eth-trunk\s+(\d+)$", s, re.IGNORECASE)
    if m:
        tid = m.group(1)
        return {
            "category": "链路聚合",
            "summary": f"将当前物理口加入聚合组 Eth-Trunk {tid}",
            "beginner_explanation": f"把当前物理网口绑定到逻辑聚合接口 `Eth-Trunk {tid}` 中，多条线叠加带宽并互为备份。",
            "why_needed": "防止单根网线故障断网，同时提升交换机间互联带宽。",
        }
    m = re.match(r"^mode\s+(lacp-static|manual\s+load-balance)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "链路聚合",
            "summary": f"设置链路聚合模式为 {m.group(1)}",
            "beginner_explanation": (
                "启用静态 LACP 动态协商模式，两端交换机会自动发协议报文确认连线正确并支持主备端口切换。"
                if "lacp" in m.group(1).lower()
                else "启用手工负载分担模式，所有成员口同时转发流量。"
            ),
            "why_needed": "两端 Eth-Trunk 的聚合模式必须一致才能正常 UP。",
        }

    # --- 4. 路由协议（静态 / OSPF / BGP / RIP） ---
    m = re.match(
        r"^ip\s+route-static\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)(.*)$", s, re.IGNORECASE
    )
    if m:
        dst, mask, nh, rest = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        is_default = dst == "0.0.0.0" and mask in ("0", "0.0.0.0")
        pref_m = re.search(r"preference\s+(\d+)", rest, re.IGNORECASE)
        pref_note = (
            f"，并把优先级调为 {pref_m.group(1)}（数值越大优先级越低，作为主路由断开时的备用浮动路由）"
            if pref_m
            else ""
        )
        if is_default:
            return {
                "category": "静态路由",
                "summary": f"配置默认路由，下一跳指向 {nh}",
                "beginner_explanation": (
                    f"配置一条“兜底路由”（`0.0.0.0/0`）：凡是路由表里找不到具体去向的数据包，统统交给下一跳 `{nh}` 转发{pref_note}。"
                ),
                "why_needed": "简化边缘路由器路由表，常用于指向出口网关或互联网方向。",
            }
        return {
            "category": "静态路由",
            "summary": f"配置去往 {dst} ({_describe_mask(mask)}) 的静态路由，下一跳 {nh}",
            "beginner_explanation": (
                f"手工告诉路由器：以后凡是要发往网段 `{dst}`（掩码 {_describe_mask(mask)}）的数据包，"
                f"全部转发给下一跳/出接口 `{nh}`{pref_note}。"
            ),
            "why_needed": "路由器默认只认识直连网段，去往非直连网段必须靠静态路由或动态路由协议指路。",
        }

    m = re.match(
        r"^ospf(?:\s+(\d+))?(?:\s+router-id\s+(\d+\.\d+\.\d+\.\d+))?(?:\s+vpn-instance\s+(\S+))?$",
        s,
        re.IGNORECASE,
    )
    if m:
        pid = m.group(1) or "1"
        rid = m.group(2)
        vpn = m.group(3)
        rid_txt = f"，并将它的 OSPF 身份证号（Router-ID）固定设为 `{rid}`" if rid else ""
        vpn_txt = f"（绑定 VPN 实例 `{vpn}`）" if vpn else ""
        return {
            "category": "OSPF 动态路由",
            "summary": f"启动 OSPF 进程 {pid}" + (f"（Router-ID {rid}）" if rid else "") + vpn_txt,
            "beginner_explanation": (
                f"在路由器上开启 OSPF 动态路由协议（本地进程号 `{pid}`）{rid_txt}{vpn_txt}并进入 OSPF 配置视图。"
                "开启后路由器之间可以自动交换路由地图，无需一条条手写静态路由。"
            ),
            "why_needed": "OSPF 是企业网最常用的动态路由协议，Router-ID 用来全网唯一标识这台路由器。",
        }
    m = re.match(r"^area\s+(\S+)$", s, re.IGNORECASE)
    if m:
        area_id = m.group(1)
        is_backbone = area_id in ("0", "0.0.0.0")
        extra = "（Area 0 是 OSPF 唯一的骨干区域，所有其他区域都必须与它相连）" if is_backbone else "（普通非骨干区域）"
        return {
            "category": "OSPF 动态路由",
            "summary": f"进入 OSPF 区域 Area {area_id}",
            "beginner_explanation": f"创建并进入 OSPF 区域 `{area_id}`{extra}，接下来在这里宣告哪些网段属于该区域。",
            "why_needed": "OSPF 通过划分区域来控制路由计算范围，邻居两端必须在同一个 Area 才能建邻。",
        }
    m = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+mask\s+(\S+)$", s, re.IGNORECASE)
    if m:
        ip_str, mask_str = m.group(1), m.group(2)
        return {
            "category": "DHCP 服务",
            "summary": f"设置 DHCP 地址池可分配网段为 {ip_str}（掩码 {_describe_mask(mask_str)}）",
            "beginner_explanation": (
                f"指定当前 DHCP 地址池向终端自动分配 IPv4 地址的范围：`{ip_str}`，掩码为 {_describe_mask(mask_str)}。"
            ),
            "why_needed": "告诉 DHCP 服务器该地址池可以下发哪个网段的 IP 地址。",
        }
    m = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d{1,2})$", s, re.IGNORECASE)
    if m:
        ip_str, second = m.group(1), m.group(2)
        if "bgp" in current_view.lower():
            return {
                "category": "BGP 动态路由",
                "summary": f"BGP 宣告网段 {ip_str} {second}",
                "beginner_explanation": (
                    f"把本机路由表中已存在的网段 `{ip_str}`（掩码 {_describe_mask(second)}）通告进 BGP，分享给 BGP 邻居。"
                ),
                "why_needed": "BGP 不会自动通告直连路由，必须明确 `network` 宣告（且要求路由表里先精确存在该路由）。",
            }
        if "." in second:
            return {
                "category": "OSPF 动态路由",
                "summary": f"宣告网段 {ip_str}（反掩码 {second}）加入当前区域",
                "beginner_explanation": (
                    f"把落在该范围内的本机接口激活 OSPF：{_describe_wildcard(ip_str, second)}。"
                    "激活后，这些接口既会向外发送 Hello 包找邻居，也会把自己的网段信息通告给其他路由器。"
                ),
                "why_needed": "告诉 OSPF 哪些接口要参与邻居发现和路由通告。",
            }
    m = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "RIP 动态路由",
            "summary": f"RIP 宣告主类网段 {m.group(1)}",
            "beginner_explanation": f"在 RIP 协议中激活属于网段 `{m.group(1)}` 的接口，使其收发 RIP 路由更新。",
            "why_needed": "让 RIP 协议接管对应网段的自动路由学习。",
        }
    if low == "default-route-advertise" or low.startswith("default-route-advertise "):
        always = "always" in low
        return {
            "category": "OSPF 动态路由",
            "summary": "向 OSPF 全网下发默认路由",
            "beginner_explanation": (
                "把本机作为出口网关，向整个 OSPF 区域下发一条 `0.0.0.0/0` 默认路由"
                + ("（`always` 表示即使本机暂时没有默认路由也强制下发）。" if always else "（前提是本机路由表里已有默认路由）。")
            ),
            "why_needed": "让内网所有 OSPF 路由器自动学会往出口路由器送出网流量。",
        }
    m = re.match(r"^ospf\s+cost\s+(\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "OSPF 动态路由",
            "summary": f"修改接口 OSPF 开销值为 {m.group(1)}",
            "beginner_explanation": f"手动把当前接口的 OSPF 路径开销（Cost）设为 `{m.group(1)}`。OSPF 选路时偏好总 Cost 更小的路径。",
            "why_needed": "用来人为干预选路，控制流量优先走主链路还是备链路。",
        }
    m = re.match(r"^ospf\s+dr-priority\s+(\d+)$", s, re.IGNORECASE)
    if m:
        pri = int(m.group(1))
        note = "（设为 0 表示放弃参选 DR/BDR）" if pri == 0 else "（数值越大越容易当选指定路由器 DR）"
        return {
            "category": "OSPF 动态路由",
            "summary": f"设置接口 OSPF DR 优先级为 {pri}",
            "beginner_explanation": f"把当前接口在广播网段选举 DR（指定路由器）时的优先级设为 `{pri}`{note}。",
            "why_needed": "控制性能更强的核心路由器当选 DR，减少拓扑震荡。",
        }

    # --- BGP ---
    m = re.match(r"^bgp\s+(\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "BGP 动态路由",
            "summary": f"启动 BGP 进程，本地 AS 号 {m.group(1)}",
            "beginner_explanation": f"开启 BGP 边界网关协议，声明本路由器属于自治系统（AS）`{m.group(1)}`。",
            "why_needed": "BGP 用于不同自治系统（AS）或大型骨干网之间传递海量路由。",
        }
    m = re.match(r"^router-id\s+(\d+\.\d+\.\d+\.\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "路由基础",
            "summary": f"设置协议 Router-ID 为 {m.group(1)}",
            "beginner_explanation": f"把当前路由协议的唯一标识（Router-ID）设为 `{m.group(1)}`。",
            "why_needed": "防止因接口变动导致 Router-ID 自动变化而引起邻居重建。",
        }
    m = re.match(r"^peer\s+(\d+\.\d+\.\d+\.\d+)\s+as-number\s+(\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "BGP 动态路由",
            "summary": f"指定 BGP 邻居 {m.group(1)}（对方 AS {m.group(2)}）",
            "beginner_explanation": (
                f"手动指定 IP 为 `{m.group(1)}` 的路由器作为 BGP 邻居，且对方的自治系统号为 `{m.group(2)}`。"
                "（如果对方 AS 和本地相同就是 IBGP 内部邻居，不同就是 EBGP 外部邻居。）"
            ),
            "why_needed": "BGP 不会像 OSPF 那样自动广播找邻居，必须通过 TCP 179 端口手动单播指定邻居。",
        }
    m = re.match(r"^peer\s+(\d+\.\d+\.\d+\.\d+)\s+connect-interface\s+(\S+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "BGP 动态路由",
            "summary": f"使用 {m.group(2)} 作为连接 BGP 邻居 {m.group(1)} 的源接口",
            "beginner_explanation": (
                f"告诉 BGP：给邻居 `{m.group(1)}` 发建立连接的 TCP 报文时，把源地址固定填成 `{m.group(2)}` 的 IP（通常是 LoopBack0）。"
            ),
            "why_needed": "用环回口建 IBGP 邻居时必须配这句，否则源 IP 与对端配置不匹配导致建邻失败。",
        }
    m = re.match(r"^peer\s+(\d+\.\d+\.\d+\.\d+)\s+next-hop-local$", s, re.IGNORECASE)
    if m:
        return {
            "category": "BGP 动态路由",
            "summary": f"向 IBGP 邻居 {m.group(1)} 通告路由时将下一跳改为本机",
            "beginner_explanation": (
                f"把从外部 EBGP 学来的路由转告给内部邻居 `{m.group(1)}` 时，把路由的“下一跳”改成我自己的地址，"
                "否则内网路由器可能根本不认识外网接口地址而导致路由不可达。"
            ),
            "why_needed": "BGP 实验中最经典的防“下一跳不可达”必配命令。",
        }

    # --- 5. DHCP / ACL / NAT / VRRP ---
    if low == "dhcp enable":
        return {
            "category": "DHCP 服务",
            "summary": "全局开启 DHCP 功能",
            "beginner_explanation": "在设备上打开 DHCP 自动分配 IP 地址的总开关。",
            "why_needed": "不先打开总开关，后面配的 DHCP 地址池不会生效。",
        }
    m = re.match(r"^ip\s+pool\s+(\S+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "DHCP 服务",
            "summary": f"创建并进入 DHCP 地址池 {m.group(1)}",
            "beginner_explanation": f"新建一个名为 `{m.group(1)}` 的 IP 地址仓库，里面存放准备自动发给电脑的 IP、网关和 DNS。",
            "why_needed": "全局 DHCP 模式需要用地址池统一管理可分配的 IP 段。",
        }
    m = re.match(r"^gateway-list\s+(\S+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "DHCP 服务",
            "summary": f"设置 DHCP 下发的默认网关为 {m.group(1)}",
            "beginner_explanation": f"电脑通过 DHCP 领到 IP 时，同时把默认网关自动设为 `{m.group(1)}`。",
            "why_needed": "没有网关，电脑只能访问同局域网，无法跨网段上网。",
        }
    m = re.match(r"^dns-list\s+(.+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "DHCP 服务",
            "summary": f"设置 DHCP 下发的 DNS 服务器为 {m.group(1)}",
            "beginner_explanation": f"自动给客户端下发域名解析服务器地址 `{m.group(1)}`。",
            "why_needed": "让客户端能把网址域名解析成 IP 地址。",
        }
    m = re.match(r"^dhcp\s+select\s+(global|interface)$", s, re.IGNORECASE)
    if m:
        mode = m.group(1).lower()
        return {
            "category": "DHCP 服务",
            "summary": f"在当前接口启用 {mode} 模式 DHCP 分配",
            "beginner_explanation": (
                "让当前接口从之前建好的全局 `ip pool` 地址池里挑匹配网段的 IP 发给电脑。"
                if mode == "global"
                else "直接用当前接口自己所在的网段作为地址池，给接在下面的电脑自动发 IP。"
            ),
            "why_needed": "把 DHCP 服务真正绑定到面对终端的网关接口上。",
        }
    m = re.match(r"^acl\s+(?:number\s+)?(\d+)$", s, re.IGNORECASE)
    if m:
        num = int(m.group(1))
        acl_kind = "基本 ACL（仅按源 IP 过滤）" if 2000 <= num <= 2999 else (
            "高级 ACL（可按源/目的 IP、协议、端口号精细过滤）" if 3000 <= num <= 3999 else "ACL 访问控制列表"
        )
        return {
            "category": "ACL 访问控制",
            "summary": f"创建并进入 ACL {num}（{acl_kind}）",
            "beginner_explanation": f"新建编号为 `{num}` 的流量过滤规则表（{acl_kind}），用于决定允许/拒绝哪些流量，或供 NAT 匹配需要转换的内网地址。",
            "why_needed": "实现网络安全隔离、流量放行或 NAT 地址匹配。",
        }
    m = re.match(r"^rule\s+(?:(\d+)\s+)?(permit|deny)\s+(.+)$", s, re.IGNORECASE)
    if m:
        rid = f"序号 {m.group(1)} " if m.group(1) else ""
        is_permit = m.group(2).lower() == "permit"
        act = "匹配/允许（permit）" if is_permit else "排除/拒绝（deny）"
        cond = m.group(3).strip()
        return {
            "category": "ACL 访问控制",
            "summary": f"添加 ACL 规则：{rid}{act} {cond}",
            "beginner_explanation": (
                f"在当前 ACL 中添加一条匹配规则（{rid or '自动编号'}）：条件为 `{cond}`，动作为【{act}】。"
                "注意 ACL 本身只是“流量分类器”，最终是放行/丢包、参与/跳过 NAT 还是路由过滤，取决于该 ACL 被调用在哪个业务模块上。"
            ),
            "why_needed": "定义精确的流量匹配条件，供包过滤（traffic-filter）、NAT 或路由策略调用。",
        }
    m = re.match(r"^nat\s+outbound\s+(\d+)(.*)$", s, re.IGNORECASE)
    if m:
        acl_id, rest = m.group(1), m.group(2).strip()
        return {
            "category": "NAT 地址转换",
            "summary": f"在出口接口启用 NAT（匹配 ACL {acl_id}）",
            "beginner_explanation": (
                f"把满足 `ACL {acl_id}` 的内网私有 IP 流量，在从这个公网出口发出去时自动翻译成公网 IP"
                + (f"（参数：{rest}）" if rest else "（Easy IP 模式：直接借用本出口的公网 IP）")
                + "。"
            ),
            "why_needed": "内网私网地址（如 192.168.x.x）不能直接在公网路由，必须做 NAT 才能访问外网。",
        }
    m = re.match(r"^vrrp\s+vrid\s+(\d+)\s+virtual-ip\s+(\d+\.\d+\.\d+\.\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "VRRP 网关冗余",
            "summary": f"加入 VRRP 组 {m.group(1)}，虚拟网关 IP 为 {m.group(2)}",
            "beginner_explanation": (
                f"把这台设备加入编号 `{m.group(1)}` 的 VRRP 备份组，对外共用同一个虚拟网关地址 `{m.group(2)}`。"
                "一台路由器挂了，另一台会自动接管这个虚拟 IP，电脑无需改网关。"
            ),
            "why_needed": "消除单点网关故障，提高局域网出口可靠性。",
        }
    m = re.match(r"^vrrp\s+vrid\s+(\d+)\s+priority\s+(\d+)$", s, re.IGNORECASE)
    if m:
        return {
            "category": "VRRP 网关冗余",
            "summary": f"设置 VRRP 组 {m.group(1)} 优先级为 {m.group(2)}",
            "beginner_explanation": f"把本机在 VRRP 组 `{m.group(1)}` 的竞选优先级设为 `{m.group(2)}`（默认 100，数值越大越优先当主网关 Master）。",
            "why_needed": "明确指定由哪台设备平时承担主网关流量。",
        }

    # --- 6. 查看、验证与排障命令 ---
    if re.match(r"^(?:display|dis)\s+ip\s+interface\s+brief", low):
        return {
            "category": "查看与验证",
            "summary": "查看所有三层接口 IP 与 UP/DOWN 状态",
            "beginner_explanation": (
                "以表格形式快速列出每个接口配了什么 IP，以及物理状态（Physical）和协议状态（Protocol）是不是双 `up`。"
            ),
            "why_needed": "排障第一步：先确认网口有没有配错 IP、有没有亮灯 UP。",
        }
    if re.match(r"^(?:display|dis)\s+ip\s+routing-table", low):
        target = s.split()[-1] if len(s.split()) > 3 else ""
        return {
            "category": "查看与验证",
            "summary": f"查看路由表" + (f"（精准查询 {target}）" if target else ""),
            "beginner_explanation": (
                "查看路由器的“指路地图”（路由表），确认它有没有学会去目标网段的路径、下一跳是谁、从哪个口出去。"
            ),
            "why_needed": "网络不通时，看路由表就能立刻知道数据包有没有被指对方向。",
        }
    if re.match(r"^(?:display|dis)\s+ospf\s+peer", low):
        return {
            "category": "查看与验证",
            "summary": "查看 OSPF 邻居建立状态",
            "beginner_explanation": (
                "检查和相邻路由器的 OSPF 邻居关系是否成功。看到状态为 `Full` 才代表邻居完全握手成功、路由同步完毕！"
            ),
            "why_needed": "验证 OSPF 配置是否生效的核心命令。",
        }
    if re.match(r"^(?:display|dis)\s+bgp\s+peer", low):
        return {
            "category": "查看与验证",
            "summary": "查看 BGP 邻居建立状态",
            "beginner_explanation": (
                "查看 BGP 对等体状态。看到 `Established` 才代表邻居建立成功，最后一列 `PrefRcv` 显示收到了几条路由。"
            ),
            "why_needed": "验证 BGP 会话是否正常以及有没有收到对端路由。",
        }
    if re.match(r"^(?:display|dis)\s+vlan", low):
        return {
            "category": "查看与验证",
            "summary": "查看交换机 VLAN 划分与端口归属",
            "beginner_explanation": "列出设备上已创建的全部 VLAN，以及每个网口分别被划进了哪个 VLAN（UT=不带标签，TG=带标签）。",
            "why_needed": "核对二层 VLAN 和 Trunk 放行是否正确。",
        }
    if re.match(r"^(?:display|dis)\s+current-configuration", low) or low == "dis cu":
        return {
            "category": "查看与验证",
            "summary": "查看设备当前全部生效配置",
            "beginner_explanation": "把这台设备目前内存里正在运行的完整配置清单全部打印出来，用来复核或备份。",
            "why_needed": "排查漏配、错配，或导出留档。",
        }
    if re.match(r"^(?:display|dis)\s+this", low):
        return {
            "category": "查看与验证",
            "summary": "查看当前所在视图下的配置",
            "beginner_explanation": "只打印你此刻所在位置（比如当前接口或当前 OSPF 区域）里配了哪些命令，不用翻完整配置文件。",
            "why_needed": "配完一个接口随手敲 `dis th` 检查，非常顺手。",
        }
    if re.match(r"^(?:display|dis)\s+version", low):
        return {
            "category": "查看与验证",
            "summary": "查看设备型号、VRP 系统版本与运行时长",
            "beginner_explanation": "查看这台设备的“系统关于页面”，了解它的型号、软件版本号以及开机运行了多久。",
            "why_needed": "确认设备型号与系统版本。",
        }
    if re.match(r"^(?:display|dis)\s+", low):
        what = s.split(None, 1)[1]
        return {
            "category": "查看与验证",
            "summary": f"查看设备状态：{what}",
            "beginner_explanation": f"只读查询命令：向设备查询 `{what}` 的当前运行状态或表项，不会修改任何配置。",
            "why_needed": "用于检查配置结果或定位网络故障。",
        }
    m = re.match(r"^ping\s+(.+)$", s, re.IGNORECASE)
    if m:
        args = m.group(1).strip()
        dst = args.split()[-1]
        src_m = re.search(r"-a\s+(\S+)", args)
        src_note = f"（指定从本机源地址 `{src_m.group(1)}` 发出，模拟该网段主机访问）" if src_m else ""
        return {
            "category": "连通性测试",
            "summary": f"向 {dst} 发送 Ping 测试包",
            "beginner_explanation": (
                f"向目标 IP `{dst}` 发送 ICMP 探测包测试网络通不通{src_note}。收到 `Reply from` 且丢包率为 `0.00%` 说明双向路由均正常！"
            ),
            "why_needed": "最直接的端到端网络连通性验证手段。",
        }
    m = re.match(r"^tracert\s+(.+)$", s, re.IGNORECASE)
    if m:
        dst = m.group(1).strip().split()[-1]
        return {
            "category": "连通性测试",
            "summary": f"追踪去往 {dst} 的每一跳路径",
            "beginner_explanation": f"逐跳打印数据包从本机出发到达 `{dst}` 经过的每一台路由器 IP，用来定位到底在哪一跳断掉或绕路。",
            "why_needed": "Ping 不通时用来 pinpoint 具体故障节点。",
        }

    # --- 7. 通用 `undo <cmd>` 递归解释 ---
    if low.startswith("undo "):
        inner = s[5:].strip()
        if inner and not inner.lower().startswith("undo "):
            inner_exp = _explain_single_rule(inner, current_view)
            return {
                "category": inner_exp["category"],
                "summary": f"取消/关闭：{inner_exp['summary']}",
                "beginner_explanation": (
                    f"在华为设备中，`undo` 相当于“撤销/取消”。这条命令用于撤销 `{inner}` 的配置"
                    f"（原命令含义：{inner_exp['summary']}）。"
                ),
                "why_needed": "清除错误配置或关闭默认开启的功能。",
            }

    # --- 8. 兜底通用说明 ---
    return {
        "category": "进阶配置",
        "summary": f"在{current_view}执行 `{s}`",
        "beginner_explanation": (
            f"在当前所在的「{current_view}」中应用配置指令 `{s}`，用于调整对应协议或接口的高级参数。"
        ),
        "why_needed": "按实验拓扑需求微调设备行为。",
    }


def explain_command_sequence(
    commands: list[str],
    device_name: str = "Device",
    initial_view: str = "用户视图 <设备名>",
    statuses: list[dict[str, Any]] | None = None,
    redact_secrets: bool = True,
) -> list[dict[str, Any]]:
    """Explain an ordered sequence of VRP commands line-by-line using a view stack & actual prompts."""
    if initial_view.startswith("系统视图"):
        view_stack = ["用户视图 <设备名>", "系统视图 [设备名]"]
    else:
        view_stack = [initial_view]

    explained: list[dict[str, Any]] = []
    step_no = 0

    for idx, raw_line in enumerate(commands):
        line = raw_line.strip()
        # `#` in static running/startup configs marks a section boundary back to system-view
        if line == "#":
            if len(view_stack) > 2:
                view_stack = ["用户视图 <设备名>", "系统视图 [设备名]"]
            continue
        if not line or line.startswith("[V200") or line.startswith("!"):
            continue

        was_redacted = False
        if redact_secrets:
            line, was_redacted = redact_sensitive_vrp_line(line)

        st = statuses[idx] if (statuses and idx < len(statuses)) else None
        has_error = bool(st.get("has_error", False)) if st else False
        was_redacted = was_redacted or bool(st.get("redacted", False) if st else False)

        step_no += 1
        actual_prompt_before = (st.get("prompt_before") or "") if st else ""
        view_before = actual_prompt_before if actual_prompt_before else view_stack[-1]

        rule = _explain_single_rule(line, view_before)

        # Only advance logical view stack if command succeeded; prefer actual recorded prompt when available
        if not has_error:
            view_stack = _advance_view_stack(line.lower(), view_stack)
        actual_prompt_after = (st.get("prompt_after") or "") if st else ""
        view_after = actual_prompt_after if actual_prompt_after else view_stack[-1]

        item: dict[str, Any] = {
            "step": step_no,
            "device": device_name,
            "view_before": view_before,
            "view_after": view_after,
            "command": line,
            "category": rule["category"],
            "summary": rule["summary"],
            "beginner_explanation": rule["beginner_explanation"],
            "why_needed": rule["why_needed"],
            "redacted": was_redacted,
        }
        if st:
            item["has_error"] = has_error
            if st.get("error_lines"):
                item["error_lines"] = [redact_sensitive_vrp_line(str(e))[0] for e in st["error_lines"]]
            if st.get("timestamp"):
                item["timestamp"] = st["timestamp"]
        explained.append(item)

    return explained


def render_beginner_markdown(
    grouped_explanations: dict[str, list[dict[str, Any]]],
    title: str = "华为 eNSP 实验 0 基础逐行指令详解",
    source_description: str = "",
    is_static_config: bool = False,
) -> str:
    """Render structured line-by-line explanations as a clean beginner-friendly Markdown guide."""
    lines: list[str] = [
        f"# {title}",
        "",
    ]
    if source_description:
        lines.append(f"> {source_description}")
        lines.append("")

    lines.extend(
        [
            "## 0 基础前置小贴士（看懂华为命令行只要 30 秒）",
            "",
            "- **尖括号 `<R1>` = 用户视图**：刚进设备时的界面，用于 `display` 查看状态、`ping` 测试和 `save` 保存配置。",
            "- **方括号 `[R1]` = 系统视图**：输入 `system-view`（简写 `sys`）后进入，**全局配置修改入口**。",
            "- **带横杠方括号 `[R1-GigabitEthernet0/0/0]` = 子视图**：表示你正处于某个具体接口或协议（如 OSPF）内部，此时敲的命令只对当前对象生效。",
            "- **反悔神器 `undo`**：华为命令前面加上 `undo` 就是删除/取消（例如 `undo shutdown` = 取消关闭 = 打开接口）。",
            "- **返回快捷键**：`quit` 退回上一层，`return`（或 `Ctrl+Z`）一步退回最外层 `<R1>`。",
            "",
        ]
    )

    total_cmds = sum(len(v) for v in grouped_explanations.values())
    lines.append(
        f"本次共整理 **{len(grouped_explanations)} 台设备**、合计 **{total_cmds} 条指令**。"
    )
    lines.append("")

    for dev_name, items in grouped_explanations.items():
        lines.append("---")
        lines.append("")
        lines.append(f"## 设备：{dev_name}（共 {len(items)} 条指令）")
        lines.append("")

        for it in items:
            badges = ""
            if it.get("has_error"):
                badges += " ❌ *(执行报错)*"
            if it.get("redacted"):
                badges += " 🔒 *(已脱敏)*"
            lines.append(f"### 第 {it['step']} 步：`{it['command']}`{badges}")
            lines.append(f"- **分类**：{it['category']} | **所在视图**：{it['view_before']} → {it['view_after']}")
            lines.append(f"- **一句话作用**：{it['summary']}")
            lines.append(f"- **0 基础白话解释**：{it['beginner_explanation']}")
            lines.append(f"- **为什么要配它**：{it['why_needed']}")
            if it.get("has_error") and it.get("error_lines"):
                lines.append(f"- **报错提示**：`{'; '.join(it['error_lines'])}`")
            lines.append("")

        # Copy-paste script excludes errored commands and redacted secrets
        clean_cmds = [
            it["command"]
            for it in items
            if not it.get("has_error") and not it.get("redacted")
        ]
        redacted_count = sum(1 for it in items if not it.get("has_error") and it.get("redacted"))
        if clean_cmds:
            if is_static_config:
                lines.append(f"### 📄 {dev_name} 原始配置快照（静态配置，非逐行交互脚本）")
                lines.append(
                    "> 注：此汇总来自设备静态配置快照，不含交互式视图切换（如 `system-view` / `quit`），"
                    "如需手工逐行敲入请结合上方每步的“所在视图”进入对应视图。"
                )
            else:
                lines.append(f"### 📋 {dev_name} 完整可复制指令汇总")
            if redacted_count:
                lines.append(
                    f"> 注：出于安全考虑，已从汇总中排除 {redacted_count} 条含口令/密钥的脱敏命令，请手动补充对应凭据。"
                )
            lines.append("")
            lines.append("```text")
            lines.extend(clean_cmds)
            lines.append("```")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def save_markdown_guide(output_path: str | Path, markdown_text: str) -> str:
    """Save the generated Markdown guide to disk and return its absolute path."""
    path = Path(output_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown_text, encoding="utf-8")
    return str(path)
