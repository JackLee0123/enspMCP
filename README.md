# enspMCP

Huawei eNSP Model Context Protocol (MCP) Server — 让 AI 助手直接自动化操控华为 eNSP 网络仿真实验室。

基于 **Python + MCP SDK (MCPServer) + uv** 构建，采用纯 `asyncio` Telnet 驱动（兼容 Python 3.11 ~ 3.14，无已废弃的 `telnetlib` 依赖），支持标准 `stdio` MCP 传输协议。

## 核心功能模块

1. **环境、发现与设备全自动启停**
   - `ensp_status`：检测本地 eNSP 安装路径、当前进程管理员提权状态与 Windows UIPI 警告、运行进程（eNSP / VBox）、主窗口与弹窗状态、已加载拓扑、端口别名、持久化目录与活跃 Telnet 会话
   - `ensp_scan_devices`：并发扫描本地 Telnet 控制台端口（默认 **`2000-2099`**），自动探测 VRP `<sysname>` 提示符，支持 `auto_register_aliases=True` 自动绑定设备别名
   - `ensp_manage_aliases`：无需 `.topo` 文件也可手动管理持久化设备别名（如 `R1 -> 127.0.0.1:2000`）
   - `ensp_open_topology`：调用本地 `eNSP_Client.exe` 打开指定 `.topo` 拓扑文件（遇到 Windows UAC `WinError 740` 时给出清晰提示，支持 `allow_uac_prompt=True` 触发标准 UAC 提权）
   - `ensp_start_devices`：一键打开拓扑、通过官方 MFC `WM_COMMAND 32801`（带 `Ctrl+Alt+A` 兜底）触发「启动全部设备」，并**并发监控所有设备直到跑完 `####` 开机进度条、真正进入 `<Huawei>` / `<sysname>` 可交互就绪态**（兼容超时锁屏提示与残留 `---- More ----` 分页恢复）
   - `ensp_stop_devices`：先安全释放 MCP Telnet 会话，再触发「停止全部设备」（`WM_COMMAND 32802`）并确认所有端口关闭
   - `ensp_wait_devices_ready`：独立等待器，监控设备从端口未开 → `####` 启动中 → VRP 提示符就绪
   - `ensp_list_examples`：按关键字搜索本地 eNSP 自带实验拓扑（OSPF / BGP / VLAN 等）

2. **拓扑分析、试卷解包、画图与启动配置管理**
   - `ensp_load_topology`：解析 eNSP `.topo` XML（兼容官方 `encoding="UNICODE"` 与 `.paper` 导出的尾部 `<paper>` 锁块），支持 `PC` / `Server` / `STA` / `AP`（MAC & SN）参数提取与中文角色分类，并自动落盘持久化
   - `ensp_extract_paper`：原生解包华为 eNSP 考试 `.paper` 二进制归档，一键提取 `instruction.txt`（自动中文编码解码）、去锁 `.topo` 与全部 `<GUID>/vrpcfg.cfg`（自动打包 `vrpcfg.zip`），并可自动加载为活跃拓扑
   - `ensp_parse_exam_result`：解析华为 eNSP 竞赛/模拟考自动阅卷报告 `result.html`，一键输出总分、按设备汇总扣分项与考生配置 vs 标准答案精确对比
   - `ensp_analyze_topology`：智能推断网络层级（边界/出口层、核心层、汇聚层、接入层、终端层），一键生成 **Mermaid 拓扑图**、**Markdown 分析报告**（含网段/网关/AP MAC+SN 汇总）与精简 **AI 规划上下文**
   - `ensp_create_topology`：从结构化 JSON 生成标准 eNSP `.topo` 文件（支持 `AR1220`/`AR2220`/`AR2240`/`AR201`/`S5700`/`S3700`/`CE6800`/`USG6000V`/`USG5500`/`AC6005`/`AC6605`/`AP6050`/`AP4050`/`PC`/`Server`/`STA`/`Cellphone`/`Laptop`/`Cloud`、自动布局、终端 IP 与 AP MAC/SN 注入、初始 `vrpcfg.zip`）
   - `ensp_modify_topology`：增删设备、新增连线、修改终端 IP/掩码/网关/DHCP
   - `ensp_read_startup_config` / `ensp_write_startup_config`：离线读取或注入 `<topo_dir>/<dev_id>/vrpcfg.zip`（`vrpcfg.cfg`）

3. **在线设备 CLI 自动化**
   - `ensp_exec_command`：执行单条或多条 VRP 命令（采用纯 `\r` CR 行尾彻底避免 AR2240 双提示符错位，支持自动唤醒超时控制台、IAC 协商、残留/实时 `---- More ----` 自动处理、ANSI 清理与错误行识别）
   - `ensp_push_config`：自动进入 `system-view` 批量下发配置，逐行校验 VRP 语法/参数错误；支持子视图报错后意外 `quit` 退回用户视图时的自动视图恢复，可选自动保存
   - `ensp_batch_exec`：多设备并发执行 `display` 采集或批量配置推送
   - `ensp_save_config`：自动退回用户视图执行 `save` 并确认 `[Y/N]` 及文件名提示
   - `ensp_get_running_config`：获取 `display current-configuration`，支持按段落过滤（`interface` / `ospf` / `bgp` / `vlan` / `acl`）
   - `ensp_manage_sessions`：查看或释放持久化 Telnet 会话（避免占用 eNSP 单连接控制台锁）

4. **网络巡检、排障与配置对比**
   - `ensp_inspect_device`：一键结构化采集 `version` / `interfaces` / `routes` / `ospf` / `bgp` / `vlan`
   - `ensp_ping_test`：单设备或多设备批量 Ping 连通性测试，返回丢包率与 min/avg/max RTT
   - `ensp_backup_configs`：批量备份所有在线设备运行配置到本地 `.cfg` 文件
   - `ensp_diff_configs`：支持两份配置文件对比、基线文件 vs 运行配置对比、离线 `vrpcfg.zip` vs 运行配置对比
   - `ensp_diagnose_connectivity`：自动化连通性排障（Ping + 精确路由查表 + 接口状态 + OSPF 邻居分析并给出根因结论）

5. **0 基础逐行指令复盘讲解（跑完一遍自动输出）**
   - `ensp_explain_commands`：实验跑通一遍后，自动读取本轮执行记录（或在线设备运行配置 / 离线 `vrpcfg.zip` / 自定义命令清单），为**每一行指令**生成 0 基础白话详解（包含视图切换追踪、子网掩码/OSPF 反掩码换算、一句话作用、为什么要配、完整可复制汇总脚本），并支持直接导出 `.md` 学习文档
   - `ensp_command_history`：查看或清空当前会话的自动指令执行流水（开始新一轮实验前可一键清空）

同时提供 **SQLite WAL 事务持久化存储**（默认 `~/.ensp_mcp/state.db`，可通过 `ENSP_MCP_STATE_DIR` 自定义，安全支持多进程并发，重启后自动恢复活跃拓扑、端口别名与脱敏命令历史），以及 MCP **Resources**（`ensp://status`、`ensp://topology/active`、`ensp://topology/analysis`、`ensp://models`、`ensp://history`）与 **Prompts**（`ensp_lab_build`、`ensp_exam_paper`、`ensp_ospf_troubleshoot`、`ensp_network_audit`）。

---

## 安装与运行

### 环境要求
- Windows（已安装华为 eNSP，默认路径 `C:\Program Files\Huawei\eNSP`，也可通过环境变量 `ENSP_HOME` 指定）
- [uv](https://docs.astral.sh/uv/)（会自动管理 Python >= 3.11 与虚拟环境）

### 安装依赖

```powershell
git clone https://github.com/JackLee0123/enspMCP.git
cd enspMCP
uv sync
```

### 运行测试

```powershell
uv run pytest -v
```

### 手动启动 MCP Server（stdio）

```powershell
uv run ensp-mcp
```

---

## 在 MCP 客户端中配置（Antigravity / Claude Desktop / Cursor）

在你的 MCP 配置文件（例如 `mcp_config.json` / `claude_desktop_config.json`）中添加：

```json
{
  "mcpServers": {
    "ensp-mcp": {
      "command": "uv",
      "args": [
        "--directory",
        "C:/path/to/enspMCP",
        "run",
        "ensp-mcp"
      ],
      "env": {
        "ENSP_HOME": "C:\\Program Files\\Huawei\\eNSP"
      }
    }
  }
}
```

## 典型全自动 4 步闭环流程

1. **画拓扑图**：调用 `ensp_create_topology` 生成 `.topo` 拓扑文件（含自动布局、连线、PC IP 与可选初始 `vrpcfg.zip`）。
2. **启动设备（等待完全就绪）**：调用 `ensp_start_devices(topo_path=..., wait_ready=True)` 自动打开 eNSP 客户端、触发开启全部设备，并等待每台设备跑完 `####` 开机进度条进入 `<Huawei>` / `<sysname>` 就绪态。
3. **自动配命令与验证**：调用 `ensp_push_config(device="R1", commands=[...], save=True)` 或 `ensp_batch_exec` 批量下发配置，再用 `ensp_inspect_device`、`ensp_ping_test`、`ensp_diagnose_connectivity` 验证连通性。
4. **0 基础输出逐行命令**：全部跑通后，调用 `ensp_explain_commands(source="history")`（可选加 `save_markdown_path="lab_guide.md"`）自动按设备逐行输出 0 基础白话详解和完整可复制配置！
5. **收尾清理**：需要停止实验或手动在 eNSP 界面看 CLI 时，可调用 `ensp_manage_sessions(action="close_all")` 或 `ensp_stop_devices`。
