# enspMCP `v0.0.1`

**Huawei eNSP Model Context Protocol (MCP) Server** — 让 AI 助手直接自动化操控华为 eNSP 网络仿真实验室（画拓扑、解包 `.paper` 试卷、启停设备、批量下发 VRP 配置、连通性排障、自动阅卷分析、0 基础逐行命令讲解）。

基于 **Python 3.11+ / MCP SDK (`MCPServer`) / uv** 构建，采用纯 `asyncio` Telnet 驱动（无已废弃的 `telnetlib` 依赖），同时支持 **本地管理员后台 HTTP/SSE 模式（强烈推荐）** 与 **标准 `stdio` 模式**。

---

> [!IMPORTANT]
> **想让 AI 自动帮你安装和配置？直接把下面这句话发给你的 AI 助手（Antigravity / Cursor / Claude / Codex / Cline 等）**：
>
> ```text
> 请阅读 https://github.com/JackLee0123/enspMCP 的 README，帮我在本地 Windows 电脑安装并配置好 enspMCP（优先按 README 中的「方式一：独立管理员后台服务」配置），安装完成后运行自测，并告诉我怎么双击启动和验证。
> ```

---

## 目录

- [给 AI 助手的自动安装配置清单](#给-ai-助手的自动安装配置清单)
- [环境要求与安装](#环境要求与安装)
- [推荐启动与客户端配置（重点必读）](#推荐启动与客户端配置重点必读)
  - [方式一（强烈推荐）：独立管理员后台服务（全天只点 1 次「是」）](#方式一强烈推荐独立管理员后台服务全天只点-1-次是)
  - [方式二：传统 `stdio` 模式（开箱自动弹 UAC）](#方式二传统-stdio-模式开箱自动弹-uac)
  - [Windows 管理员权限对比与避坑指南](#windows-管理员权限对比与避坑指南)
- [全部能力速查（29 Tools / 5 Resources / 4 Prompts）](#全部能力速查29-tools--5-resources--4-prompts)
- [典型使用场景](#典型使用场景)
- [环境变量与命令行参数](#环境变量与命令行参数)
- [常见问题排查（FAQ）](#常见问题排查faq)

---

## 给 AI 助手的自动安装配置清单

> 如果你是 AI 编程助手，正在帮用户部署 `enspMCP`，请按以下顺序执行：

1. **检查环境**：
   - 确认操作系统为 Windows，并检测本地华为 eNSP 安装目录（检查 `C:\Program Files\Huawei\eNSP\eNSP_Client.exe`、`C:\Program Files (x86)\Huawei\eNSP\eNSP_Client.exe`、`D:\Program Files\Huawei\eNSP\eNSP_Client.exe`、`D:\Huawei\eNSP\eNSP_Client.exe` 或用户环境变量 `ENSP_HOME`）。
   - 检查 `uv --version`；若未安装 `uv`，提示或执行（安装后刷新当前终端 PATH 即可直接继续）：
     ```powershell
     powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
     $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
     ```
2. **拉取仓库并同步依赖**：
   ```powershell
   git clone https://github.com/JackLee0123/enspMCP.git
   cd enspMCP
   uv sync
   ```
3. **离线自测验证安装无误**：
   ```powershell
   uv run pytest -q
   ```
   预期所有测试全部通过（无需提前打开 eNSP）。
4. **写入当前客户端的 MCP 配置文件**：
   - **优先推荐「方式一（HTTP 独立管理员后台服务）」**：在用户的 MCP 配置文件中注册 `ensp-mcp` 指向 `http://127.0.0.1:8765/mcp`（具体字段名见下方各客户端配置模板，不同客户端可能为 `url` / `serverUrl` / `httpUrl`）。
   - 如果当前客户端**不支持 Streamable HTTP / SSE URL**（仅支持 `stdio`），改用「方式二（`stdio` 配置模板）」，注意将 `--directory` 替换为本地实际绝对路径，若 eNSP 不在默认目录则填入 `ENSP_HOME`。
5. **引导用户完成最终验证**：
   - 若使用方式一：请用户双击仓库内的 `scripts\start-admin.bat`（弹 1 次 UAC 点「是」，窗口挂后台不要关），然后刷新 MCP 连接。
   - 调用 `ensp_status` 验证：
     - `"ensp_installed": true`（已检测到本地 eNSP）；
     - `"process_elevated": true`（方式一或管理员启动下为 `true`，说明可直接全自动打开拓扑和启停全部设备）。

---

## 环境要求与安装

### 环境要求
- **操作系统**：Windows 10 / 11（需已安装华为 eNSP，默认自动探测 `C:\Program Files\Huawei\eNSP` 等常见目录，自定义路径可配置环境变量 `ENSP_HOME`）
- **包管理器**：[uv](https://docs.astral.sh/uv/)（会自动下载并管理 Python >= 3.11 与独立虚拟环境，无需手动装 Python）

### 安装命令

```powershell
# 1. 如果电脑还没有 uv，先安装 uv（安装后重开一次终端）
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"

# 2. 克隆项目并安装依赖
git clone https://github.com/JackLee0123/enspMCP.git
cd enspMCP
uv sync

# 3. 运行离线自测（可选，确认环境 100% 正常）
uv run pytest -q
```

---

## 推荐启动与客户端配置（重点必读）

### 方式一（强烈推荐）：独立管理员后台服务（全天只点 1 次「是」）

华为 `eNSP_Client.exe` 强制以管理员权限运行。**方式一**把 `ensp-mcp` 单独放到本地管理员后台运行，让你的 AI 客户端保持普通权限连接：

```text
[你的 AI 客户端]  （普通权限：正常拖文件、正常自动更新、不弹 UAC）
        │
        │  仅本机回环连接 (http://127.0.0.1:8765/mcp)
        ▼
[ensp-mcp 后台服务]（管理员权限：全自动打开拓扑、启动/停止全部设备）
        │
        ▼
[eNSP_Client.exe]  （管理员权限，同特权级，无 UAC/UIPI 拦截）
```

> [!TIP]
> **为什么首推方式一？**
> - **点一次管全天**：做实验前只需双击启动点 **1 次** Windows UAC「是」，之后无论打开多少个拓扑、启停多少次设备，**全程不再弹窗**；
> - **AI 客户端保持普通权限**：**不影响从桌面/文件夹直接鼠标拖放截图、`.paper` 试卷或文件进 AI 窗口**，也不影响客户端自动更新；
> - **安全可靠**：默认强制仅绑定本机回环地址 `127.0.0.1`，局域网无法访问；做完实验按 `Ctrl+C` 关掉窗口即可，零后台残留；
> - **多客户端共享**：Cursor、Antigravity、Claude 等多个工具可同时连同一个服务。

#### 3 步快速启动

1. **双击启动管理员后台服务**：
   - 打开项目文件夹，双击 **[`scripts/start-admin.bat`](scripts/start-admin.bat)**（或 PowerShell 运行 `.\scripts\start-admin.ps1`）；
   - 在弹出的 Windows 用户账户控制（UAC）窗口点 **「是」**；
   - 看到绿色横幅显示 `URL : http://127.0.0.1:8765/mcp` 即启动成功（**最小化挂后台即可，不要关掉窗口**；建议右键 `start-admin.bat` → 发送到 → 桌面快捷方式，以后一键点开）。

2. **在你的 MCP 客户端配置文件中添加本地 URL**（不同客户端字段名略有差异，按对应格式粘贴）：

   - **通用 / Cursor / Claude Code / VS Code（Streamable HTTP）**：
     ```json
     {
       "mcpServers": {
         "ensp-mcp": {
           "url": "http://127.0.0.1:8765/mcp"
         }
       }
     }
     ```
   - **Antigravity / 使用 `serverUrl` 字段的客户端**：
     ```json
     {
       "mcpServers": {
         "ensp-mcp": {
           "serverUrl": "http://127.0.0.1:8765/mcp"
         }
       }
     }
     ```
   - **Codex CLI / Codex（`~/.codex/config.toml`）**：
     ```toml
     [mcp_servers.ensp-mcp]
     url = "http://127.0.0.1:8765/mcp"
     ```
   - **仅支持旧版 SSE 协议的客户端**：
     先运行 `.\scripts\start-admin.ps1 -Transport sse` 启动，然后把配置中的 URL 改为 `http://127.0.0.1:8765/sse`。

3. **验证打通**：
   - 刷新客户端 MCP 列表后，让 AI 调用一次 `ensp_status`，看到 `"ensp_installed": true` 且 `"process_elevated": true` 即大功告成！

> [!NOTE]
> **端口冲突怎么换端口？**
> 运行 `.\scripts\start-admin.ps1 -Port 9000`，同时把客户端配置中的 `8765` 改为 `9000` 即可。

---

### 方式二：传统 `stdio` 模式（开箱自动弹 UAC）

如果你的 MCP 客户端仅支持 `stdio`，或者你不想开独立后台窗口，可直接由客户端自动拉起进程（把 `C:/path/to/enspMCP` 改为你本机的实际路径）：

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

- 在 `stdio` 普通权限下，`ensp_open_topology`、`ensp_start_devices`、`ensp_stop_devices` 已默认开启 `allow_uac_prompt=True`：触发打开拓扑或启停设备时会**自动弹出 Windows UAC 框，点「是」即可继续**（其余所有 Telnet CLI 配置、巡检、排障、保存、解释功能全程零弹窗）。

---

### Windows 管理员权限对比与避坑指南

| 功能类型 | 涉及工具 | 方式一（独立管理员后台服务，推荐） | 方式二（默认 `stdio`，自动弹 UAC） | 方式三（将整个 AI 客户端设为管理员） |
| :--- | :--- | :---: | :---: | :---: |
| 打开拓扑 / 一键启停设备 | `ensp_open_topology`、`ensp_start_devices`、`ensp_stop_devices` | ✅ 全天仅启动时点 1 次「是」，后续零弹窗 | ✅ 每次调用自动弹 UAC，点「是」即执行 | ✅ 零额外弹窗 |
| 在线 Telnet CLI 自动化 | `ensp_wait_devices_ready`、`ensp_push_config`、`ensp_exec_command`、`ensp_inspect_device`、`ensp_ping_test`、`ensp_save_config` 等 | ✅ 全程零弹窗 | ✅ 全程零弹窗 | ✅ 全程零弹窗 |
| 离线拓扑 / 试卷 / 详解 | `ensp_create_topology`、`ensp_extract_paper`、`ensp_analyze_topology`、`ensp_parse_exam_result`、`ensp_explain_commands` | ✅ 全程零弹窗 | ✅ 全程零弹窗 | ✅ 全程零弹窗 |
| 鼠标拖放文件进 AI 窗口 | 拖图片 / `.paper` 试卷到对话框 | ✅ 正常 | ✅ 正常 | ❌ 被 Windows UIPI 拦截 |
| AI 客户端自动更新 | 客户端内置更新器 | ✅ 正常 | ✅ 正常 | ⚠️ 部分 Electron 应用受限 |

> [!WARNING]
> 如果你选择把整个 AI 客户端设为管理员（方式三：右键快捷方式 → 属性 → 兼容性 → 勾选「以管理员身份运行此程序」），注意 3 个常见坑：
> 1. 勾选后务必先**彻底退出右下角托盘中的旧客户端实例**再重启，再用 `ensp_status` 确认 `"process_elevated": true`；
> 2. 微软商店 / MSIX 打包版客户端可能没有「兼容性」标签页；
> 3. 管理员模式下无法从桌面直接鼠标拖放文件进客户端窗口（需改用上传按钮或粘贴）。

---

## 全部能力速查（29 Tools / 5 Resources / 4 Prompts）

### 1. 环境发现与设备生命周期（8 个工具）

| 工具名 | 功能说明 |
| :--- | :--- |
| `ensp_status` | 检查 eNSP 安装目录、管理员提权状态与 UIPI 警告、运行进程（eNSP / VBox）、主窗口与弹窗、活跃拓扑、别名与活跃 Telnet 会话 |
| `ensp_scan_devices` | 并发扫描本地 Telnet 端口（默认 `2000-2099`），自动探测 VRP `<sysname>`，支持 `auto_register_aliases=True` 自动绑定别名 |
| `ensp_manage_aliases` | 持久化管理设备名 → `host:port` 别名映射（无 `.topo` 文件也能直接连设备） |
| `ensp_open_topology` | 用本地 `eNSP_Client.exe` 打开指定 `.topo` 文件（默认 `allow_uac_prompt=True`） |
| `ensp_start_devices` | 一键打开拓扑、发送 MFC `WM_COMMAND 32801` 启动全部设备，并并发等待每台设备跑完 `####` 开机进度条进入 `<Huawei>` / `<sysname>` 就绪态 |
| `ensp_stop_devices` | 安全释放对应拓扑的 Telnet 会话，发送 `WM_COMMAND 32802` 停止全部设备并校验端口关闭 |
| `ensp_wait_devices_ready` | 独立开机等待器，监控设备从端口未开 → `####` 启动中 → VRP 提示符可交互就绪 |
| `ensp_list_examples` | 按关键字搜索本地 `<ENSP_HOME>/examples` 自带实验拓扑 |

### 2. 拓扑构建、`.paper` 试卷解包与离线配置（8 个工具）

| 工具名 | 功能说明 |
| :--- | :--- |
| `ensp_load_topology` | 解析 `.topo` XML（兼容官方 `encoding="UNICODE"`、GB18030、UTF-16 及 `.paper` 尾部 `<paper>` 锁块），支持 PC/Server/STA/AP 参数提取并持久化 |
| `ensp_extract_paper` | 原生解包华为 eNSP 考试 `.paper` 二进制归档：提取 `instruction.txt`、去锁 `.topo` 与全部 `<GUID>/vrpcfg.cfg`（自动打包 `vrpcfg.zip`）并设为活跃拓扑 |
| `ensp_parse_exam_result` | 解析华为 eNSP 竞赛/模拟考自动阅卷报告 `result.html`，输出总分、按设备汇总扣分项及考生配置 vs 标准答案精确对比 |
| `ensp_analyze_topology` | 推断网络层级（边界/核心/汇聚/接入/终端），生成 **Mermaid 拓扑图**、**Markdown 报告**与精简 **AI 上下文** |
| `ensp_create_topology` | 从 JSON 生成标准 `.topo` 文件（支持 AR1220/AR2220/AR2240/AR201/S5700/S3700/CE6800/USG6000V/AC6005/AP6050/PC/Server/STA/Cloud 等 20 种机型、自动布局、终端 IP 与初始 `vrpcfg.zip`） |
| `ensp_modify_topology` | 原子化增删设备、新增连线、修改终端 IP/掩码/网关/DHCP（全部校验通过才落盘） |
| `ensp_read_startup_config` | 离线读取 `<topo_dir>/<dev_id>/vrpcfg.zip` 中的 `vrpcfg.cfg` |
| `ensp_write_startup_config` | 原子写入/注入设备离线启动配置 `vrpcfg.zip`（自动拒绝写入 `flash.efz` 二进制闪存交换机并提示改用在线推送） |

### 3. 在线设备 CLI 自动化（6 个工具）

| 工具名 | 功能说明 |
| :--- | :--- |
| `ensp_exec_command` | 执行单条或多条 VRP CLI 命令（纯 `\r` 行尾避免 AR2240 双提示符错位、RFC 854 IAC 协商、自动处理 `---- More ----` 翻页、ANSI 清理与错误行识别） |
| `ensp_push_config` | 自动进入 `system-view` 批量推送配置，支持子视图报错后意外 `quit` 的自动视图恢复、错误拦截与验证式 `save` |
| `ensp_batch_exec` | 多设备并发执行 `display` 采集或批量配置推送 |
| `ensp_save_config` | 自动退回用户视图执行 `save`，处理 `[Y/N]` 及文件名提示并严格验证保存成功回显 |
| `ensp_get_running_config` | 获取 `display current-configuration`，支持按段落过滤（如 `interface` / `ospf` / `bgp` / `vlan` / `acl`） |
| `ensp_manage_sessions` | 查看或关闭持久化 Telnet 会话（在 eNSP 界面手动点开 CLI 黑窗前可释放连接锁） |

### 4. 巡检、排障、备份与配置对比（5 个工具）

| 工具名 | 功能说明 |
| :--- | :--- |
| `ensp_inspect_device` | 结构化采集并解析 `version` / `interfaces` / `routes` / `ospf` / `bgp` / `vlan` |
| `ensp_ping_test` | 单设备或多设备批量 IPv4/IPv6 Ping 测试，返回丢包率与 min/avg/max RTT |
| `ensp_backup_configs` | 批量原子备份所有在线设备运行配置到本地 `.cfg` 文件（带防覆盖与 SHA-256 校验） |
| `ensp_diff_configs` | 对比两份 `.cfg` 文件（兼容 UTF-8 / GB18030）、基线文件 vs 运行配置，或离线 `vrpcfg.zip` vs 运行配置 |
| `ensp_diagnose_connectivity` | 自动化连通性排障（Ping + 精确查路由表 + 接口 UP/DOWN 检查 + OSPF 邻居检查并输出根因结论） |

### 5. 0 基础逐行指令讲解与历史审计（2 个工具）

| 工具名 | 功能说明 |
| :--- | :--- |
| `ensp_explain_commands` | 从本轮执行历史、在线运行配置、离线 `vrpcfg.zip` 或自定义命令生成 **0 基础白话逐行详解**（含视图切换追踪、掩码/OSPF 反掩码换算、敏感口令自动脱敏与可复制汇总脚本），支持直接导出 `.md` 文档 |
| `ensp_command_history` | 查看或清空持久化命令审计记录（SQLite WAL 事务存储，默认 `~/.ensp_mcp/state.db`） |

### MCP Resources（5 个）与 Prompts（4 个）
- **Resources**：`ensp://status`、`ensp://topology/active`、`ensp://topology/analysis`、`ensp://models`、`ensp://history`
- **Prompts**：`ensp_lab_build`（从零搭建实验 4 步闭环）、`ensp_exam_paper`（`.paper` 试卷自动解题与阅卷机精确匹配规范）、`ensp_ospf_troubleshoot`（OSPF 排障手册）、`ensp_network_audit`（全网巡检与备份）

---

## 典型使用场景

### 场景 A：全自动搭建并讲解一个新实验（4 步闭环）
1. **画拓扑**：让 AI 调用 `ensp_create_topology` 生成 `.topo`（并用 `ensp_analyze_topology` 输出 Mermaid 架构图核对）。
2. **开机等就绪**：调用 `ensp_start_devices(topo_path=..., wait_ready=True)` 自动打开 eNSP、点启动全部设备并等到所有设备跑完 `####` 就绪。
3. **自动配网并验证**：调用 `ensp_push_config` / `ensp_batch_exec` 下发配置与 `save`，再用 `ensp_inspect_device`、`ensp_ping_test` 验证互通。
4. **0 基础逐行复盘**：调用 `ensp_explain_commands(source="history", save_markdown_path="lab_guide.md")` 输出零基础逐行指令教程。

### 场景 B：华为 eNSP 考试 `.paper` 试卷全自动解题与纠错
1. 调用 `ensp_extract_paper(paper_path="xxx.paper", load_topology=True)` 一键解包题目说明、去锁拓扑与全部初始配置。
2. 调用 `ensp_analyze_topology` 核对物理连线、接口索引和画布备注。
3. 调用 `ensp_start_devices` 启动全部设备并下发配置、验证连通性、全部 `ensp_save_config` 保存。
4. 若有自动阅卷报告 `result.html`，调用 `ensp_parse_exam_result` 一键定位所有扣分点并针对性修复。

---

## 环境变量与命令行参数

### 环境变量

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `ENSP_HOME` | 自动探测常见路径 | 华为 eNSP 安装目录（包含 `eNSP_Client.exe` 的目录） |
| `ENSP_MCP_STATE_DIR` | `~/.ensp_mcp` | SQLite 状态库（`state.db`）保存目录，存放活跃拓扑、端口别名与脱敏命令历史 |
| `ENSP_MCP_TRANSPORT` | `stdio` | 默认传输协议：`stdio` / `streamable-http` / `sse` |
| `ENSP_MCP_HOST` | `127.0.0.1` | HTTP/SSE 监听地址 |
| `ENSP_MCP_PORT` | `8765` | HTTP/SSE 监听端口 |

### 命令行参数（`uv run ensp-mcp --help`）

```powershell
# 默认 stdio 模式
uv run ensp-mcp

# 本地 HTTP 模式（默认仅允许 127.0.0.1 / localhost / ::1）
uv run ensp-mcp --transport streamable-http --host 127.0.0.1 --port 8765

# 旧版 SSE 模式
uv run ensp-mcp --transport sse --host 127.0.0.1 --port 8765

# 如确需跨机访问，必须显式传入 --allow-remote（不建议在不可信网络下开启）
uv run ensp-mcp --transport streamable-http --host 0.0.0.0 --port 8765 --allow-remote
```

---

## 常见问题排查（FAQ）

1. **提示 `WinError 740` 或 `UIPI Access Denied (error 5)`？**
   - 直接使用 **方式一**：双击 [`scripts/start-admin.bat`](scripts/start-admin.bat) 点 1 次「是」，让客户端连 `http://127.0.0.1:8765/mcp` 即可彻底解决；
   - 或者在默认 `stdio` 模式下弹出 Windows UAC 框时点「是」。
2. **提示找不到 `uv` 命令？**
   - 在 PowerShell 中运行 `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`，安装后重开终端或重启 AI 客户端。
3. **提示 `Huawei eNSP installation not found (eNSP_Client.exe missing)`？**
   - 说明你的 eNSP 安装在自定义目录（例如 `F:\Tools\eNSP`），设置系统环境变量 `ENSP_HOME=F:\Tools\eNSP`（或在 `stdio` 配置的 `env` 中指定）即可。
4. **在 eNSP 里手动点开了某台设备的黑色 CLI 窗口，MCP 连不上该设备或卡住？**
   - 华为 eNSP 的设备 Telnet 控制台通常是**单客户端独占连接**。先关闭 eNSP 里手动打开的该设备 CLI 标签页再让 MCP 操作；反过来，如果想手动去 eNSP 点开 CLI 查看，先让 AI 调用 `ensp_manage_sessions(action="close_all")` 释放会话锁即可。
5. **写入离线配置时报错 `uses binary flash image (flash.efz)`？**
   - 部分交换机型号（如 S5700/S3700 在运行过一次后）使用 `flash.efz` 二进制闪存文件而不是 `vrpcfg.zip`，此时直接启动设备后用在线工具 `ensp_push_config` + `ensp_save_config` 下发并保存即可。
6. **端口 `8765` 被其他程序占用？**
   - 运行 `.\scripts\start-admin.ps1 -Port 9000` 换用其他端口，并同步修改 MCP 客户端配置中的 URL 端口。
