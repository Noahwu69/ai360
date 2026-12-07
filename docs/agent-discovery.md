# 未审批智能体发现（只读、只报告）

`agent_discovery.py` 在一台电脑上找出正在运行或已经配置好的 AI 智能体、本地大模型服务和 MCP 服务器，再和管理员维护的资产登记表比对，报告哪些"已登记"、哪些"未登记"。它只读、只报告：不结束进程，不改配置，不连接被发现的服务，不上传任何东西。

对应条款：

| 条款 | 要求（摘要） | 本脚本做到的部分 |
|---|---|---|
| TC260-PG-20266A 附录 B d | 扫描典型智能体端口；识别与已知大模型 API 端点通信的主机；检索运行智能体进程的终端 | 本机进程名与命令行特征、本机监听端口、到已知大模型 API 域名的连接（可选） |
| 指引 9 d | 定期检查智能体接口暴露，关闭非必要暴露的接口 | 已知智能体端口如果监听在 `0.0.0.0` 或局域网地址，报告"不是仅本机可访问" |
| 指引 8 e | 智能体及相关服务仅本机可访问 | 同上 |
| 附录 B b | 资产登记表 8 类信息 | 登记表每条记录必须填全 8 类，缺项报告"登记不完整" |
| 指引 7 c | 用官方接口，不经来源不明的中转站 | 连到第三方聚合/转发服务时给出提示（只限特征库里列出的聚合服务） |

这是战略路线图第三阶段"未审批智能体发现"一项的第一版。验收标准"在测试机上识别出预先启动的 2 种 Agent；不需要管理员权限也能出部分结果"由测试 `tests/test_agent_discovery.py` 覆盖，见下文"测试"。

## 快速开始

只需要 Python 3.12 标准库（读 Codex 的 TOML 配置用到 `tomllib`，3.11 起自带）。

```bash
# 中文文本报告，打印到屏幕
python agent_discovery.py

# 和登记表比对，输出 JSON
python agent_discovery.py --registry agent_registry.example.json --json --output report.json

# 额外检查到已知大模型 API 域名的连接（会做 DNS 解析）
python agent_discovery.py --registry 登记表.json --connections

# 把一条摘要写入审计日志；有未登记项时退出码为 3，便于计划任务告警
python agent_discovery.py --registry 登记表.json --audit-jsonl logs/audit.jsonl --fail-on-unregistered
```

Windows 上用 `py agent_discovery.py` 或 `python agent_discovery.py`，不需要以管理员身份运行。

| 参数 | 说明 |
|---|---|
| `--registry 文件` | 资产登记表 JSON。不给时所有发现都记为"未登记" |
| `--json` | 输出 JSON（默认中文文本） |
| `--output 文件` | 写到文件，否则打印到标准输出 |
| `--project-dir 目录` | 额外检查项目级配置（`.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json` 等），可多次指定；默认检查当前目录 |
| `--connections` | 检查到已知大模型 API 域名的连接。唯一会产生网络流量的选项：只做 DNS 解析 |
| `--skip 采集器` | 跳过 `processes`、`ports`、`mcp_configs`、`extensions` 中的某个 |
| `--audit-jsonl 文件` | 写一条摘要审计事件（见下文"审计"） |
| `--fail-on-unregistered` | 有"未登记"或"登记不完整"时退出码为 3 |
| `--signatures 文件` | 换用另一份特征库 |
| `--home`、`--proc-root` | 把别的目录当作家目录或 `/proc`，用于离线检查挂载的磁盘和测试 |

退出码：0 正常；1 特征库或登记表无法读取；3 用了 `--fail-on-unregistered` 且有未登记项。

## 查什么

五个采集器各自独立；一个失败或权限不够，不影响其他几个出结果。报告开头的"采集状态"写明每个采集器是"完成"、"部分完成"还是"跳过"，以及原因。

### 1. 进程与命令行

| 平台 | 方式 | 非管理员时 |
|---|---|---|
| Linux | 读 `/proc/<pid>/comm`、`cmdline`、`status` | 通常能读到所有进程；挂载了 `hidepid` 时只看到自己的，状态为"部分完成" |
| Windows | PowerShell `Get-CimInstance Win32_Process`（进程名 + 命令行）；不可用时退回 `tasklist`（只有进程名） | 其他用户和系统进程的命令行为空，状态为"部分完成"，仍按进程名匹配 |
| macOS | `ps -axww`（进程名与参数分两次取，避免路径里的空格把参数切错） | 能看到所有进程名与参数 |
| 装了 psutil 的 Windows/macOS | 优先用 psutil 枚举 | 同上 |

匹配规则在 `agent_discovery_signatures.json`：进程名（不区分大小写，去掉 `.exe`）或命令行正则（在小写后的原始命令行上匹配）。例如 Claude Code 通常是 `node …/@anthropic-ai/claude-code/cli.js` 或原生可执行文件 `claude`；Ollama 是 `ollama serve`；MCP 服务器常见形式是 `npx @modelcontextprotocol/server-*`、`uvx mcp-server-*`。

几条防误报规则：

- 扫描器自己的进程不算。
- `bash -c '…'`、`cmd /c …`、`powershell -Command …` 这类 shell 脚本的文本不做命令行特征匹配。脚本里提到某个包名不等于它在运行；真正启动的子进程会单独出现在进程表里。这条规则来自在开发沙箱里真实运行时遇到的误报。
- 有些特征需要排除规则。比如 macOS 上 Claude Desktop 的进程名也叫 `Claude`，靠 `exclude_patterns`（路径含 `Claude.app/`）把它和 Claude Code 分开。

### 2. 监听端口与连接

| 平台 | 方式 | 非管理员时 |
|---|---|---|
| Linux | `/proc/net/tcp`、`tcp6`；套接字 inode 通过 `/proc/<pid>/fd` 关联到进程 | 端口都能看到；其他用户进程的归属拿不到，状态为"部分完成" |
| Windows | `netstat -ano` | 端口和 PID 都能看到 |
| macOS | `lsof -nP -iTCP` | 只能看到自己用户的进程 |

端口的用法：

- 有辨识度的默认端口（Ollama 11434、GPT4All 4891）单独出现就报告，置信度"中"；LM Studio 1234、Jan 1337 置信度"低"。
- 过于通用的端口（8000、8080、3000、5000、7860）只用于和进程互证：只有监听者本身已经被认出是 vLLM、llama.cpp 等，才把端口作为证据，置信度提为"高"。一个普通的 `python -m http.server 8000` 不会被报成 vLLM。
- 端口属于已匹配的进程时，置信度为"高"。
- 已知智能体端口没有只监听回环地址时，加一条提示："监听 0.0.0.0:1234，不是仅本机可访问（指引 8 e / 9 d）"。

### 3. MCP 配置文件

读这些位置（Windows 的 `%APPDATA%`、macOS 的 `~/Library/Application Support`、Linux 的 `~/.config` 自动换算）：

| 客户端 | 用户级 | 项目级 |
|---|---|---|
| Claude Desktop | `Claude/claude_desktop_config.json` | — |
| Claude Code | `~/.claude.json`（顶层 `mcpServers` 和 `projects.<路径>.mcpServers`） | `.mcp.json` |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code（含 Insiders、VSCodium、远程 `~/.vscode-server`） | `Code/User/mcp.json`（`servers`）、`Code/User/settings.json`（`mcp.servers`，带注释的 JSONC） | `.vscode/mcp.json` |
| GitHub Copilot 便携格式 | `~/.copilot/mcp-config.json` | — |
| Cline | `…/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`、`~/.cline/data/settings/cline_mcp_settings.json` | — |
| Roo Code | `…/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | `.roo/mcp.json` |
| Windsurf / Devin Desktop | `~/.codeium/windsurf/mcp_config.json`、`~/.codeium/windsurf-next/mcp_config.json`、`devin/mcp_config.json` | `.devin/mcp_config.json` |
| Gemini CLI | `~/.gemini/settings.json` | `.gemini/settings.json` |
| Codex | `~/.codex/config.toml`（`[mcp_servers.<名称>]`；尊重 `CODEX_HOME`） | `.codex/config.toml` |
| Zed | `zed/settings.json`（`context_servers`） | — |
| OpenCode | `opencode/opencode.json(c)`（`mcp`） | `opencode.json` |

每个服务器只报告：名称、传输方式（stdio / http / sse）、启动命令的文件名、脱敏后的参数、识别出的包名、远程地址的主机名与脱敏后的 URL、**环境变量和请求头的名字**、是否禁用。环境变量和请求头的**值从不读取进报告**。远程（http/sse）服务器额外提示"数据会发往第三方，需在登记表中写明"。

### 4. 编辑器扩展

列出 `~/.vscode/extensions`、`~/.cursor/extensions`、`~/.windsurf/extensions`、`~/.vscode-server/extensions` 等目录里已知的智能体扩展（Cline、Roo Code、Continue、GitHub Copilot、Claude Code、Codex、Gemini）。扩展只说明"已安装"，不代表正在运行，置信度"中"。

### 5. 到已知大模型 API 的连接（`--connections`，可选）

把特征库里的大模型 API 域名（OpenAI、Anthropic、Gemini、DeepSeek、Kimi、智谱、通义、千帆、豆包、混元、MiniMax 等，以及 OpenRouter、硅基流动、Together 等聚合服务）解析成 IP，再和本机"已建立"的 TCP 连接的远端 IP 比对。Windows 上还会读 `ipconfig /displaydns`（本机 DNS 缓存，不需要管理员权限），看近期是否解析过这些域名。DNS 解析总共最多等 4 秒，超时的域名记为解析失败，不会卡住扫描。

## 和登记表比对

登记表是管理员维护的 JSON，示例见 `agent_registry.example.json`。每条记录对应附录 B b 的 8 类信息，8 个字段都必须非空：

| 字段 | 附录 B b 类别 | 示例 |
|---|---|---|
| `agent_info` | 智能体信息 | 名称、用途、版本、业务归属 |
| `deployment` | 部署位置 | 位置说明；`hosts` 列出允许的主机名，`"*"` 表示任意主机 |
| `owner` | 开发者/责任人 | 开发方、责任人、联系方式 |
| `model` | 模型信息 | 提供方、模型、端点 |
| `tools` | 工具组件 | `mcp_servers`：允许的 MCP 服务器名称或 `{"name", "package"}` |
| `access_control` | 访问控制 | 允许访问的资源、网络范围 |
| `authorization` | 授权信息 | 审批人、审批编号、有效期 |
| `review_records` | 审查记录 | 日期、审查人、结论 |

另有 `asset_id`（必填，登记编号）和 `discovery_match.signatures`（这条登记对应特征库里的哪些 id，比如 `claude-code`、`ollama`）。

判定（`agent_discovery.py:registration_for`）：

- **已登记**：有一条记录对应这个发现，主机在 `hosts` 范围内，8 类信息齐全。
- **登记不完整**：对应的记录缺了某几类信息，报告列出缺哪几类。
- **未登记**：没有对应记录。如果有同类智能体的记录、只是主机不在范围内，会加一句说明。
- MCP 服务器按名称或包名对 `tools.mcp_servers`；记录写了 `discovery_match.signatures` 时，还要求配置所在的客户端在其中。

报告最后列出"登记表中有、但本次未发现"的条目，方便发现过期登记。

## 不泄露秘密

命令行里常带着密钥（`--api-key sk-…`、`OPENAI_API_KEY=…`、带密码的数据库 URL），MCP 配置的 `env` 里更是如此。处理方式：

- 原始命令行只在内存里用于匹配，从不写进报告。
- 报告里的命令行和参数都经过 `agent_discovery.py:redact_argv`：名字像密钥的参数（`--api-key`、`--token=`、`--password` 等）的值、名字像密钥的 `NAME=value`、敏感请求头（`Authorization`、`X-Api-Key`、`Cookie`）、URL 里的用户名密码和全部查询参数值、常见令牌格式（`sk-`、`ghp_`、`github_pat_`、`AKIA`、`AIza`、`xox?-`、`hf_`、JWT、`Bearer …`）、32 位以上大小写数字混合的不透明串，都换成 `<已脱敏>`。
- 单个参数最多 200 字符，最多 48 个参数，换行等控制字符转义。
- MCP 配置只报告环境变量和请求头的名字。
- 整份报告输出前再整体过一遍脱敏（`agent_discovery.py:scrub`），作为兜底。
- 测试用运行时拼出的假密钥，断言它们不出现在文本报告、JSON 报告和审计记录的任何位置。

脱敏是基于规则的：一个名字普通、格式也不像令牌的值（比如 `--x hunter2`）不会被认出来。所以报告文件本身仍应按内部资料保管。

## 审计

`--audit-jsonl 文件` 通过 `audit_logger.py:save_audit_event` 追加一条事件，字段与现有审计一致（`agent_id` 为 `ai360-agent-discovery`，`tool_name` 为 `agent_discovery.scan`，`decision` 为 `report`，`status` 为 `unregistered_found` 或 `all_registered`），另加一个 `discovery` 摘要：扫描器与特征库版本、登记表 SHA-256、各类计数、未登记项的 id、各采集器状态。**摘要里没有命令行、文件路径和 IP。**

没有写进 SQLite 的 `security_events` 表，原因是那张表的读取方要求事件类型已在 `event_registry.py:create_default_registry` 注册，读到未注册类型会整体报错（`sqlite_store.py:SQLiteSecurityStore.query_events`）。要写进去，需要维护者先注册一个新的事件类型，这超出了本次"只新增文件"的范围。

## 特征库

`agent_discovery_signatures.json` 是数据文件，改它不需要改代码。每条记录有 `id`、`name`、`category`、`process_names`、`cmdline_patterns`、`exclude_patterns`、`ports`、`extension_ids`，以及必填的 `source`（来源链接）和 `verified`（核对日期）。`verified` 为 `2026-12-07` 的条目当天对照过来源页面（Ollama、LM Studio、Jan、GPT4All 的默认端口，Cline、Windsurf 的配置位置等）；其余来自厂商文档或 npm/pip 包的公开命名，没有在每种安装方式下实机验证。发现漏报或误报时，补一条或改一条正则即可，测试 `test_signature_file_is_well_formed` 会检查格式、正则和来源。

## 局限（如实说明）

- **只看本机。** 看不到其他主机、容器内部、WSL 里的 Linux 进程（从 Windows 侧看只有 `wsl.exe`）、远程开发机和云端智能体。附录 B d 说的"识别与已知大模型 API 端点通信的内网主机"需要在网关或防火墙上分析流量，本脚本做不到。
- **权限不够时会少报。** 非管理员时，Windows 上其他用户进程的命令行、Linux 上其他用户进程的套接字归属、macOS 上其他用户的套接字都拿不到。报告会写"部分完成"，但不会知道漏了什么。比如进程名是 `node`、命令行又读不到的智能体就认不出来。
- **能被绕过。** 改进程名、改端口、把智能体装进普通名字的脚本里，都能躲过特征匹配。没发现不等于没有。这是给管理员的盘点工具，不是对抗恶意用户的检测产品。
- **连接比对会误报和漏报。** 按 IP 比对，CDN 共享 IP（比如 Google 的 `googleapis.com`）可能把无关连接算进去，所以这类条目置信度为"低"。走 HTTP 代理、走公司出口或者走中转站的连接，远端 IP 是代理的，看不出来。没有抓包，也不看 TLS SNI。
- **不识别"非官方端点"。** 特征库只列出了官方接口和几家知名聚合服务。智能体配置里改了 `base_url` 指向某个中转站时，本版不会报告；这是 7 c 的下一步。
- **配置文件可能不全。** 各家客户端经常改配置位置（例如 Windsurf 2026 年更名 Devin Desktop 后多了一个位置）。没列到的位置、YAML 格式的配置（如 Continue 的 `config.yaml`）、加密存储里的设置不会被读到。
- **扩展只代表已安装。** 编辑器扩展目录里有，不代表在用，也不代表启用了 MCP。
- **没有"持续监控"。** 每次运行是一次快照。需要定期检查，可以用操作系统的计划任务运行，并配合 `--fail-on-unregistered` 与 `--audit-jsonl`。

## 测试

`tests/test_agent_discovery.py`（31 项，标准库 + pytest）：

- 假 `/proc` 树（含 `cmdline`、`status`、`fd` 符号链接、`net/tcp`、`net/tcp6`）+ 假家目录（Cursor、Claude Desktop、VS Code JSONC、Codex TOML、`~/.claude.json`、项目 `.mcp.json`、扩展目录）+ 假登记表的端到端测试：识别出 Claude Code、Ollama、Aider、LM Studio、MCP 服务器进程、Cline、Copilot 等，检查已登记/未登记/登记不完整、端口互证、暴露提示、自身排除、通用端口不误报，以及假密钥不出现在任何输出里。
- Windows 夹具：`Get-CimInstance` JSON（含空命令行）、中文表头的 `netstat -ano`、中文 `ipconfig /displaydns`、`tasklist` 退回。
- macOS 夹具：`ps` 两次输出、`lsof`，含 Claude Desktop 与 Claude Code 的区分。
- 权限不足模拟：`chmod 000` 掉某个进程的 `cmdline` 和 `fd`，结果仍出、状态为"部分完成"。
- 在 Linux 上**真实启动**两个替身进程（一个命令行像 Claude Code，一个进程名为 `ollama` 并监听端口），用真实 `/proc` 识别两者，并把监听端口关联到 PID。
- 本机冒烟：在真实系统上运行一次，不崩溃、每个采集器都有状态、不做 DNS 解析。
- 脱敏、JSONC、TOML、各平台解析器、特征库与登记表校验、命令行参数与退出码、审计摘要不含命令行。

```bash
python -m pytest -q tests/test_agent_discovery.py
```
