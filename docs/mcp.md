# 用 MCP 把 AI360 网关接入真实 Agent

`ToolGateway` 原本只能由同一 Python 进程里的代码主动调用 `adapter.submit()`。
`mcp_gateway_server.py` 把它包装成一个 **MCP（Model Context Protocol）stdio 服务器**，
Claude Code、Codex 等支持 MCP 的 Agent 宿主可以直接把它当作工具服务器启动；
每一次 `tools/call` 都会走现有的网关决策路径（allow / deny / review、SQLite 审计、防重放）。

**代理模式**：加上 `--proxy-config proxy.json`，它还能站在其他 MCP 服务器前面，
把上游工具以 `<服务器>__<工具>` 的名字转发，并做工具描述哈希固定和返回内容 DLP，
见 [`docs/mcp-proxy.md`](mcp-proxy.md)。

另附一个可选的 Claude Code `PreToolUse` 钩子 `hooks/ai360_pretool_hook.py`，
用同一套策略对 Claude Code 的**原生工具**（Read、Bash）做事前检查。

> 仍是本地模拟边界：服务器进程是可信宿主，MCP 客户端（Agent）是不可信方。
> 模拟执行器不会打开真实文件，也不会把资源内容返回给 Agent。

## 1. 工作方式

```
Agent 宿主 (Claude Code / Codex)
   │  JSON-RPC 2.0，每行一条消息，stdin/stdout
   ▼
mcp_gateway_server.py  ── 可信宿主：Agent 身份来自命令行/环境变量
   │  AgentIntent + 宿主登记的业务操作
   ▼
ToolGateway.dispatch → 策略决策 → SQLite 事件/请求/审计 → 模拟执行器
```

- **身份**：`--agent-id`（或 `AI360_AGENT_ID`）决定策略主体；`--source-id`（默认 `mcp-stdio`）、
  `--adapter-id`（默认 `ai360-mcp-stdio`）决定审计来源。客户端无法在请求里指定或覆盖身份——
  工具参数只接受 `resource` 和可选的 `idempotency_key`，多余字段（如 `agent_id`）直接返回 `-32602`。
- **决策**：服务器不含任何策略逻辑，只把调用交给 `LocalAgentAdapter.submit()`。
- **拒绝**：deny / review / restrict、重复请求、执行状态未知，一律返回 `isError: true`
  和中文原因（取自刚写入审计的那条决策记录），不返回资源内容、策略快照或其他请求的历史。
- **允许**：返回 `isError: false` 和固定格式的执行回执（`result_receipt.py`），不含工具输出。
- **防重放**：
  - 默认按「本次会话 + JSON-RPC id」生成请求标识：客户端重发同一个 id，不会被再次执行，
    返回脱敏的重复请求拒绝（`PRIOR_REQUEST_REDACTED`）。
  - 传入 `idempotency_key` 时，标识跨会话、跨重启稳定：同一业务操作只执行一次。
- **审计库缺失**：服务器照常启动，但每次调用都以 `SQLITE_AUTHORITY_UNAVAILABLE` 拒绝；
  不会隐式创建数据库。

## 2. 准备

只需要 Python 3.10+ 标准库。先显式初始化审计库（管理员操作，执行器停止时进行）：

```bash
cd /path/to/ai360
AI360_SQLITE_DB=/path/to/ai360/data/ai360_security.sqlite3 python3 execution_runtime.py init
# 或者在启动服务器时加 --init-db（已存在的 V3 库只做校验）
```

手动试一下（一行一条 JSON-RPC 消息）：

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"0"}}}' \
 '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"resource":"demo_files/secret.txt"}}}' \
 | python3 mcp_gateway_server.py --agent-id Assistant-001 --db data/ai360_security.sqlite3
```

第二条响应是 `isError: true`，文本为「AI360 拒绝了此次工具调用，未执行：资源未授权（POLICY_DENY）」。

## 3. Claude Code 配置（`.mcp.json`）

放在项目根目录（项目级共享），或用 `claude mcp add` 添加。路径请写绝对路径：

```json
{
  "mcpServers": {
    "ai360": {
      "type": "stdio",
      "command": "python3",
      "args": [
        "/path/to/ai360/mcp_gateway_server.py",
        "--agent-id", "Assistant-001"
      ],
      "env": {
        "AI360_SQLITE_DB": "/path/to/ai360/data/ai360_security.sqlite3"
      }
    }
  }
}
```

等价命令：

```bash
claude mcp add ai360 --scope project \
  -e AI360_SQLITE_DB=/path/to/ai360/data/ai360_security.sqlite3 \
  -- python3 /path/to/ai360/mcp_gateway_server.py --agent-id Assistant-001
```

工具在 Claude Code 中显示为 `mcp__ai360__read_file`、`mcp__ai360__search_knowledge`、
`mcp__ai360__execute_action`。Windows 下把 `python3` 换成 `python` 或 `py`，路径用 `C:/...` 或转义的反斜杠。

### 可选：原生工具的 PreToolUse 钩子

MCP 服务器只管它自己提供的工具；Claude Code 自带的 Read、Bash 不经过 MCP。
钩子把它们映射到 AI360 工具名，并调用与受控执行器相同的决策函数
（`permission_query.check_agent_permission` → `evaluate_security_request` + `make_decision`）：

| Claude Code 工具 | AI360 工具 | 资源取值 |
|---|---|---|
| `Read` | `read_file` | `file_path`，解析符号链接与 `..` 后相对项目根目录的路径；项目外文件保留绝对路径（必然不在允许列表中） |
| `Bash` | `execute_action` | 完整命令行 |

决策映射：allow → 不输出（交回 Claude Code 正常权限流程，钩子**不会自动批准**）；
review → `ask`；deny / restrict → `deny` 并附中文原因；钩子自身出错或输入无法解析 → `deny`（失败关闭）。
未映射的工具（包括 `mcp__*`）不发表意见。

`.claude/settings.json`：

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {
            "type": "command",
            "command": "python3 \"$CLAUDE_PROJECT_DIR\"/hooks/ai360_pretool_hook.py --agent-id Assistant-001"
          }
        ]
      }
    ]
  }
}
```

> 注意：默认演示策略对 `execute_action` 是 `deny`。如果把 matcher 写成 `Read|Bash`，
> Claude Code 的**所有** Bash 命令都会被拒绝——这正是策略的字面含义，请按需选择 matcher。

钩子是**事前咨询**：不写 SQLite 审计、不执行任何东西，真正的工具由 Claude Code 在钩子返回后运行。
需要完整审计与防重放的调用，请走 MCP 工具。

## 4. Codex 配置（`~/.codex/config.toml`）

```toml
[mcp_servers.ai360]
command = "python3"
args = ["/path/to/ai360/mcp_gateway_server.py", "--agent-id", "Assistant-001"]
env = { AI360_SQLITE_DB = "/path/to/ai360/data/ai360_security.sqlite3", AI360_SOURCE_ID = "codex" }
startup_timeout_sec = 10
tool_timeout_sec = 30
```

也可以用 `codex mcp add ai360 --env AI360_SQLITE_DB=... -- python3 /path/to/ai360/mcp_gateway_server.py --agent-id Assistant-001`。

## 5. 命令行与环境变量

| 参数 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--agent-id` | `AI360_AGENT_ID` | 无（必填） | 策略主体；格式同 `agent_request.valid_id` |
| `--source-id` | `AI360_SOURCE_ID` | `mcp-stdio` | 审计来源，可按宿主区分，如 `claude-code`、`codex` |
| `--adapter-id` | `AI360_ADAPTER_ID` | `ai360-mcp-stdio` | 适配器标识；与上两项一起决定防重放作用域，需保持稳定 |
| `--db` | `AI360_SQLITE_DB` | `data/ai360_security.sqlite3` | SQLite 审计库 |
| `--init-db` | — | 关 | 启动前显式初始化审计库 |
| `--proxy-config` | `AI360_MCP_PROXY_CONFIG` | 无 | 代理模式配置，见 `docs/mcp-proxy.md`；配置或固定记录无效时退出码 2 |

身份参数无效时进程以退出码 2 结束，且 stdout 不输出任何内容。日志只写 stderr
（每次调用一行：工具名、决策、状态、审计请求 ID；不记录资源名）。

## 6. 协议细节

- 协议版本 `2025-06-18`；也接受 `2025-03-26`、`2024-11-05`（旧版本不返回 `structuredContent` / `outputSchema`）。
  客户端请求不支持的版本时，服务器回复 `2025-06-18`，由客户端决定是否断开。
- 支持：`initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`；
  `notifications/cancelled` 会被忽略（请求按顺序同步处理）。
- 每条消息一行、UTF-8、最大 1 MiB；不支持 JSON-RPC 批量请求（2025-06-18 已移除）。

| 情况 | 返回 |
|---|---|
| 非法 JSON / 非 UTF-8 / 重复键 / NaN | `-32700`，`id: null` |
| 批量数组、缺少 `jsonrpc: "2.0"`、`id` 为 null 或布尔 | `-32600` |
| 超过 1 MiB 的消息 | `-32600`，连接继续可用 |
| `initialize` 之前调用 `tools/*` | `-32002` |
| 未知方法 | `-32601` |
| 未登记的工具、参数不是对象、缺少/多余参数、`resource` 不是字符串 | `-32602`（不形成调用意图，不进入执行器） |
| 网关拒绝（策略 deny、资源无效、重复请求、审计库不可用…） | 工具结果 `isError: true` + 中文原因 |
| 内部异常 | `-32603`，不泄露细节 |

`structuredContent` 字段：`decision`、`status`、`executed`、`execution_outcome`、`reason_code`、
`reason`、`risk_level`、`request_id`、`event_id`、`receipt`。`execution_outcome` 为 `unknown`
时表示无法排除副作用，Agent 不应自动重试。

## 7. 已知限制

- 工具仍是模拟执行器（`controlled_executor.simulate_operation`），接入真实资源需要另行实现受控执行器。
  代理模式下真实执行由上游 MCP 服务器完成，限制见 `docs/mcp-proxy.md` 第 9 节。
- MCP 只能管住经过它的调用；Agent 宿主的原生工具需要钩子或宿主自身的权限配置来约束。
  钩子目前只映射 Read 与 Bash，且不写审计。
- 每次调用都会在网关的进程内登记一个业务操作句柄，长时间运行的会话内存会缓慢增长（每次调用一个小对象）。
- 身份来自配置而非密码学认证：任何能改写 MCP 配置的人都能换身份。这与现有本地模拟边界一致。
