# AI 360

本地优先的「企业防 AI 泄密」样机。全部为**本地模拟**：工具是 mock、接收端是回环地址、数据是合成数据，不接入任何 LLM 或外部服务。

## 包含什么

| 模块 | 作用 | 主要文件 |
| --- | --- | --- |
| Core 0.1–0.4：Agent 工具调用网关 | Agent 提交工具调用意图 → 策略判定（默认拒绝、资源白名单）→ SQLite 记录请求/审计/回执 → 模拟执行；防重放、操作身份绑定 | `tool_gateway.py`、`agent_adapter.py`、`security_engine.py`、`sqlite_store.py`、`secure_runtime.py`、`agent_policies.py` |
| M1：外发内容识别实验 | 本机回环浏览器表单 + 子进程隔离的文本识别（私钥、GitHub/云平台令牌、手机号、邮箱、身份证、Python 源码） | `m1_text_classification.py`、`m1_browser_lab.py`、`m1_coverage_lab.py` |
| M2：DLP 演示 | 附件（TXT/CSV/TSV）识别与脱敏、应用准入、策略模板与发布、审计台 | `m2_*.py` |

## 快速开始

需要 Python 3.12。核心与 M1/M2 仅依赖标准库。

```bash
python -m pip install -r requirements-dev.txt   # pytest；fastapi/pydantic 仅 main.py 需要
python -m pytest -q                             # 单元测试
python -m m1_coverage_lab                       # 生成 M1 覆盖与拦截证据报告
python agent.py                                 # 最早期的 allow/deny 演示
```

可选 HTTP 接口（只做权限查询，不执行工具）：

```bash
uvicorn main:app --reload
```

## 在代码里接入网关

```python
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

store = SQLiteSecurityStore("authority.db"); store.initialize()
gateway = ToolGateway(store=store)
agent = gateway.enroll_local_agent(adapter_id="my-adapter", principal_id="Assistant-001", source_id="local")
op = gateway.register_local_operation(agent, operation_id="op-1", tool_name="read_file",
                                      resource="demo_files/guide.txt")
print(agent.submit(AgentIntent("req-1", "read_file", "demo_files/guide.txt"), operation=op))
```

`enroll_local_agent` / `register_local_operation` 是**宿主侧**调用，不能暴露给 Agent。

## 已知限制

- 未接入任何真实 Agent 框架（无 Claude Code / Codex hook、无 MCP、无 LangChain 中间件）；Agent 需在同进程调用 `submit()`。
- M1 浏览器身份、M2 部分功能依赖 Windows（命名管道、SID）；Linux/macOS 上相关实验会被跳过或失败。
- `m2_demo_verify.py` / `m2_setup_wizard.py` 依赖的 `m2_demo_cases.json`，以及代码中引用的 ADR 文档与 `scripts/` 目录尚未提交。
- `m2_discovery_report.py` 内置了特定机器上的可信运行时路径，需要按部署环境调整。
- 识别规则是确定性的正则/结构解析，覆盖有限，不等于完整 DLP。

## 目录约定

模块平铺在仓库根目录；`ai360_vendor/` 为内置的 mistune（Markdown 解析）；测试在 `tests/`。
