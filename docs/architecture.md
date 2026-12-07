# AI 360 架构说明

本文档根据 `main` 分支源码整理，描述两条主线：

1. **Core 0.1–0.4：Agent 工具调用网关**——Agent 只能提交"意图"，由宿主侧网关判定、在 SQLite 中申领执行权、调用模拟工具并留下审计与回执。
2. **M1/M2：员工外发 DLP 样机**——本机回环（127.0.0.1）页面接收员工要外发的正文或附件，在隔离子进程中识别敏感内容，按应用准入与数据规则判定，必要时先脱敏预览，再发往本机模拟接收端，并写入同一套 SQLite 审计表。

安装、运行与已知限制见 README（PR #5 补充），本文不重复。术语见 [glossary.md](glossary.md)，安全边界见 [threat-model.md](threat-model.md)。

> **引用约定**：反引号中的 `文件.py` 或 `文件.py:名称` 均指仓库中真实存在的文件与函数/类/方法/模块级常量（嵌套函数写作 `外层函数.内层函数`）。`tests/test_docs_references.py` 会逐一校验这些引用。仓库中**尚不存在**的文件（例如代码引用但未提交的夹具）用粗体书写，不加反引号。

---

## 1. 模块地图

所有模块平铺在仓库根目录；`ai360_vendor/mistune/` 是内置的 mistune Markdown 块解析器，仅被 `m1_text_classification.py:_markdown_python_blocks` 用来识别 Markdown 中的 Python 代码块。

### 1.1 Core：网关与执行权威

| 层次 | 模块 | 职责 |
| --- | --- | --- |
| 早期演示 | `agent.py`、`api_demo.py`、`permissions.py` | 最早的 allow/deny 演示：`permissions.py:check_permission` 只查一个布尔字典，不参与后续任何路径 |
| HTTP 查询（可选） | `main.py`、`permission_query.py` | `main.py:check_permission_endpoint`（FastAPI）调用 `permission_query.py:check_agent_permission`，只返回建议性决策，**不执行工具、不申领执行权** |
| Agent 入口 | `agent_request.py`、`agent_adapter.py`、`agent_identity.py` | `agent_request.py:AgentIntent`（不可信意图）与 `agent_request.py:GatewayResult`（有界响应）；`agent_adapter.py:LocalAgentAdapter.submit` 把意图转交网关；`agent_identity.py:LocalBindingProvider` 在宿主启动时登记 adapter/principal/source |
| 网关 | `tool_gateway.py`、`tool_registry.py`、`operation_identity.py` | `tool_gateway.py:ToolGateway.dispatch` 是 Agent 唯一入口；`tool_registry.py:default_mock_tools` 冻结三个模拟工具名；`operation_identity.py:TrustedOperationContext` 是宿主签发的业务操作绑定 |
| 策略 | `agent_policies.py`、`policy_loader.py`、`policy_validator.py`、`policy_snapshot.py` | `agent_policies.py:AGENT_POLICIES` 是内置策略；`policy_validator.py:validate_policy` 强制 `default_action` 为 `deny`；`policy_snapshot.py:capture_policy_snapshot` 为每次决策固定一份规范化策略并计算 SHA-256 指纹 |
| 决策 | `security_engine.py`、`risk_engine.py`、`resource_authorization.py`、`decision_resolver.py`、`security_decision.py`、`security_decision_service.py` | 权限规则 `security_engine.py:make_decision` 与风险规则 `risk_engine.py:evaluate_risk` 各出结论，`decision_resolver.py:resolve_decision` 取最严格者；唯一入口是 `security_decision_service.py:evaluate_security_request` |
| 事件 | `behavior_event.py`、`event_registry.py`、`event_adapter.py`、`event_processor.py` | 事件信封校验（`behavior_event.py:validate_event`）、受信事件类型表（`event_registry.py:create_default_registry`）、事件路由（`event_processor.py:process_event`） |
| 执行 | `controlled_executor.py`、`secure_runtime.py`、`execution_runtime.py`、`result_receipt.py` | `controlled_executor.py:execute_request` 是唯一的模拟执行路径；`controlled_executor.py:simulate_operation` 只返回一行文字；`result_receipt.py:safe_receipt` 生成固定内容的回执 |
| 存储 | `sqlite_store.py` | `sqlite_store.py:SQLiteSecurityStore`：SQLite 是唯一执行权威（第 4 节） |
| 历史兼容 | `audit_logger.py`、`event_store.py`、`legacy_migration.py` | 旧版 JSONL 审计/事件日志的读写工具，当前没有其他模块导入它们，执行路径不再写 JSONL；`legacy_migration.py:import_legacy_jsonl` 直接读取两份 JSONL 快照，离线导入 SQLite |

### 1.2 M1/M2：员工外发 DLP

| 层次 | 模块 | 职责 |
| --- | --- | --- |
| 识别 | `m1_text_classification.py` | `m1_text_classification.py:TextClassifier` 在 `spawn` 子进程中运行 `m1_text_classification.py:_classify_worker`，一次只允许一个任务，超时上限 1 秒 |
| 提交服务 | `m1_browser_lab.py` | `m1_browser_lab.py:SubmissionService` 串起"识别→判定→申领→发送→收尾"；`m1_browser_lab.py:BrowserLab` 是最简单的 M1 回环表单页 |
| 受管理会话页面 | `m1_managed_browser.py`、`m1_managed_identity.py`、`m1_windows_identity.py` | `m1_managed_browser.py:ManagedBrowserLab` 提供正文/附件提交、脱敏预览、业务理由草稿等页面与 JSON 接口；`m1_managed_identity.py:IdentityAuthority` 与 `m1_managed_identity.py:ManagedSessions` 管理一次性登录码与会话；`m1_windows_identity.py` 提供 Windows 命名管道与 SID 读取 |
| 附件解析 | `m2_text_attachment.py`、`m2_csv_attachment.py`、`m2_tsv_attachment.py` | 严格解析单个 TXT / 联系人 CSV / 联系人 TSV；后两者另有联系方式清空函数 |
| 脱敏 | `m2_text_redaction.py` | `m2_text_redaction.py:scan_redaction` 替换私钥块、GitHub 令牌和字段式联系方式；`m2_text_redaction.py:BoundedRedactor` 在子进程中运行；`m2_text_redaction.py:RedactionPreviews` 只在内存中保存待确认的预览 |
| 应用准入 | `m2_application_admission.py` | `m2_application_admission.py:ApplicationCatalog` 把应用 ID 绑定到本机接收端；`m2_application_admission.py:TargetBinding` 负责身份/能力探测与发送 |
| 策略发布 | `m2_policy_templates.py`、`m2_policy_release.py`、`m2_policy_runtime.py` | 两个固定模板（`m2_policy_templates.py:TEMPLATES`）；`m2_policy_release.py:ReleaseStore` 以"预览→摘要确认"方式发布并保存哈希链；`m2_policy_runtime.py:running` 持有发布目录的 OS 锁运行一个版本 |
| 审计台 | `m2_audit_timeline.py`、`m2_audit_console.py`、`m2_dashboard.py`、`m2_wizard_dashboard.py`、`m2_table_dashboard.py`、`m2_tsv_audit.py`、`m2_demo_audit_snapshot.py` | 只读打开 SQLite，按受信 scope 投影审计步骤；本机一次性凭据登录 |
| 演示与核验 | `m2_demo_host.py`、`m2_setup_wizard.py`、`m2_demo_verify.py`、`m2_csv_demo_host.py`、`m2_csv_demo.py`、`m2_discovery_report.py`、`m1_coverage_lab.py`、`m1_coverage_report.py` | Windows + Edge 上的合成数据演示、证据封存与报告 |

### 1.3 依赖关系

```mermaid
flowchart LR
  subgraph Core[Core 网关]
    AA[agent_adapter] --> TG[tool_gateway]
    TG --> SR[secure_runtime]
    SR --> EP[event_processor]
    EP --> CE[controlled_executor]
    CE --> SDS[security_decision_service]
    SDS --> SE[security_engine]
    SDS --> RE[risk_engine]
    SDS --> DR[decision_resolver]
    SDS --> PS[policy_snapshot]
    PS --> PL[policy_loader] --> AP[agent_policies]
    CE --> RR[result_receipt]
    TG --> ST[(sqlite_store)]
    EP --> ST
    CE --> ST
  end
  subgraph DLP[M1/M2 DLP]
    MB[m1_managed_browser] --> SUB[m1_browser_lab.SubmissionService]
    SUB --> CL[m1_text_classification]
    SUB --> ADM[m2_application_admission]
    MB --> RED[m2_text_redaction]
    MB --> ATT[m2_text/csv/tsv_attachment]
    MB --> MI[m1_managed_identity]
    PR[m2_policy_runtime] --> MB
    PR --> REL[m2_policy_release] --> TPL[m2_policy_templates]
    CON[m2_audit_console] --> TL[m2_audit_timeline]
  end
  SUB --> SDS
  SUB --> ST
  TL -. 只读 .-> ST
```

DLP 路径**复用** Core 的决策服务与 SQLite 存储，但**不经过** `tool_gateway.py`、事件路由与 `controlled_executor.py`：`m1_browser_lab.py:SubmissionService._submit` 直接调用 `security_decision_service.py:evaluate_security_request` 与 `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation`。

---

## 2. Agent 网关：请求 → 决策 → 执行 → 审计

### 2.1 宿主侧准备（不可暴露给 Agent）

1. `tool_gateway.py:ToolGateway.enroll_local_agent` 调用 `agent_identity.py:LocalBindingProvider.enroll`，用一个 Python `object()` 作为句柄登记 `(adapter_id, principal_id, source_id)`，返回 `agent_adapter.py:LocalAgentAdapter`。同一 `adapter_id` 只能登记一次。
2. `tool_gateway.py:ToolGateway.register_local_operation` 为一个业务操作签发 `operation_identity.py:TrustedOperationContext`：
   - `scope_id` 由 `operation_identity.py:stable_scope` 对 `(adapter_id, principal_id, source_id)` 取 SHA-256；
   - `parameter_sha256` 由 `operation_identity.py:fingerprint` 对 `{version, tool, resource}` 的规范 JSON 取 SHA-256；
   - 上下文登记到 `operation_identity.py:_register_issued` 的弱引用表，之后由 `operation_identity.py:is_issued` 校验来源；`issuer` 字段是每个网关独有的对象。

### 2.2 时序

```mermaid
sequenceDiagram
  autonumber
  participant Agent
  participant AD as LocalAgentAdapter
  participant GW as ToolGateway.dispatch
  participant SR as process_secure_event
  participant EP as process_event
  participant EX as execute_request
  participant DS as evaluate_security_request
  participant DB as SQLiteSecurityStore
  Agent->>AD: submit(AgentIntent, operation=句柄)
  AD->>GW: dispatch(intent, handle, operation)
  GW->>GW: 绑定/意图/工具/操作绑定/参数指纹校验（失败→_reject，不写库）
  GW->>DB: get_request(健康检查)、query_events(V1/V2 事件 ID)
  alt 已有事件或请求
    GW-->>Agent: _redacted_replay（PRIOR_REQUEST_REDACTED）
  end
  GW->>SR: 新建 tool.call.requested 事件
  SR->>EP: process_event(事件, ProcessingContext)
  EP->>DB: insert_event（security_events）
  EP->>EX: execute_request(agent_id, tool, resource, event_id, operation_context)
  EX->>DS: 策略快照 + 权限规则 + 风险规则 → SecurityDecision
  EX->>DB: query_events 复核事件与操作一致
  EX->>DB: register_and_claim_operation（单事务）
  alt decision != allow 或重复/冲突
    EX-->>GW: blocked / duplicate_operation / operation_conflict
  else CLAIMED
    EX->>EX: simulate_operation（模拟）
    EX->>DB: finalize_execution（SUCCEEDED+回执 或 UNKNOWN）
  end
  EX-->>EP: 结果字典
  EP-->>GW: 结果字典
  GW->>GW: 一致性校验、回执规范化校验
  GW-->>Agent: GatewayResult
```

### 2.3 逐步说明

**(1) 网关前置校验** —— `tool_gateway.py:ToolGateway.dispatch`

依次检查：句柄能否解析为已登记绑定（否则 `UNTRUSTED_LOCAL_BINDING`）、`AgentIntent.validate`（ID 正则、资源非空且不超过 512 字符）、工具是否在 `tool_registry.py:MockToolRegistry` 中、是否需要资源、操作句柄是否由本网关签发且 adapter/principal/source 一致（否则 `UNTRUSTED_BUSINESS_OPERATION`）、工具名与参数指纹是否与签发时一致（否则 `OPERATION_INTENT_CONFLICT`）。这些拒绝都经 `tool_gateway.py:ToolGateway._reject` 返回 `audit_saved=False`，**不写入 SQLite**（PR #4 处理这一缺口，见威胁模型）。

**(2) 稳定 ID 与防重放**

- 事件 ID：`tool_gateway.py:stable_event_id`（V2，含 source_id），并兼容读取 `tool_gateway.py:legacy_event_id_v1`（V1，不含 source_id）。两者都由 `tool_gateway.py:_event_id` 做长度前缀拼接后取 SHA-256。
- 请求 ID：`"evt:" + sha256(event_id)`，`controlled_executor.py:_execute_sqlite_request` 用同一公式复算并比对。
- 只要库中已存在同 ID 事件、同 ID 请求，或 V1 历史记录无法判定为"其他来源的良性碰撞"，就返回 `tool_gateway.py:ToolGateway._redacted_replay`：固定的 `deny / duplicate_request / PRIOR_REQUEST_REDACTED / unknown`，不泄露历史结果（`tool_gateway.py:ToolGateway._existing_event` 仍会读取历史记录以校验完整性，但响应字段相同）。

**(3) 事件化** —— 网关用 `behavior_event.py:create_event` 生成 `tool.call.requested` 事件，覆盖为稳定事件 ID 后再次 `behavior_event.py:validate_event`，然后交给 `secure_runtime.py:process_secure_event`。后者经 `secure_runtime.py:_store` 确认数据库文件存在且 schema 版本为 3，不会在请求中隐式建库。

**(4) 事件路由** —— `event_processor.py:process_event`

- `event_processor.py:ProcessingContext` 由宿主代码填写；事件中的 `source`/`actor` 只是声明，必须与上下文完全一致（否则 `SOURCE_MISMATCH` / `ACTOR_MISMATCH`）。
- 每个通过校验的事件先写入 `security_events`（`sqlite_store.py:SQLiteSecurityStore.insert_event`），然后才路由。
- 只有 `processing_kind == "controlled_action"`（即 `tool.call.requested`）且来源为 `local_simulator`、actor 为 `agent` 的事件会进入执行器；观察类、安全信号类、系统类事件返回 `validated_only / NON_EXECUTABLE_EVENT`。
- `event_adapter.py:to_controlled_request` 只取 payload 中的 `tool_name` 与 `resource`，不从任意键推断可调用目标。

**(5) 决策** —— `security_decision_service.py:evaluate_security_request`

1. `policy_snapshot.py:capture_policy_snapshot`：深拷贝并两次校验策略，只投影已知字段（`enabled`、`allowed_resources`、`default_action`、各工具的 `action`/`risk_level`/`risk_action`/`resource_required`），生成规范 JSON 与 SHA-256。两条规则引擎拿到的是同一份冻结副本。
2. `risk_engine.py:evaluate_risk`：未知 Agent、禁用 Agent、未知工具、资源缺失/无效/未授权均为 `deny`；否则按 `risk_action`（缺省 `allow`）给出 `RISK_POLICY_<ACTION>`。
3. `security_engine.py:make_decision`：工具 `action` 不为 `allow` 时直接返回该动作；否则做资源校验。
4. `resource_authorization.py:resource_rejection`：`read_file`、`search_knowledge` 永远要求资源；`execute_action` 资源可选，但只要提供就必须在白名单中。
5. `decision_resolver.py:resolve_decision`：按 `allow < review < restrict < deny` 取更严者，风险等级取更高者；`matched_rule_ids` 记录 `PERMISSION_<ACTION>` 与风险规则 ID。

执行器调用决策服务时**不传 `policies`**，因此 Agent 网关路径始终使用内置的 `agent_policies.py:AGENT_POLICIES`。当前内置策略只有 `Assistant-001`：`read_file`、`search_knowledge` 允许，`execute_action` 拒绝，资源白名单为 `demo_files/guide.txt` 与 `knowledge/general`（这些只是字符串，仓库中没有对应文件，也不会被打开）。

**(6) 申领执行权** —— `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation`

在一个 `BEGIN IMMEDIATE` 事务内完成：

1. 若 `security_requests` 已有同 ID：内容摘要、决策、事件 ID 一致则返回 `REQUEST_EXISTS`，否则抛 `DuplicateRecordError`；
2. 插入 `security_requests`，状态为 `READY`（allow）或 `BLOCKED`；
3. 插入 `audit_records` 的 `DECIDED` 行，`details_json` 包含完整决策（含策略快照）与 `audit_context`（scope/principal/adapter/source/operation_kind，全部取自宿主签发的上下文）；
4. 非 allow：返回 `BLOCKED`；
5. 查 `business_operations`：首次出现记为 `LEADER` 并插入；同一 `(scope_id, operation_id)` 再次出现时，工具/参数/主体都相同记 `DUPLICATE`，否则记 `CONFLICT`；两者都把请求改回 `BLOCKED` 并写 `OPERATION_DUPLICATE`/`OPERATION_CONFLICT` 审计行；
6. 插入 `operation_attempts`；
7. LEADER：`READY → EXECUTING`，写 `EXECUTION_CLAIMED`，返回 `CLAIMED`。

**(7) 模拟执行与收尾** —— `controlled_executor.py:_execute_sqlite_request`

- 只有 `CLAIMED` 才调用 `controlled_executor.py:simulate_operation`（返回 `模拟执行成功: <tool>`，不触碰任何文件或系统）。
- 返回值合法则 `sqlite_store.py:SQLiteSecurityStore.finalize_execution` 写 `SUCCEEDED`，并在同一事务插入 `tool_result_receipts`；出现异常则写 `UNKNOWN`。`finalize_execution` 也接受 `FAILED`，但当前代码中没有调用方会写入 `FAILED`。
- 收尾写库失败时，响应为 `execution_state_unknown / execution_outcome=unknown / audit_saved=False`。执行器明确不把 `executed=False` 当作"没有副作用"的证据。

**(8) 返回** —— 网关校验 `decision`、`executed`、`execution_outcome` 互相一致，回执经 `result_receipt.py:canonical_receipt` 校验（固定字段、固定摘要文字、序列化后不超过 512 字节），再组装 `agent_request.py:GatewayResult`。网关内部任何异常都返回 `GATEWAY_PROCESSING_FAILURE / unknown`。

### 2.4 请求状态机

```mermaid
stateDiagram-v2
  [*] --> BLOCKED: 决策非 allow
  [*] --> READY: 决策 allow
  READY --> BLOCKED: 业务操作 DUPLICATE / CONFLICT
  READY --> EXECUTING: LEADER 申领（EXECUTION_CLAIMED）
  EXECUTING --> SUCCEEDED: finalize_execution + 回执
  EXECUTING --> UNKNOWN: 模拟执行异常 / 离线恢复
  EXECUTING --> FAILED: 仅 API 允许，当前无调用方
  BLOCKED --> [*]
  SUCCEEDED --> [*]
  UNKNOWN --> [*]
```

`READY → EXECUTING` 与登记、决策审计在同一事务内完成，所以正常路径上不会停留在 `READY`。进程中断后可能残留 `EXECUTING`；`sqlite_store.py:SQLiteSecurityStore.recover_interrupted` 可在所有执行器停止后离线把它们改为 `UNKNOWN`（审计动作 `RECOVERED_UNKNOWN`），不会自动重试。该方法目前没有调用方，需要运维手动调用。

### 2.5 执行器拒绝但请求未入库的情况

决策服务异常或事件绑定不一致时，`controlled_executor.py:_execute_sqlite_request.rejected_before_record` 调用 `sqlite_store.py:SQLiteSecurityStore.record_rejection_diagnostic`，写一条 `request_id`/`event_id` 均为 NULL、动作 `REJECTED_PRE_REQUEST` 的审计行，只记录固定原因码，不复制任何未经校验的输入。可接受的原因码是固定白名单（含 DLP 的 4 个 `CLASSIFICATION_*`）。

---

## 3. DLP：提交 → 识别 → 脱敏 → 发送 → 审计

### 3.1 页面与会话

- **M1 简易页**（`m1_browser_lab.py:BrowserLab`）：绑定 `127.0.0.1` 随机端口；会话令牌放在 URL 查询参数里（`m1_browser_lab.py:Session`，有效 900 秒），表单另带每次操作的 HMAC 票据（`m1_browser_lab.py:Session.sign`）；POST 校验 Host 与 Origin；内容安全策略禁止脚本。
- **受管理会话页**（`m1_managed_browser.py:ManagedBrowserLab`）：
  - 登录：一次性登录码由 `m1_managed_identity.py:IdentityAuthority.handler` 的 `issue` 动作签发（只发给已登记的员工 SID 与登录 LUID，最长有效 60 秒、只能用一次）；页面 POST `/session` 后由 `m1_managed_identity.py:ManagedSessions.exchange` 换成 HttpOnly、SameSite=Strict 的随机 Cookie，会话最长 900 秒。演示中 `m2_setup_wizard.py:run` 与 `m2_csv_demo.py:run` 调用 `m2_demo_host.py:DemoHost.issue_bootstrap` / `m2_csv_demo_host.py:CsvDemoHost.issue_bootstrap`，把登录码打印在终端。
  - 每次操作先 POST `/operations`（或 `/attachment/operations`）拿到 `operation.MAC` 形式的票据（`m1_managed_browser.py:ManagedBrowserLab._mac` / `m1_managed_browser.py:ManagedBrowserLab._attachment_mac`），MAC 覆盖 run_id、主体、操作 ID、内容摘要、应用 ID、目标 ID 与应用目录摘要；提交时内容或应用变化都会使票据失效。
  - 主体 ID 为 `windows-lab:` + SHA-256(员工 SID)。

### 3.2 直接提交时序

```mermaid
sequenceDiagram
  autonumber
  participant B as 员工浏览器（127.0.0.1）
  participant H as ManagedBrowserLab
  participant S as SubmissionService
  participant C as TextClassifier（spawn 子进程）
  participant D as evaluate_submission_policy
  participant DB as SQLiteSecurityStore
  participant T as TargetBinding → 本机接收端
  B->>H: POST /submit {text, ticket, app_id}
  H->>H: 会话校验、票据 MAC 校验
  H->>S: submit(operation, text, request, claim_gate, app_id)
  S->>DB: get_request(request)（已存在→409 unknown）
  S->>C: classify / classify_csv / classify_tsv
  alt TIMEOUT / UNAVAILABLE / ERROR / INDETERMINATE
    S->>DB: record_rejection_diagnostic(CLASSIFICATION_*)
    S-->>B: 503 not_executed
  end
  S->>D: 应用准入(action) + 数据规则(restricted→deny)
  S->>T: verify_identity / verify_*_capability（仅 allow 时）
  S->>DB: claim_gate 内 register_and_claim_operation（DECIDED 审计）
  alt BLOCKED
    S-->>B: 403 sensitive_blocked / application_blocked / policy_blocked
  end
  S->>T: 发送（__call__ 或 send_attachment）
  S->>DB: finalize_execution（SUCCEEDED+回执 / UNKNOWN）
  S-->>B: 200 succeeded 或 503 unknown
```

### 3.3 逐步说明

**(1) 入口校验** —— `m1_managed_browser.py:_Handler._do_post` 要求 Host 与 Origin 唯一且匹配、`Content-Type: application/json`、长度不超过 32000 字节、无 `Transfer-Encoding`；附件和脱敏接口还拒绝重复 JSON 键、有 4 秒读超时，并各自限制 4 个并发（`attachment_slots`、`redaction_slots`）。附件按扩展名交给 `m2_text_attachment.py:parse_attachment`、`m2_csv_attachment.py:parse_csv_attachment` 或 `m2_tsv_attachment.py:parse_tsv_attachment`：文件名不超过 128 字符、不含路径分隔符；内容必须是规范 base64、1–8192 字节、UTF-8 无 BOM、不超过 2048 字符、除制表/换行外不含控制字符。

**(2) 重复操作** —— `m1_browser_lab.py:SubmissionService.submit` 在进程内拒绝同一操作 ID 的并发提交（409 `unknown`）；`m1_browser_lab.py:SubmissionService._submit` 在识别前先查请求 ID 是否已入库。

**(3) 识别** —— `m1_text_classification.py:TextClassifier`

- 正文上限 2048 字符，CSV/TSV 原始字节 1–8192；超限直接返回 `ERROR`。
- 每次识别在新的 `spawn` 子进程中运行，超时（≤1 秒）、子进程异常退出、无法回收都会得到 `TIMEOUT`/`UNAVAILABLE`/`ERROR`；同一时间只允许一个识别任务，并发请求直接得到 `UNAVAILABLE`。
- `m1_text_classification.py:_classify_worker` 的判定顺序：PKCS#8 私钥块 → RSA/EC/OpenSSH 私钥块 → 合成受限标记 `m1_text_classification.py:RESTRICTED_MARKER` → GitHub 令牌（`m1_text_classification.py:github_token_spans`）→ 字段式联系方式（`m1_text_classification.py:contact_spans`：整行必须是 `手机号: …`、`email: …`、`身份证号: …` 这类"字段名 + 冒号 + 值"）→ Python 源码（`m1_text_classification.py:is_python_function_source`）。
- 表格附件：对整段文本和每个单元格分别按"表格模式"识别（该模式下不识别身份证号字段、不识别 Python 源码），再把 `phone`/`email` 列的非空值计为联系方式，按固定优先级取最严重的结果。
- 只要结果不是 `CLEAR` 且不属于受限类别（`m1_browser_lab.py:is_restricted_classification`），就记录诊断并以 503 停止，**不会进入决策与发送**。

**(4) 判定** —— `m1_browser_lab.py:evaluate_submission_policy` 为本次提交临时构造一份单主体策略：工具 `submit_text` 或 `submit_attachment`，资源白名单只有目标 ID，工具 `action` 取应用目录中该应用的 `allow`/`deny`，`risk_action` 在识别为受限时取 `deny`。再交给 `security_decision_service.py:evaluate_security_request`。因此：

- 应用被禁止 → `POLICY_DENY` → 页面反馈 `application_blocked`；
- 应用允许但内容受限 → `RISK_POLICY_DENY` → `sensitive_blocked`；
- 判定为 allow 时，先探测接收端身份与附件/CSV/TSV 能力，失败则 503 `not_executed`。

**(5) 申领与审计** —— `m1_browser_lab.py:SubmissionService._claim` 调用 `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation`。`claim_gate`（`m1_managed_identity.py:ManagedSessions.claim_gate`）在整个申领过程中持有会话锁，并在 SQLite 拿到写锁后再检查一次会话截止时间，过期则返回 `AUTHORIZATION_EXPIRED`（403 `invalid_ticket`）。DECIDED 审计的 `details_json` 额外记录：

- `classification`：类别与级别（如 `contact_phone` / `strictly_restricted`；有应用目录时，未命中记为 `unmatched` / `unclassified`）；
- `application`：app_id、target_id、目录版本与摘要；
- `attachment`：类型、字节长度、SHA-256。

**正文与附件原文不写入 SQLite**；参数指纹是对目标与内容摘要（附件为文件名、长度、SHA-256 等）再取摘要。DLP 路径的 `event_id` 为 NULL，不产生 `security_events` 行。

**(6) 发送** —— 申领成功后才调用接收端：正文走 `m2_application_admission.py:TargetBinding.__call__`（POST `/receive`），附件走 `m2_application_admission.py:TargetBinding.send_attachment`（POST `/receive-attachment`）。发送前再次探测身份/能力；请求带 `X-AI360-Key`，禁用代理与重定向，超时 2 秒；只有回执字段完全匹配（附件还要求长度与 SHA-256 一致）才算送达。

**(7) 收尾** —— 送达写 `SUCCEEDED` 与回执，否则写 `UNKNOWN`，返回 503 `unknown`，页面提示"发送结果尚不确定，请先核实；请勿重复发送"（`m2_submission_feedback.py:MESSAGES`）。重试同一票据会生成新的请求 ID；若首次提交已申领，业务操作 `(scope_id, operation_id)` 已有 LEADER，重试会被记为 `DUPLICATE`（409 `unknown`），不会再次发送。

### 3.4 脱敏预览与确认

脱敏是一个**独立的两步流程**，不是直接提交的一部分。直接提交命中敏感内容时，页面只提示"进入脱敏预览"。

```mermaid
sequenceDiagram
  autonumber
  participant B as 员工浏览器
  participant H as ManagedBrowserLab
  participant R as BoundedRedactor（子进程）
  participant P as RedactionPreviews（内存）
  participant S as SubmissionService
  B->>H: POST /redaction/preview {text, app_id}
  H->>R: classify(text) → scan_redaction
  R-->>H: (候选文本, 替换数)
  H->>P: create(...) → (operation, ticket)
  H-->>B: 201 预览 + 票据
  B->>H: POST /redaction/confirm {ticket}
  H->>P: begin(ticket)（核对主体/目录摘要/规则版本/候选摘要）
  H->>S: submit(operation, 候选文本, claim_gate=预览闸门)
  S->>S: 对候选文本重新识别 + 判定 + 申领 + 发送
  H->>P: finish(ticket)
```

- 正文与 TXT：`m2_text_redaction.py:scan_redaction` 把完整私钥块替换为 `[PRIVATE KEY REDACTED]`，GitHub 令牌替换为 `[GITHUB TOKEN REDACTED]`，字段式手机号/邮箱/身份证号替换为对应占位符；私钥边界不完整、区间部分重叠、没有可替换内容、或内容是 Python 源码时一律失败，不产生预览。
- CSV/TSV：`m2_csv_attachment.py:redact_csv_contacts` / `m2_tsv_attachment.py:redact_tsv_contacts` 清空 phone/email 单元格、删除身份证号列，并用 `m2_csv_attachment.py:_validate_contact_output` 确认被移除的值没有残留在输出中（残留时抛 `m2_csv_attachment.py:CsvContactResidual`）。表格预览还会先对输出做一次识别，不是 `CLEAR` 就不签发预览。
- `m2_text_redaction.py:RedactionPreviews` 只在内存中保存候选文本，有效 300 秒，最多 8 个活动预览；确认、取消或过期后清空候选文本。确认时候选文本**仍要经过** `m1_browser_lab.py:SubmissionService` 的完整识别和判定。

### 3.5 应用目录与策略发布

- `m2_policy_templates.py:catalog_for` 生成固定的两应用目录：`app-a → target-a` 恒为允许；`app-b → target-b` 在 `all_allow` 下允许、在 `a_only` 下禁止。
- `m2_policy_release.py:ReleaseStore.preview` 生成带 5 分钟有效期、基线指针与根目录绑定的预览；`m2_policy_release.py:ReleaseStore.confirm` 必须同时提供 `confirm=True` 和独立给出的预览摘要，在 OS 文件锁内写入不可覆盖的发布文件（`releases/<release_id>.json`），再原子替换 `active.json` 指针。每个发布记录父指针与 SHA-256，`m2_policy_release.py:ReleaseStore._chain` 读取时逐级校验，最长 128 级。
- `m2_policy_runtime.py:running` 在整个服务生命周期内持有同一把锁，读取活动版本、构造 `m2_application_admission.py:ApplicationCatalog`（构造时逐个探测接收端身份），启动 `ManagedBrowserLab`；关闭未在时限内完成时保留锁并报错，防止另一版本在清理未确认时上线。
- `impact-preview` / `impact-compare` 命令（`m2_policy_release.py:_impact_cases`）用固定的合成分类预测各应用的处置，只读、不发送。

### 3.6 审计台（只读）

- `m2_audit_timeline.py:Timeline` 以 `?mode=ro` 和 `PRAGMA query_only=ON` 打开数据库，每次查询都调用 `sqlite_store.py:_validate_existing_v3` 校验 schema，查询有 1 秒时限、最多 4 个并发、每次最多扫描 10000 行。
- 只展示 `DECIDED` 审计中带合法 `audit_context`、且 `scope_id` 在配置范围内的请求步骤；`scope_id` 会用 `operation_identity.py:stable_scope` 重算核对。主体、来源、动作只显示配置的代称，未配置时显示"未记录"。请求 ID 不直接暴露，而是按会话做 HMAC 后作为引用。
- `m2_audit_console.py:AuditConsole` 只监听 `127.0.0.1`；启动时用 `getpass` 读入至少 32 字符的一次性凭据（`m2_audit_console.py:serve_local`），登录后凭据作废，会话最长 900 秒；校验 Host、Origin、`Sec-Fetch-Site`，最多 16 个并发连接。
- 封存演示的查看入口是 `m2_tsv_audit.py:main`：核对证据目录名、数据库 SHA-256 后，把数据库复制到临时目录再打开；首页指标（`m2_wizard_dashboard.py:WizardDashboard` / `m2_table_dashboard.py:TableDashboard`）还要核对 `m2_demo_audit_snapshot.py:dashboard_digest` / `m2_demo_audit_snapshot.py:table_dashboard_digest`。

### 3.7 演示宿主

`m2_demo_host.py:DemoHost`（U01，正文/TXT）与 `m2_csv_demo_host.py:CsvDemoHost`（CSV/TSV）各自：新建独立目录 → 初始化发布库并发布模板 → 启动两个接收端子进程（`m2_demo_host.py:_receiver`，只监听 127.0.0.1，收到受限样本即记为异常）→ 通过 `m2_policy_runtime.py:running` 启动页面 → 用 `--user-data-dir` 启动独立的 Edge 配置 → 结束时停止进程、核对端口关闭、封存证据（`compatibility.sqlite3`、`final.json` 及各自的 SHA-256），并在封存前检查合成敏感样本没有出现在封存内容中（`m2_demo_host.py:DemoHost.stop` 检查数据库字节，`m2_csv_demo_host.py:CsvDemoHost.stop` 检查全部待封存文件）。两者只支持 Windows，并要求给出 `msedge.exe` 路径。

---

## 4. SQLite schema（V3）

由 `sqlite_store.py:SQLiteSecurityStore.initialize` 创建（只有空库会被初始化为 V3；已有库必须已是 V3，且先通过 `sqlite_store.py:_validate_existing_v3` 的列、索引、外键、CHECK 约束、触发器与完整性检查）。所有连接启用 `foreign_keys=ON`、`synchronous=FULL`，数据库使用 WAL。期望的列结构以 `sqlite_store.py:_V3_COLUMNS` 为准。

| 表 | 主键 / 唯一 | 写入者 | 内容 |
| --- | --- | --- | --- |
| `schema_meta` | — | `initialize`、迁移 | 单行 `version`，当前必须为 3（`sqlite_store.py:DB_SCHEMA_VERSION`） |
| `security_events` | `event_id` | `insert_event`、历史导入 | 规范化事件 JSON（`payload_json`）及其 SHA-256；`query_events` 读取时重算哈希并重新校验事件 |
| `security_requests` | `request_id`；`event_id` 唯一，外键→`security_events` | `register_and_claim_operation`、`record_request` | `input_sha256`（请求与决策详情摘要）、`decision`（CHECK 四值）、`state`（CHECK 六值） |
| `audit_records` | 自增 `audit_id` | 申领、收尾、恢复、预请求诊断 | `action`：`DECIDED`、`EXECUTION_CLAIMED`、`SUCCEEDED`、`FAILED`、`UNKNOWN`、`RECOVERED_UNKNOWN`、`OPERATION_DUPLICATE`、`OPERATION_CONFLICT`、`REJECTED_PRE_REQUEST`；`details_json` |
| `tool_result_receipts` | `request_id`，外键→`security_requests` | `finalize_execution` | 规范回执 JSON（CHECK ≤512 字符）、版本（=1）、SHA-256（CHECK 长度 64） |
| `legacy_success_requests` | `request_id` | `migrate_v1_to_v2` | 标记 V1 时代没有回执的历史成功请求，供 `get_result_receipt` 豁免 |
| `business_operations` | `(scope_id, operation_id)`；`leader_request_id` 唯一 | `register_and_claim_operation` | 每个业务操作的首个（LEADER）请求、工具、参数指纹（CHECK 长度 64）、首个主体 |
| `operation_attempts` | `attempt_request_id`，外键→`security_requests` 与 `business_operations` | `register_and_claim_operation` | 每次 allow 尝试的处置：`LEADER` / `DUPLICATE` / `CONFLICT` |
| `legacy_import_batches` | `source_key` | `import_legacy_jsonl` | 每批导入的两个 JSONL 文件的 SHA-256 与条数，保证重复导入幂等、内容变化即失败 |
| `legacy_audit_records` | `(source_key, line_number)`，延迟外键→`legacy_import_batches` | `import_legacy_jsonl` | 历史 JSONL 审计行原文与摘要，只读查询（`query_legacy_audits`），不视为当前审计 |

补充说明：

- 非唯一索引：`ix_events_correlation`（`security_events.correlation_id`）、`ix_operation_attempts_key`（`operation_attempts(scope_id, operation_id)`）。
- `audit_records.details_json` 的 `DECIDED` 行由 `security_decision.py:SecurityDecision.to_audit_dict` 生成，含 `policy_snapshot`（只含已知策略字段的规范 JSON），另加 `state` 与 `audit_context`；DLP 路径另加 `classification` / `application` / `attachment`。
- `record_request`、`recover_interrupted` 与 `legacy_migration.py:import_legacy_jsonl` 目前没有被其他模块调用，是供运维离线使用的 API；两个迁移函数只通过 `execution_runtime.py` 的命令行调用；`claim_execution` 在 V3 中已停用，调用即抛错。
- 迁移入口：`python -m execution_runtime init | migrate-v1-v2 BACKUP | migrate-v2-v3 BACKUP`（`execution_runtime.py`），数据库路径来自环境变量 `AI360_SQLITE_DB`，缺省为 `data/ai360_security.sqlite3`（`execution_runtime.py:configured_path`）。

---

## 5. 平台与外部依赖

- 核心、M1 识别与 M2 解析/脱敏/发布只用标准库；`main.py` 需要 FastAPI 与 Pydantic。
- 仅限 Windows：`m1_windows_identity.py`（命名管道、SID、登录 LUID）、`m2_demo_host.py` 与 `m2_csv_demo_host.py`（进程创建时间、Edge）、`m2_discovery_report.py:node_runtime`（内置了特定机器上的 Node 路径，PR #8 处理）。
- 代码引用但仓库中尚未提交的文件：**m2_demo_cases.json**（`m2_demo_verify.py:SUITE_PATH`，PR #7 补齐）、**test_m1_coverage_report.py**（`m1_coverage_lab.py:VERSION_FILES` 计入版本摘要，PR #12 补齐）、**scripts/m2_r02_trial.cjs**（`m2_discovery_report.py:run_r02_verifier`）、ADR-0005 文档（`m1_managed_browser.py`、`m1_managed_identity.py` 的模块说明）。
