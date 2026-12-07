# AI 360 术语表

本表收录代码与报告中出现的术语、状态值和编号，并给出定义所在位置（引用约定见 [architecture.md](architecture.md)）。仓库中没有单独定义文档的编号，只说明它在代码中的用法。

## 1. 覆盖报告：控制点、场景与状态

M1 覆盖实验（`m1_coverage_lab.py:main`）在临时目录中跑一组固定的合成场景，再由 `m1_coverage_report.py:build_report` 生成中文报告。

### 控制点 C01–C06

| 编号 | 报告中的名称 | 数据及目标 | 可能的状态 |
| --- | --- | --- | --- |
| C01 | 本机回环浏览器表单发送 | 合成文本，回环接收器 | 已保护 / 未知 |
| C02 | 本地 Agent 模拟工具调用 | 虚构资源，模拟执行器 | 已保护 / 未知 |
| C03 | 本地事件路由 | 合成文件观察事件 | 仅观察 / 未知 |
| C04 | 附件上传、输出或下载 | 本期无对应目标 | 固定为"未接入" |
| C05 | 其他未接入客户端与入口 | 本期无对应目标 | 固定为"未接入" |
| C06 | 企业身份、受管理实例与企业上游 | 真实企业环境 | 固定为"未知"（待目标环境核实） |

C04 的"未接入"是 M1 报告的固定文字；M2 的受管理页面后来支持了 TXT/CSV/TSV 附件，但 M1 覆盖报告没有为其增加证据行。

### 覆盖状态

| 状态 | 含义 | 判定依据 |
| --- | --- | --- |
| **已保护** | 同一控制点内，"放行"场景实际接收 1 次、"拒绝"场景接收 0 次，且请求、审计动作、回执、业务操作绑定全部与预期一致 | `m1_coverage_report.py:_positive` 与 `m1_coverage_report.py:_deny` 同时成立 |
| **仅观察** | 事件已写入 SQLite，但没有决策、没有请求状态、没有执行调用——事件只被记录，没有进入执行控制 | `m1_coverage_report.py:build_report.observed` |
| **未接入** | 本期没有对应的控制点或测试目标 | 报告中的固定行 |
| **未知** | 缺少对照场景，或证据冲突、不足 | 以上条件不满足时 |

报告只统计"本次已证实策略拦截"的数量（每个控制点最多一项），观察事件、安全信号、操作尝试、识别故障、结果未知、重复或冲突请求都**不**计入拦截，也不计算总体覆盖百分比。

### 场景

`m1_coverage_report.py` 接受的场景名（`_SCENARIOS`）：

| 场景 | 控制点 | 含义 |
| --- | --- | --- |
| `allow` | 浏览器、Agent | 普通样本 / 白名单资源，应成功执行一次并有回执 |
| `deny` | 浏览器、Agent | 带受限标记的样本 / 未授权资源，应被拒绝、接收 0 次 |
| `unknown` | 浏览器、Agent | 接收端丢失确认 / 收尾写库失败，结果应为"未知"且不自动重试 |
| `replay` | 浏览器、Agent | 对 `unknown` 场景原样重放，应不新增调用 |
| `fault` | 浏览器 | 注入识别超时，应在派发前停止并留下 `CLASSIFICATION_TIMEOUT` 诊断 |
| `attempt` | Agent | 不带宿主签发的操作句柄提交，应以 `UNTRUSTED_BUSINESS_OPERATION` 拒绝 |
| `duplicate` | Agent | 用同一业务操作再次提交，应记为 `OPERATION_DUPLICATE` |
| `conflict` | Agent | 同一操作 ID 但不同资源，应记为 `OPERATION_CONFLICT` |
| `observed` | 观察 | `file.operation.observed` 事件，应只记录 |
| `signal` | 观察 | `security.policy.denied` 安全信号，应只记录 |

## 2. 审计台与演示首页的状态

| 术语 | 出处 | 含义 |
| --- | --- | --- |
| 已验证 | `m2_dashboard.py:Dashboard`、`m2_wizard_dashboard.py:WizardDashboard` | 正对照实际被接收端接收，阻断对照独立接收为零 |
| 未验证 | 同上 | 该通道没有完整的正/反对照证据 |
| 已证实拦截 | 同上 | 阻断对照被拒绝（请求状态 `BLOCKED`），独立接收端接收为零 |
| 结果未知，须核实，勿自动重发 | 同上 | 请求停在 `UNKNOWN` |
| 可信上下文 / 获准范围 | `m2_audit_timeline.py:Timeline._context` | `DECIDED` 审计中带合法 `audit_context`，且其 `scope_id` 在审计台配置的范围内；不满足的记录不显示（`m2_audit_timeline.py:COVERAGE`） |
| 主体代称 | `m2_audit_timeline.py:Timeline` 的 `aliases` | 审计台只显示配置给主体、来源、动作的代称，未配置显示"未记录" |

审计时间线的"处置"列（`m2_audit_timeline.py:Timeline._row`）：允许待执行、策略拒绝、需要审核未执行、受限未执行、已申领、受控服务报告成功、结果未知、执行失败、重复请求未执行、冲突请求未执行。

## 3. 决策与执行

| 术语 | 取值 | 出处 |
| --- | --- | --- |
| 决策 `decision` | `allow`、`review`、`restrict`、`deny`（严格程度递增） | `security_decision.py:ACTIONS`、`decision_resolver.py:resolve_decision` |
| 风险等级 | `low`、`medium`、`high`、`critical` | `security_decision.py:RISKS` |
| 原因码（决策） | `POLICY_<动作>`（权限规则更严）、`RISK_POLICY_<动作>`（风险规则）、`AGENT_UNKNOWN`、`AGENT_DISABLED`、`TOOL_UNKNOWN`、`RESOURCE_MISSING`、`RESOURCE_INVALID`、`RESOURCE_UNAUTHORIZED` | `decision_resolver.py:resolve_decision`、`risk_engine.py:evaluate_risk` |
| 请求状态 `state` | `BLOCKED`、`READY`、`EXECUTING`、`SUCCEEDED`、`FAILED`、`UNKNOWN` | `sqlite_store.py:SQLiteSecurityStore.initialize`（CHECK 约束） |
| 申领结果 | `CLAIMED`、`BLOCKED`、`REQUEST_EXISTS`、`OPERATION_DUPLICATE`、`OPERATION_CONFLICT`、`AUTHORIZATION_EXPIRED` | `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation` |
| 业务操作处置 | `LEADER`（首个）、`DUPLICATE`（同工具同参数同主体）、`CONFLICT`（其他） | 同上 |
| `execution_outcome` | `not_executed`、`succeeded`、`unknown`；`unknown` 表示无法排除副作用 | `agent_request.py:GatewayResult` |
| 回执 | 固定 5 字段、固定摘要文字的 JSON，证明模拟执行返回，不含工具输出 | `result_receipt.py:safe_receipt` |
| 策略快照 / 指纹 | 一次决策使用的规范化策略 JSON 及其 SHA-256；只能发现变化，不是签名 | `policy_snapshot.py:capture_policy_snapshot` |
| 公开重放 | 对已存在的事件或请求再次提交；网关统一返回 `PRIOR_REQUEST_REDACTED`，不透露历史结果 | `tool_gateway.py:ToolGateway._redacted_replay` |
| 预请求诊断 | 请求入库前被拒绝时写入的无归属审计行（`REJECTED_PRE_REQUEST`） | `sqlite_store.py:SQLiteSecurityStore.record_rejection_diagnostic` |

## 4. 身份与绑定

| 术语 | 含义 | 出处 |
| --- | --- | --- |
| adapter / principal / source | 宿主登记 Agent 时给出的三元组：适配器 ID、主体 ID、来源 ID | `agent_identity.py:LocalAgentBinding` |
| 可信业务操作 | 宿主签发的 `(scope_id, operation_id, 工具, 参数指纹, 主体…)` 绑定；Agent 只拿到不透明句柄 | `operation_identity.py:TrustedOperationContext` |
| `scope_id` | `scope-` + SHA-256(adapter, principal, source) | `operation_identity.py:stable_scope` |
| 参数指纹 | SHA-256(版本、工具名、资源) | `operation_identity.py:fingerprint` |
| 事件 ID V1 / V2 | V1 不含 source_id（只读兼容），V2 含 source_id（新请求使用） | `tool_gateway.py:legacy_event_id_v1`、`tool_gateway.py:stable_event_id` |
| 处理上下文 | 宿主填写的 source/actor，事件中的声明必须与之一致 | `event_processor.py:ProcessingContext` |
| 员工 / 管理员 / 提交服务 SID | 受管理会话的三个 Windows 身份，必须互不相同 | `m1_managed_identity.py:IdentityAuthority` |
| 一次性登录码（bootstrap） | 员工向身份服务申请、提交页面用来换会话 Cookie 的令牌 | `m1_managed_identity.py:ManagedSessions.exchange` |
| 操作票据 | `操作ID.MAC`，MAC 覆盖内容摘要与所选应用 | `m1_managed_browser.py:ManagedBrowserLab.new_operation` |

## 5. 事件类型

`event_registry.py:create_default_registry` 注册的类型及处理方式（`processing_kind`）：

| 事件类型 | 处理方式 | 是否可能执行 |
| --- | --- | --- |
| `tool.call.requested` | `controlled_action` | 是，经执行器判定 |
| `file.operation.observed`、`agent.lifecycle.started`、`computer.operation.observed`、`network.connection.observed`、`business.api.observed` | `observation` | 否，只记录 |
| `security.policy.denied` | `security_signal` | 否 |
| `system.audit.failed`、`system.component.failed` | `system_event` | 否 |

## 6. DLP 识别与反馈

| 术语 | 含义 | 出处 |
| --- | --- | --- |
| 识别结果 | `CLEAR`、`RESTRICTED`（合成受限标记）、私钥四类、GitHub 令牌六类、`CONTACT_PHONE`、`CONTACT_EMAIL`、`RESIDENT_ID_FIELD`、`PYTHON_FUNCTION_SOURCE`；以及故障类 `TIMEOUT`、`UNAVAILABLE`、`ERROR`、`INDETERMINATE` | `m1_text_classification.py:ClassificationOutcome` |
| 受限 / 严格受限 | 除 `CLEAR` 与故障类以外的识别结果，审计中记为 `strictly_restricted` | `m1_browser_lab.py:is_restricted_classification` |
| 合成受限标记 | 字符串 `ai360-synthetic-restricted`（NFKC 规范化、忽略大小写后匹配），用于测试 | `m1_text_classification.py:RESTRICTED_MARKER` |
| 字段式联系方式 | 整行为"手机号/手机/mobile/phone、邮箱/email、身份证号/居民身份证号 + 冒号 + 值" | `m1_text_classification.py:contact_spans` |
| 失败关闭 | 识别故障、决策异常、写库失败都按"不执行/不发送"处理 | `m1_browser_lab.py:SubmissionService._submit`、`controlled_executor.py:execute_request` |
| 反馈码 | `sent`、`unknown`、`sensitive_blocked`、`application_blocked`、`policy_blocked`、`check_unavailable`、`invalid_request`、`invalid_ticket`、`not_executed`、`cancelled`，每个对应一条固定中文提示 | `m2_submission_feedback.py:MESSAGES` |
| 脱敏预览 | 先生成替换后的候选内容让员工核对，确认后候选内容再走完整的识别与判定 | `m2_text_redaction.py:RedactionPreviews` |
| 脱敏规则版本 | `private-key-github-contact-redaction-v13`（正文/TXT）、`csv-contact-columns-v2`、`tsv-contact-columns-v2` | `m2_text_redaction.py:RULE_VERSION` 等 |
| 业务理由草稿 | 页面上仅供员工本人核对的文本框，不提交、不入库 | `m1_managed_browser.py:_business_reason_controls` |

## 7. 应用准入与策略发布

| 术语 | 含义 | 出处 |
| --- | --- | --- |
| 应用目录 | 应用 ID → 显示名、目标 ID、`allow`/`deny`；每个目标绑定一个本机接收端 | `m2_application_admission.py:ApplicationCatalog` |
| 应用准入 | 目录中的 `allow`/`deny`；禁止时决策原因码为 `POLICY_DENY` | `m1_browser_lab.py:evaluate_submission_policy` |
| 数据规则 | 识别为受限时 `risk_action=deny`，原因码 `RISK_POLICY_DENY` | 同上 |
| 模板 `all_allow` / `a_only` | 前者 app-a、app-b 都允许；后者只允许 app-a | `m2_policy_templates.py:catalog_for` |
| 合成岗位 | `case-worker`（业务经办，`a_only`）、`cross-app-collaborator`（跨应用协作，`all_allow`） | `m2_policy_templates.py:ROLE_TEMPLATES` |
| 发布 / 回滚 | 生成预览 → 用预览摘要确认 → 写入新发布并切换 `active.json`；回滚也是一次新发布，目标必须在活动历史链中 | `m2_policy_release.py:ReleaseStore` |
| 输入范围 `input_scope` | `text_only`、`text_and_txt`、`text_and_txt_csv`、`text_and_txt_tsv` | `m2_policy_runtime.py:running` |
| 封存证据 | 演示结束后写入 `<run_id>.evidence/` 的数据库副本、报告与 SHA-256 清单 | `m2_demo_host.py:DemoHost.stop` |

## 8. 请求 ID 前缀

| 前缀 | 来源 |
| --- | --- |
| `evt:` | Agent 网关（`"evt:" + sha256(event_id)`） |
| `m1:` | M1 简易页 |
| `m1g04:` | 受管理会话页正文提交 |
| `m2att:` | 受管理会话页附件提交 |
| `m2redact:`、`m2attredact:`、`m2csvredact:`、`m2tsvredact:` | 正文、TXT、CSV、TSV 脱敏确认 |

## 9. 代码中的阶段与需求编号

以下编号出现在模块说明、注释或常量中，仓库内没有对应的定义文档，此处只记录用法：

| 编号 | 出现位置 | 用法 |
| --- | --- | --- |
| Core 0.1–0.4 | 各核心模块的模块说明 | 网关的演进阶段：0.1 模拟执行、0.2 事件信封与路由、0.3 统一决策与 SQLite 执行权威、0.4 Agent 适配器与网关（0.4-B 网关、0.4-C2 回执、0.4-R6.1 schema 契约） |
| M1 / M2 | 模块名前缀 | M1：回环页面与文本识别实验；M2：附件、脱敏、应用准入、策略发布与审计台 |
| U01 | `m2_demo_host.py`、`m2_setup_wizard.py` | 正文/TXT 三步中文演示（运行 ID 前缀 `u01-`） |
| R02 | `m2_discovery_report.py` | 独立的本机合成外发验证（运行 ID 前缀 `r02-`），依赖未提交的 **scripts/m2_r02_trial.cjs** |
| G01 / G03 | `m2_discovery_report.py:main` | 发现报告覆盖的两项需求编号 |
| G04 | `m1_managed_browser.py:ManagedBrowserLab._mac` | 受管理会话页正文票据的 MAC 域名 `m1-g04-v1` |
| D05 | `m2_text_redaction.py` 模块说明 | 脱敏与复核状态对应的需求编号 |
| D12 | `m2_text_redaction.py:BoundedRedactor` | 识别子进程的时限与回收约定 |
| C3 | `operation_identity.py:fingerprint`、`operation_identity.py:stable_scope` | 哈希域名前缀 `AI360:C3:` |
| ADR-0005 | `m1_managed_browser.py`、`m1_managed_identity.py` 模块说明 | Windows 受管理会话实验的架构决策记录，文档未提交 |
