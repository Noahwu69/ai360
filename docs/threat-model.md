# AI 360 威胁模型

本文档描述 `main` 分支样机**实际**提供的保护和**明确不提供**的保护。所有结论都对照了源码，并以 `文件.py:名称` 标注依据（引用约定见 [architecture.md](architecture.md)）。这是一个本地模拟样机：工具是 mock，接收端是本机回环服务，样本是合成数据。下文"防御"指样机代码中已实现的机制，不代表企业部署的安全性。

---

## 1. 资产

| 编号 | 资产 | 所在位置 | 为什么重要 |
| --- | --- | --- | --- |
| A1 | 员工待外发的正文与附件原文 | 浏览器 → 回环页面进程内存 → 识别子进程 → 获准后到接收端 | 防泄露的保护对象本身；SQLite 中只应留摘要和类别 |
| A2 | 执行权与业务操作的唯一性 | `security_requests`、`business_operations`、`operation_attempts` | 决定"一个操作最多执行/发送一次" |
| A3 | 审计记录与回执 | `audit_records`、`tool_result_receipts`、`security_events` | 事后追溯谁在什么策略下做了什么 |
| A4 | 策略：Agent 策略与发布的应用目录 | `agent_policies.py:AGENT_POLICIES`；发布目录下的 `active.json` 与 `releases/*.json` | 篡改即可放宽准入 |
| A5 | 会话与凭据材料 | M1 会话令牌、受管理会话 Cookie、一次性登录码、操作票据 MAC 密钥（`resume_key`）、接收端 `X-AI360-Key`、审计台一次性凭据 | 获取后可冒充员工或管理员 |
| A6 | 宿主签发的身份绑定 | `agent_identity.py:LocalBindingProvider` 中的句柄；`operation_identity.py:TrustedOperationContext` | 决定"谁在请求"和"请求的是哪个已登记操作" |
| A7 | 历史请求的结果 | SQLite 中的状态与回执 | 不应通过重放向 Agent 泄露 |

## 2. 信任边界

```mermaid
flowchart TB
  subgraph Host[受信宿主进程（同一 Python 解释器）]
    HostCode[宿主代码：enroll_local_agent / register_local_operation / ProcessingContext]
    GW[ToolGateway.dispatch]
    EX[controlled_executor]
    SUB[SubmissionService]
    Pages[ManagedBrowserLab / BrowserLab]
  end
  Agent[Agent 代码<br/>（不可信意图，但同进程）] -- B1: AgentIntent + 句柄 --> GW
  Browser[员工浏览器<br/>127.0.0.1] -- B2: HTTP + Cookie/票据 --> Pages
  Pages --> SUB
  SUB -- B3: spawn 子进程 --> Worker[识别 / 脱敏子进程]
  SUB -- B4: HTTP + X-AI360-Key --> Recv[本机模拟接收端]
  GW --> DB[(SQLite 文件)]
  EX --> DB
  SUB --> DB
  Admin[管理员浏览器] -- B5: 一次性凭据 + Cookie --> Console[AuditConsole]
  Console -- B6: 只读 --> DB
  Operator[本机操作员 / OS 账户] -- B7: 预览摘要 + 显式确认 --> Rel[ReleaseStore 文件]
  Rel --> Pages
  Pipe[Windows 命名管道] -- B8: SID + 登录 LUID --> Auth[IdentityAuthority]
  Auth --> Pages
```

| 边界 | 跨越方向 | 边界上的检查 |
| --- | --- | --- |
| B1 Agent → 网关 | Agent 提交意图 | 句柄必须能解析为已登记绑定；意图字段正则与长度；工具在冻结注册表中；操作句柄由本网关签发且主体/来源一致；参数指纹一致（`tool_gateway.py:ToolGateway.dispatch`） |
| B2 浏览器 → 回环页面 | 员工提交内容 | 仅监听 127.0.0.1；Host/Origin 精确匹配；严格的 Content-Type、长度与 JSON 结构；会话 Cookie + 操作票据 MAC（`m1_managed_browser.py:_Handler._do_post`、`m1_managed_browser.py:ManagedBrowserLab.submit`） |
| B3 页面 → 识别子进程 | 不可信文本进入解析器 | 新 `spawn` 子进程、1 秒时限、单任务；任何异常/超时都失败关闭（`m1_text_classification.py:TextClassifier`） |
| B4 提交服务 → 接收端 | 获准内容外发 | 端点必须是 `http://127.0.0.1:<端口>/receive`；身份与能力探测；共享密钥头；禁用代理与重定向；回执字段完全匹配（`m2_application_admission.py:TargetBinding`、`m2_application_admission.py:ApplicationCatalog`） |
| B5 管理员 → 审计台 | 查看审计 | 仅 127.0.0.1；一次性凭据；HttpOnly/SameSite=Strict Cookie；Host/Origin/`Sec-Fetch-Site` 检查（`m2_audit_console.py:AuditConsole`、`m2_audit_console.py:_Handler._boundary`） |
| B6 审计台 → SQLite | 读取 | `mode=ro` + `query_only`；每次查询校验 schema；只投影配置 scope 内带可信上下文的记录（`m2_audit_timeline.py:Timeline._read`） |
| B7 操作员 → 发布库 | 发布/回滚策略 | 必须先预览，再提供 `--confirm` 与独立给出的预览摘要；OS 文件锁；哈希链；拒绝重解析点路径（`m2_policy_release.py:ReleaseStore.confirm`） |
| B8 Windows 账户 → 身份服务 | 员工/管理员/提交服务身份 | 管道 DACL 只允许指定 SID；客户端校验管道所有者 SID，服务端模拟客户端读取其 SID 与登录 LUID；身份服务按 SID 区分允许的动作（`m1_windows_identity.py:serve`、`m1_windows_identity.py:call`、`m1_managed_identity.py:IdentityAuthority.handler`） |

**被假定为可信、不在保护范围内的主体**：宿主代码本身；运行样机的本机 OS 账户；发布策略的本机操作员（`m2_policy_release.py` 模块说明："The operator and local OS account are trusted"）；能读写 SQLite 文件的任何进程。

## 3. 攻击者能力假设

| 攻击者 | 假定能力 | 不假定的能力 |
| --- | --- | --- |
| T1 恶意或被诱导的 Agent | 构造任意 `AgentIntent`；伪造 ID、资源、关联 ID；重放旧请求；在操作句柄之间混用 | 调用宿主的 `enroll_local_agent` / `register_local_operation`；直接读写 SQLite；在同一解释器里改写网关对象或调用私有函数（样机对此**没有**隔离，见 4.2） |
| T2 误操作或有意外发的员工 | 粘贴任意文本、上传任意文件、改文件名、换应用、反复点击、关闭页面后重试、篡改前端请求 | 以其他 Windows 账户登录；读取宿主进程内存 |
| T3 同机其他网页 | 向 127.0.0.1 发起跨站请求（CSRF）、尝试 DNS 重绑定 | 读取 HttpOnly Cookie |
| T4 同机低权限进程 | 连接回环端口；尝试连接或抢占命名管道 | 读取宿主进程内存；修改样机文件 |
| T5 接收端故障 | 丢失确认、返回错误或不符的回执、超时 | — |

## 4. STRIDE 分析

| 类别 | 威胁 | 样机中的应对 | 依据 | 残余风险 |
| --- | --- | --- | --- | --- |
| **S** 仿冒 | Agent 冒充其他主体或来源 | 主体与来源只来自宿主登记的绑定；事件中的 source/actor 必须与宿主填写的上下文一致 | `agent_identity.py:LocalBindingProvider.resolve`、`event_processor.py:process_event` | 句柄只是进程内对象，不是认证；主体 ID 是配置字符串（4.3） |
| S | 员工会话被他人使用 | 一次性登录码 → 随机 Cookie；每次检查都回到身份服务重新校验绑定；撤销时清空会话，身份服务无法确认撤销则冻结 | `m1_managed_identity.py:ManagedSessions._verified_deadline_locked`、`m1_managed_identity.py:ManagedSessions.revoke` | 演示宿主绕过命名管道，直接用固定的合成 SID 调用身份服务（4.3） |
| S | 冒充接收端 | 目录构造与每次发送前探测 `/identity`；共享密钥头；端点限定 127.0.0.1 | `m2_application_admission.py:TargetBinding.verify_identity` | 共享密钥在演示宿主中由环境变量传给子进程；同机进程抢占端口不在检查范围 |
| S | 跨站请求 / DNS 重绑定 | Host 与 Origin 精确匹配；Cookie SameSite=Strict；CSP `form-action 'self'`、`frame-ancestors 'none'` | `m1_managed_browser.py:_Handler._host_ok`、`m1_managed_browser.py:_Handler._send`、`m2_audit_console.py:_Handler._boundary` | M1 简易页把会话令牌放在 URL 中（`m1_browser_lab.py:BrowserLab.url`），可能留在浏览器历史 |
| **T** 篡改 | 改变已登记操作的参数 | 参数指纹在签发时固定，提交时重算比对；执行器再次比对 | `operation_identity.py:fingerprint`、`controlled_executor.py:execute_request` | — |
| T | 提交途中替换内容或应用 | 操作票据 MAC 覆盖内容摘要、应用、目标与目录摘要；附件提交前重新解析并比对 | `m1_managed_browser.py:ManagedBrowserLab._mac`、`m1_browser_lab.py:SubmissionService.submit` | — |
| T | 篡改存储的事件、回执、策略发布 | 事件与回执存 SHA-256 并在读取时重算；发布文件哈希链；V3 schema 契约检查（含拒绝触发器） | `sqlite_store.py:SQLiteSecurityStore.query_events`、`sqlite_store.py:SQLiteSecurityStore.get_result_receipt`、`m2_policy_release.py:ReleaseStore._chain`、`sqlite_store.py:_validate_existing_v3` | 哈希只能发现不一致，不是签名；能写文件者可以同时改内容和哈希（`policy_snapshot.py` 与 `sqlite_store.py:_validate_existing_v3` 的说明均明确这一点） |
| T | 调用方修改传入的策略对象 | 每次决策深拷贝并二次校验后，两个规则引擎共用同一份副本 | `policy_snapshot.py:capture_policy_snapshot` | — |
| **R** 抵赖 | 否认曾提交或曾被允许 | 每个入库请求都有 `DECIDED` 审计，含策略快照与宿主签发的 `audit_context`；与申领在同一事务 | `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation` | 网关前置拒绝不入库（`tool_gateway.py:ToolGateway._reject`，PR #4）；审计表无签名、无追加专用保护 |
| R | 识别故障无记录 | 识别超时/不可用/错误记为不含输入的诊断行 | `sqlite_store.py:SQLiteSecurityStore.record_rejection_diagnostic` | 诊断行无主体归属，审计台不展示（`m2_audit_timeline.py:COVERAGE`） |
| **I** 信息泄露 | 原文落入数据库或日志 | 审计只存类别、长度、SHA-256；回执内容固定；HTTP 处理器不写访问日志；演示封存前检查样本未进入封存内容 | `m1_browser_lab.py:SubmissionService._claim`、`result_receipt.py:safe_receipt`、`m1_managed_browser.py:_Handler.log_message`、`m2_demo_host.py:DemoHost.stop` | 内容摘要可用于确认已知文本；进程内存中仍有原文 |
| I | 重放获知历史结果 | 重复请求一律返回相同的 `PRIOR_REQUEST_REDACTED` 响应 | `tool_gateway.py:ToolGateway._redacted_replay` | — |
| I | 识别结果细节泄露给员工 | 页面只给固定反馈码与文案，不回显匹配内容 | `m2_submission_feedback.py:feedback_for` | — |
| I | 审计台越权查看 | 按配置 scope 过滤、重算 scope、主体等只显示代称、请求引用按会话做 HMAC | `m2_audit_timeline.py:Timeline._context`、`m2_audit_timeline.py:Timeline._ref` | 审计台只有一个一次性凭据，没有角色区分 |
| **D** 拒绝服务 | 大输入或畸形输入拖垮解析 | 正文 ≤2048 字符、附件 ≤8192 字节、请求体 ≤32000 字节；事件 ≤16 KiB、嵌套 ≤8 层 | `m1_text_classification.py:TextClassifier.classify`、`m2_text_attachment.py:parse_attachment`、`behavior_event.py:_canonicalize` | — |
| D | 解析器卡死 | 子进程 + 1 秒时限 + 强制回收；回收失败时占住槽位 | `m1_text_classification.py:TextClassifier._supervise` | 一次只能识别一个请求，并发提交会得到 `UNAVAILABLE`（失败关闭，但可用性差）；Linux/macOS 上的随机误报见 PR #2 |
| D | 并发耗尽 | 附件与脱敏各 4 个槽、预览最多 8 个、审计台 16 个连接、时间线 4 个查询 | `m1_managed_browser.py:ManagedBrowserLab`、`m2_text_redaction.py:RedactionPreviews`、`m2_audit_console.py:AuditConsole.process_request` | 无按用户的限流 |
| **E** 权限提升 | 未列出的工具/资源被执行 | 默认动作必须为 `deny`；工具与资源白名单；取最严格决策；`execute_action` 在内置策略中拒绝 | `policy_validator.py:validate_policy`、`resource_authorization.py:resource_rejection`、`decision_resolver.py:resolve_decision` | 资源按字符串精确比对，未做路径规范化；`str` 子类等边界情况见 PR #6 |
| E | 观察事件触发执行 | 只有 `controlled_action` 类事件、本地来源、Agent actor 才进入执行器 | `event_processor.py:process_event` | — |
| E | 重复或冲突操作被再次执行 | 业务操作 LEADER 唯一；DUPLICATE/CONFLICT 改为 BLOCKED；结果未知时不自动重试 | `sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation` | — |
| E | 会话过期后仍完成发送 | 申领时持有会话锁，并在 SQLite 写锁内再次检查截止时间 | `m1_managed_identity.py:ManagedSessions.claim_gate` | — |
| E | 策略未经核对就上线 | 发布必须提供预览摘要与显式确认；运行期间持锁，关闭不完整时不释放 | `m2_policy_release.py:ReleaseStore.confirm`、`m2_policy_runtime.py:running` | 操作员被视为可信 |

## 5. 样机明确不防御的内容

以下各项都能在代码或代码注释中找到依据。

### 5.1 不经过适配器的 Agent

网关只保护**主动调用** `agent_adapter.py:LocalAgentAdapter.submit` 的代码。样机没有任何系统级拦截：Agent 若直接读文件、发网络请求、启动子进程，完全不会经过网关。`secure_runtime.py` 的模块说明写明 "This is not a system-wide interception or real Agent authentication boundary"。仓库中也没有接入任何真实 Agent 框架（无 MCP 服务端、无工具调用钩子）——PR #11 尝试补上 MCP stdio 网关。

### 5.2 同进程的恶意代码

Agent 与网关在同一个 Python 解释器里。`tool_gateway.py` 的模块说明写明 "An in-process Python object handle is NOT remote authentication or a boundary against hostile code running in the same interpreter"；`operation_identity.py:_issued` 的注释写明 "This is NOT isolation from malicious Python code"。能执行任意 Python 的 Agent 可以直接调用 `register_local_operation`、改写网关属性或打开 SQLite。

### 5.3 身份来自配置

- Agent 网关的主体就是宿主登记时传入的 `principal_id` 字符串，策略按这个字符串在 `agent_policies.py:AGENT_POLICIES` 中查找；`agent_identity.py` 的模块说明写明 "NOT real remote Agent authentication"。
- DLP 简易页的主体是固定常量 `m1_browser_lab.py:PRINCIPAL`。
- 受管理会话页的设计依赖 Windows 命名管道传来的 SID（`m1_windows_identity.py`），但两个演示宿主都**没有**使用管道：它们用硬编码的合成身份 `m2_demo_host.py:EMPLOYEE`、`m2_demo_host.py:MANAGER`、`m2_demo_host.py:SUBMIT`，在进程内直接调用 `m1_managed_identity.py:IdentityAuthority.handler`（见 `m2_demo_host.py:DemoHost`、`m2_csv_demo_host.py:CsvDemoHost`）。
- 覆盖报告中的 C06（企业身份、受管理实例与企业上游）状态为"未知"（`m1_coverage_report.py:build_report`）。

### 5.4 模拟的执行器与接收端

- `controlled_executor.py:simulate_operation` 只返回一行文字，不访问任何文件或企业系统；策略里的资源名只是字符串。
- DLP 的接收端是本机子进程（`m2_demo_host.py:_receiver`），目录只接受 `http://127.0.0.1:<端口>/receive` 形式的端点（`m2_application_admission.py:ApplicationCatalog`）。样机从未连接真实的 AI 服务或企业应用，也无法证明"真实接收端没有收到"。

### 5.5 未覆盖的外发通道

DLP 只检查经过回环页面提交的内容。剪贴板、其他浏览器或配置、桌面客户端、命令行、截图、直接上传到网站等通道都不经过样机。M1 覆盖报告把"附件上传、输出或下载"（C04）和"其他未接入客户端与入口"（C05）标为"未接入"（`m1_coverage_report.py:build_report`）；M2 补上了受管理页面中的 TXT/CSV/TSV 附件，但没有补上页面之外的通道。`m2_discovery_report.py:browser_evidence` 只统计专用 Edge 中可见且聚焦的文档，账号类别、业务用途、应用准入均为 `UNKNOWN`。

### 5.6 识别规则有限

识别是确定性的格式匹配，不是语义 DLP：

- 联系方式只识别**整行**为"字段名 + 冒号 + 值"的写法（`m1_text_classification.py:contact_spans`）；正文中随手写的手机号、邮箱不会被识别。
- 身份证号只检查 17 位数字加校验位字符的形状，不验证校验码（`m1_text_classification.py:_RESIDENT_ID_VALUE`）。
- 令牌只识别 GitHub 的几种前缀格式（`m1_text_classification.py:_GITHUB_TOKEN_PATTERNS`）；不识别云平台或 AI 服务密钥。

PR #3 针对以上三点。此外：超出长度上限的内容直接被拒绝（失败关闭）而不会被识别；附件文件名不检查（页面提示"文件名不检查"）；TXT/CSV/TSV 以外的文件类型（压缩包、图片、Office 文档等）一律不支持。

### 5.7 本机管理员与文件系统

能写 SQLite 文件或发布目录的人可以同时改写内容和哈希；`sqlite_store.py:_validate_existing_v3` 的说明写明 "the current process-local prototype cannot stop OS-level direct DB tampering"，`policy_snapshot.py` 的模块说明写明指纹 "is not a signature or proof of trust"。审计记录没有签名或外部锚定。

### 5.8 结果未知时不自动对账

接收端丢失确认时，请求停在 `UNKNOWN`，样机只提示"请勿重复发送"并阻止同一操作再次发送，但不会向接收端查询是否真正收到；`sqlite_store.py:SQLiteSecurityStore.recover_interrupted` 需要人工离线调用。

### 5.9 平台与可复现性

- 受管理会话、命名管道、演示宿主、发现报告依赖 Windows（`m1_windows_identity.py:_windows`、`m2_demo_host.py:_process_creation`）。
- 识别子进程在 Linux/macOS 上会随机误报 `ERROR`（PR #2）。
- 发现报告内置了特定机器上的可信 Node 运行时路径（`m2_discovery_report.py:node_runtime`，PR #8）。
- 代码引用但仓库未提交的文件：**m2_demo_cases.json**（PR #7）、**test_m1_coverage_report.py** 与 R02 用例文件（PR #12）、**scripts/m2_r02_trial.cjs**、ADR-0005 文档。缺少这些文件时，向导、覆盖实验或发现报告无法在干净克隆上完整运行。
- 仓库没有测试目录和 CI（PR #5 补充 README、依赖清单、冒烟测试与 GitHub Actions）。

## 6. 开放 PR 与缺口对照

PR 列表取自 `https://api.github.com/repos/Noahwu69/ai360/pulls`。下表按 PR 标题归类；PR 是否完整解决对应缺口，以合并后的代码为准。

| PR | 标题 | 对应缺口 |
| --- | --- | --- |
| #2 | 修复识别子进程在 Linux/macOS 上随机误报 ERROR；覆盖实验可直接运行 | 5.9 平台可用性；STRIDE-D 识别器 |
| #3 | DLP：识别正文中的手机号/邮箱/身份证，校验身份证，新增云平台与 AI 密钥 | 5.6 识别规则有限 |
| #4 | 网关：前置拒绝也写入审计 | STRIDE-R：`ToolGateway._reject` 不入库 |
| #5 | 补 README、依赖清单、冒烟测试和 GitHub Actions | 5.9 无测试与 CI |
| #6 | fix(gateway)：资源规范化匹配，修复 str 子类绕过并拒绝非规范策略条目 | STRIDE-E：资源按字符串比对 |
| #7 | fix(m2): 补齐 U01 演示样例 m2_demo_cases.json，修复 Linux 首次分类误报，向导可从干净克隆运行 | 5.9 缺失夹具 |
| #8 | 重构：去掉机器专属运行时路径（跨平台发现 Node/Edge/Git），合并附件信封校验并补特征测试 | 5.9 机器专属路径 |
| #9 | 员工提交页 UI 统一：共享样式、中文文案、状态反馈与无障碍改进 | 不改变安全边界；改善员工对拦截/未知结果的理解（与 5.8 "请勿重复发送"提示相关） |
| #10 | 审计控制台：管理员只读安全事件界面视觉与可用性改进 | 不改变安全边界；审计台可用性 |
| #11 | feat: MCP stdio 网关服务器——把 ToolGateway 接入 Claude Code / Codex 等真实 Agent | 5.1 未接入真实 Agent |
| #12 | fix: 补齐缺失的验证文件 test_m1_coverage_report.py 与 scripts/m2_r02_cases.json，缺失时给出中文错误 | 5.9 缺失夹具 |
| #13 | feat(ui): 统一本地提交实验页样式与中文结果反馈，修正 CSV 演示提示中的按钮名 | 不改变安全边界；M1 简易页与 CSV 演示可用性 |

目前没有开放 PR 针对：5.2 同进程隔离、5.3 真实身份（演示宿主绕过命名管道）、5.4 真实接收端、5.5 其他外发通道、5.7 审计防篡改、5.8 未知结果对账。
