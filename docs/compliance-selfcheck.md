# TC260 智能体部署使用安全自查工具

> **这不是合规认证，也不是法律意见。** 自查报告只说明"本工具在这份 ai360 代码和你提供的文件里能自动看到哪些证据"。不能用它宣称"符合 TC260 指引"或"通过合规"。TC260-PG-20266A 是实践指南，不是国家标准；对应的强制性国标尚未发布。

`compliance_selfcheck.py` 把 TC260-PG-20266A《智能体部署使用安全指引》第 6–10 章与附录 B 的 34 条、《智能体规范应用与创新发展实施意见》第 6–11 条的 7 条，逐条对到 ai360 的代码和部署文件上，自动采集证据，输出中文 Markdown / HTML / JSON 报告。条款清单与状态口径来自战略文档里的逐条对照表（`docs/strategy/tc260-agent-guideline-mapping.md`，PR #18）。

它对应战略定位 B："TC260 智能体指引参考实现 + 合规自查工具"，也就是《实施意见》第 11 条说的"合规自测"。

## 1. 快速开始

```bash
# 只看代码本身（不需要任何部署文件）
python compliance_selfcheck.py

# 带上部署文件，输出 HTML
python compliance_selfcheck.py \
  --audit-db data/ai360-security.db \
  --asset-register my/asset-register.json \
  --high-risk my/high-risk-operations.json \
  --format html --out selfcheck.html

# 用配置文件（示例见 docs/templates/selfcheck-config.example.json）
python compliance_selfcheck.py --config my/selfcheck.json --format json --out selfcheck.json

# 导出机器可读的控制项目录
python compliance_selfcheck.py --dump-catalog > catalog.json
```

只用标准库，不需要安装依赖。示例报告见 `docs/examples/selfcheck-demo/report.md`（用演示登记表、演示高风险清单和一个新建的空 V3 审计库生成）。

## 2. 它做什么、不做什么

**只读。** 审计库以 SQLite 只读模式打开；审计导出"试跑"写在临时目录，结束即删除；不修改策略，不启动服务。加 `--live-dlp` 时才会启动一次 DLP 识别子进程。

**看得到的范围有限。** ai360 只保护主动经过网关的工具调用、以及经过受管页面或浏览器扩展提交的内容。报告里的"已满足"都限于这个边界。每条控制项还有一个"上限"：比如 8 f 要求全量日志，但 ai360 看不到不经过网关的文件和命令，所以 8 f 最多只能是"部分满足"。

**不判断组织行为。** 制度是否发布、培训是否开展、停用时凭证是否撤销，这些只能列进"人工确认清单"。

**不核实外部事实。** 资产登记表里写的"使用官方接口、已备案"，工具只检查有没有填，不检查真假。

## 3. 结论怎么得出

每条控制项挂一到五项检查。每项检查给出以下结果之一：

| 检查结果 | 含义 |
|---|---|
| 通过 | 自动证据齐全 |
| 部分通过 | 有证据但不完整（如登记表只填了一部分） |
| 未通过 | 证据显示不满足（如审计库结构被改、清单缺类别） |
| 未实现 | 对应能力在当前代码中不存在（包括尚未合并 PR 的模块） |
| 不可检 | 缺少输入（如没给 `--audit-db`），或检查本身出错 |
| 人工确认 | 只能由组织自己确认 |

控制项结论按下面的规则汇总（`compliance_selfcheck.py:control_status`）：

| 控制项结论 | 规则 |
|---|---|
| 已满足 | 所有检查都"通过"，且该条上限为"已满足" |
| 部分满足 | 至少一项通过；但有未通过/未实现/不可检，或该条上限只是"部分满足" |
| 未满足 | 没有任何一项通过，且至少一项未通过或未实现 |
| 人工确认 | 所有检查都是"不可检"或"人工确认" |
| 不适用 | 6 a、6 b、7 b、9 e、9 f、9 g，不在 ai360 范围内 |

**退出码**：`0` 未触发阈值；`1` 触发阈值（默认 `--fail-on unmet`：存在"未满足"；`--fail-on partial` 时"部分满足"也算；`--fail-on none` 永不触发）；`2` 参数或配置文件错误；`3` 目录无效或内部错误。

报告默认不写生成时间，同样的输入两次运行输出逐字节相同，便于在 CI 里比对；需要时间戳时加 `--timestamp`。

## 4. 检查项一览

完整定义在 `compliance_catalog.py:CHECK_DEFINITIONS`，实现见 `compliance_selfcheck.py:CHECKS`。

| 类别 | 检查 | 依据 |
|---|---|---|
| 策略 | POL-01 策略可加载、各 Agent 策略指纹；POL-02 默认拒绝（用统一决策入口探测未登记工具与未授权资源）；POL-03 高风险工具不直接放行；POL-04 停用即全拒（在副本上探测）；POL-05 策略工具都已注册；POL-06 AI 应用准入的发布、回滚与收紧/放宽对比 | `policy_loader.py:load_policies`、`security_decision_service.py:evaluate_security_request`、`risk_engine.py:evaluate_risk`、`m2_policy_release.py:ReleaseStore` |
| 网关 | GW-01 业务操作绑定参数（`OPERATION_INTENT_CONFLICT`）；GW-02 失败即拒、稳定事件 ID、回执；GW-03 未执行/成功/未知三态；ID-01 宿主登记身份；RISK-01 逐次确定性规则 | `tool_gateway.py:ToolGateway.dispatch`、`controlled_executor.py:execute_request`、`result_receipt.py:safe_receipt` |
| 网络与运行环境 | NET-01 服务只绑定回环地址（静态扫描）；NET-02 没有固定外连目标；NET-03 运行自查的账户不是管理员 | 仓库根目录与 `hooks/` 下的 .py 文件 |
| 审计 | AUD-00 审计写入代码存在；AUD-01 审计库 V3 结构契约（只读）；AUD-02 库内确有记录，UNKNOWN 待核对；CON-01 只读审计台 | `sqlite_store.py:_validate_existing_v3`、`m2_audit_console.py:AuditConsole` |
| 审计导出 | EXP-01 模块存在；EXP-02 对导出目录执行链校验，或从审计库试导出到临时目录再校验 | **audit_export.py**（PR #20） |
| 审批 | APR-01 review 真审批模块；APR-02 审计库中审批附加表及其 DDL 契约 | **approval_workflow.py**（PR #19） |
| 高风险清单 | HR-01 8 g 列出的 9 类（另有"转账、支付"宜加入）都映射到策略中为 deny/review 的工具，或写明不适用原因 | `docs/templates/high-risk-operations.template.json` |
| DLP | DLP-01 在本进程内对合成样本运行识别规则并给出规则指纹；DLP-02（`--live-dlp`）识别子进程可用；DLP-03 脱敏可用 | `m1_text_classification.py:TextClassifier`、`m2_text_redaction.py:scan_redaction` |
| 可选模块 | SBX-01 只读文件沙箱；MCP-01 MCP 网关；MCP-02 工具描述哈希固定与投毒检查（合成投毒描述探测）；MCP-03 固定文件有效；MCP-04 工具返回内容 DLP；EXT-01 浏览器扩展只向 127.0.0.1 申请主机权限 | **sandboxed_fs.py**（#15）、**mcp_gateway_server.py** / **mcp_tool_pinning.py** / **mcp_output_dlp.py**（#22）、**extension_bridge.py**（#23） |
| 资产登记 | REG-01 8 类信息完整度；REG-02 与策略一致；REG-03 模型来源已登记 | `docs/templates/asset-register.template.json` |
| 自身维护 | SELF-01 SECURITY.md；SELF-02 版本号/变更记录；SELF-03 发布校验和 | 指引 6 d、7 a、9 j〔自身〕 |
| 缺口 | GAP-* 当前版本没有对应代码的能力（熔断、凭证托管、配额、一键急停、未审批智能体发现、会话级分析、授权有效期、提示注入检测、技能扫描），固定记为"未实现" | — |
| 人工确认 | MAN-* 制度、培训、日志分析记录、停用流程、其他治理方式 | `docs/templates/` 下的制度模板 |

**可选模块缺失时不报错。** PR #15、#19、#20、#22、#23 的模块不在当前代码里时，对应检查记为"未实现"，报告开头的"可选模块"表会列出检测结果。合并后重新自查，相关条目会自动变化（见第 6 节）。

## 5. 使用者需要提供的文件

| 文件 | 用途 | 模板 |
|---|---|---|
| 资产登记表 | 附录 B b 的 8 类信息：智能体信息、部署位置、开发者/责任人、模型信息、工具组件、访问控制、授权信息、审查记录 | `docs/templates/asset-register.template.json`（机器可读）、`docs/templates/asset-register.template.md`（人工填写） |
| 高风险操作清单 | 8 g：每类操作映射到工具或写明不适用 | `docs/templates/high-risk-operations.template.json` |
| 自查配置 | 一次写好各文件路径 | `docs/templates/selfcheck-config.example.json` |

模板里以 `<…>` 包住的值是占位符，自查时视为"未填写"。8 类信息下的字段细分是 ai360 的建议，原文只列了 8 类，请按本单位实际调整。

制度模板（**都只是起草用的模板，不是法律意见**，正式使用前请由本单位法务、保密和信息安全部门审核）：

- `docs/templates/agent-usage-policy.template.md`：智能体使用管理制度（附录 B a：禁止行为、使用边界、申请-评估-审批-备案）
- `docs/templates/agent-deployment-approval.template.md`：部署申请与审批表
- `docs/templates/log-review-record.template.md`：日志分析记录（附录 B c 3)）
- `docs/templates/security-awareness-outline.template.md`：安全教育讲义提纲（附录 B e）

## 6. 合并其他 PR 后的变化

在只有 `main` 的代码上（不提供任何部署文件），结果与对照表一致：TC260 34 条中 3 条已满足（6 f、8 e、9 a 2)），17 条部分满足，13 条未满足，1 条人工确认（附录 B e 员工培训，对照表记为未实现）；《实施意见》7 条中 1 条已满足（第 7 条（一）），4 条部分满足，1 条未满足（第 9 条），1 条人工确认（第 11 条）。

合并以下 PR 后，自查会自动检测到新模块：

| PR | 新检测到的模块 | 受影响的条目 |
|---|---|---|
| #19 审批 | **approval_workflow.py** | 8 g、6 e、《实施意见》第 6、10 条（提供审计库时还检查审批表） |
| #20 审计导出 | **audit_export.py** | 8 f 相关的可验证性、9 i、10 a–c、附录 B c 3)、《实施意见》第 7 条（二） |
| #22 MCP 代理与固定 | **mcp_gateway_server.py**、**mcp_tool_pinning.py**、**mcp_output_dlp.py** | 7 d 1)、7 d 4)、8 b、8 f、9 b、《实施意见》第 9 条 |
| #23 浏览器扩展 | **extension_bridge.py** | 9 c |
| #15 文件沙箱 | **sandboxed_fs.py** | 6 e、7 d 6)、8 d |

各组合的实测结果写在本 PR 的说明里。

## 7. 维护控制项目录

- 目录是纯数据：`compliance_catalog.py:CONTROLS`、`compliance_catalog.py:CHECK_DEFINITIONS`、`compliance_catalog.py:EXCLUDED_CONTROLS`。`compliance_catalog.py:validate_catalog` 检查 id 唯一、引用的检查存在、上限取值合法、`summary` 不超过 120 字（要求转述，不抄长段原文）。
- 新增检查：在 `CHECK_DEFINITIONS` 加定义，在 `compliance_selfcheck.py:CHECKS` 注册实现，并在 `tests/test_compliance_selfcheck.py` 加通过/未通过两条路径的测试。
- 指引口径变化时，改 `CATALOG_VERSION` 并在报告里体现。
- 对外措辞遵守战略文档"不要说"清单：只说"自查""对照""参考实现"，不说"符合""通过""认证""企业级"。
