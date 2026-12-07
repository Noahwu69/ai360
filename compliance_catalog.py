"""TC260-PG-20266A 与《实施意见》自查控制项目录（机器可读）。

本目录是 ``compliance_selfcheck.py`` 的数据部分，内容来自
docs/strategy/tc260-agent-guideline-mapping.md 的逐条对照（34 + 7 条，另 6 条不计入）。

- ``summary`` 是对原文的**转述**，不是原文；引用原文请以 TC260 / 网信办发布的全文为准。
- ``ceiling`` 是"在 ai360 的设计边界内，自动检查最多能给出的结论"。例如 8 f 要求
  全量日志，而 ai360 只能看到经过网关的调用，所以上限是"部分满足"。
- 这是自查清单，不是合规认证，也不构成法律意见。

只用标准库；不导入任何仓库模块，可单独被测试和导出为 JSON。
"""
from __future__ import annotations

CATALOG_FORMAT = "ai360.compliance-catalog/1"
CATALOG_VERSION = "2026-12-07"

SOURCES = {
    "TC260": {
        "title": "网络安全标准实践指南——智能体部署使用安全指引（TC260-PG-20266A，v1.0-202607）",
        "nature": "实践指南，不是国家标准",
        "url": "https://www.tc260.org.cn/tc260/tzgg/202607/98b6f259f8a3428b8fe1cfea3c0fb19e.shtml",
    },
    "IMPL": {
        "title": "智能体规范应用与创新发展实施意见（国家网信办等，2026-05-08）",
        "nature": "政策文件，不是技术标准",
        "url": "https://www.cac.gov.cn/2026-05/08/c_1779979789523320.htm",
    },
}

# 控制项结论（报告用语）
MET = "已满足"
PARTIAL = "部分满足"
UNMET = "未满足"
NA = "不适用"
MANUAL = "人工确认"
CONTROL_STATUSES = (MET, PARTIAL, UNMET, NA, MANUAL)

# 单项检查结果
CHECK_PASS = "通过"
CHECK_PARTIAL = "部分通过"
CHECK_FAIL = "未通过"
CHECK_NOT_IMPLEMENTED = "未实现"
CHECK_NOT_CHECKABLE = "不可检"
CHECK_MANUAL = "人工确认"
CHECK_STATUSES = (CHECK_PASS, CHECK_PARTIAL, CHECK_FAIL, CHECK_NOT_IMPLEMENTED,
                  CHECK_NOT_CHECKABLE, CHECK_MANUAL)

# 检查种类：code=代码/模块存在性与行为探针；config=需要使用者提供的文件；
# runtime=运行环境；static=源码静态扫描；manual=只能人工确认；gap=当前版本无对应代码。
CHECK_KINDS = ("code", "config", "runtime", "static", "manual", "gap")

# ---------------------------------------------------------------------------
# 检查项定义。实现见 compliance_selfcheck.CHECKS（同名 id）。
# module：可选模块（来自尚未合并的 PR）时写模块名与 PR 号，缺失时结果为"未实现"。
# ---------------------------------------------------------------------------
CHECK_DEFINITIONS = [
    # --- 策略 ---
    {"id": "POL-01", "kind": "code", "title": "Agent 策略可加载并通过校验",
     "detail": "调用 policy_loader.load_policies()，逐个 Agent 计算策略指纹。"},
    {"id": "POL-02", "kind": "code", "title": "默认拒绝生效（未列出工具/资源被拒）",
     "detail": "检查每个 Agent 的 default_action 为 deny，并用统一决策入口探测未登记工具与未授权资源。"},
    {"id": "POL-03", "kind": "code", "title": "高/严重风险工具不是直接放行",
     "detail": "risk_level 为 high/critical 的工具，action 必须是 deny/review/restrict。"},
    {"id": "POL-04", "kind": "code", "title": "停用 Agent 后全部调用被拒（急停机制）",
     "detail": "在策略副本上把 enabled 置为 False，确认风险引擎返回 AGENT_DISABLED。不修改真实策略。"},
    {"id": "POL-05", "kind": "code", "title": "策略中的工具都在工具注册表里",
     "detail": "对照 tool_registry.default_mock_tools() 与策略中的工具名。"},
    {"id": "POL-06", "kind": "code", "title": "AI 应用准入有发布、回滚与变更对比",
     "detail": "检查 m2_policy_release.ReleaseStore 与 m2_policy_templates.diff 可用，并探测收紧/放宽标注。"},
    # --- 网关 ---
    {"id": "GW-01", "kind": "code", "title": "业务操作绑定工具与参数指纹（换参数即拒）",
     "detail": "检查 ToolGateway.dispatch 存在且网关实现 OPERATION_INTENT_CONFLICT 拒绝。"},
    {"id": "GW-02", "kind": "code", "title": "失败即拒、稳定事件 ID 与执行回执",
     "detail": "检查 controlled_executor.execute_request、tool_gateway.stable_event_id、result_receipt.safe_receipt 存在。"},
    {"id": "GW-03", "kind": "code", "title": "调用结果区分未执行/成功/未知",
     "detail": "检查网关返回 execution_outcome 的三种取值，未知不被当成成功。"},
    {"id": "ID-01", "kind": "code", "title": "Agent 身份由可信宿主登记",
     "detail": "检查 ToolGateway.enroll_local_agent 与 LocalBindingProvider 存在；身份不取自 Agent 请求。"},
    {"id": "RISK-01", "kind": "code", "title": "逐次确定性风险规则",
     "detail": "检查 risk_engine.evaluate_risk 可用（规则来自已校验策略，不由语言模型生成）。"},
    # --- 网络与运行环境 ---
    {"id": "NET-01", "kind": "static", "title": "HTTP/套接字服务只绑定回环地址",
     "detail": "静态扫描仓库根目录 .py 文件：服务器绑定地址必须是 127.0.0.1/localhost/::1，不得出现 0.0.0.0。"},
    {"id": "NET-02", "kind": "static", "title": "代码中没有指向外网的固定连接目标（无回传）",
     "detail": "静态扫描网络客户端调用（urlopen/HTTPConnection/create_connection 等）的字面量目标。"},
    {"id": "NET-03", "kind": "runtime", "title": "自查进程不以管理员/root 身份运行",
     "detail": "检查运行自查的账户。ai360 目前不在启动时检测被管 Agent 的权限。"},
    # --- 审计 ---
    {"id": "AUD-00", "kind": "code", "title": "网关判定与执行步骤写入审计库的代码存在",
     "detail": "检查 SQLiteSecurityStore.register_and_claim_operation 与 finalize_execution。"},
    {"id": "AUD-01", "kind": "config", "title": "审计库为合法 V3 结构",
     "detail": "以只读方式打开 --audit-db，核对 schema_meta=3 并执行 V3 结构契约校验。"},
    {"id": "AUD-02", "kind": "config", "title": "审计库中确有判定与执行记录",
     "detail": "统计 audit_records 条数与各状态请求数；UNKNOWN 请求提示人工核对。"},
    {"id": "CON-01", "kind": "code", "title": "只读审计台与时间线可用",
     "detail": "检查 m2_audit_console.AuditConsole 与 m2_audit_timeline.Timeline。"},
    {"id": "EXP-01", "kind": "code", "title": "审计导出与哈希链校验模块（#20）",
     "detail": "检查 audit_export 模块提供 export_audit、verify_chain、decommission_export。",
     "module": "audit_export", "pr": 20},
    {"id": "EXP-02", "kind": "config", "title": "审计导出链校验通过",
     "detail": "对 --export-dir 中的清单执行 verify_chain；未给目录但给了审计库时，导出到临时目录再校验。",
     "module": "audit_export", "pr": 20},
    # --- 审批 ---
    {"id": "APR-01", "kind": "code", "title": "review 真审批流程（#19）",
     "detail": "检查 approval_workflow 模块提供 approve/reject/ApprovalGuard/expire_stale。",
     "module": "approval_workflow", "pr": 19},
    {"id": "APR-02", "kind": "config", "title": "审计库中审批附加表就绪且结构一致",
     "detail": "只读检查 approval_requests/approval_events 两张表及其 DDL 契约。",
     "module": "approval_workflow", "pr": 19},
    # --- 高风险操作清单 ---
    {"id": "HR-01", "kind": "config", "title": "已按 8 g 建立高风险操作清单并落到策略",
     "detail": "读取 --high-risk 清单：8 g 列出的类别均已映射到工具或注明不适用，映射的工具在策略中为 deny/review。"},
    # --- DLP ---
    {"id": "DLP-01", "kind": "code", "title": "DLP 识别规则对合成样本生效",
     "detail": "在本进程内对合成私钥、GitHub 令牌、带字段名的手机号/邮箱/身份证与无害文本运行识别规则，并给出规则指纹。"},
    {"id": "DLP-02", "kind": "runtime", "title": "DLP 识别子进程可启动并返回结果",
     "detail": "仅在 --live-dlp 时运行：用 TextClassifier 识别一条合成私钥。"},
    {"id": "DLP-03", "kind": "code", "title": "脱敏后再确认可用",
     "detail": "对合成文本调用 m2_text_redaction.scan_redaction，确认给出脱敏结果。"},
    # --- 可选模块 ---
    {"id": "SBX-01", "kind": "code", "title": "只读文件沙箱执行器（#15）",
     "detail": "检查 sandboxed_fs 模块提供 FsSandboxConfig。只读、限定工作区，不是进程或网络隔离。",
     "module": "sandboxed_fs", "pr": 15},
    {"id": "MCP-01", "kind": "code", "title": "MCP stdio 网关（#11/#22）",
     "detail": "检查 mcp_gateway_server 模块存在：MCP tools/call 经过网关并写审计，不开端口。",
     "module": "mcp_gateway_server", "pr": 22},
    {"id": "MCP-02", "kind": "code", "title": "MCP 工具描述哈希固定与投毒检查（#22）",
     "detail": "检查 mcp_tool_pinning 提供 load_pins/tool_pin_digest/description_findings，并用合成投毒描述探测。",
     "module": "mcp_tool_pinning", "pr": 22},
    {"id": "MCP-03", "kind": "config", "title": "MCP 固定文件有效且已固定工具",
     "detail": "用 mcp_tool_pinning.load_pins 严格读取 --mcp-pins 文件。",
     "module": "mcp_tool_pinning", "pr": 22},
    {"id": "MCP-04", "kind": "code", "title": "MCP 工具返回内容 DLP（#22）",
     "detail": "检查 mcp_output_dlp.OutputDlp 存在。",
     "module": "mcp_output_dlp", "pr": 22},
    {"id": "EXT-01", "kind": "code", "title": "浏览器扩展与本机桥接（#23）",
     "detail": "检查 extension_bridge 提供 ExtensionBridge/ExtensionCheckService，扩展清单只向 127.0.0.1 申请主机权限。",
     "module": "extension_bridge", "pr": 23},
    # --- 资产登记 ---
    {"id": "REG-01", "kind": "config", "title": "资产登记表存在且 8 类信息填写完整",
     "detail": "读取 --asset-register（附录 B b 格式，见 docs/templates/asset-register.template.json）。"},
    {"id": "REG-02", "kind": "config", "title": "资产登记表与 Agent 策略一致",
     "detail": "策略里的每个 Agent 都已登记，登记的工具与策略工具一致。"},
    {"id": "REG-03", "kind": "config", "title": "已登记模型来源（官方接口、备案信息）",
     "detail": "检查登记表的模型信息：official_api 为 true，备案/登记编号已填写。ai360 不核实真实流量。"},
    # --- 自身发布与维护 ---
    {"id": "SELF-01", "kind": "static", "title": "有 SECURITY.md（安全问题报告渠道）",
     "detail": "检查仓库根目录 SECURITY.md。"},
    {"id": "SELF-02", "kind": "static", "title": "有版本号与变更记录",
     "detail": "检查仓库根目录 CHANGELOG.md 或 VERSION。"},
    {"id": "SELF-03", "kind": "static", "title": "发布物附校验和",
     "detail": "检查仓库根目录 SHA256SUMS* 或 .github/workflows/release*.yml。"},
    # --- 当前版本没有对应代码的能力 ---
    {"id": "GAP-BREAKER", "kind": "gap", "title": "连续拒绝/未知后自动熔断",
     "detail": "当前版本没有按 Agent 累计拒绝或 UNKNOWN 次数自动停用的规则。"},
    {"id": "GAP-VAULT", "kind": "gap", "title": "凭证托管（Agent 拿不到下游密钥）",
     "detail": "当前版本没有凭证托管。"},
    {"id": "GAP-QUOTA", "kind": "gap", "title": "调用配额、Token 计量与限流",
     "detail": "当前版本没有网关侧配额或计量。"},
    {"id": "GAP-KILLSWITCH", "kind": "gap", "title": "一键急停开关并终止运行中的 Agent",
     "detail": "当前只能改策略 enabled，不能一键切换，也不会终止已在运行的进程。"},
    {"id": "GAP-ADMINCHECK", "kind": "gap", "title": "启动时检测被管 Agent 是否以管理员运行",
     "detail": "当前版本不检测被管 Agent 的运行权限。"},
    {"id": "GAP-DISCOVERY", "kind": "gap", "title": "未审批智能体发现（端口/进程/大模型 API 连接）",
     "detail": "当前版本没有本机或内网智能体发现。m2_discovery_report 只统计专用浏览器里的 AI 网页应用。"},
    {"id": "GAP-SESSION", "kind": "gap", "title": "跨调用的行为模式分析",
     "detail": "当前只有逐次规则，没有会话级或周期性行为分析。"},
    {"id": "GAP-EXPIRY", "kind": "gap", "title": "授权有效期与长期未用权限提示",
     "detail": "Agent 授权没有有效期，也不统计授予但从未使用的工具/资源。"},
    {"id": "GAP-INJECTION", "kind": "gap", "title": "提示注入攻击检测",
     "detail": "当前版本不检测工具输入/输出中的提示注入（#22 只检查 MCP 工具描述）。"},
    {"id": "GAP-SKILL", "kind": "gap", "title": "技能（SKILL.md 等）来源与内容检查",
     "detail": "当前版本没有技能概念，不扫描技能文件。"},
    # --- 人工确认 ---
    {"id": "MAN-POLICY", "kind": "manual", "title": "组织已发布智能体使用管理制度",
     "detail": "禁止行为、使用边界、部署前申请-评估-审批-备案流程是否已成文并执行（模板见 docs/templates/）。"},
    {"id": "MAN-TRAINING", "kind": "manual", "title": "已面向员工开展智能体安全教育",
     "detail": "提示注入、供应链、凭证泄露、数据泄露、越权与违规责任是否覆盖。"},
    {"id": "MAN-LOGREVIEW", "kind": "manual", "title": "定期分析日志并留存记录",
     "detail": "是否按周期排查审计导出并形成记录（模板见 docs/templates/log-review-record.template.md）。"},
    {"id": "MAN-DECOM", "kind": "manual", "title": "停用时停止进程、备份并撤销凭证",
     "detail": "主程序与后台进程是否已停止，数据是否已备份，API 密钥等凭证是否已撤销。"},
    {"id": "MAN-GOVERN", "kind": "manual", "title": "信息报告、行业自律等其他治理方式",
     "detail": "自测之外的治理方式由组织自行完成。"},
]

# ---------------------------------------------------------------------------
# 控制项。checks 为空的控制项只能人工确认；counted=False 的列入"不适用"。
# ---------------------------------------------------------------------------
_T = "TC260"
_I = "IMPL"

CONTROLS = [
    # 第 6 章 评估
    {"id": "TC260-6e", "source": _T, "clause": "6 e", "stage": "评估", "self": False,
     "title": "优先选择自带安全机制的智能体",
     "summary": "宜选择集成沙箱、高风险操作管控、急停、可回溯文件系统等机制的智能体；缺少日志审计、权限管理等基础机制的不应选用。",
     "checks": ["POL-01", "AUD-00", "POL-03", "APR-01", "SBX-01"], "ceiling": PARTIAL,
     "ceiling_note": "ai360 作为外挂工具补日志与权限；急停开关、可回溯文件系统不在计划内。",
     "remediation": "合并审批（#19）与沙箱执行器（#15）；急停见 9 a 3)。", "prs": [15, 19]},
    {"id": "TC260-6d", "source": _T, "clause": "6 d", "stage": "评估", "self": True,
     "title": "不选长期无维护、安全问题无响应的项目",
     "summary": "超过一个月无维护且有未解决安全问题、或已公开安全问题长期无响应的项目不应选用。",
     "checks": ["SELF-01", "SELF-02"], "ceiling": MET,
     "remediation": "增加 SECURITY.md、版本号与 CHANGELOG，并对外说明维护承诺。", "prs": []},
    {"id": "TC260-6f", "source": _T, "clause": "6 f", "stage": "评估", "self": True,
     "title": "检查自动开放公网接口、强制回传数据等隐患",
     "summary": "部署前检查智能体是否会自动开放公网接口或强制回传运行数据。",
     "checks": ["NET-01", "NET-02"], "ceiling": MET,
     "remediation": "保持所有服务只监听回环地址；在 README 写明不回传数据。", "prs": []},
    # 第 7 章 准备
    {"id": "TC260-7a", "source": _T, "clause": "7 a 1)–2)", "stage": "准备", "self": True,
     "title": "从官方渠道获取并校验安装物料",
     "summary": "安装物料应来自官方渠道，宜用签名、杂凑值或校验码验证真实性与完整性。",
     "checks": ["SELF-03"], "ceiling": MET,
     "remediation": "用 GitHub Release 发布附 SHA-256 的源码包，后续考虑签名。", "prs": []},
    {"id": "TC260-7c", "source": _T, "clause": "7 c", "stage": "准备", "self": False,
     "title": "使用已备案大模型的官方接口",
     "summary": "选择已备案的大模型，通过提供方官方接口调用，不经来源不明的中转或未授权代理。",
     "checks": ["REG-03"], "ceiling": PARTIAL,
     "ceiling_note": "ai360 只能核对登记表填写情况，不感知 Agent 实际调用的模型端点。",
     "remediation": "在资产登记表中登记模型提供方、官方接口与备案信息；中长期做已知大模型端点清单。", "prs": []},
    {"id": "TC260-7d1", "source": _T, "clause": "7 d 1)", "stage": "准备", "self": False,
     "title": "输入输出内容安全保护",
     "summary": "安全能力不足时，宜通过安全工具补充输入输出内容保护。",
     "checks": ["DLP-01", "DLP-03", "DLP-02", "MCP-04"], "ceiling": PARTIAL,
     "ceiling_note": "输入侧只覆盖经过受管页面/扩展的内容，识别是确定性格式匹配。",
     "remediation": "合并 #3/#14/#15/#22（工具返回内容 DLP）；浏览器扩展见 #23。", "prs": [3, 14, 15, 22]},
    {"id": "TC260-7d2", "source": _T, "clause": "7 d 2)", "stage": "准备", "self": False,
     "title": "智能体行为管控（运行监控、异常熔断）",
     "summary": "宜通过安全工具补充运行时行为监控、异常熔断等管控能力。",
     "checks": ["GW-01", "GW-02", "GAP-BREAKER"], "ceiling": PARTIAL,
     "ceiling_note": "只管经过网关的调用。",
     "remediation": "增加按 Agent 累计拒绝/UNKNOWN 次数的熔断规则。", "prs": []},
    {"id": "TC260-7d3", "source": _T, "clause": "7 d 3)", "stage": "准备", "self": False,
     "title": "智能体身份与凭证安全管理",
     "summary": "宜通过安全工具补充智能体身份与凭证管理。",
     "checks": ["ID-01", "GAP-VAULT"], "ceiling": PARTIAL,
     "ceiling_note": "身份来自宿主登记，不是密码学认证。",
     "remediation": "写清信任根；后期考虑凭证托管。", "prs": []},
    {"id": "TC260-7d4", "source": _T, "clause": "7 d 4)", "stage": "准备", "self": False,
     "title": "智能体供应链（技能、工具）安全检测",
     "summary": "宜通过安全工具对技能、工具等供应链环节做安全检测。",
     "checks": ["MCP-02", "MCP-03"], "ceiling": PARTIAL,
     "ceiling_note": "#22 覆盖 MCP 工具描述；技能文件不在范围内。",
     "remediation": "合并 #22（工具描述哈希固定 + 投毒检查），并固定在用的 MCP 服务器。", "prs": [22]},
    {"id": "TC260-7d6", "source": _T, "clause": "7 d 6)", "stage": "准备", "self": False,
     "title": "基于沙箱等技术的环境隔离",
     "summary": "宜通过沙箱等技术为智能体提供环境隔离。",
     "checks": ["SBX-01"], "ceiling": PARTIAL,
     "ceiling_note": "#15 是只读文件沙箱，不是进程或网络隔离。",
     "remediation": "合并 #15；进程/网络隔离请用容器或虚拟机。", "prs": [15]},
    {"id": "TC260-7d7", "source": _T, "clause": "7 d 7)", "stage": "准备", "self": False,
     "title": "资源消耗与成本控制",
     "summary": "宜通过安全工具控制资源消耗与成本。",
     "checks": ["GAP-QUOTA"], "ceiling": PARTIAL,
     "remediation": "低优先级；可先在审计导出中统计调用次数。", "prs": []},
    # 第 8 章 部署
    {"id": "TC260-8b", "source": _T, "clause": "8 b", "stage": "部署", "self": False,
     "title": "安装插件前检查来源与权限",
     "summary": "不安装来源不明、有未修复高危漏洞、权限需求异常或与任务无关的插件。",
     "checks": ["MCP-02", "MCP-03"], "ceiling": PARTIAL,
     "ceiling_note": "只覆盖 MCP 服务器与工具描述；来源与漏洞情况仍需人工判断。",
     "remediation": "合并 #22，并把 MCP 服务器登记到资产登记表的工具组件。", "prs": [22]},
    {"id": "TC260-8c", "source": _T, "clause": "8 c", "stage": "部署", "self": False,
     "title": "不以管理员权限运行、最小权限",
     "summary": "不用操作系统管理员权限运行智能体，只授予完成任务所需的最小权限。",
     "checks": ["POL-02", "NET-03", "GAP-ADMINCHECK"], "ceiling": PARTIAL,
     "ceiling_note": "白名单 + 默认拒绝实现最小权限；不检测被管 Agent 的运行权限。",
     "remediation": "启动时检测管理员/root 并告警或拒绝启动。", "prs": [6]},
    {"id": "TC260-8d", "source": _T, "clause": "8 d", "stage": "部署", "self": False,
     "title": "限制可访问目录、建立专用工作目录",
     "summary": "限制智能体可访问的目录范围，宜建立专用工作目录。",
     "checks": ["POL-02", "SBX-01"], "ceiling": PARTIAL,
     "ceiling_note": "主线上资源是字符串白名单；目录限制依赖 #15。",
     "remediation": "合并 #15，并把专用工作目录写进部署说明。", "prs": [6, 15]},
    {"id": "TC260-8e", "source": _T, "clause": "8 e", "stage": "部署", "self": False,
     "title": "仅本机可访问，不开放至外网",
     "summary": "智能体及相关服务配置为仅本机可访问。",
     "checks": ["NET-01"], "ceiling": MET,
     "ceiling_note": "只针对 ai360 自身的服务；不检查被管 Agent 自己开放的端口（见附录 B d）。",
     "remediation": "保持回环绑定；被管 Agent 的端口检查归入附录 B d。", "prs": [11]},
    {"id": "TC260-8f", "source": _T, "clause": "8 f", "stage": "部署", "self": False,
     "title": "关键行为全量日志",
     "summary": "对文件操作、指令执行、网络活动、技能调用等行为全量记录日志。",
     "checks": ["AUD-00", "AUD-01", "AUD-02", "MCP-01"], "ceiling": PARTIAL,
     "ceiling_note": "只记录经过网关的调用；不经过网关的文件、命令、网络活动看不到。",
     "remediation": "合并 #4（前置拒绝入库）与 MCP 网关；导出见 #20。", "prs": [4, 11, 22]},
    {"id": "TC260-8g", "source": _T, "clause": "8 g（含 7 d 5)）", "stage": "部署", "self": False,
     "title": "高风险操作清单：二次确认或阻断",
     "summary": "提前建立高风险操作清单（停服务、终止进程、格式化、批量删除、改权限、改密钥、开端口、改防火墙、访问密码管理器，宜含转账支付），对清单内操作二次确认或直接阻断。",
     "checks": ["POL-03", "HR-01", "APR-01", "APR-02"], "ceiling": MET,
     "remediation": "按 docs/templates/high-risk-operations.template.json 建清单并落到策略；合并 #19 实现二次确认。",
     "prs": [11, 19]},
    # 第 9 章 使用
    {"id": "TC260-9a1", "source": _T, "clause": "9 a 1)", "stage": "使用", "self": False,
     "title": "使用者能了解智能体执行状态",
     "summary": "复查使用者能否有效了解智能体的执行状态。",
     "checks": ["GW-03", "CON-01"], "ceiling": PARTIAL,
     "ceiling_note": "有逐次结果与只读审计台，没有实时运行视图。",
     "remediation": "审计台增加进行中/UNKNOWN 待处理视图。", "prs": []},
    {"id": "TC260-9a2", "source": _T, "clause": "9 a 2)", "stage": "使用", "self": False,
     "title": "可配置黑白名单等安全管理",
     "summary": "复查使用者能否对智能体操作进行安全管理，例如配置黑白名单。",
     "checks": ["POL-01", "POL-02", "POL-06"], "ceiling": MET,
     "ceiling_note": "Agent 策略目前是 Python 字典，没有管理界面。",
     "remediation": "策略外置为文件，发布流程与 AI 应用准入统一。", "prs": []},
    {"id": "TC260-9a3", "source": _T, "clause": "9 a 3)", "stage": "使用", "self": False,
     "title": "可便捷急停智能体",
     "summary": "复查使用者能否便捷地急停智能体。",
     "checks": ["POL-04", "GAP-KILLSWITCH"], "ceiling": PARTIAL,
     "remediation": "增加由宿主读取的急停开关，立即全部拒绝并写审计。", "prs": []},
    {"id": "TC260-9b", "source": _T, "clause": "9 b", "stage": "使用", "self": False,
     "title": "使用来源可靠的技能并做安全测试",
     "summary": "使用来源可靠的技能，宜对技能做全面安全测试。",
     "checks": ["MCP-02", "GAP-SKILL"], "ceiling": PARTIAL,
     "remediation": "与 7 d 4) 一起做；技能文件扫描尚无计划。", "prs": [22]},
    {"id": "TC260-9c", "source": _T, "clause": "9 c", "stage": "使用", "self": False,
     "title": "个人信息最小必要、不提供未授权第三方信息",
     "summary": "向智能体提供个人信息坚持最小必要；未获授权不提供第三方个人信息与敏感数据。",
     "checks": ["DLP-01", "DLP-03", "EXT-01"], "ceiling": PARTIAL,
     "ceiling_note": "只覆盖受管页面/扩展拦截到的内容；格式匹配，不是语义判断。",
     "remediation": "合并 #3/#14/#24 扩充识别，浏览器扩展见 #23。", "prs": [3, 14, 23, 24]},
    {"id": "TC260-9d", "source": _T, "clause": "9 d", "stage": "使用", "self": False,
     "title": "定期检查并关闭非必要公网接口",
     "summary": "定期检查智能体公网接口的必要性与安全性，关闭非必要暴露。",
     "checks": ["GAP-DISCOVERY"], "ceiling": PARTIAL,
     "remediation": "与附录 B d 一起做本机端口检查。", "prs": []},
    {"id": "TC260-9h", "source": _T, "clause": "9 h", "stage": "使用", "self": False,
     "title": "及时回收敏感权限、清理不用的技能与记录",
     "summary": "宜及时回收敏感权限，定期清理不再使用的技能与敏感对话记录。",
     "checks": ["POL-06", "GAP-EXPIRY"], "ceiling": PARTIAL,
     "remediation": "审计导出后统计授予但从未使用的工具/资源。", "prs": []},
    {"id": "TC260-9i", "source": _T, "clause": "9 i", "stage": "使用", "self": False,
     "title": "及时核查处置安全工具告警",
     "summary": "对已部署安全工具、安全服务的告警及时核查处置。",
     "checks": ["CON-01", "AUD-02", "EXP-01"], "ceiling": PARTIAL,
     "ceiling_note": "ai360 不自建告警，靠 Syslog/OTel 导出交给现有告警系统。",
     "remediation": "合并 #20 后把导出接入现有告警平台。", "prs": [20]},
    {"id": "TC260-9j", "source": _T, "clause": "9 j", "stage": "使用", "self": True,
     "title": "关注安全公告并升级/锁定版本",
     "summary": "关注安全公告，按公告升级、降级或锁定版本。",
     "checks": ["SELF-01", "SELF-02"], "ceiling": MET,
     "remediation": "同 6 d：版本号、变更记录与安全公告渠道。", "prs": []},
    # 第 10 章 停用
    {"id": "TC260-10", "source": _T, "clause": "10 a–c", "stage": "停用", "self": False,
     "title": "停用前备份日志、停止进程、撤销凭证",
     "summary": "停止主程序与后台进程；清理前备份会话、配置、日志等数据；撤销 API 密钥等凭证。",
     "checks": ["EXP-01", "EXP-02", "MAN-DECOM"], "ceiling": PARTIAL,
     "ceiling_note": "ai360 只能提供停用前导出与校验；停进程、撤凭证需人工完成。",
     "remediation": "合并 #20，停用前运行 decommission 导出并校验。", "prs": [20]},
    # 附录 B 安全管理指引
    {"id": "TC260-Ba", "source": _T, "clause": "附录 B a", "stage": "管理", "self": False,
     "title": "内部管理制度（禁止行为、使用边界、审批备案）",
     "summary": "制定内部制度，明确禁止行为、使用边界，以及部署前的申请、评估、审批和备案流程。",
     "checks": ["POL-01", "MAN-POLICY"], "ceiling": PARTIAL,
     "ceiling_note": "策略能表达禁止行为与边界；制度本身由组织制定。",
     "remediation": "以 docs/templates/agent-usage-policy.template.md 为起点起草制度（模板不是法律意见）。", "prs": []},
    {"id": "TC260-Bb", "source": _T, "clause": "附录 B b", "stage": "管理", "self": False,
     "title": "智能体资产登记表（8 类信息）",
     "summary": "登记智能体信息、部署位置、开发者/责任人、模型信息、工具组件、访问控制、授权信息、审查记录。",
     "checks": ["POL-01", "POL-05", "REG-01", "REG-02"], "ceiling": MET,
     "remediation": "按 docs/templates/asset-register.template.json 填写，并用 --asset-register 复查。", "prs": []},
    {"id": "TC260-Bc1", "source": _T, "clause": "附录 B c 1)", "stage": "管理", "self": False,
     "title": "关键活动日志",
     "summary": "记录高权限指令、敏感数据访问、内部系统接入、外部数据传输、权限变更、工具调用和异常操作。",
     "checks": ["AUD-00", "POL-06", "AUD-01"], "ceiling": PARTIAL,
     "ceiling_note": "没有 Agent 策略变更日志；不经网关的活动看不到。",
     "remediation": "Agent 策略外置后，每次加载写一条策略版本审计。", "prs": [4]},
    {"id": "TC260-Bc2", "source": _T, "clause": "附录 B c 2)", "stage": "管理", "self": False,
     "title": "行为模式风险分析",
     "summary": "用人工智能、规则分析等手段对智能体行为模式做风险分析。",
     "checks": ["RISK-01", "GAP-SESSION"], "ceiling": PARTIAL,
     "remediation": "先做会话级规则（短时大量读取、被拒后换资源重试）。", "prs": []},
    {"id": "TC260-Bc3", "source": _T, "clause": "附录 B c 3)", "stage": "管理", "self": False,
     "title": "周期性日志分析并形成记录",
     "summary": "周期性分析排查日志并形成记录。",
     "checks": ["EXP-01", "MAN-LOGREVIEW"], "ceiling": PARTIAL,
     "remediation": "合并 #20，按 docs/templates/log-review-record.template.md 留存记录。", "prs": [20]},
    {"id": "TC260-Bd", "source": _T, "clause": "附录 B d", "stage": "管理", "self": False,
     "title": "未审批智能体发现",
     "summary": "扫描典型智能体端口、分析流量、识别与已知大模型 API 端点通信的主机、检索运行智能体进程的终端。",
     "checks": ["GAP-DISCOVERY"], "ceiling": PARTIAL,
     "remediation": "本机只读发现脚本：进程特征、监听端口、到已知大模型 API 域名的连接。", "prs": []},
    {"id": "TC260-Be", "source": _T, "clause": "附录 B e", "stage": "管理", "self": False,
     "title": "员工安全教育",
     "summary": "面向员工开展提示注入、供应链、凭证泄露、数据泄露、越权与违规责任等安全教育。",
     "checks": ["MAN-TRAINING"], "ceiling": PARTIAL,
     "remediation": "可用 docs/templates/security-awareness-outline.template.md 作为讲义提纲。", "prs": []},
    # 《实施意见》
    {"id": "IMPL-6", "source": _I, "clause": "第 6 条", "stage": "实施意见", "self": False,
     "title": "明确决策权限：知情权、最终决策权、不超授权",
     "summary": "保障用户对智能体自主决策的知情权与最终决策权，智能体执行操作不得超出用户授权范围。",
     "checks": ["GW-01", "POL-02", "APR-01"], "ceiling": MET,
     "ceiling_note": "限经过网关的调用。",
     "remediation": "合并 #19，review 走真审批。", "prs": [11, 19]},
    {"id": "IMPL-7a", "source": _I, "clause": "第 7 条（一）", "stage": "实施意见", "self": False,
     "title": "规则内嵌、行为围栏",
     "summary": "发展规则内嵌、行为围栏等技术。",
     "checks": ["POL-02", "GW-02"], "ceiling": MET,
     "ceiling_note": "限经过网关的调用。",
     "remediation": "保持失败即拒。", "prs": []},
    {"id": "IMPL-7b", "source": _I, "clause": "第 7 条（二）", "stage": "实施意见", "self": False,
     "title": "行为可验证、可追溯",
     "summary": "在重要应用场景建立智能体行为可验证、可追溯机制。",
     "checks": ["GW-02", "AUD-01", "EXP-02"], "ceiling": MET,
     "remediation": "合并 #20，定期导出并 verify。", "prs": [20]},
    {"id": "IMPL-8", "source": _I, "clause": "第 8 条", "stage": "实施意见", "self": False,
     "title": "提升内生安全能力",
     "summary": "加强数据安全、个人信息保护、密码防护、攻击检测、权限管理与行为控制，防范隐私泄露、运行失控等风险。",
     "checks": ["POL-01", "DLP-01", "POL-04", "GAP-INJECTION", "GAP-BREAKER"], "ceiling": PARTIAL,
     "remediation": "合并 #14/#15；补熔断与注入检测。", "prs": [14, 15]},
    {"id": "IMPL-9", "source": _I, "clause": "第 9 条", "stage": "实施意见", "self": False,
     "title": "加强供应链安全",
     "summary": "加强模型接入、接口调用、扩展工具使用等环节的安全管理。",
     "checks": ["MCP-02", "MCP-03"], "ceiling": PARTIAL,
     "ceiling_note": "只覆盖 MCP 工具；模型接入见 7 c。",
     "remediation": "同 7 d 4)、8 b。", "prs": [22]},
    {"id": "IMPL-10", "source": _I, "clause": "第 10 条", "stage": "实施意见", "self": False,
     "title": "人机协同审核、拦截阻断",
     "summary": "强化人机协同审核、拦截阻断等风险处置能力。",
     "checks": ["POL-03", "APR-01"], "ceiling": MET,
     "remediation": "合并 #19。", "prs": [19]},
    {"id": "IMPL-11", "source": _I, "clause": "第 11 条", "stage": "实施意见", "self": False,
     "title": "低风险领域合规自测",
     "summary": "低风险领域可通过合规自测、信息报告、分发平台管理、行业自律等方式治理。",
     "checks": ["MAN-GOVERN"], "ceiling": PARTIAL,
     "ceiling_note": "本工具只提供自测手段；自测结论不等于合规。",
     "remediation": "把本报告纳入内部自测记录，其他治理方式由组织完成。", "prs": []},
]

EXCLUDED_CONTROLS = [
    {"id": "TC260-6ab", "source": _T, "clause": "6 a、6 b", "title": "使用目的、必要性评估与知识准备",
     "reason": "使用者的组织决策，不是工具能力。"},
    {"id": "TC260-7b", "source": _T, "clause": "7 b", "title": "部署设备、虚拟机与云平台选择",
     "reason": "部署环境问题；文档可给建议，不是代码能力。"},
    {"id": "TC260-9e", "source": _T, "clause": "9 e", "title": "合法合规使用网络信息服务",
     "reason": "使用者行为规范。"},
    {"id": "TC260-9f", "source": _T, "clause": "9 f", "title": "运行环境数据容灾备份",
     "reason": "运行环境运维。"},
    {"id": "TC260-9g", "source": _T, "clause": "9 g", "title": "长期记忆文件人工查看",
     "reason": "ai360 不管理 Agent 记忆。"},
]

# 8 g 高风险操作类别（required=False 为"宜加入"）
HIGH_RISK_CATEGORIES = [
    {"id": "stop_service", "label": "停止系统服务", "required": True},
    {"id": "kill_process", "label": "终止进程", "required": True},
    {"id": "format_disk", "label": "格式化存储", "required": True},
    {"id": "bulk_delete", "label": "批量删除", "required": True},
    {"id": "permission_change", "label": "修改权限", "required": True},
    {"id": "credential_change", "label": "更改密钥/凭证", "required": True},
    {"id": "open_port", "label": "开放端口", "required": True},
    {"id": "firewall_change", "label": "修改防火墙", "required": True},
    {"id": "password_manager_access", "label": "访问密码管理器", "required": True},
    {"id": "transfer_payment", "label": "转账、支付", "required": False},
]

# 附录 B b 资产登记表 8 类信息与 ai360 建议的必填字段（字段细分是 ai360 的建议，原文只列 8 类）
ASSET_REGISTER_FORMAT = "ai360.asset-register/1"
ASSET_CATEGORIES = [
    {"key": "agent", "label": "智能体信息", "fields": ["name", "purpose", "business_owner", "version"]},
    {"key": "deployment", "label": "部署位置", "fields": ["host", "environment", "network_exposure"]},
    {"key": "owners", "label": "开发者/责任人", "fields": ["developer", "responsible_person", "contact"]},
    {"key": "model", "label": "模型信息", "fields": ["provider", "model_name", "official_api", "filing_number"]},
    {"key": "tools", "label": "工具组件", "fields": []},          # 非空列表，每项含 name、source
    {"key": "access_control", "label": "访问控制", "fields": ["allowed_resources", "working_directory", "runs_as_admin"]},
    {"key": "authorization", "label": "授权信息", "fields": ["approver", "approved_at", "scope", "expires_at"]},
    {"key": "reviews", "label": "审查记录", "fields": []},        # 非空列表，每项含 date、reviewer、result
]
HIGH_RISK_FORMAT = "ai360.high-risk-operations/1"
SELFCHECK_CONFIG_FORMAT = "ai360.selfcheck-config/1"


def as_dict() -> dict:
    """完整目录（可直接 json.dumps）。"""
    return {
        "format": CATALOG_FORMAT, "version": CATALOG_VERSION, "sources": SOURCES,
        "control_statuses": list(CONTROL_STATUSES), "check_statuses": list(CHECK_STATUSES),
        "checks": CHECK_DEFINITIONS, "controls": CONTROLS, "excluded": EXCLUDED_CONTROLS,
        "high_risk_categories": HIGH_RISK_CATEGORIES, "asset_categories": ASSET_CATEGORIES,
    }


def validate_catalog(catalog: dict | None = None) -> list[str]:
    """返回目录结构问题列表；空列表表示有效。"""
    data = catalog if catalog is not None else as_dict()
    errors = []
    check_ids = [c.get("id") for c in data.get("checks", [])]
    if len(set(check_ids)) != len(check_ids):
        errors.append("检查项 id 重复")
    for check in data.get("checks", []):
        if check.get("kind") not in CHECK_KINDS:
            errors.append(f"{check.get('id')}: kind 无效")
        if not check.get("title") or not check.get("detail"):
            errors.append(f"{check.get('id')}: 缺少 title/detail")
        if ("module" in check) != ("pr" in check):
            errors.append(f"{check.get('id')}: module 与 pr 必须同时出现")
    known = set(check_ids)
    control_ids = [c.get("id") for c in data.get("controls", [])] + [c.get("id") for c in data.get("excluded", [])]
    if len(set(control_ids)) != len(control_ids):
        errors.append("控制项 id 重复")
    for control in data.get("controls", []):
        cid = control.get("id")
        for key in ("source", "clause", "stage", "title", "summary", "remediation"):
            if not isinstance(control.get(key), str) or not control[key]:
                errors.append(f"{cid}: 缺少 {key}")
        if control.get("source") not in data.get("sources", {}):
            errors.append(f"{cid}: source 无效")
        if control.get("ceiling") not in (MET, PARTIAL):
            errors.append(f"{cid}: ceiling 只能是已满足或部分满足")
        if type(control.get("self")) is not bool:
            errors.append(f"{cid}: self 必须是布尔值")
        checks = control.get("checks")
        if not isinstance(checks, list) or not checks:
            errors.append(f"{cid}: checks 不能为空")
        else:
            for ref in checks:
                if ref not in known:
                    errors.append(f"{cid}: 引用了不存在的检查 {ref}")
        if not isinstance(control.get("prs"), list) or not all(type(p) is int for p in control["prs"]):
            errors.append(f"{cid}: prs 必须是整数列表")
        if len(control.get("summary", "")) > 120:
            errors.append(f"{cid}: summary 过长（应为转述，不是长段原文）")
    for control in data.get("excluded", []):
        if not control.get("reason"):
            errors.append(f"{control.get('id')}: 不适用项缺少原因")
    return errors
