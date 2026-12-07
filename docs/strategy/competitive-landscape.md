# 竞品格局：AI 外发防泄密 × Agent/MCP 权限管控（截至 2026-12）

> 调研日期：2026-12-07。范围：海外 AI DLP（19 家/产品线）、Agent/MCP 安全与网关（25 项）、国内厂商（18 家）。
> **证据标注**：没有标注的事实，来自调研时打开过的页面；标 **[待核实]** 的，只在搜索摘录里看到，没有打开原页面核对，引用前请先打开链接。厂商的检出率、份额、客户数都是厂商自述。
> **ai360 是学生原型。** 下文拿它和商用产品放在一张表里，是为了看清差距和空白，不是说它能替代这些产品。

## 1. 一页结论

1. **两条赛道已经合成一个品类。** 2026 年海外大厂几乎都同时卖"员工侧提示词 DLP"和"Agent/MCP 网关"：Netskope Agentic Broker、Zscaler AI Broker、Forcepoint AI Agent Gateway、Nightfall MCP Gateway + Claude Code hooks、Harmonic MCP Gateway、Island AI Gateways、Cloudflare MCP Server Portals。国内奇安信 AI 安全网关也把"数据外发识别"和"对 MCP Server、工具的访问控制"放进同一个产品。ai360 把这两件事做在一个仓库里，方向与市场一致。
2. **市场在快速整合。** 2025 年下半年到 2026 年，独立 AI 安全公司大多被平台厂商收购（见第 4 节）。剩下的独立公司（Island、Harmonic、WitnessAI、Cyberhaven、Nightfall）都在大额融资。小团队做"又一个商用产品"没有空间。
3. **基本功能门槛已经很高。** 拦截点放在员工常用入口（浏览器扩展、企业浏览器、SSE、端点 agent）、语义检测、OCR、影子 AI 发现、SSO、SIEM 导出，都已是采购短名单的入场条件。国内买方还要案例、POC 和权威测评。ai360 在这些方面几乎都不满足。
4. **仍有空白，而且正好落在 ai360 已有代码附近**：开源、可离线自托管、行为确定的 Agent 工具权限引擎（尤其是"至多执行一次"和"结果不确定时不谎报"）；参数绑定、单次有效、职责分离的人工审批；独立公开的中文 DLP 规避基准；以 TC260《智能体部署使用安全指引》为对象的开源参考实现与自查工具。

## 2. 市场地图

### 2.1 海外 AI 外发 DLP / AI 使用安全

| 类型 | 代表 | 要点 | 来源 |
|---|---|---|---|
| 独立 AI-native DLP | Nightfall、Harmonic、Cyberhaven | Nightfall：浏览器扩展 + 端点 agent + MCP Gateway + Cursor/Claude Code/VS Code hooks，扫描提示词、工具调用、工具返回和 shell 命令；页面写明"模型回复只记录不拦截"。Harmonic：自研小语言模型做语义分类，明确反对模式匹配式 DLP，带 MCP Gateway。Cyberhaven：数据谱系 + 自研模型，2026-11 推出 Agentic Data Security | [Nightfall 定价页](https://www.nightfall.ai/pricing)；[Harmonic 产品页](https://harmonic.security/product)；[Cyberhaven 发布](https://www.cyberhaven.com/press-releases/cyberhaven-delivers-agentic-data-security) |
| SSE / SASE 平台 | Netskope、Zscaler、Cato（Aim）、Skyhigh、Cloudflare | 在代理层做提示词 DLP，再加 Agent/MCP 代理。Cloudflare 公开了检测架构：Presidio（PII）+ PromptGuard2（注入）+ Llama3-70B（话题），日志可用客户公钥加密 | [Netskope One AI Security](https://www.netskope.com/press-releases/netskope-unveils-netskope-one-ai-security-delivering-high-performance-protection-across-the-entire-ai-ecosystem)；[Zscaler](https://ir.zscaler.com/news-releases/news-release-details/zscaler-unveils-new-product-innovations-secure-agentic-ai)；[Cloudflare 博客](https://blog.cloudflare.com/ai-prompt-protection/) |
| 企业浏览器 / 浏览器扩展 | Island、Palo Alto Prisma Browser、LayerX（Akamai） | "浏览器就是控制点"已成共识。Island 2026-09 F 轮 4 亿美元，估值 64 亿美元 | [Island F 轮](https://www.island.io/press/island-announces-400-million-series-f-bringing-valuation-to-6-4-billion)；[Akamai 收购 LayerX](https://www.akamai.com/newsroom/press-release/akamai-completes-acquisition-of-secure-enterprise-browser-provider-layerx) |
| 传统 DLP 厂商延伸 | Microsoft Purview、Forcepoint、Check Point（Lakera） | Purview 管 ChatGPT/Gemini/DeepSeek 等第三方 AI 站点，需开按量计费。Forcepoint AI Agent Gateway 内联在 SaaS MCP 前，有 Agent 注册（owner、token TTL）和按身份/IP/工具的 allow/deny/notify | [Purview 文档](https://learn.microsoft.com/en-us/purview/ai-other-apps)；[Forcepoint GA 说明](https://help.forcepoint.com/fpdsc/aisecurity/guid-85fb0252-b350-4c3f-a292-59dcf7dfb5af.html)；[Check Point 收购 Lakera](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/) |
| 云厂商 API | Google Model Armor | 文档写明两条局限：只做单轮检查、不解码 Base64/hex/URL 编码；basic 档 infoType 以美国为主 | [Model Armor 概览](https://docs.cloud.google.com/model-armor/overview) |

### 2.2 Agent / MCP 安全与网关

| 类型 | 代表 | 要点 | 来源 |
|---|---|---|---|
| 开源 MCP 网关 | Docker MCP Gateway（MIT）、IBM ContextForge（Apache-2.0）、ToolHive、Obot、agentgateway（Linux 基金会）、Pomerium Core、Lasso | "按 agent/工具/资源写策略 + 审计"在开源里已免费。Docker 每个服务器一个容器，默认扫描密钥；组织版用 Cedar，`@requireApproval` 经 MCP elicitation 让当前会话确认，但 Docker 自己写明这**不是管理员审批、不提供职责分离** | [Docker MCP 策略](https://docs.docker.com/ai/governance/organization/policies/mcp)；[Geekflare 开源网关实测（二手）](https://geekflare.com/open-source/mcp-gateway/) |
| 授权 / 审批 | Permit MCP Gateway、Mintive、TrueFoundry、MCP Ambassador、Peta、Sentrail | Permit：工具分信任级，有效权限取 Agent 与人的较低值；另有 Approvals 审批队列 [待核实]。MCP Ambassador、Sentrail：批准单次有效、绑定参数哈希 [待核实]。TrueFoundry 是时间窗口式批准，不是单次 [待核实] | [Permit 概述](https://docs.permit.io/permit-mcp-gateway/overview)；[MCP Ambassador](https://mcpambassador.ai/docs/approval-gates) [待核实]；[Sentrail](https://docs.sentrail.dev/how-it-works/approval-flow) [待核实] |
| 护栏框架 | NVIDIA NeMo Guardrails 0.25、Meta LlamaFirewall、Guardrails AI | NeMo 0.25（2026-11-18）新增 hooks server，直接接 Claude Code 和 Codex 的 pre-tool hook，有工具白名单和参数 Schema [待核实]——与 ai360 #11 的 hook + 网关定位直接重叠 | [NeMo CHANGELOG](https://github.com/NVIDIA-NeMo/Guardrails/blob/develop/CHANGELOG.md) [待核实] |
| 扫描 / 供应链 | Snyk agent-scan（原 Invariant mcp-scan） | 工具描述投毒检测、tool pinning（防 rug pull）、跨服务器 shadowing 检测 [待核实] | [snyk/agent-scan](https://github.com/snyk/agent-scan) [待核实] |
| Agent 身份 | Auth0 for AI Agents、Aembit、Astrix、Microsoft Entra Agent ID | Agent 作为一等身份、短期凭据、Agent 拿不到下游密钥 [待核实] | [Auth0 GA](https://auth0.com/blog/auth0-for-ai-agents-generally-available) [待核实] |
| 宿主原生控制 | Claude Code 权限与 hooks、OpenAI Codex 沙箱与审批 | Claude Code PreToolUse hook 返回 allow/deny/ask/defer，多个 hook 取最严格；其 Bash 沙箱只覆盖 shell 命令，文件工具和 MCP 服务器在沙箱外 | [Claude Code hooks](https://code.claude.com/docs/en/hooks)；[沙箱说明](https://code.claude.com/docs/en/sandboxing) [待核实] |

规范层：MCP 当前版本 2026-07-28 规定授权为 OPTIONAL，**STDIO 传输 SHOULD NOT 使用该授权规范、凭据从环境获取**；HTTP 传输基于 OAuth 2.1、要求 RFC 8707 audience 绑定并禁止转发令牌（[MCP 授权](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)）。OWASP Top 10 for LLM Applications 2026 把 Excessive Agency 升到第 3（[OWASP 2026 README](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md) [待核实]）。

### 2.3 国内厂商

国内部分除奇安信 AI 安全网关产品页和 TC260 指引原文外，**都来自搜索摘录**，整节按 [待核实] 处理。

| 类型 | 代表（产品） | 要点 | 来源 |
|---|---|---|---|
| 综合安全厂商 | 奇安信（AI 安全网关系统，2026-06）、深信服（安全使用 GenAI、XDLP+SWG、AgentSpace）、360（智能体卫士、大模型安全卫士）、天融信（TopLMG、终端 AIDR）、启明星辰（MADA Mask）、绿盟（AI-Guardrails）、亚信（AISASF、智能体安全平台）、安恒（AI 智盾） | 奇安信 AI 安全网关：统一 AI 入口，改 Base URL 即接入，发送前识别代码凭据、个人信息、业务敏感数据并告警/脱敏/阻断，对模型、MCP Server、工具和业务资源做访问控制（产品页已打开）。**360 智能体卫士与 ai360 最像**：Windows 客户端、敏感文件保护、破坏性命令拦截、文件访问范围授权弹窗 [待核实] | [奇安信 AI 安全网关](https://www.qianxin.com/product/detail/pid/524)；[360 智能体卫士](https://agentsafe.360.cn/) [待核实]；[深信服 AgentSpace](https://www.sangfor.com.cn/news/ecb1c1ea7797402e9ba63d24d286daba) [待核实] |
| 终端 DLP / 防泄密 | 天空卫士、IP-guard、联软（AIDR）、北信源（XDLP"保密护栏"）、明朝万达 | 在老 DLP 上加 AI 外发管控：解析大模型会话流量、剪贴板/截图、OCR、透明加密、上传瞬间截屏；北信源内置"国家秘密、工作秘密"规则，覆盖 KIMI、DeepSeek、通义、文心、豆包等；联软支持 UOS、麒麟 [待核实] | [北信源](http://www.vrv.com.cn/show-list-4049.html) [待核实]；[IP-guard](https://www.ip-guard.net/blog/?p=3327) [待核实]；[联软 AIDR](https://www.leagsoft.com/new-detail/1642) [待核实] |
| 云与内容风控 | 阿里云 AI 安全护栏、腾讯云 LLM-WAF、华为云 ModelArts Guard、网易易盾、数美 | API 化护栏。腾讯云 PII 内置类型就有手机号、身份证、银行卡、邮箱、IP [待核实]——**手机号/身份证识别不是差异点** | [腾讯云 AI 网关安全策略](https://www.tencentcloud.com/zh/document/product/1310/84879) [待核实] |

采购信号：2026 年公开的银行/券商"大模型安全围栏/网关"成交价多在 21 万～100 万元/套，例如银联国际 21.0 万元（含 3 年维保）、中原银行 35.0 万元、重庆农商行第一候选深信服 68.8 万元 [待核实]（[银联国际成交结果](https://www.unionpayintl.com/wap/cn/mediaCenter/newsCenter/PurchaseAnnouncement/3016528.shtml)、[重庆农商行结果公示](https://cpms.cqrcb.com/cms/cmshwjieguogg/99581406346e4fe5bd0b087986de7bff.html)）。买方要求近三年同类案例、POC 和权威测评（如浙商银行招标要求 [待核实]，[公告](https://www.mpaypass.com.cn/news/202609/28083221.html)）。高校也在采购"AI 安全科教平台"，空天信息大学（筹）合同 446 万元 [待核实]（[公示](https://www.qianlima.com/bid-654570342.html)）。

## 3. 对照总表

选取与 ai360 最直接相关的 13 个产品。"—"表示调研未查到，不等于没有。

| 产品 | 拦截点形态 | 检测方式 | Agent/MCP 管控 | 人工审批 | 至多一次 / 防重放 | 审计导出 | 部署 | 开源 | 中文 / 本地化 | 价格 |
|---|---|---|---|---|---|---|---|---|---|---|
| **ai360**（`main` + 开放 PR） | 本机 127.0.0.1 受管页面，员工必须主动改用（`m1_managed_browser.py:ManagedBrowserLab`）；进程内适配器；#11 增加 MCP stdio 服务器和 Claude Code PreToolUse hook | 确定性格式匹配（`m1_text_classification.py:TextClassifier`）；#14 加归一化视图，96 条自建规避语料修复后 0 绕过（自测，非第三方） | Agent × 工具 × 资源白名单、默认拒绝（`security_engine.py:make_decision`）；#11 接入 MCP | `review` 状态存在，但没有批准→执行流程；#11 的 hook 把 review 交给 Claude Code 的 `ask` | **有**：稳定事件 ID（`tool_gateway.py:stable_event_id`），业务操作在 SQLite 事务内至多一次（`sqlite_store.py:SQLiteSecurityStore.register_and_claim_operation`）；结果不确定记 `unknown` | 无导出；只读本机审计台（`m2_audit_console.py:AuditConsole`） | 单机、标准库、SQLite；Windows 为主 | 源码公开，但**仓库没有 LICENSE 文件**，法律上还不是开源 | 中文界面；手机号、身份证字段 | 免费 |
| Nightfall | 浏览器扩展 + 端点 agent + SaaS API + MCP Gateway + IDE/CLI hooks | ML 为主 | MCP Gateway；扫描工具调用、工具返回、shell 命令（Premier） | — | — | — | SaaS | 否 | — | 按用户/年，询价；7 天 POV |
| Harmonic | 浏览器扩展（Intune/Jamf/GPO 推送）+ MCP Gateway + 桌面/CLI | 自研小语言模型 | MCP Gateway | — | — | — | SaaS（EU 数据驻留） | 否 | — | 询价 |
| Netskope | SSE 代理 + Agentic Broker + 可私有化 AI Gateway | 分类器库 + 自研 LLM [待核实] | 解码 MCP 流量；Agent 动作按意图分类后拦截 [待核实] | — | — | — | SaaS + 私有化网关 | 否 | — | 未公开 |
| Zscaler | SSE（Zero Trust Exchange）+ AI Guard + AI Broker + 端点 | 内联 DLP + 意图检测 + 多轮 | AI Broker（MCP/A2A，带 Agent Registry） | — | — | — | SaaS | 否 | — | 未公开 |
| Microsoft Purview | Edge for Business 内联、Endpoint DLP、浏览器扩展、SSE 集成 | 敏感信息类型 + 可训练分类器 + 标签 | —（Agent 侧另有 Windows ODR / Entra Agent ID，部分预览 [待核实]） | — | — | 审计、eDiscovery、保留 | M365 云 | 否 | — | 第三方 AI 管控按量计费 |
| Forcepoint AI Security | Web 网关 / 端点（影子 AI）、API（AI DR）、AI Agent Gateway | 复用现有 DLP 分类器 | Agent 注册（owner、token TTL），按身份/IP/工具 allow/deny/notify | 调研未见 review 档 | — | 通知报表 | — | 否 | — | AWS Marketplace 上架 [待核实] |
| Docker MCP Gateway | 客户端与 MCP 服务器之间代理，每服务器一个容器 | 默认扫描密钥 [待核实] | Cedar 组织策略（forbid 优先） | `@requireApproval`：当前会话确认，摘要绑定授权请求；官方写明不提供职责分离 | — | 组织审计日志可接 SIEM | 本地容器 | 网关 MIT；Governance 收费 | — | 询价 |
| Permit MCP Gateway | 代理 | 不分类返回数据（官方写明） | PDP（OPA/Cedar），工具信任级 × 人的上限 | Approvals 队列，email/Slack（Enterprise）[待核实] | — | 每次决策记录 | SaaS / 本地 | 否（OPAL 开源） | — | 企业询价 |
| IBM ContextForge | 统一网关，联邦 MCP/A2A/REST | 插件（PII、deny 等） | Token Scoping + RBAC；Cedar/OPA 插件 | 未见内置 | — | OpenTelemetry | 自托管 | Apache-2.0 | — | 免费 |
| NeMo Guardrails 0.25 | 进程内库 / 服务器；hooks server 接 Claude Code、Codex | regex / CEL / LLM 判官 [待核实] | 工具白名单 + 参数 Schema [待核实] | 无 | 无 | 依赖宿主 | 自托管 | Apache-2.0 | — | 免费 |
| 奇安信 AI 安全网关 | 统一 AI 入口，改 Base URL 接入 | 识别代码凭据、个人信息、业务敏感数据 | 对模型、MCP Server、工具和业务资源做访问控制；Trace ID 关联 | — | — | — | — | 否 | 中文 | 未公开 |
| 360 智能体卫士 [待核实] | Windows 客户端 | 规则（敏感文件、破坏性命令） | 文件访问范围授权、进程管控、Skill 评估 | 授权弹窗（用户确认） | — | — | 终端 | 否 | 中文 | — |
| 北信源 XDLP"保密护栏" [待核实] | 终端代理解析大模型会话流量 | 内置国家秘密、工作秘密、个人信息规则 | — | 有"审批"处置档 | — | — | 终端（国央企、党政） | 否 | 中文，覆盖主流国产大模型 | — |

读表要点：

- ai360 在"至多一次 / 防重放"一列是唯一明确有代码的；调研只在 Peta、Sentrail 等小项目里看到类似设计 [待核实]。这是 ai360 最站得住的技术差异。
- ai360 在"拦截点形态""检测方式""审计导出"三列落后最多。其中拦截点是根本问题：员工直接打开 chatgpt.com 就绕开了受管页面。
- "开源"一列，ai360 目前写不了"是"。没有许可证文件，别人在法律上不能放心复用。这是做战略 B、C 的前提，见 [strategy.md](strategy.md)。

## 4. 整合趋势

| 时间 | 交易 | 金额（公开披露或媒体报道） | 来源 |
|---|---|---|---|
| 2025-07-22 完成 | Palo Alto Networks 收购 Protect AI | 10-K 记对价 6.35 亿美元 [待核实] | [Palo Alto 新闻稿](https://www.paloaltonetworks.com/company/press/2025/palo-alto-networks-completes-acquisition-of-protect-ai) |
| 2025-09-03 完成 | Cato Networks 收购 Aim Security | 媒体估 3–3.5 亿美元 [待核实] | [Cato 新闻稿](https://www.catonetworks.com/news/cato-acquires-aim-security-to-extend-sase-leadership-and-secure-enterprise-ai-transformation) |
| 2025-09-05 完成 | SentinelOne 收购 Prompt Security | 8-K 记约 1.8 亿美元 [待核实] | [第三方评测（含 SEC 对价）](https://aisecurityplatform.com/reviews/prompt-security) |
| 2025-10-22 完成 | Check Point 收购 Lakera | 净现金约 1.87 亿美元 [待核实] | [Check Point 新闻稿](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/) |
| 2025-11 | Zscaler 收购 SPLX | — [待核实] | [Zscaler 公告](https://ir.zscaler.com/news-releases/news-release-details/zscaler-secures-enterprise-ai-lifecycle-acquisition-innovative) |
| 2025 年 | Snyk 收购 Invariant Labs | — [待核实] | [Snyk 新闻](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation) |
| 2026-04-14 完成 | Palo Alto Networks 收购 Koi（agentic 端点） | — [待核实] | [Palo Alto 新闻稿](https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-completes-acquisition-of-koi-to-secure-the-agentic-endpoint) |
| 2026-07-02 完成 | Akamai 收购 LayerX | 约 2.05 亿美元现金 | [Akamai 新闻稿](https://www.akamai.com/newsroom/press-release/akamai-completes-acquisition-of-secure-enterprise-browser-provider-layerx) |

同期独立公司融资：Island 2026-09 F 轮 4 亿美元、估值 64 亿美元；WitnessAI 2026-01 融资 5800 万美元（[WitnessAI](https://witness.ai/resources/witnessai-raises-58-million-for-global-expansion-and-announces-new-ways-to-secure-ai-agents)）；Harmonic 2026-10 B 轮 5000 万美元 [待核实]（[BusinessWire](https://www.businesswire.com/news/home/20261014886358/en/)）。

国内没有看到同等规模的并购，但头部厂商的 AI 安全收入还很小：天融信 AI 安全防护 2026 年前三季度约 2300 万元；启明星辰称数据安全市场"尚未出现爆发式增长" [待核实]（[天融信投资者关系记录](https://static.cninfo.com.cn/finalpage/2026-10-30/1225646038.PDF)、[启明星辰投资者关系记录](https://static.cninfo.com.cn/finalpage/2026-04-14/1225101360.PDF)）。

**对 ai360 的含义**：海外的独立"点产品"窗口已经关上，资本和渠道集中在平台厂商；国内是综合安全厂商加终端 DLP 厂商主导，靠案例和认证进入采购。一个学生项目在两边都不应以"商用产品"身份进场。

## 5. 基本功能与空白

### 5.1 基本功能（2026 年不做就进不了采购短名单）

综合自海外 AI DLP 调研第 3 节、Agent/MCP 调研第 4 节与国内调研第 1.4 节（见文末来源）。

| 基本功能 | ai360 现状 |
|---|---|
| 在员工常用入口内联拦截（浏览器扩展 / 企业浏览器 / SSE / 端点 agent） | 没有。只有需要主动访问的本机页面 |
| 影子 AI 发现：应用目录、风险分、个人/企业账号区分 | 没有。`m2_discovery_report.py:browser_evidence` 只统计专用 Edge 里的观测记录 |
| 处置分档：监控 / 警告 / 填理由 / 脱敏 / 阻断，按组织结构设置 | 部分：有阻断、脱敏后确认、业务理由；没有按部门作用域 |
| 语义检测 + 大型分类器库 + OCR + Office/PDF | 没有。只有格式匹配，附件只支持 TXT/CSV/TSV |
| 提示注入 / 越狱检测 | 没有 |
| MCP/Agent 治理：服务器清单、逐调用策略、Agent 注册、审计 | 部分：逐调用策略和审计有；MCP 接入在 #11；没有服务器清单 |
| SSO/IdP、MDM 分发、SIEM 导出 | 没有 |
| 敏感工具的人工审批（正在快速普及） | 没有可用流程（`review` 是终态） |
| 国内：信创（UOS/麒麟、国产芯片）、国密、权威测评 | 没有。Windows 为主 |

### 5.2 空白点（按 ai360 的可行性排序）

| 空白 | 依据 | ai360 已有基础 |
|---|---|---|
| **可证明的工具执行**：至多一次、结果不确定时不谎报、回执与审计强绑定 | 主流网关只回答"能不能调"，不回答"执行了几次、结果能否证明"；只有少数小项目在做 | 已有，且有并发测试（#16：12 进程 × 4 线程 1920 次调用，恰好执行 40 次） |
| **职责分离、参数绑定、单次有效的审批** | Docker 官方写明不提供职责分离；TrueFoundry 是时间窗口式 [待核实] | 有 `review` 状态和业务操作参数指纹（`operation_identity.py:fingerprint`），缺流程 |
| **开源、离线、零依赖的 Agent 权限引擎** | 海外 19 家 DLP 全部闭源，大多询价；开源网关多依赖 PostgreSQL/Redis 或容器平台 | 标准库 + 单文件 SQLite |
| **独立公开的检测与规避基准** | 第三方评测原文写明 "No independent detection benchmarks… vendor-supplied" | #14 已有 96 条规避语料和对照统计 |
| **以 TC260 指引为对象的开源参考实现与自查工具** | 指引自己建议"通过部署安全工具或接入安全服务"补齐 7 d 列出的能力；实施意见第 11 条提出低风险领域"合规自测"；国内同类产品都是闭源商用 | 见 [tc260-agent-guideline-mapping.md](tc260-agent-guideline-mapping.md)：34 条中 3 条已实现、17 条部分实现 |
| 中文场景下的规避与识别 | 全球厂商的示例和 basic infoType 以欧美为主（推断，见 global-ai-dlp 调研第 4 节） | 中文界面；手机号、身份证字段 |

**不是空白的**：手机号/身份证/密钥识别（国内云厂商内置）、hook 形态（NeMo 0.25、Cerbos + PreToolUse 都是同构）、按工具名 ACL（开源网关免费提供）。

## 来源

本文件汇总自三份调研（2026-12-07），每条事实的原始链接已在正文给出：

- 海外 AI DLP：`work/strategy/global-ai-dlp.md`（调研工作区，未入库）。其 [F]（已打开）与 [S]（仅摘录）标注在本文转写为"无标注"与 [待核实]。
- Agent/MCP 安全：`work/strategy/agent-mcp-security.md`（同上）。其"搜索摘要来源"一节转写为 [待核实]。
- 国内市场：`work/strategy/china-market.md`（同上）。该调研只对奇安信 AI 安全网关产品页和 TC260 指引做了全文抓取，其余为检索摘录。
- 额外核对：TC260-PG-20266A 原文 PDF、《实施意见》原文、`Noahwu69/ai360` 仓库元数据（`license: null`），均于 2026-12-07 打开。
