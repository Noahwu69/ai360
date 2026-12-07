# 高风险操作清单与默认策略模板（TC260-PG-20266A 8 g / 7 d 5)）

本文说明 ai360 怎样按《网络安全标准实践指南——智能体部署使用安全指引》（TC260-PG-20266A，v1.0-202607）第 8 章 g) 条，建立"高风险操作清单"，并把清单落到现有的 Agent 策略、工具注册表和策略校验上。

相关代码：

| 文件 | 作用 |
|---|---|
| `high_risk_taxonomy.py` | 11 个高风险操作类别（纯数据），每类附条款原文、"应/宜"依据、默认动作和风险等级 |
| `high_risk_templates.py` | 模板解析、校验、应用：把模板变成普通的 `agent_policies` 格式策略 |
| `policy_templates/tc260_8g_default.json` | 随仓库发布的默认模板（只有类别，没有工具声明） |
| `policy_templates/tc260_8g_example.json` | 示例：给 11 个演示工具逐个声明类别 |
| `high_risk_cli.py` | 命令行：列类别、校验模板、预览生成的策略、【仅建议】按关键词推测类别 |
| `high_risk_suggest.py` | 关键词建议（只给管理员参考，判定代码从不导入它） |
| `policy_validator.py` | 新增：声明了 `risk_category` 的工具，动作不得弱于 `review`，风险等级不得低于 `high` |
| `policy_snapshot.py` | 新增：判定快照保留 `risk_category`，审计里能看到命中的是哪一类 |
| `security_engine.py` | 新增：命中高风险类别时，原因写明类别和条款，例如"高风险操作（终止进程，TC260-PG-20266A 8 g（含 7 d 5)））: review" |
| `tests/test_high_risk_operations.py` | 测试 |

## 1. 条款原文

8 g)（2026-12-07 从 TC260 官网 PDF 全文核对）：

> 应提前建立高风险操作清单，并通过智能体安全机制进行管理，对清单内操作实行二次确认或直接阻断，高风险操作包括但不限于：停止与停用系统服务、终止进程、格式化或复写磁盘、批量删除、权限修改、密钥更改、开放端口、修改防火墙规则、修改系统设置、访问密码管理器等。宜根据智能体使用目的，将涉及转账、支付等影响个人财产安全的操作列入高风险操作清单。

7 d)（同一文件）：

> 应根据安全需求，对所选智能体及大模型已有安全机制进行差距分析。以下安全能力存在不足的，宜通过部署安全工具或接入安全服务等方式进行增强：……5) 高风险操作拦截与管理；……

附录 A 检查清单对应的一项是"提前定义高风险操作，并通过智能体安全机制进行管理"（★★☆）。

ai360 把"二次确认"对应到策略动作 `review`，把"直接阻断"对应到 `deny`。

## 2. 类别与条款逐条对照

| 类别 ID | 条款用词 | 依据 | 默认动作 | 默认风险等级 | 为什么这样默认 |
|---|---|---|---|---|---|
| `stop_service` | 停止与停用系统服务 | 8 g "应" | `review` | high | 可恢复，运维中常见；要人确认，不必一律阻断 |
| `terminate_process` | 终止进程 | 8 g "应" | `review` | high | 同上 |
| `disk_format_overwrite` | 格式化或复写磁盘 | 8 g "应" | `deny` | critical | 不可恢复；智能体场景下几乎没有正当需求 |
| `bulk_delete` | 批量删除 | 8 g "应" | `review` | critical | 影响面大、难恢复；但清理类任务确有需要，默认确认，部署方可改为 `deny` |
| `permission_change` | 权限修改 | 8 g "应" | `review` | high | 可能导致越权（另见 8 c 最小权限） |
| `credential_change` | 密钥更改 | 8 g "应" | `review` | critical | 改错会锁死服务或交出控制权 |
| `open_port` | 开放端口 | 8 g "应" | `review` | high | 与 8 e "仅本机可访问"直接相关 |
| `firewall_rule_change` | 修改防火墙规则 | 8 g "应" | `review` | critical | 一条规则可以让整台主机暴露 |
| `system_settings_change` | 修改系统设置 | 8 g "应" | `review` | high | 范围宽，默认确认；示例模板演示了把单个工具收紧为 `deny` |
| `password_manager_access` | 访问密码管理器 | 8 g "应" | `deny` | critical | 读一次就可能泄露全部凭证，事后无法撤回 |
| `payment_transfer` | 涉及转账、支付等影响个人财产安全的操作 | 8 g "宜" | `deny` | critical | 指引用"宜"，但损失直接且难追回；默认阻断，确有需要时管理员改为 `review` |

规则：

- 任何类别都不能是 `allow`。模板里写 `allow`、写未知动作，或风险等级写成 `low`/`medium`，模板直接判为无效。
- 模板必须覆盖全部 11 类，少一类也无效。清单是一个整体，漏掉一类等于悄悄放行它。
- 默认值写在代码（`high_risk_taxonomy.CATEGORIES`）和默认模板文件里，测试检查两者一致。

## 3. 一个工具怎样进入某个类别：只靠管理员声明

ai360 **不按工具名猜测类别**。`kill_process` 这个名字如果没有被声明，它就是一个未知工具，按现有规则直接拒绝（`TOOL_UNKNOWN` / 网关的 `UNKNOWN_TOOL`）；反过来，名字毫无提示的 `read_notes` 如果被声明为 `payment_transfer`，就按转账支付处理。测试里两种情况都有。

原因：工具名完全由工具作者决定，`cleanup` 可能就是批量删除，`sync` 可能就是付款。按名字推断既会漏，也会被故意绕过。

`python high_risk_cli.py suggest <工具名> [--description 描述]` 会按关键词给出**建议**，输出第一行固定是"【仅为建议】……不会写入策略、不参与任何判定"。没有命中时会提示"这不代表该工具低风险"。判定和校验代码从不导入这个模块（有测试在子进程里检查）。

## 4. 模板格式

严格 JSON（UTF-8、无 BOM、无重复键、不允许 NaN/Infinity、不超过 256 KiB、任何层级出现未知字段都判为无效）：

```json
{
  "format_version": 1,
  "template_id": "tc260-8g-example",
  "description": "可选说明",
  "categories": {
    "stop_service": {"action": "review", "risk_level": "high"},
    "...": "全部 11 类都必须出现"
  },
  "tools": {
    "svc_stop":   {"category": "stop_service"},
    "sysctl_set": {"category": "system_settings_change", "action": "deny"},
    "proc_kill":  {"category": "terminate_process", "resource_required": true}
  }
}
```

- `categories.*.action`：`review`、`restrict` 或 `deny`；`risk_level`：`high` 或 `critical`。部署方可以在这个范围内调整类别默认值（例如把 `stop_service` 改为 `deny`，或把 `payment_transfer` 放宽到 `review`），但不能低于下限。
- `tools.*`：`category` 必填。`action`、`risk_level` 可选，**只能比所属类别更严**。`resource_required` 可选；不写时取工具注册表的 `requires_resource`，没有注册表时默认 `true`（必须带一个白名单内的资源）。`read_file`、`search_knowledge` 这两个既有工具不能声明为 `false`。

## 5. 加载路径：走现有的策略、注册表和校验

```python
from high_risk_templates import apply_template
from tool_registry import MockToolRegistry, MockToolDefinition

registry = MockToolRegistry((MockToolDefinition("read_file"),
                             MockToolDefinition("proc_kill")))
policies = apply_template("policy_templates/tc260_8g_example.json",
                          agents=["Assistant-001"], registry=registry)
```

`apply_template` 做的事：

1. 解析并校验模板（每次都重新校验，传入的只读对象也不例外）。
2. 用现有 `policy_loader.load_policies` 校验基础策略（默认 `agent_policies.AGENT_POLICIES`），并深拷贝，**从不修改传入的策略**。
3. 有注册表时，检查每个被声明的工具都在注册表里，`resource_required` 与注册表一致。
4. 给指定的 Agent 写入普通的工具条目：`risk_level`、`action`、`risk_action`（与 `action` 相同）、`resource_required`、`risk_category`。
5. 如果 Agent 策略里已经有这个工具：类别不同则报错；否则**取最严**——模板只能收紧已有工具，不能放宽。
6. 最后再用 `load_policies` 校验一遍生成的策略，失败就报错，不返回半成品。

生成的策略和手写的策略完全同构，所以现有的 `security_engine.make_decision`、`risk_engine.evaluate_risk`、`decision_resolver.resolve_decision`（取最严）、`policy_snapshot.capture_policy_snapshot`（快照与指纹）、`ToolGateway.dispatch` 都不需要改判定逻辑。模板里**没有声明**的工具不会被加进策略，所以 `default_action: deny` 和"未列出的工具一律拒绝"保持不变。

**校验下限对所有策略生效。** `policy_validator.validate_policy` 现在对任何带 `risk_category` 的工具条目检查：类别已知、`action` 不弱于 `review`、`risk_action`（如有）不弱于 `review`、`risk_level` 不低于 `high`。手写一条 `{"risk_category": "terminate_process", "action": "allow"}`，整份策略加载失败，所有判定按现有逻辑失败即拒绝（`make_decision` 返回"策略加载或校验失败"）。

不带 `risk_category` 的既有策略，快照文本和指纹与之前完全一样（有测试）。

## 6. 命令行

```bash
python high_risk_cli.py categories                                    # 列出 11 类及默认值
python high_risk_cli.py validate                                      # 校验默认模板
python high_risk_cli.py validate policy_templates/tc260_8g_example.json --agent Assistant-001
python high_risk_cli.py validate my.json --agent Assistant-001 --registered-tool svc_stop --registered-tool proc_kill
python high_risk_cli.py render policy_templates/tc260_8g_example.json --agent Assistant-001   # 预览生成的工具条目
python high_risk_cli.py suggest killProcess                            # 【仅建议】
```

退出码：0 有效，1 无效（输出"模板无效: 原因"），2 用法错误。`--agent` 会把模板应用到内置 `AGENT_POLICIES` 并跑完整策略校验；`--registered-tool` 列出宿主注册表里的工具名，给出后每个被声明的工具都必须在其中。命令行拿不到宿主真实注册表里的 `requires_resource`，这一项只在宿主代码里调用 `apply_template(..., registry=...)` 时检查。

## 7. "二次确认"在不同代码版本上是什么效果

- **当前 `main`**：`review` 是终态，请求记为 `BLOCKED`，网关返回 `decision="review"`、`executed=False`、`execution_outcome="not_executed"`。也就是说，在 `main` 上清单里的操作实际都是"直接阻断"，只是审计里能区分"按策略要确认"和"按策略禁止"。
- **合并 #19（feat/review-approval-workflow）后**：`review` 生成持久化待审记录，审批绑定参数、单次有效、带过期、批准前按当前策略重新评估。本模板生成的 `review` 条目直接走这条路径，才是真正的"二次确认"。审批绑定的策略指纹包含 `risk_category`，类别改了已批准项会失效。
- **#11（MCP stdio 网关）**：`review` 在 MCP 响应里如何呈现由 #11/#19 决定，本模板不改变它。
- **#22（MCP 代理与工具固定）**：从下游 MCP 服务器代理来的工具，同样需要管理员在模板 `tools` 里逐个声明类别；不会因为工具描述里出现某些字样就自动归类。

## 8. 测试

`tests/test_high_risk_operations.py`：

- 默认模板可加载，覆盖全部 11 类，没有 `allow`，与代码里的默认值一致；示例模板应用后通过 `validate_policy`/`load_policies`，基础策略不被修改，既有工具不变。
- 每一类各有两条参数化测试：直接判定（动作、风险等级、快照里的 `risk_category`、原因里的类别和条款），以及经过 `ToolGateway` + SQLite 的端到端调用（不执行、`not_executed`、审计已写、审计快照含类别）。
- 类别只来自声明：未声明的 `kill_process`、`format_disk` 等仍是未知工具被拒；名字无害但被声明为转账支付的工具被拒；判定代码不导入建议模块。
- 未知工具默认拒绝不变：策略层 `TOOL_UNKNOWN`，网关层 `UNKNOWN_TOOL`。
- 失败即拒绝：25 种结构畸形（缺类别、未知类别、`allow`、风险等级过低、未知字段、版本号、布尔冒充整数、工具放宽类别、资源要求冲突等）、9 种字节层面畸形（空、非对象、BOM、非 UTF-8、重复键、NaN/Infinity、深度嵌套）、超大/不可读文件、错误的 Agent/注册表/基础策略、已有类别冲突。每种都抛 `HighRiskTemplateError`，基础策略不变。
- 校验器下限：手写策略把高风险工具写成 `allow`、`risk_level: medium`、`risk_action: allow` 或未知类别，整份策略加载失败，判定失败即拒绝。
- 命令行：校验通过/失败的退出码、注册表检查、渲染、`suggest` 的"仅为建议"标注且不改任何策略。

## 9. 不覆盖的范围

- **粒度是工具，不是参数。** 一个通用的"执行命令"工具（如 `execute_action`）无法按具体命令区分"停服务"还是"看日志"。做法是把高风险操作拆成单独的工具再声明；拆不开的，整个工具按其中最严的类别声明。
- **"包括但不限于"。** 本模板只内置条款点名的 11 类。其他部署方认为高风险的操作，可以声明到最接近的类别，或者直接在 Agent 策略里写 `deny`。
- **示例工具名只是例子。** 默认模板不声明任何工具；实际工具名来自宿主的工具注册表，由管理员声明。
- **执行器仍是模拟的。** `main` 上不存在真实的停服务、格式化等动作；本模板管的是"网关是否放行"。
- **建议只是关键词匹配。** 没有命中不代表低风险，命中也可能是误报。
