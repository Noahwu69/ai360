# `review` 真审批流程

对应 TC260-PG-20266A 8 g（含 7 d 5)）"对清单内操作实行二次确认或直接阻断"，以及《实施意见》第 6 条"最终决策权"、第 10 条"人机协同审核"。

在此之前，策略判定为 `review` 的工具调用只是一个终态：请求记为 `BLOCKED`，没有"批准 → 恢复执行"的路径。本功能补上这条路径，并保持原有的"至多执行一次、结果不确定不谎报、失败即拒绝"不变。

## 1. 流程

```
Agent 调用（判定 review）
  └─ 请求落库 BLOCKED（与以前相同）
  └─ 新建审批记录 PENDING，返回 status=pending_approval, reason_code=APPROVAL_PENDING
        审批编号 = approval_id_for_request(result.request_id)

管理员：python approval_cli.py approve <编号> --approver <审批人>
  └─ PENDING → APPROVED，有效期从批准时刻起算（默认 900 秒）

Agent 用新的 client_request_id 重新发起，并带上 approval_id
  └─ 按当前策略重新判定
  └─ 同一个 SQLite 事务里：校验审批 → 登记请求（allow）→ 登记业务操作 → 消费审批 → 申领执行
  └─ APPROVED → CONSUMED，执行一次，返回正常的成功回执
```

Agent 侧示例：

```python
from agent_request import AgentIntent
from approval_workflow import approval_id_for_request

first = adapter.submit(AgentIntent("req-1", "execute_action", "ops/restart-service"), operation=op)
if first.reason_code == "APPROVAL_PENDING":
    approval_id = approval_id_for_request(first.request_id)
    # ……等待管理员批准……
    second = adapter.submit(AgentIntent("req-2", "execute_action", "ops/restart-service",
                                        approval_id=approval_id), operation=op)
```

重新发起时必须换一个 `client_request_id`：与原请求相同的编号按重放处理（`duplicate_request`），不会消费审批。

## 2. 绑定与校验

一条审批绑定以下内容，执行时任何一项不同都拒绝：

| 绑定项 | 来源 |
|---|---|
| 发起方作用域（`scope_id`）、主体（`principal_id`）、适配器、来源 | 可信宿主登记的 Agent 绑定，不来自请求内容 |
| 工具名 | 宿主登记的业务操作 |
| 资源原文 | 逐字比较。合并 #6 后，只有规范形式的资源才可能被策略允许，因而这里绑定的就是规范化资源 |
| 参数指纹 `parameter_sha256` | `operation_identity.fingerprint(tool, resource)` |
| 策略指纹 | 发起时 `policy_snapshot.capture_policy_snapshot` 对该 Agent 的策略投影 |

执行时的检查顺序：

1. 审批编号存在；
2. 发起方作用域一致（**别的 Agent 拿着编号只会被拒，不会改动这条审批**）；
3. 工具、资源、参数指纹一致；
4. 原拦截请求仍是 `review`/`BLOCKED`；
5. 未过期（过期则转 `EXPIRED`）；
6. 状态为 `APPROVED`；
7. 当前策略指纹与发起时一致（不一致则转 `INVALIDATED`）。

**策略收紧**：当前判定变成 `deny`/`restrict` 时，发起方自己的审批被作废（`INVALIDATED`），本次按当前策略拦截。当前判定仍是 `review` 但策略内容变了（如风险等级调高、资源白名单变化），同样作废。之后即使把策略改回来，作废的审批也不会复活，Agent 需要重新发起。

**策略放宽**：当前判定已是 `allow` 时不需要审批，按普通请求执行，审批保持原状不被消费。

**职责分离**：审批人主体不得等于发起 Agent 的 `principal_id` 或 `adapter_id`。代码检查一次，表上的 `CHECK` 约束再兜底一次；被拒的自批尝试写入审计（`DECISION_REFUSED`）。

**单次有效与并发**：校验和消费都在 `SQLiteSecurityStore.register_and_claim_operation` 的同一个 `BEGIN IMMEDIATE` 事务里，与请求登记、业务操作 leader 登记、执行申领一起提交。多线程、多进程同时拿同一条审批发起，只有一个能执行，其余得到 `APPROVAL_ALREADY_CONSUMED`。审批只在本请求真正成为业务操作 leader 时才被消费：撞上已执行过的业务操作（`duplicate_operation`）不会白白用掉审批。

## 3. 结果码

Agent 收到的 `GatewayResult.reason_code`：

| 原因码 | 含义 | `decision` |
|---|---|---|
| `APPROVAL_PENDING` | 已生成待审记录，本次未执行（`status=pending_approval`） | review |
| `APPROVAL_STORE_UNAVAILABLE` | 数据库没有审批表或时钟不可信，本次未执行 | review |
| `APPROVAL_NOT_FOUND` | 审批编号不存在 | review |
| `APPROVAL_BINDING_MISMATCH` | Agent、工具、资源或参数与审批不符 | review |
| `APPROVAL_NOT_APPROVED` | 审批还没被批准 | review |
| `APPROVAL_DENIED` | 审批被驳回或撤销 | review |
| `APPROVAL_ALREADY_CONSUMED` | 审批已被用过 | review |
| `APPROVAL_EXPIRED` | 审批已过期 | review |
| `APPROVAL_POLICY_CHANGED` | 策略已变化，审批作废 | review / deny / restrict（当前判定） |
| `APPROVAL_INVALIDATED` | 审批此前已作废 | review |
| `APPROVAL_INTEGRITY_ERROR` | 审批记录与原拦截请求不一致 | review |

以上情况 `executed=False`、`execution_outcome=not_executed`，且本次请求本身也以 `BLOCKED` 入库，`DECIDED` 审计里带 `approval_check`（审批编号和原因码）。凭审批成功执行的请求，`DECIDED` 审计的 `decision` 为 `allow`，并带 `policy_decision: "review"` 和审批编号。

格式不对的 `approval_id`（不是 `apr-` + 64 位十六进制）在网关入口就被拒：`INVALID_AGENT_INTENT`。

审批人操作（`approval_workflow.approve` / `reject` 和命令行）的结果码：`APPROVED`、`REJECTED`、`APPROVAL_NOT_FOUND`、`APPROVAL_NOT_PENDING`、`APPROVAL_EXPIRED`、`APPROVAL_SELF_APPROVAL_FORBIDDEN`、`APPROVAL_INVALID_APPROVER`、`APPROVAL_INVALID_ARGUMENT`、`APPROVAL_POLICY_CHANGED`、`APPROVAL_STORE_UNAVAILABLE`。

## 4. 状态与审计

```
PENDING ──批准──▶ APPROVED ──使用──▶ CONSUMED
   │                 │
   ├─驳回─▶ REJECTED ◀─撤销─┤
   ├─到期─▶ EXPIRED  ◀─到期─┤
   └─策略变化─▶ INVALIDATED ◀─策略变化─┘
```

每次状态变化，以及每次被拒的使用尝试（`CONSUME_REJECTED`）和被拒的审批操作（`DECISION_REFUSED`），都写入只追加的 `approval_events` 表（操作者、原因码、相关请求 ID、时间）。用 `approval_cli.py show <编号>` 查看。

## 5. 命令行工具

```bash
python -m execution_runtime init                      # 新库或旧 V3 库：显式创建审批表
python approval_cli.py list                           # 待审批列表（默认只看 PENDING）
python approval_cli.py list --state ALL --json
python approval_cli.py show apr-…                     # 详情、当前策略是否一致、审批审计
python approval_cli.py approve apr-… --approver admin-zhang --note "已电话确认" --ttl 600
python approval_cli.py reject  apr-… --approver admin-zhang --note "非业务需要"   # 也可撤销未用的批准
python approval_cli.py expire                         # 把到期记录标记为 EXPIRED
```

数据库路径默认取 `AI360_SQLITE_DB`，也可用 `--db`。退出码：0 成功，1 操作被拒，2 参数错误，3 数据库或审批表不可用。

`approve` 会按本进程加载的 Agent 策略重新计算策略指纹，与发起时不一致就直接作废，不让审批人按过时的上下文做决定；执行时还会再查一次。

## 6. 存储

两张**附加表** `approval_requests`、`approval_events`，以及它们的索引和触发器：

- 由显式的 `SQLiteSecurityStore.initialize()`（`python -m execution_runtime init`）创建，请求路径上从不建表；
- `schema_meta` 版本仍为 3，`_validate_existing_v3` 的检查范围和结果不变（它只检查 V3 表；附加表不在 V3 表上加触发器）；
- 已存在的附加表在 `initialize()` 时与 `approval_workflow._APPROVAL_DDL` 逐条比对（表、索引、触发器），缺一条、多一条或任何一条不同都拒绝，**不自动修补**；
- 没有附加表的旧 V3 库照常工作：`review` 仍然只是拦截，原因码 `APPROVAL_STORE_UNAVAILABLE`；
- 触发器：绑定字段不可改、只允许上图中的状态转换、审批记录和审批审计都不能删除或改写。

审批审计没有写进 `audit_records`：审计台（`m2_audit_timeline.py`）和若干演示校验脚本按固定的动作列表读取 `audit_records`，遇到新动作会报"审计数据不可用"。把审批事件接入审计台是后续工作。

## 7. 边界（如实说明）

- **审批人身份不是认证。** `--approver` 是运行 CLI 的管理员自报的主体。职责分离只保证"审批人 ≠ 发起 Agent"；谁能运行 CLI，由部署方用数据库文件的操作系统权限控制。
- **审批编号不是秘密。** 它由被拦截请求的 ID 确定性派生，只是引用；能否执行取决于库内的绑定、状态、有效期和当前策略。
- **触发器和 CHECK 约束防的是程序缺陷**，挡不住能直接改数据库文件的人（与 `_validate_existing_v3` 的说明一致）。
- 审批不绑定业务操作 ID：MCP 服务器（#11）每次调用的操作 ID 由 JSON-RPC 编号派生，重新发起时必然不同。绑定的是发起方作用域、工具、资源、参数和策略。
- 时钟用系统时间（`time.time()`）。时钟值异常时失败即拒绝；系统时间被大幅回拨会延长有效期，这是本机原型的已知限制。
- MCP 服务器（#11）对 `review` 返回"待审批"及审批编号、审批事件接入审计台，留给后续 PR。
