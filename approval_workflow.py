"""`review` 判定的真审批流程（本机模拟原型，TC260-PG-20266A 8 g "二次确认"）。

在此之前，策略判定为 ``review`` 的工具调用只是一个终态：请求记为 ``BLOCKED``，
没有"批准 → 恢复执行"的路径。本模块补上这条路径，同时保持既有的 V3 权威库
契约与"至多执行一次"的保证不变：

* **持久化待审记录**：``review`` 判定落库（``BLOCKED``）后，再写一条
  ``approval_requests`` 记录（状态 ``PENDING``）。审批编号由被拦截请求的
  ``request_id`` 确定性派生（:func:`approval_id_for_request`），它只是引用，
  不是授权凭证。
* **绑定**：一条审批绑定（发起 Agent 的作用域与主体、工具、资源原文、
  参数指纹 ``parameter_sha256``、策略指纹）。执行时任何一项不同都拒绝。
  资源按原文逐字比较；合并 #6（资源规范化）后，只有规范形式的资源才可能被
  策略允许，因而这里绑定的就是规范化资源。
* **单次有效、带过期**：批准后在有效期内只能被消费一次；过期后转为
  ``EXPIRED``。
* **职责分离**：审批人主体不得等于发起 Agent 的 ``principal_id`` 或
  ``adapter_id``，由代码检查，并由表上的 ``CHECK`` 约束再兜底一次。
* **执行前按当前策略重新评估**：执行请求总是重新走一遍策略判定。当前判定
  不再是 ``review``（被收紧为 ``deny``/``restrict``），或策略指纹已变化，
  审批作废（``INVALIDATED``），本次不执行。
* **全部入审计**：``PENDING``/``APPROVED``/``REJECTED``/``EXPIRED``/
  ``CONSUMED``/``INVALIDATED``、每次被拒的使用尝试（``CONSUME_REJECTED``）和
  被拒的审批操作（如自批，``DECISION_REFUSED``）都写入只追加的
  ``approval_events`` 表；执行请求自己的 ``DECIDED`` 审计里也带审批编号。
* **至多一次**：审批的校验与消费，和请求登记、业务操作 leader 登记、
  执行申领在**同一个** SQLite ``BEGIN IMMEDIATE`` 事务里完成
  （``SQLiteSecurityStore.register_and_claim_operation`` 的
  ``approval_guard``），跨线程、跨进程都只有一个请求能消费成功。

存储方式：两张**附加表**（``approval_requests``、``approval_events``）及其
索引和触发器，由显式的 ``SQLiteSecurityStore.initialize()`` 创建；
``schema_meta`` 版本仍为 3，``_validate_existing_v3`` 的校验范围与结果不变。
已存在的附加表在 ``initialize()`` 时与本模块的 DDL 逐条比对，不一致即拒绝，
绝不自动修补。没有附加表的旧库照常工作：``review`` 仍然只是拦截，返回
``APPROVAL_STORE_UNAVAILABLE``。

边界（如实说明）：审批人身份由运行 CLI 的可信管理员自报，**不是认证**；
触发器和 CHECK 约束防的是程序缺陷，挡不住能直接改数据库文件的人。
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
from dataclasses import dataclass

APPROVAL_RECORD_VERSION = 1
DEFAULT_PENDING_TTL_SECONDS = 3600.0     # 待审记录多久内必须被处理
DEFAULT_APPROVAL_TTL_SECONDS = 900.0     # 批准后多久内必须被使用
MAX_TTL_SECONDS = 86400.0
MAX_NOTE_CHARS = 200
MAX_LIST = 100

STATES = ("PENDING", "APPROVED", "REJECTED", "EXPIRED", "CONSUMED", "INVALIDATED")
EVENT_ACTIONS = ("PENDING", "APPROVED", "REJECTED", "EXPIRED", "CONSUMED",
                 "INVALIDATED", "CONSUME_REJECTED", "DECISION_REFUSED")

_APPROVAL_ID = re.compile(r"^apr-[0-9a-f]{64}$")
_PRINCIPAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")

# 执行器返回的状态（小写）→ 对外原因码（大写）。只有这里列出的状态会被映射。
APPROVAL_STATUSES = frozenset({
    "approval_pending", "approval_store_unavailable", "approval_not_found",
    "approval_binding_mismatch", "approval_not_approved", "approval_denied",
    "approval_already_consumed", "approval_expired", "approval_policy_changed",
    "approval_invalidated", "approval_integrity_error",
})

# 审批操作（批准/驳回/清理）的结果码。
APPROVED = "APPROVED"
REJECTED = "REJECTED"
APPROVAL_NOT_FOUND = "APPROVAL_NOT_FOUND"
APPROVAL_NOT_PENDING = "APPROVAL_NOT_PENDING"
APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
APPROVAL_SELF_APPROVAL_FORBIDDEN = "APPROVAL_SELF_APPROVAL_FORBIDDEN"
APPROVAL_INVALID_APPROVER = "APPROVAL_INVALID_APPROVER"
APPROVAL_INVALID_ARGUMENT = "APPROVAL_INVALID_ARGUMENT"
APPROVAL_POLICY_CHANGED = "APPROVAL_POLICY_CHANGED"
APPROVAL_STORE_UNAVAILABLE = "APPROVAL_STORE_UNAVAILABLE"

RESULT_MESSAGES = {
    APPROVED: "已批准，在有效期内可被发起方使用一次",
    REJECTED: "已驳回",
    APPROVAL_NOT_FOUND: "找不到该审批编号",
    APPROVAL_NOT_PENDING: "该审批已处理，当前状态不允许此操作",
    APPROVAL_EXPIRED: "该审批已过期",
    APPROVAL_SELF_APPROVAL_FORBIDDEN: "审批人不能是发起该请求的 Agent（职责分离）",
    APPROVAL_INVALID_APPROVER: "审批人主体格式无效",
    APPROVAL_INVALID_ARGUMENT: "参数无效（有效期或备注超出范围）",
    APPROVAL_POLICY_CHANGED: "该 Agent 的策略已变化，审批作废，请让 Agent 重新发起",
    APPROVAL_STORE_UNAVAILABLE: "审批存储不可用（数据库未初始化审批表或已损坏）",
    "APPROVAL_PENDING": "需要人工审批，本次未执行",
    "APPROVAL_BINDING_MISMATCH": "审批与本次调用不匹配（Agent、工具、资源或参数不同）",
    "APPROVAL_NOT_APPROVED": "审批尚未批准",
    "APPROVAL_DENIED": "审批已被驳回",
    "APPROVAL_ALREADY_CONSUMED": "审批已被使用过（单次有效）",
    "APPROVAL_INVALIDATED": "审批已作废",
    "APPROVAL_INTEGRITY_ERROR": "审批记录与被拦截的原请求不一致",
}


def approval_reason_code(status: object) -> str | None:
    """把执行器状态映射为对外原因码；不是审批状态时返回 None。"""
    return status.upper() if status in APPROVAL_STATUSES else None


def approval_id_for_request(request_id: str) -> str:
    """由被 ``review`` 拦截的请求 ID 派生审批编号（确定性，非秘密）。

    Agent 收到 ``reason_code == 'APPROVAL_PENDING'`` 的结果后，用结果里的
    ``request_id`` 调用本函数即可得到审批编号；批准后在新的
    ``AgentIntent(approval_id=...)`` 里带上它重新发起。编号只是引用：
    能否执行取决于数据库里的绑定、状态、有效期和当前策略。
    """
    if type(request_id) is not str or not request_id or len(request_id) > 128:
        raise ValueError("invalid request ID")
    return "apr-" + hashlib.sha256(
        b"AI360:approval:v1:" + request_id.encode("utf-8")).hexdigest()


def valid_approval_id(value: object) -> bool:
    return type(value) is str and _APPROVAL_ID.fullmatch(value) is not None


def _clock() -> float:
    return time.time()


def _now() -> float:
    value = _clock()
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        # 时钟不可信时无法判断是否过期：失败即拒绝。
        raise ApprovalStoreUnavailable("clock unavailable")
    return float(value)


class ApprovalStoreUnavailable(RuntimeError):
    """审批附加表缺失、损坏或时钟不可信；调用方必须失败即拒绝。"""


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))


# --- 附加表结构 ---------------------------------------------------------------
# 只追加，不改 V3 表；版本由每行的 record_version 与本 DDL 的逐字比对共同约束。
_APPROVAL_DDL = (
    """CREATE TABLE IF NOT EXISTS approval_requests (
        approval_id TEXT PRIMARY KEY CHECK(length(approval_id)=68),
        record_version INTEGER NOT NULL CHECK(record_version=1),
        review_request_id TEXT NOT NULL UNIQUE REFERENCES security_requests(request_id),
        review_event_id TEXT,
        scope_id TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        adapter_id TEXT NOT NULL,
        source_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        resource TEXT CHECK(resource IS NULL OR length(resource)<=512),
        parameter_sha256 TEXT NOT NULL CHECK(length(parameter_sha256)=64),
        policy_version TEXT NOT NULL,
        policy_fingerprint TEXT NOT NULL CHECK(length(policy_fingerprint)=64),
        risk_level TEXT NOT NULL CHECK(risk_level IN ('low','medium','high','critical')),
        reason_code TEXT NOT NULL,
        reason TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN
          ('PENDING','APPROVED','REJECTED','EXPIRED','CONSUMED','INVALIDATED')),
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        decided_at REAL,
        decided_by TEXT,
        decision_note TEXT CHECK(decision_note IS NULL OR length(decision_note)<=200),
        consumed_at REAL,
        consumed_request_id TEXT UNIQUE REFERENCES security_requests(request_id),
        CHECK(expires_at > created_at),
        CHECK(decided_by IS NULL OR (decided_by <> principal_id AND decided_by <> adapter_id)),
        CHECK(state NOT IN ('APPROVED','REJECTED','CONSUMED') OR decided_by IS NOT NULL),
        CHECK((state = 'CONSUMED') = (consumed_request_id IS NOT NULL))
    )""",
    "CREATE INDEX IF NOT EXISTS ix_approval_requests_state ON approval_requests(state,expires_at)",
    """CREATE TABLE IF NOT EXISTS approval_events (
        event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
        approval_id TEXT NOT NULL REFERENCES approval_requests(approval_id),
        action TEXT NOT NULL CHECK(action IN ('PENDING','APPROVED','REJECTED','EXPIRED',
          'CONSUMED','INVALIDATED','CONSUME_REJECTED','DECISION_REFUSED')),
        actor_kind TEXT NOT NULL CHECK(actor_kind IN ('agent','approver','system')),
        actor_id TEXT,
        reason_code TEXT NOT NULL,
        request_id TEXT,
        details_json TEXT NOT NULL CHECK(length(details_json)<=2048),
        created_at REAL NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_approval_events_approval ON approval_events(approval_id,event_seq)",
    # 状态机与绑定字段不可变：防程序缺陷，不防直接改库。
    """CREATE TRIGGER IF NOT EXISTS trg_approval_requests_transition
        BEFORE UPDATE ON approval_requests
        WHEN NOT (
          NEW.approval_id IS OLD.approval_id AND NEW.record_version IS OLD.record_version
          AND NEW.review_request_id IS OLD.review_request_id
          AND NEW.review_event_id IS OLD.review_event_id
          AND NEW.scope_id IS OLD.scope_id AND NEW.principal_id IS OLD.principal_id
          AND NEW.adapter_id IS OLD.adapter_id AND NEW.source_id IS OLD.source_id
          AND NEW.operation_id IS OLD.operation_id AND NEW.tool_name IS OLD.tool_name
          AND NEW.resource IS OLD.resource AND NEW.parameter_sha256 IS OLD.parameter_sha256
          AND NEW.policy_version IS OLD.policy_version
          AND NEW.policy_fingerprint IS OLD.policy_fingerprint
          AND NEW.risk_level IS OLD.risk_level AND NEW.reason_code IS OLD.reason_code
          AND NEW.reason IS OLD.reason AND NEW.created_at IS OLD.created_at
          AND ((OLD.state = 'PENDING'
                AND NEW.state IN ('APPROVED','REJECTED','EXPIRED','INVALIDATED'))
            OR (OLD.state = 'APPROVED' AND NEW.decided_by IS OLD.decided_by
                AND NEW.state IN ('CONSUMED','REJECTED','EXPIRED','INVALIDATED')))
        )
        BEGIN SELECT RAISE(ABORT, 'illegal approval transition'); END""",
    """CREATE TRIGGER IF NOT EXISTS trg_approval_requests_no_delete
        BEFORE DELETE ON approval_requests
        BEGIN SELECT RAISE(ABORT, 'approval records are append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS trg_approval_events_no_update
        BEFORE UPDATE ON approval_events
        BEGIN SELECT RAISE(ABORT, 'approval audit is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS trg_approval_events_no_delete
        BEFORE DELETE ON approval_events
        BEGIN SELECT RAISE(ABORT, 'approval audit is append-only'); END""",
)
_APPROVAL_TABLES = ("approval_requests", "approval_events")


def _schema_rows(con: sqlite3.Connection) -> set[tuple[str, str, str, str]]:
    rows = con.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE tbl_name IN (?,?)"
        " OR name IN (?,?)", _APPROVAL_TABLES + _APPROVAL_TABLES).fetchall()
    # 自动索引（sqlite_autoindex_*）的 sql 为 NULL，也一并比对名字。
    return {(t, n, tb, " ".join(str(s).split()) if s is not None else "") for t, n, tb, s in rows}


def _expected_schema_rows() -> set[tuple[str, str, str, str]]:
    reference = sqlite3.connect(":memory:")
    try:
        # 仅为外键目标占位，便于在内存库中执行同一份 DDL。
        reference.execute("CREATE TABLE security_requests (request_id TEXT PRIMARY KEY)")
        for statement in _APPROVAL_DDL:
            reference.execute(statement)
        return _schema_rows(reference)
    finally:
        reference.close()


def ensure_approval_schema(con: sqlite3.Connection) -> None:
    """在 ``initialize()`` 的写事务中调用：全无则创建，全有则逐条比对。

    部分存在或任何一条 DDL 不同都拒绝（不自动修补），与 V3 校验的态度一致。
    不修改 ``schema_meta``，也不触碰任何 V3 表。
    """
    from sqlite_store import SecurityStoreError
    present = _schema_rows(con)
    if present:
        if present != _expected_schema_rows():
            raise SecurityStoreError("approval schema contract mismatch")
        return
    for statement in _APPROVAL_DDL:
        con.execute(statement)
    if _schema_rows(con) != _expected_schema_rows():
        raise SecurityStoreError("approval schema creation mismatch")


def approval_schema_ready(con: sqlite3.Connection) -> bool:
    """请求路径上的轻量检查：两张附加表都在。完整比对只在 initialize() 做。"""
    found = {row[0] for row in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN (?,?)", _APPROVAL_TABLES)}
    return found == set(_APPROVAL_TABLES)


def _event(con, approval_id, action, actor_kind, actor_id, reason_code, *,
           request_id=None, details=None, now) -> None:
    con.execute(
        "INSERT INTO approval_events(approval_id,action,actor_kind,actor_id,reason_code,"
        "request_id,details_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
        (approval_id, action, actor_kind, actor_id, reason_code, request_id,
         _json(details or {}), now))


_COLUMNS = ("approval_id", "review_request_id", "review_event_id", "scope_id",
            "principal_id", "adapter_id", "source_id", "operation_id", "tool_name",
            "resource", "parameter_sha256", "policy_version", "policy_fingerprint",
            "risk_level", "reason_code", "reason", "state", "created_at", "expires_at",
            "decided_at", "decided_by", "decision_note", "consumed_at",
            "consumed_request_id")
_SELECT = "SELECT " + ",".join(_COLUMNS) + " FROM approval_requests"


def _row(con, approval_id) -> dict | None:
    row = con.execute(_SELECT + " WHERE approval_id=?", (approval_id,)).fetchone()
    return dict(zip(_COLUMNS, row)) if row else None


def _ttl(value, default) -> float:
    ttl = default if value is None else value
    if type(ttl) not in (int, float) or not math.isfinite(ttl) or not 0 < ttl <= MAX_TTL_SECONDS:
        raise ValueError("invalid ttl")
    return float(ttl)


# --- 创建待审记录 -------------------------------------------------------------

def create_pending_approval(store, *, review_request_id: str, review_event_id: str | None,
                            operation_context, tool_name: str, resource: str | None,
                            decision_details: dict, ttl_seconds: float | None = None) -> str:
    """为一个已落库为 ``review``/``BLOCKED`` 的请求创建 ``PENDING`` 审批。

    独立的短事务：此时原请求已经是不可执行的终态，创建失败只意味着
    "没有审批入口"，不会让任何东西执行（失败即拒绝）。同一请求重复调用
    得到同一编号，不会产生第二条记录。
    """
    from operation_identity import fingerprint, is_issued
    from sqlite_store import SecurityStoreError
    if not is_issued(operation_context):
        raise SecurityStoreError("trusted operation required")
    op = operation_context
    if op.parameter_sha256 != fingerprint(tool_name, resource) or op.operation_kind != tool_name:
        raise SecurityStoreError("operation binding mismatch")
    if type(decision_details) is not dict or decision_details.get("decision") != "review":
        raise SecurityStoreError("only review decisions create approvals")
    policy_fp = decision_details.get("policy_fingerprint")
    if type(policy_fp) is not str or len(policy_fp) != 64:
        raise SecurityStoreError("decision lacks policy fingerprint")
    approval_id = approval_id_for_request(review_request_id)
    ttl = _ttl(ttl_seconds, DEFAULT_PENDING_TTL_SECONDS)
    reason = str(decision_details.get("reason") or "工具策略要求: review")[:200]
    with store._connection(write=True) as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            raise ApprovalStoreUnavailable("approval tables missing")
        now = _now()
        request = con.execute("SELECT decision,state,event_id FROM security_requests WHERE request_id=?",
                              (review_request_id,)).fetchone()
        if request is None or request[0] != "review" or request[1] != "BLOCKED" \
                or request[2] != review_event_id:
            raise SecurityStoreError("review request missing or not blocked")
        existing = _row(con, approval_id)
        if existing is not None:
            if (existing["review_request_id"], existing["scope_id"], existing["parameter_sha256"]) != (
                    review_request_id, op.scope_id, op.parameter_sha256):
                raise SecurityStoreError("conflicting approval record")
            return approval_id
        con.execute(
            "INSERT INTO approval_requests(approval_id,record_version,review_request_id,"
            "review_event_id,scope_id,principal_id,adapter_id,source_id,operation_id,tool_name,"
            "resource,parameter_sha256,policy_version,policy_fingerprint,risk_level,reason_code,"
            "reason,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (approval_id, APPROVAL_RECORD_VERSION, review_request_id, review_event_id,
             op.scope_id, op.principal_id, op.adapter_id, op.source_id, op.operation_id,
             tool_name, resource, op.parameter_sha256,
             str(decision_details.get("policy_version", "")), policy_fp,
             decision_details.get("risk_level"), str(decision_details.get("reason_code", "")),
             reason, "PENDING", now, now + ttl))
        _event(con, approval_id, "PENDING", "agent", op.principal_id, "APPROVAL_PENDING",
               request_id=review_request_id, details={"expires_at": now + ttl}, now=now)
    return approval_id


# --- 执行时校验与消费（在 register_and_claim_operation 的事务内） ---------------

class ApprovalGuard:
    """在请求登记事务内校验并消费审批；不可跨事务复用。

    ``check(con)`` 在插入任何请求行之前调用：返回 None 表示通过，否则返回
    原因码（大写）。被拒时它写下的状态转换（过期、作废）与审计会随事务提交。
    ``consume(con)`` 只在本请求成为业务操作 leader、即将申领执行时调用；
    条件更新失败即抛错，整个事务回滚，什么也不执行。
    """

    def __init__(self, approval_id: str, operation_context, *, tool_name: str,
                 resource: str | None, policy_fingerprint: str, request_id: str):
        self.approval_id = approval_id
        self._op = operation_context
        self._tool = tool_name
        self._resource = resource
        self._policy = policy_fingerprint
        self._request_id = request_id
        self._now: float | None = None
        self._checked = False
        self.approver: str | None = None

    def _reject(self, con, code, *, mutate=None, record=True):
        now = self._now
        if mutate is not None:
            con.execute("UPDATE approval_requests SET state=? WHERE approval_id=?",
                        (mutate, self.approval_id))
            _event(con, self.approval_id, mutate, "system", None, code,
                   request_id=self._request_id, now=now)
        if record:
            _event(con, self.approval_id, "CONSUME_REJECTED", "agent", self._op.principal_id,
                   code, request_id=self._request_id, now=now)
        return code

    def check(self, con) -> str | None:
        if not approval_schema_ready(con):
            return "APPROVAL_STORE_UNAVAILABLE"
        try:
            self._now = _now()
        except ApprovalStoreUnavailable:
            return "APPROVAL_STORE_UNAVAILABLE"
        if not valid_approval_id(self.approval_id):
            return "APPROVAL_NOT_FOUND"
        row = _row(con, self.approval_id)
        if row is None:
            return "APPROVAL_NOT_FOUND"
        op = self._op
        # 先比对"是谁"：别的 Agent 拿着这个编号只会被拒，不能改动别人的审批状态。
        if (row["scope_id"], row["principal_id"], row["adapter_id"], row["source_id"]) != (
                op.scope_id, op.principal_id, op.adapter_id, op.source_id):
            return self._reject(con, "APPROVAL_BINDING_MISMATCH")
        if (row["tool_name"], row["resource"], row["parameter_sha256"]) != (
                self._tool, self._resource, op.parameter_sha256) or op.operation_kind != self._tool:
            return self._reject(con, "APPROVAL_BINDING_MISMATCH")
        review = con.execute("SELECT decision,state FROM security_requests WHERE request_id=?",
                             (row["review_request_id"],)).fetchone()
        if review != ("review", "BLOCKED") or approval_id_for_request(
                row["review_request_id"]) != self.approval_id:
            return self._reject(con, "APPROVAL_INTEGRITY_ERROR")
        state = row["state"]
        if state in ("PENDING", "APPROVED") and not self._now < row["expires_at"]:
            return self._reject(con, "APPROVAL_EXPIRED", mutate="EXPIRED")
        if state != "APPROVED":
            return self._reject(con, {
                "PENDING": "APPROVAL_NOT_APPROVED", "REJECTED": "APPROVAL_DENIED",
                "CONSUMED": "APPROVAL_ALREADY_CONSUMED", "EXPIRED": "APPROVAL_EXPIRED",
                "INVALIDATED": "APPROVAL_INVALIDATED",
            }.get(state, "APPROVAL_INTEGRITY_ERROR"))
        if row["policy_fingerprint"] != self._policy:
            return self._reject(con, "APPROVAL_POLICY_CHANGED", mutate="INVALIDATED")
        self.approver = row["decided_by"]
        self._checked = True
        return None

    def consume(self, con) -> None:
        from sqlite_store import SecurityStoreError
        if not self._checked or self._now is None:
            raise SecurityStoreError("approval not checked in this transaction")
        changed = con.execute(
            "UPDATE approval_requests SET state='CONSUMED',consumed_at=?,consumed_request_id=? "
            "WHERE approval_id=? AND state='APPROVED' AND expires_at>? AND policy_fingerprint=?",
            (self._now, self._request_id, self.approval_id, self._now, self._policy)).rowcount
        if changed != 1:
            raise SecurityStoreError("approval could not be consumed")
        _event(con, self.approval_id, "CONSUMED", "agent", self._op.principal_id,
               "APPROVAL_CONSUMED", request_id=self._request_id, now=self._now)


def invalidate_for_policy(store, approval_id: str, operation_context, *, request_id: str,
                          current_decision: str) -> str:
    """当前策略已不是 ``review``（被收紧）时，作废发起方自己的审批。

    只有作用域完全匹配的审批才会被改动；别人的编号、找不到的编号原样不动。
    返回原因码。
    """
    if not valid_approval_id(approval_id):
        return "APPROVAL_NOT_FOUND"
    op = operation_context
    with store._connection(write=True) as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            return "APPROVAL_STORE_UNAVAILABLE"
        now = _now()
        row = _row(con, approval_id)
        if row is None:
            return "APPROVAL_NOT_FOUND"
        if (row["scope_id"], row["principal_id"]) != (op.scope_id, op.principal_id):
            _event(con, approval_id, "CONSUME_REJECTED", "agent", op.principal_id,
                   "APPROVAL_BINDING_MISMATCH", request_id=request_id, now=now)
            return "APPROVAL_BINDING_MISMATCH"
        if row["state"] in ("PENDING", "APPROVED"):
            con.execute("UPDATE approval_requests SET state='INVALIDATED' WHERE approval_id=?",
                        (approval_id,))
            _event(con, approval_id, "INVALIDATED", "system", None, "APPROVAL_POLICY_CHANGED",
                   request_id=request_id, details={"current_decision": current_decision}, now=now)
        _event(con, approval_id, "CONSUME_REJECTED", "agent", op.principal_id,
               "APPROVAL_POLICY_CHANGED", request_id=request_id,
               details={"current_decision": current_decision}, now=now)
    return "APPROVAL_POLICY_CHANGED"


# --- 审批人操作（CLI 使用） ---------------------------------------------------

@dataclass(frozen=True)
class ApprovalActionResult:
    code: str
    approval: dict | None = None

    @property
    def ok(self) -> bool:
        return self.code in (APPROVED, REJECTED)

    @property
    def message(self) -> str:
        return RESULT_MESSAGES.get(self.code, self.code)


def _valid_note(note) -> bool:
    return note is None or (type(note) is str and len(note) <= MAX_NOTE_CHARS
                            and all(c.isprintable() for c in note))


def _decide(store, approval_id, approver, *, target, note, ttl_seconds,
            current_policy_fingerprint) -> ApprovalActionResult:
    if not valid_approval_id(approval_id):
        return ApprovalActionResult(APPROVAL_NOT_FOUND)
    if type(approver) is not str or _PRINCIPAL.fullmatch(approver) is None:
        return ApprovalActionResult(APPROVAL_INVALID_APPROVER)
    if not _valid_note(note):
        return ApprovalActionResult(APPROVAL_INVALID_ARGUMENT)
    try:
        ttl = _ttl(ttl_seconds, DEFAULT_APPROVAL_TTL_SECONDS)
    except ValueError:
        return ApprovalActionResult(APPROVAL_INVALID_ARGUMENT)
    try:
        with store._connection(write=True) as con:
            store._require_schema(con)
            if not approval_schema_ready(con):
                return ApprovalActionResult(APPROVAL_STORE_UNAVAILABLE)
            now = _now()
            row = _row(con, approval_id)
            if row is None:
                return ApprovalActionResult(APPROVAL_NOT_FOUND)
            if approver in (row["principal_id"], row["adapter_id"]):
                # 职责分离：发起方不能批准（也不能驳回）自己的请求。记审计，不改状态。
                _event(con, approval_id, "DECISION_REFUSED", "approver", approver,
                       APPROVAL_SELF_APPROVAL_FORBIDDEN, details={"attempted": target}, now=now)
                return ApprovalActionResult(APPROVAL_SELF_APPROVAL_FORBIDDEN, row)
            allowed = ("PENDING",) if target == "APPROVED" else ("PENDING", "APPROVED")
            if row["state"] in ("PENDING", "APPROVED") and not now < row["expires_at"]:
                con.execute("UPDATE approval_requests SET state='EXPIRED' WHERE approval_id=?",
                            (approval_id,))
                _event(con, approval_id, "EXPIRED", "system", None, APPROVAL_EXPIRED, now=now)
                return ApprovalActionResult(APPROVAL_EXPIRED, _row(con, approval_id))
            if row["state"] not in allowed:
                return ApprovalActionResult(APPROVAL_NOT_PENDING, row)
            if (target == "APPROVED" and current_policy_fingerprint is not None
                    and current_policy_fingerprint != row["policy_fingerprint"]):
                con.execute("UPDATE approval_requests SET state='INVALIDATED' WHERE approval_id=?",
                            (approval_id,))
                _event(con, approval_id, "INVALIDATED", "approver", approver,
                       APPROVAL_POLICY_CHANGED, now=now)
                return ApprovalActionResult(APPROVAL_POLICY_CHANGED, _row(con, approval_id))
            if target == "APPROVED":
                con.execute(
                    "UPDATE approval_requests SET state='APPROVED',decided_at=?,decided_by=?,"
                    "decision_note=?,expires_at=? WHERE approval_id=? AND state='PENDING'",
                    (now, approver, note, now + ttl, approval_id))
                _event(con, approval_id, "APPROVED", "approver", approver, APPROVED,
                       details={"expires_at": now + ttl}, now=now)
            else:
                revoked = row["state"] == "APPROVED"
                if revoked:
                    # 撤销已批准但未使用的审批：保留原批准人，备注记录撤销人。
                    con.execute(
                        "UPDATE approval_requests SET state='REJECTED',decision_note=? "
                        "WHERE approval_id=? AND state='APPROVED'",
                        ((f"由 {approver} 撤销" + (f"：{note}" if note else ""))[:MAX_NOTE_CHARS],
                         approval_id))
                else:
                    con.execute(
                        "UPDATE approval_requests SET state='REJECTED',decided_at=?,decided_by=?,"
                        "decision_note=? WHERE approval_id=? AND state='PENDING'",
                        (now, approver, note, approval_id))
                _event(con, approval_id, "REJECTED", "approver", approver,
                       "APPROVAL_REVOKED" if revoked else REJECTED, now=now)
            return ApprovalActionResult(target, _row(con, approval_id))
    except ApprovalStoreUnavailable:
        return ApprovalActionResult(APPROVAL_STORE_UNAVAILABLE)


def approve(store, approval_id: str, approver: str, *, note: str | None = None,
            ttl_seconds: float | None = None,
            current_policy_fingerprint: str | None = None) -> ApprovalActionResult:
    """批准一条 ``PENDING`` 审批；有效期从批准时刻起算。

    ``current_policy_fingerprint`` 给出时（CLI 会给），若与发起时的策略指纹不同，
    审批直接作废，避免批准人按过期的策略上下文做决定。执行时还会再查一次。
    """
    return _decide(store, approval_id, approver, target="APPROVED", note=note,
                   ttl_seconds=ttl_seconds, current_policy_fingerprint=current_policy_fingerprint)


def reject(store, approval_id: str, approver: str, *, note: str | None = None) -> ApprovalActionResult:
    """驳回 ``PENDING`` 审批，或撤销尚未使用的 ``APPROVED`` 审批。"""
    return _decide(store, approval_id, approver, target="REJECTED", note=note,
                   ttl_seconds=None, current_policy_fingerprint=None)


def expire_stale(store) -> int:
    """把已过期但仍为 ``PENDING``/``APPROVED`` 的审批转为 ``EXPIRED``，返回条数。"""
    with store._connection(write=True) as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            raise ApprovalStoreUnavailable("approval tables missing")
        now = _now()
        ids = [r[0] for r in con.execute(
            "SELECT approval_id FROM approval_requests WHERE state IN ('PENDING','APPROVED') "
            "AND expires_at<=? ORDER BY approval_id", (now,))]
        for approval_id in ids:
            con.execute("UPDATE approval_requests SET state='EXPIRED' WHERE approval_id=? "
                        "AND state IN ('PENDING','APPROVED')", (approval_id,))
            _event(con, approval_id, "EXPIRED", "system", None, APPROVAL_EXPIRED, now=now)
    return len(ids)


# --- 只读查询（可信管理面；不要直接暴露给 Agent） ------------------------------

def get_approval(store, approval_id: str) -> dict | None:
    if not valid_approval_id(approval_id):
        return None
    with store._connection() as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            raise ApprovalStoreUnavailable("approval tables missing")
        return _row(con, approval_id)


def list_approvals(store, *, state: str | None = None, limit: int = MAX_LIST) -> list[dict]:
    if state is not None and state not in STATES:
        raise ValueError("invalid state")
    if type(limit) is not int or not 1 <= limit <= MAX_LIST:
        raise ValueError("invalid limit")
    with store._connection() as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            raise ApprovalStoreUnavailable("approval tables missing")
        sql = _SELECT + (" WHERE state=?" if state else "") + " ORDER BY created_at DESC, approval_id LIMIT ?"
        rows = con.execute(sql, ((state, limit) if state else (limit,))).fetchall()
    return [dict(zip(_COLUMNS, r)) for r in rows]


def approval_events(store, approval_id: str) -> list[dict]:
    if not valid_approval_id(approval_id):
        return []
    with store._connection() as con:
        store._require_schema(con)
        if not approval_schema_ready(con):
            raise ApprovalStoreUnavailable("approval tables missing")
        rows = con.execute(
            "SELECT event_seq,action,actor_kind,actor_id,reason_code,request_id,details_json,"
            "created_at FROM approval_events WHERE approval_id=? ORDER BY event_seq",
            (approval_id,)).fetchall()
    keys = ("event_seq", "action", "actor_kind", "actor_id", "reason_code", "request_id",
            "details", "created_at")
    return [dict(zip(keys, (*r[:6], json.loads(r[6]), r[7]))) for r in rows]
