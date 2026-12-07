"""TC260-PG-20266A 8 g high-risk operation taxonomy (pure data, no imports).

Each category comes from the clause text of TC260-PG-20266A (v1.0-202607)
8 g), which 7 d 5) ("高风险操作拦截与管理") points to:

    "应提前建立高风险操作清单，并通过智能体安全机制进行管理，对清单内操作
    实行二次确认或直接阻断，高风险操作包括但不限于：停止与停用系统服务、
    终止进程、格式化或复写磁盘、批量删除、权限修改、密钥更改、开放端口、
    修改防火墙规则、修改系统设置、访问密码管理器等。宜根据智能体使用目的，
    将涉及转账、支付等影响个人财产安全的操作列入高风险操作清单。"

"二次确认" maps to the existing policy action ``review`` and "直接阻断" maps to
``deny``. A category can never be ``allow``: that floor is enforced by
``policy_validator.validate_policy`` for every tool policy that declares a
``risk_category``, not only for tools that came from a template.

A tool is placed in a category ONLY by an administrator's explicit
declaration. Nothing in the decision path looks at tool names; the keyword
helper in ``high_risk_suggest`` is advisory and never consulted by policy code.

This module is deliberately import-free so policy validation can use it
without creating an import cycle.
"""
from __future__ import annotations

from types import MappingProxyType

CLAUSE = "TC260-PG-20266A 8 g（含 7 d 5)）"

# action priority mirrors decision_resolver._PRIORITY (strictest wins).
ACTION_PRIORITY = MappingProxyType({"allow": 0, "review": 1, "restrict": 2, "deny": 3})
RISK_PRIORITY = MappingProxyType({"low": 0, "medium": 1, "high": 2, "critical": 3})

# The weakest action and risk level any high-risk category may carry.
ACTION_FLOOR = "review"
RISK_FLOOR = "high"
HIGH_RISK_ACTIONS = frozenset(a for a, p in ACTION_PRIORITY.items()
                              if p >= ACTION_PRIORITY[ACTION_FLOOR])
HIGH_RISK_LEVELS = frozenset(r for r, p in RISK_PRIORITY.items()
                             if p >= RISK_PRIORITY[RISK_FLOOR])


def _category(label, clause_text, basis, action, risk_level):
    return MappingProxyType({
        "label": label,               # 中文名称，照抄条款用词
        "clause_text": clause_text,   # 条款原文片段
        "basis": basis,               # "应"（8 g 正文清单）或 "宜"（转账、支付）
        "default_action": action,     # 默认模板动作：review=二次确认，deny=直接阻断
        "default_risk_level": risk_level,
    })


CATEGORIES = MappingProxyType({
    "stop_service": _category(
        "停止与停用系统服务", "停止与停用系统服务", "应", "review", "high"),
    "terminate_process": _category(
        "终止进程", "终止进程", "应", "review", "high"),
    "disk_format_overwrite": _category(
        "格式化或复写磁盘", "格式化或复写磁盘", "应", "deny", "critical"),
    "bulk_delete": _category(
        "批量删除", "批量删除", "应", "review", "critical"),
    "permission_change": _category(
        "权限修改", "权限修改", "应", "review", "high"),
    "credential_change": _category(
        "密钥更改", "密钥更改", "应", "review", "critical"),
    "open_port": _category(
        "开放端口", "开放端口", "应", "review", "high"),
    "firewall_rule_change": _category(
        "修改防火墙规则", "修改防火墙规则", "应", "review", "critical"),
    "system_settings_change": _category(
        "修改系统设置", "修改系统设置", "应", "review", "high"),
    "password_manager_access": _category(
        "访问密码管理器", "访问密码管理器", "应", "deny", "critical"),
    "payment_transfer": _category(
        "转账、支付", "涉及转账、支付等影响个人财产安全的操作", "宜", "deny", "critical"),
})

CATEGORY_IDS = tuple(CATEGORIES)


def is_category(value) -> bool:
    return type(value) is str and value in CATEGORIES


def label_for(category: str) -> str:
    return CATEGORIES[category]["label"]


def meets_floor(action, risk_level) -> bool:
    """True when (action, risk_level) is at least as strict as any category allows."""
    return (type(action) is str and action in HIGH_RISK_ACTIONS
            and type(risk_level) is str and risk_level in HIGH_RISK_LEVELS)
