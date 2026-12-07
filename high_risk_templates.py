"""Default high-risk operation policy template (TC260-PG-20266A 8 g / 7 d 5)).

A template is a strict JSON document with two parts:

* ``categories``: for EVERY category in ``high_risk_taxonomy`` the action
  (``review`` = 二次确认, ``restrict``, or ``deny`` = 直接阻断) and the risk
  level. ``allow`` is never accepted; a category cannot be omitted.
* ``tools``: the administrator's declaration of which registered tool belongs
  to which category. This is the ONLY way a tool gets a category. Tool names
  are never inspected to guess one (``high_risk_suggest`` only prints advice).

``apply_template`` turns a validated template into ordinary agent policies
(``agent_policies`` format) that go through the existing
``policy_loader.load_policies`` / ``policy_validator.validate_policy`` path, so
the gateway, the risk engine, the decision snapshot and the approval workflow
all see a normal policy. Each generated tool entry carries ``risk_category``,
which the validator holds to the review/high floor.

Everything here fails closed: a malformed, incomplete, oversized, duplicated
or contradictory template raises ``HighRiskTemplateError`` (a ``ValueError``)
and no partial policy is ever returned. Tools that the template does not
declare are untouched, so an unknown tool is still denied by the existing
``default_action: deny`` / ``TOOL_UNKNOWN`` rules.
"""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from types import MappingProxyType

from agent_request import valid_id
from high_risk_taxonomy import (ACTION_PRIORITY, CATEGORIES, HIGH_RISK_ACTIONS,
                                HIGH_RISK_LEVELS, RISK_PRIORITY)
from policy_loader import load_policies
from resource_authorization import RESOURCE_REQUIRED_LEGACY_TOOLS
from tool_registry import MockToolRegistry

FORMAT_VERSION = 1
MAX_TEMPLATE_BYTES = 256 * 1024
MAX_TOOLS = 1000
TEMPLATE_DIR = Path(__file__).resolve().parent / "policy_templates"
DEFAULT_TEMPLATE_PATH = TEMPLATE_DIR / "tc260_8g_default.json"

_TOP_KEYS = frozenset({"format_version", "template_id", "description", "categories", "tools"})
_TOP_REQUIRED = frozenset({"format_version", "template_id", "categories", "tools"})
_CATEGORY_KEYS = frozenset({"action", "risk_level"})
_TOOL_KEYS = frozenset({"category", "action", "risk_level", "resource_required"})


class HighRiskTemplateError(ValueError):
    """The template (or applying it) is invalid; nothing was produced."""


def _fail(message: str):
    raise HighRiskTemplateError(message)


def _strictest_action(*actions: str) -> str:
    return max(actions, key=lambda a: ACTION_PRIORITY[a])


def _highest_risk(*levels: str) -> str:
    return max(levels, key=lambda r: RISK_PRIORITY[r])


# --------------------------------------------------------------------------- parsing

def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail(f"模板 JSON 含重复键: {key!r}")
        result[key] = value
    return result


def _no_constants(name):
    _fail(f"模板 JSON 不允许 {name}")


def parse_template_bytes(data) -> dict:
    """Strict JSON: UTF-8, no BOM, no duplicate keys, no NaN/Infinity, size-capped."""
    if type(data) is not bytes:
        _fail("模板内容必须是 bytes")
    if len(data) > MAX_TEMPLATE_BYTES:
        _fail("模板文件过大")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _fail("模板不是合法 UTF-8")
    if text.startswith("\ufeff"):
        _fail("模板不允许 UTF-8 BOM")
    try:
        obj = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except HighRiskTemplateError:
        raise
    except (ValueError, RecursionError):
        _fail("模板不是合法 JSON")
    return obj


def _check_keys(obj, allowed, required, where):
    if type(obj) is not dict:
        _fail(f"{where} 必须是 JSON 对象")
    unknown = sorted(k for k in obj if k not in allowed)
    if unknown:
        _fail(f"{where} 含未知字段: {', '.join(unknown)}")
    missing = sorted(k for k in required if k not in obj)
    if missing:
        _fail(f"{where} 缺少字段: {', '.join(missing)}")


# ------------------------------------------------------------------------ validation

def validate_template(obj) -> MappingProxyType:
    """Validate a parsed template and return a normalized, read-only copy."""
    _check_keys(obj, _TOP_KEYS, _TOP_REQUIRED, "模板")
    if type(obj["format_version"]) is not int or obj["format_version"] != FORMAT_VERSION:
        _fail("format_version 必须是 1")
    if not valid_id(obj["template_id"]):
        _fail("template_id 无效")
    if "description" in obj and (type(obj["description"]) is not str or len(obj["description"]) > 2000):
        _fail("description 必须是不超过 2000 字的字符串")

    categories = obj["categories"]
    if type(categories) is not dict:
        _fail("categories 必须是 JSON 对象")
    unknown = sorted(k for k in categories if k not in CATEGORIES)
    if unknown:
        _fail(f"categories 含未知类别: {', '.join(unknown)}")
    missing = [k for k in CATEGORIES if k not in categories]
    if missing:
        # 8 g 的清单是一个整体：漏掉一类就等于悄悄放行它，按失败处理。
        _fail(f"categories 缺少类别: {', '.join(missing)}")
    normalized_categories = {}
    for category in CATEGORIES:
        entry = categories[category]
        _check_keys(entry, _CATEGORY_KEYS, _CATEGORY_KEYS, f"类别 {category}")
        if type(entry["action"]) is not str or entry["action"] not in HIGH_RISK_ACTIONS:
            _fail(f"类别 {category} 的 action 只能是 review、restrict 或 deny")
        if type(entry["risk_level"]) is not str or entry["risk_level"] not in HIGH_RISK_LEVELS:
            _fail(f"类别 {category} 的 risk_level 只能是 high 或 critical")
        normalized_categories[category] = MappingProxyType(
            {"action": entry["action"], "risk_level": entry["risk_level"]})

    tools = obj["tools"]
    if type(tools) is not dict:
        _fail("tools 必须是 JSON 对象")
    if len(tools) > MAX_TOOLS:
        _fail("tools 条目过多")
    normalized_tools = {}
    for name, decl in tools.items():
        if not valid_id(name):
            _fail(f"工具名称无效: {name!r}")
        _check_keys(decl, _TOOL_KEYS, {"category"}, f"工具 {name}")
        category = decl["category"]
        if type(category) is not str or category not in CATEGORIES:
            _fail(f"工具 {name} 的 category 未知")
        base = normalized_categories[category]
        action, level = base["action"], base["risk_level"]
        # 单个工具只能比所属类别更严，不能更松。
        if "action" in decl:
            if type(decl["action"]) is not str or decl["action"] not in HIGH_RISK_ACTIONS:
                _fail(f"工具 {name} 的 action 只能是 review、restrict 或 deny")
            if ACTION_PRIORITY[decl["action"]] < ACTION_PRIORITY[action]:
                _fail(f"工具 {name} 的 action 不得弱于类别 {category} 的 {action}")
            action = decl["action"]
        if "risk_level" in decl:
            if type(decl["risk_level"]) is not str or decl["risk_level"] not in HIGH_RISK_LEVELS:
                _fail(f"工具 {name} 的 risk_level 只能是 high 或 critical")
            if RISK_PRIORITY[decl["risk_level"]] < RISK_PRIORITY[level]:
                _fail(f"工具 {name} 的 risk_level 不得低于类别 {category} 的 {level}")
            level = decl["risk_level"]
        entry = {"category": category, "action": action, "risk_level": level}
        if "resource_required" in decl:
            if type(decl["resource_required"]) is not bool:
                _fail(f"工具 {name} 的 resource_required 必须是布尔值")
            if decl["resource_required"] is False and name in RESOURCE_REQUIRED_LEGACY_TOOLS:
                _fail(f"工具 {name} 是必须带资源的既有工具，不能声明 resource_required=false")
            entry["resource_required"] = decl["resource_required"]
        normalized_tools[name] = MappingProxyType(entry)

    return MappingProxyType({
        "format_version": FORMAT_VERSION,
        "template_id": obj["template_id"],
        "categories": MappingProxyType(normalized_categories),
        "tools": MappingProxyType(normalized_tools),
    })


def load_template(path=None) -> MappingProxyType:
    """Read and validate a template file (default: the shipped TC260 8 g template)."""
    target = Path(DEFAULT_TEMPLATE_PATH if path is None else path)
    try:
        with open(target, "rb") as handle:
            data = handle.read(MAX_TEMPLATE_BYTES + 1)
    except OSError:
        _fail("无法读取模板文件")
    return validate_template(parse_template_bytes(data))


def default_template_document() -> dict:
    """The shipped default as a plain dict: taxonomy defaults, no tool declarations."""
    return {
        "format_version": FORMAT_VERSION,
        "template_id": "tc260-8g-default",
        "categories": {c: {"action": v["default_action"], "risk_level": v["default_risk_level"]}
                       for c, v in CATEGORIES.items()},
        "tools": {},
    }


# -------------------------------------------------------------------------- applying

def _thaw(value):
    if isinstance(value, (dict, MappingProxyType)):
        return {k: _thaw(v) for k, v in value.items()}
    return value


def _as_template(template):
    # Always re-validate: a read-only mapping is not proof that it was checked.
    if type(template) is MappingProxyType:
        return validate_template(_thaw(template))
    if type(template) is dict:
        return validate_template(template)
    if isinstance(template, (str, Path)):
        return load_template(template)
    _fail("模板对象无效")


def apply_template(template, *, agents, base_policies=None, registry=None) -> dict:
    """Return NEW validated agent policies with the template's tool declarations added.

    ``agents``: explicit, non-empty list of agent IDs that receive the template.
    ``registry``: the host's ``MockToolRegistry``. When given, every declared
    tool must be registered there and ``resource_required`` must agree with the
    registry definition. ``base_policies`` defaults to ``AGENT_POLICIES`` and
    is never mutated. An existing tool entry is merged strictest-wins; a
    template can tighten an existing tool but never loosen it.
    """
    checked = _as_template(template)
    if registry is not None and not isinstance(registry, MockToolRegistry):
        _fail("registry 必须是 MockToolRegistry")
    if (type(agents) not in (list, tuple) or not agents
            or any(type(a) is not str or not a for a in agents) or len(set(agents)) != len(agents)):
        _fail("agents 必须是不重复的非空 Agent ID 列表")
    try:
        policies = deepcopy(load_policies(base_policies))
    except (ValueError, TypeError) as error:
        raise HighRiskTemplateError(f"基础策略无效: {error}") from None
    for agent_id in agents:
        if agent_id not in policies:
            _fail(f"基础策略中没有 Agent {agent_id}")

    for name, decl in checked["tools"].items():
        required = decl.get("resource_required")
        if registry is not None:
            definition = registry.get(name)
            if definition is None:
                _fail(f"工具 {name} 未在工具注册表登记")
            if required is None:
                required = definition.requires_resource
            elif required is not definition.requires_resource:
                _fail(f"工具 {name} 的 resource_required 与注册表不一致")
        if required is None:
            required = True  # fail closed: a resource must be named and allow-listed
        for agent_id in agents:
            tools = policies[agent_id]["tools"]
            entry = {"risk_level": decl["risk_level"], "action": decl["action"],
                     "risk_action": decl["action"], "resource_required": required,
                     "risk_category": decl["category"]}
            existing = tools.get(name)
            if existing is not None:
                if existing.get("risk_category", decl["category"]) != decl["category"]:
                    _fail(f"Agent {agent_id} 的工具 {name} 已声明为其他类别")
                if existing.get("resource_required", required) is not required:
                    _fail(f"Agent {agent_id} 的工具 {name} 的 resource_required 与模板冲突")
                entry["action"] = _strictest_action(existing["action"], entry["action"])
                entry["risk_action"] = _strictest_action(existing.get("risk_action", "allow"),
                                                         entry["risk_action"])
                entry["risk_level"] = _highest_risk(existing["risk_level"], entry["risk_level"])
            tools[name] = entry

    try:
        return load_policies(policies)
    except (ValueError, TypeError) as error:
        raise HighRiskTemplateError(f"生成的策略未通过校验: {error}") from None


def high_risk_tools(policies, agent_id) -> dict:
    """Read back {tool_name: category} for an agent from validated policies."""
    checked = load_policies(policies)
    agent = checked.get(agent_id) if type(agent_id) is str else None
    if agent is None:
        return {}
    return {name: cfg["risk_category"] for name, cfg in agent["tools"].items()
            if "risk_category" in cfg}
