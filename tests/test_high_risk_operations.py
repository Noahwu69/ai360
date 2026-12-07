"""TC260-PG-20266A 8 g（含 7 d 5)）高风险操作默认模板测试。

覆盖：模板可加载并通过策略校验；11 个类别每类至少一条测试（判定 + 网关
端到端）；类别只来自管理员声明，不按工具名猜测；未声明工具仍默认拒绝；
畸形模板一律失败即拒绝；校验器对任何声明了 risk_category 的策略强制
review/high 下限；命令行校验工具。
"""
from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

import agent_policies
import high_risk_cli
import high_risk_templates as hrt
from agent_request import AgentIntent
from high_risk_taxonomy import CATEGORIES, CATEGORY_IDS
from policy_loader import load_policies
from policy_snapshot import capture_policy_snapshot
from policy_validator import validate_policy
from risk_engine import evaluate_risk
from security_decision_service import evaluate_security_request
from security_engine import make_decision
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway
from tool_registry import MockToolDefinition, MockToolRegistry

ROOT = Path(__file__).resolve().parents[1]
AGENT = "Assistant-001"
RESOURCE = "ops/target-1"
EXAMPLE = ROOT / "policy_templates" / "tc260_8g_example.json"
# 示例模板里每个类别对应的演示工具（工具名不含任何可被"猜"的信息也可以，见下）。
EXAMPLE_TOOL = {
    "stop_service": "svc_stop", "terminate_process": "proc_kill",
    "disk_format_overwrite": "disk_format", "bulk_delete": "files_bulk_delete",
    "permission_change": "acl_set", "credential_change": "api_key_rotate",
    "open_port": "port_open", "firewall_rule_change": "fw_rule_add",
    "system_settings_change": "sysctl_set", "password_manager_access": "vault_read",
    "payment_transfer": "pay_transfer",
}
EXPECTED_DEFAULT = {
    "stop_service": "review", "terminate_process": "review", "disk_format_overwrite": "deny",
    "bulk_delete": "review", "permission_change": "review", "credential_change": "review",
    "open_port": "review", "firewall_rule_change": "review", "system_settings_change": "review",
    "password_manager_access": "deny", "payment_transfer": "deny",
}


def default_doc():
    return json.loads((ROOT / "policy_templates" / "tc260_8g_default.json").read_text("utf-8"))


def declare(doc, tool, category, **extra):
    doc = deepcopy(doc)
    doc["tools"][tool] = {"category": category, **extra}
    return doc


def policies_with(doc, *, resources=(RESOURCE,)):
    policies = hrt.apply_template(doc, agents=[AGENT])
    policies[AGENT]["allowed_resources"].extend(resources)
    return load_policies(policies)


def decide(policies, tool, resource=RESOURCE):
    return evaluate_security_request(AGENT, tool, resource, permission_checker=make_decision,
                                     policies=policies)


# ------------------------------------------------------------- template loads & validates

def test_taxonomy_matches_clause_list():
    labels = [c["label"] for c in CATEGORIES.values()]
    assert labels == ["停止与停用系统服务", "终止进程", "格式化或复写磁盘", "批量删除", "权限修改",
                      "密钥更改", "开放端口", "修改防火墙规则", "修改系统设置", "访问密码管理器",
                      "转账、支付"]
    assert [c["basis"] for c in CATEGORIES.values()].count("宜") == 1
    assert CATEGORIES["payment_transfer"]["basis"] == "宜"


def test_shipped_default_template_loads_and_matches_taxonomy_defaults():
    template = hrt.load_template()
    assert template["template_id"] == "tc260-8g-default"
    assert set(template["categories"]) == set(CATEGORY_IDS)
    assert {c: v["action"] for c, v in template["categories"].items()} == EXPECTED_DEFAULT
    assert all(v["action"] != "allow" for v in template["categories"].values())
    assert dict(template["tools"]) == {}
    for cid, value in template["categories"].items():
        assert value["action"] == CATEGORIES[cid]["default_action"]
        assert value["risk_level"] == CATEGORIES[cid]["default_risk_level"]
    # 文件与代码中的默认值一致，防止两处默认悄悄分叉。
    doc = default_doc()
    assert doc["categories"] == hrt.default_template_document()["categories"]


def test_example_template_applies_and_passes_policy_validation():
    before = deepcopy(agent_policies.AGENT_POLICIES)
    policies = hrt.apply_template(EXAMPLE, agents=[AGENT])
    assert agent_policies.AGENT_POLICIES == before          # base never mutated
    assert load_policies(policies) is policies
    ok, message = validate_policy(AGENT, policies[AGENT])
    assert ok, message
    assert policies[AGENT]["default_action"] == "deny"
    assert hrt.high_risk_tools(policies, AGENT) == {t: c for c, t in EXAMPLE_TOOL.items()}
    # 既有工具保持原样。
    for name, cfg in agent_policies.AGENT_POLICIES[AGENT]["tools"].items():
        assert policies[AGENT]["tools"][name] == cfg


def test_existing_policy_fingerprint_unchanged_without_risk_category():
    _, _, _, text = capture_policy_snapshot(AGENT)
    assert "risk_category" not in text


def test_example_template_decisions():
    policies = policies_with(json.loads(EXAMPLE.read_text("utf-8")))
    expected = {**EXPECTED_DEFAULT, "system_settings_change": "deny"}  # 示例里单独收紧
    assert {c: decide(policies, t).decision for c, t in EXAMPLE_TOOL.items()} == expected


def test_template_is_revalidated_even_when_passed_as_readonly_mapping():
    template = hrt.load_template(EXAMPLE)
    assert hrt.apply_template(template, agents=[AGENT])[AGENT]["tools"]["proc_kill"]["action"] == "review"


# ---------------------------------------------------------------- every category (≥1 each)

@pytest.mark.parametrize("category", CATEGORY_IDS)
def test_each_category_default_decision(category):
    tool = EXAMPLE_TOOL[category]
    policies = policies_with(declare(default_doc(), tool, category))
    decision = decide(policies, tool)
    assert decision.decision == EXPECTED_DEFAULT[category] != "allow"
    assert decision.risk_level == CATEGORIES[category]["default_risk_level"]
    snapshot = json.loads(decision.policy_snapshot)
    assert snapshot["agent_policy"]["tools"][tool]["risk_category"] == category
    legacy = make_decision(AGENT, tool, policies=policies, resource=RESOURCE)
    assert CATEGORIES[category]["label"] in legacy["reason"]
    assert "8 g" in legacy["reason"]


@pytest.mark.parametrize("category", CATEGORY_IDS)
def test_each_category_enforced_end_to_end_through_gateway(category, tmp_path, monkeypatch):
    tool = "opaque_tool_x"  # 名字不提示任何类别：类别只来自声明
    policies = policies_with(declare(default_doc(), tool, category))
    monkeypatch.setitem(agent_policies.AGENT_POLICIES, AGENT, policies[AGENT])
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gateway = ToolGateway(store=store, tools=MockToolRegistry((MockToolDefinition(tool),)))
    adapter = gateway.enroll_local_agent(adapter_id="adp-1", principal_id=AGENT, source_id="src-1")
    operation = gateway.register_local_operation(adapter, operation_id="op-1", tool_name=tool,
                                                 resource=RESOURCE)
    result = adapter.submit(AgentIntent("c-1", tool, RESOURCE), operation=operation)
    assert result.decision == EXPECTED_DEFAULT[category]
    assert result.executed is False and result.execution_outcome == "not_executed"
    assert result.audit_saved is True
    with sqlite3.connect(store.path) as con:
        details = [json.loads(r[0]) for r in con.execute("SELECT details_json FROM audit_records")]
    assert any(f'"risk_category":"{category}"' in d.get("policy_snapshot", "") for d in details)


def test_review_category_can_be_set_to_deny_and_tool_can_only_tighten():
    doc = default_doc()
    doc["categories"]["stop_service"]["action"] = "deny"
    assert decide(policies_with(declare(doc, "svc_x", "stop_service")), "svc_x").decision == "deny"
    doc = declare(default_doc(), "svc_y", "stop_service", action="deny", risk_level="critical")
    decision = decide(policies_with(doc), "svc_y")
    assert (decision.decision, decision.risk_level) == ("deny", "critical")


def test_template_tightens_existing_tool_but_never_loosens():
    base = deepcopy(agent_policies.AGENT_POLICIES)
    base[AGENT]["tools"]["execute_action"] = {"risk_level": "high", "action": "deny"}
    base[AGENT]["tools"]["search_knowledge"] = {"risk_level": "low", "action": "allow"}
    doc = declare(declare(default_doc(), "execute_action", "stop_service"),
                  "search_knowledge", "bulk_delete")
    policies = hrt.apply_template(doc, agents=[AGENT], base_policies=base)
    tools = policies[AGENT]["tools"]
    assert tools["execute_action"]["action"] == "deny"          # 原来更严，保留
    assert tools["search_knowledge"]["action"] == "review"      # 原来 allow，收紧
    assert tools["search_knowledge"]["risk_level"] == "critical"


# ---------------------------------------------- declaration, not name guessing; unknown tool

def test_undeclared_tool_with_high_risk_name_is_still_unknown_and_denied():
    policies = policies_with(default_doc())
    for name in ("kill_process", "format_disk", "transfer_money", "open_port"):
        assert name not in policies[AGENT]["tools"]
        assert make_decision(AGENT, name, policies=policies, resource=RESOURCE) == {
            "decision": "deny", "reason": "工具不在策略范围内"}
        assert evaluate_risk(AGENT, name, RESOURCE, policies=policies).rule_id == "TOOL_UNKNOWN"
        assert decide(policies, name).decision == "deny"


def test_innocuous_name_declared_high_risk_follows_declaration():
    policies = policies_with(declare(default_doc(), "read_notes", "payment_transfer"))
    assert decide(policies, "read_notes").decision == "deny"


def test_unknown_tool_default_deny_unchanged_after_template(tmp_path, monkeypatch):
    policies = policies_with(json.loads(EXAMPLE.read_text("utf-8")))
    assert decide(policies, "never_declared_tool").decision == "deny"
    assert decide(policies, "never_declared_tool").reason_code in ("TOOL_UNKNOWN", "POLICY_DENY")
    monkeypatch.setitem(agent_policies.AGENT_POLICIES, AGENT, policies[AGENT])
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gateway = ToolGateway(store=store, tools=MockToolRegistry((MockToolDefinition("proc_kill"),)))
    adapter = gateway.enroll_local_agent(adapter_id="adp-1", principal_id=AGENT, source_id="src-1")
    result = adapter.submit(AgentIntent("c-1", "never_declared_tool", RESOURCE), operation=None)
    assert (result.decision, result.reason_code, result.executed) == ("deny", "UNKNOWN_TOOL", False)


def test_policy_code_never_imports_the_suggestion_helper():
    code = ("import sys, high_risk_templates, policy_validator, security_engine, risk_engine;"
            "high_risk_templates.apply_template(sys.argv[1], agents=['Assistant-001']);"
            "print('high_risk_suggest' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code, str(EXAMPLE)], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == "False"


def test_registry_must_contain_declared_tools_and_agree_on_resource():
    doc = declare(default_doc(), "proc_kill", "terminate_process")
    with pytest.raises(hrt.HighRiskTemplateError, match="未在工具注册表"):
        hrt.apply_template(doc, agents=[AGENT], registry=MockToolRegistry((MockToolDefinition("x"),)))
    registry = MockToolRegistry((MockToolDefinition("proc_kill", requires_resource=False),))
    policies = hrt.apply_template(doc, agents=[AGENT], registry=registry)
    assert policies[AGENT]["tools"]["proc_kill"]["resource_required"] is False
    with pytest.raises(hrt.HighRiskTemplateError, match="不一致"):
        hrt.apply_template(declare(default_doc(), "proc_kill", "terminate_process",
                                   resource_required=True), agents=[AGENT], registry=registry)


# ------------------------------------------------------------- fail closed on malformed input

def _mut(fn):
    doc = default_doc()
    fn(doc)
    return doc


MALFORMED = {
    "missing_category": lambda d: d["categories"].pop("payment_transfer"),
    "unknown_category": lambda d: d["categories"].update(launch_missiles={"action": "deny",
                                                                          "risk_level": "high"}),
    "category_allow": lambda d: d["categories"]["open_port"].update(action="allow"),
    "category_unknown_action": lambda d: d["categories"]["open_port"].update(action="ask"),
    "category_low_risk": lambda d: d["categories"]["open_port"].update(risk_level="medium"),
    "category_extra_key": lambda d: d["categories"]["open_port"].update(note="x"),
    "category_missing_key": lambda d: d["categories"]["open_port"].pop("risk_level"),
    "category_not_object": lambda d: d["categories"].update(open_port="review"),
    "unknown_top_key": lambda d: d.update(tool={}),
    "missing_tools": lambda d: d.pop("tools"),
    "format_version_2": lambda d: d.update(format_version=2),
    "format_version_bool": lambda d: d.update(format_version=True),
    "bad_template_id": lambda d: d.update(template_id="bad id"),
    "bad_description": lambda d: d.update(description=1),
    "tools_list": lambda d: d.update(tools=["proc_kill"]),
    "tool_bad_name": lambda d: d["tools"].update({"../x": {"category": "open_port"}}),
    "tool_missing_category": lambda d: d["tools"].update(t1={}),
    "tool_unknown_category": lambda d: d["tools"].update(t1={"category": "nope"}),
    "tool_category_not_str": lambda d: d["tools"].update(t1={"category": ["open_port"]}),
    "tool_allow": lambda d: d["tools"].update(t1={"category": "open_port", "action": "allow"}),
    "tool_loosens": lambda d: d["tools"].update(t1={"category": "payment_transfer",
                                                    "action": "review"}),
    "tool_lowers_risk": lambda d: d["tools"].update(t1={"category": "bulk_delete",
                                                        "risk_level": "high"}),
    "tool_extra_key": lambda d: d["tools"].update(t1={"category": "open_port", "allow": True}),
    "tool_resource_not_bool": lambda d: d["tools"].update(t1={"category": "open_port",
                                                              "resource_required": "no"}),
    "legacy_tool_resource_false": lambda d: d["tools"].update(
        read_file={"category": "bulk_delete", "resource_required": False}),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_template_fails_closed(name):
    doc = _mut(MALFORMED[name])
    before = deepcopy(agent_policies.AGENT_POLICIES)
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.validate_template(doc)
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.apply_template(doc, agents=[AGENT])
    assert agent_policies.AGENT_POLICIES == before


@pytest.mark.parametrize("data", [
    b"", b"[]", b"not json", b"\xff\xfe{}", "\ufeff{}".encode("utf-8"),
    b'{"format_version": 1, "format_version": 1}', b'{"format_version": NaN}',
    b'{"a": Infinity}', b"[" * 100000,
])
def test_malformed_template_bytes_fail_closed(data):
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.validate_template(hrt.parse_template_bytes(data))


def test_oversized_or_unreadable_template_fails_closed(tmp_path):
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (hrt.MAX_TEMPLATE_BYTES + 1))
    with pytest.raises(hrt.HighRiskTemplateError, match="过大"):
        hrt.load_template(big)
    with pytest.raises(hrt.HighRiskTemplateError, match="无法读取"):
        hrt.load_template(tmp_path / "missing.json")
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.parse_template_bytes("{}")


@pytest.mark.parametrize("kwargs", [
    {"agents": []}, {"agents": "Assistant-001"}, {"agents": [AGENT, AGENT]},
    {"agents": ["Nobody-001"]}, {"agents": [AGENT], "registry": object()},
    {"agents": [AGENT], "base_policies": {AGENT: {"enabled": "yes"}}},
])
def test_apply_rejects_bad_arguments(kwargs):
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.apply_template(declare(default_doc(), "t1", "open_port"), **kwargs)


def test_apply_rejects_conflicting_existing_category():
    base = deepcopy(agent_policies.AGENT_POLICIES)
    base[AGENT]["tools"]["t1"] = {"risk_level": "high", "action": "review",
                                  "risk_category": "stop_service"}
    with pytest.raises(hrt.HighRiskTemplateError, match="其他类别"):
        hrt.apply_template(declare(default_doc(), "t1", "open_port"), agents=[AGENT],
                           base_policies=base)


def test_apply_rejects_non_template_object():
    with pytest.raises(hrt.HighRiskTemplateError):
        hrt.apply_template(42, agents=[AGENT])


# ------------------------------------------- validator floor applies to every policy source

def _hand_written(**tool):
    policy = deepcopy(agent_policies.AGENT_POLICIES[AGENT])
    policy["tools"]["t1"] = {"risk_level": "high", "action": "review",
                             "risk_category": "terminate_process", **tool}
    return {AGENT: policy}


@pytest.mark.parametrize("tool", [
    {"action": "allow"}, {"risk_level": "medium"}, {"risk_action": "allow"},
    {"risk_category": "kill"}, {"risk_category": 1}, {"risk_category": None},
])
def test_validator_rejects_weakened_high_risk_policy(tool):
    policies = _hand_written(**tool)
    ok, _ = validate_policy(AGENT, policies[AGENT])
    assert ok is False
    with pytest.raises(ValueError):
        load_policies(policies)
    assert make_decision(AGENT, "read_file", policies=policies,
                         resource="demo_files/guide.txt")["decision"] == "deny"
    with pytest.raises(ValueError):
        decide(policies, "t1")


def test_validator_accepts_hand_written_high_risk_policy():
    ok, message = validate_policy(AGENT, _hand_written(risk_action="deny")[AGENT])
    assert ok, message


# --------------------------------------------------------------------------------- CLI

def _cli(*argv):
    out = io.StringIO()
    return high_risk_cli.main(list(argv), out=out), out.getvalue()


def test_cli_validate_default_and_example():
    code, out = _cli("validate")
    assert code == 0 and "tc260-8g-default" in out
    code, out = _cli("validate", str(EXAMPLE), "--agent", AGENT)
    assert code == 0 and "11 个已声明工具" in out
    code, out = _cli("validate", str(EXAMPLE), "--registered-tool", "proc_kill")
    assert code == 1 and "未在工具注册表" in out
    tools = [a for t in EXAMPLE_TOOL.values() for a in ("--registered-tool", t)]
    assert _cli("validate", str(EXAMPLE), "--agent", AGENT, *tools)[0] == 0


def test_cli_validate_rejects_malformed(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_mut(MALFORMED["category_allow"])), "utf-8")
    code, out = _cli("validate", str(bad))
    assert code == 1 and "模板无效" in out
    assert _cli("validate", str(EXAMPLE), "--agent", "Nobody-001")[0] == 1
    assert _cli("render", str(EXAMPLE))[0] == 2
    assert _cli("bogus")[0] == 2


def test_cli_render_and_categories():
    code, out = _cli("render", str(EXAMPLE), "--agent", AGENT)
    assert code == 0
    rendered = json.loads(out)[AGENT]["tools"]
    assert set(rendered) == set(EXAMPLE_TOOL.values())
    code, out = _cli("categories")
    assert code == 0 and all(c in out for c in CATEGORY_IDS)


def test_cli_suggest_is_labelled_and_changes_nothing():
    before = deepcopy(agent_policies.AGENT_POLICIES)
    code, out = _cli("suggest", "killProcess")
    assert code == 0 and out.startswith("【仅为建议】") and "terminate_process" in out
    code, out = _cli("suggest", "do_stuff")
    assert code == 0 and "不代表该工具低风险" in out
    _, out = _cli("suggest", "x", "--description", "向指定账户转账")
    assert "payment_transfer" in out
    assert agent_policies.AGENT_POLICIES == before


def test_cli_runs_as_script():
    proc = subprocess.run([sys.executable, "high_risk_cli.py", "validate"], cwd=ROOT,
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
