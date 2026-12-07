# AI 360 - Security Decision Engine
# Day 10: 统一安全决策引擎（资源权限版）

from policy_loader import load_policies
from resource_authorization import resource_rejection


def make_decision(
    agent_id,
    tool_name,
    policies=None,
    resource=None
):
    # 1. 加载并验证策略
    try:
        policies = load_policies(policies)
    except (ValueError, TypeError):
        return {
            "decision": "deny",
            "reason": "策略加载或校验失败"
        }

    # 2. 检查 Agent 身份
    if not isinstance(agent_id, str):
        return {
            "decision": "deny",
            "reason": "Agent ID 类型无效"
        }

    if agent_id not in policies:
        return {
            "decision": "deny",
            "reason": "未知 Agent"
        }

    agent_policy = policies[agent_id]

    # 3. 检查 Agent 是否启用
    if not agent_policy["enabled"]:
        return {
            "decision": "deny",
            "reason": "Agent 已禁用"
        }

    # 4. 检查工具名称
    if not isinstance(tool_name, str):
        return {
            "decision": "deny",
            "reason": "工具名称类型无效"
        }

    tool_policy = agent_policy["tools"].get(tool_name)

    if tool_policy is None:
        return {
            "decision": "deny",
            "reason": "工具不在策略范围内"
        }

    # 5. 先检查工具处理动作
    action = tool_policy["action"]
    risk_level = tool_policy["risk_level"]

    if action != "allow":
        reason = f"工具策略要求: {action}"
        if "risk_category" in tool_policy:
            # 已通过校验的管理员声明类别；只用于说明原因，不参与判定。
            from high_risk_taxonomy import CLAUSE, label_for
            reason = (f"高风险操作（{label_for(tool_policy['risk_category'])}，"
                      f"{CLAUSE}）: {action}")
        return {
            "decision": action,
            "reason": reason,
            "risk_level": risk_level
        }

    # 6. 统一资源授权：可选不等于可以访问任意资源。
    rejection = resource_rejection(
        tool_name, tool_policy, agent_policy["allowed_resources"], resource
    )
    if rejection is not None:
        _, reason = rejection
        return {
            "decision": "deny",
            "reason": reason,
            "risk_level": risk_level
        }

    # 7. 所有检查通过
    return {
        "decision": "allow",
        "reason": "工具和资源策略检查通过",
        "risk_level": risk_level
    }


if __name__ == "__main__":

    # 正常测试
    result = make_decision(
        "Assistant-001",
        "read_file",
        resource="demo_files/guide.txt"
    )
    print("正常测试:", result)
    assert result["decision"] == "allow"

    # 越权资源测试
    result = make_decision(
        "Assistant-001",
        "read_file",
        resource="demo_files/secret.txt"
    )
    print("越权测试:", result)
    assert result["decision"] == "deny"

    # 缺少资源测试
    result = make_decision(
        "Assistant-001",
        "read_file"
    )
    print("缺少资源测试:", result)
    assert result["decision"] == "deny"

    # 禁止工具测试
    result = make_decision(
        "Assistant-001",
        "execute_action"
    )
    print("禁止工具测试:", result)
    assert result["decision"] == "deny"

    print("Day 10 任务 3：全部测试通过")
