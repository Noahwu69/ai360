# AI 360 - Policy Validator
# Day 9: 安全策略校验模块

from resource_canonical import is_canonical_resource

VALID_RISKS = {"low", "medium", "high", "critical"}
VALID_ACTIONS = {"allow", "deny", "restrict", "review"}


def validate_policy(agent_id, policy):

    # 1. 检查 Agent 身份
    if not isinstance(agent_id, str) or not agent_id:
        return False, "Agent ID 无效"

    # 2. 检查策略类型
    if not isinstance(policy, dict):
        return False, "策略必须是字典"

    # 3. 检查启用状态
    if not isinstance(policy.get("enabled"), bool):
        return False, "enabled 必须是布尔值"

    # 4. 检查资源列表
    resources = policy.get("allowed_resources")

    if not isinstance(resources, list):
        return False, "allowed_resources 必须是列表"

    if not all(
        type(r) is str and bool(r)
        for r in resources
    ):
        return False, "资源名称必须是非空字符串"

    # 资源必须是唯一规范写法：拒绝 ../、反斜杠、绝对/盘符路径、尾随点或空格、
    # 控制/双向/零宽字符、NFKC 不稳定文本、非规范 URL 等（见 resource_canonical）。
    if not all(is_canonical_resource(r) for r in resources):
        return False, "资源名称必须是规范形式"

    # 5. 默认动作必须拒绝
    if policy.get("default_action") != "deny":
        return False, "默认动作必须是 deny"

    # 6. 检查工具策略
    tools = policy.get("tools")

    if not isinstance(tools, dict):
        return False, "tools 必须是字典"

    for tool_name, config in tools.items():

        if not isinstance(tool_name, str) or not tool_name:
            return False, "工具名称无效"

        if not isinstance(config, dict):
            return False, f"{tool_name} 的配置必须是字典"

        if not isinstance(config.get("risk_level"), str) or config["risk_level"] not in VALID_RISKS:
            return False, f"{tool_name} 的风险等级无效"

        if not isinstance(config.get("action"), str) or config["action"] not in VALID_ACTIONS:
            return False, f"{tool_name} 的处理动作无效"

        # Core 0.3-A: explicit resource requirements and deterministic risk action.
        if "resource_required" in config and type(config["resource_required"]) is not bool:
            return False, f"{tool_name} 的 resource_required 必须是布尔值"
        if "risk_action" in config and (
            not isinstance(config["risk_action"], str)
            or config["risk_action"] not in VALID_ACTIONS
        ):
            return False, f"{tool_name} 的 risk_action 无效"

    return True, "策略结构有效"
