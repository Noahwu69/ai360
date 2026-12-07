# AI 360 - Policy Validator
# Day 9: 安全策略校验模块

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
        isinstance(r, str) and bool(r)
        for r in resources
    ):
        return False, "资源名称必须是非空字符串"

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

        # TC260-PG-20266A 8 g 高风险操作：类别只能由管理员显式声明（不按工具名猜测）。
        # 一旦声明，动作只能是二次确认（review）或更严，风险等级不得低于 high；
        # 这条下限对任何来源的策略都生效，不只是模板生成的策略。
        if "risk_category" in config:
            from high_risk_taxonomy import HIGH_RISK_ACTIONS, is_category, meets_floor
            if not is_category(config["risk_category"]):
                return False, f"{tool_name} 的 risk_category 未知"
            if not meets_floor(config["action"], config["risk_level"]):
                return False, f"{tool_name} 属于高风险操作类别，动作不得弱于 review，风险等级不得低于 high"
            if "risk_action" in config and config["risk_action"] not in HIGH_RISK_ACTIONS:
                return False, f"{tool_name} 属于高风险操作类别，risk_action 不得弱于 review"

    return True, "策略结构有效"
