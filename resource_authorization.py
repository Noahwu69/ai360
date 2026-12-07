"""Shared deterministic resource contract for the local simulated security core.

An optional resource is not an unscoped resource permission. If supplied, it
must always name an allowed resource. No actual file or network access occurs.

Matching is an exact comparison of CANONICAL names (see resource_canonical):
a request resource that is not already in its single canonical spelling is
denied as RESOURCE_NOT_CANONICAL rather than rewritten, and policy entries are
held to the same rule, so one resource can never be authorised under several
spellings that a reviewer, the audit log or an executor might read differently.
"""
from resource_canonical import is_canonical_resource

RESOURCE_REQUIRED_LEGACY_TOOLS = frozenset({'read_file', 'search_knowledge'})
RESOURCE_OPTIONAL_LEGACY_TOOLS = frozenset({'execute_action'})


def resource_rejection(tool_name, tool_policy, allowed_resources, resource):
    """Return (stable reason code, explanation), or None when valid.

    Use only after policy validation. This function never grants tool/action
    permission by itself; it handles only resource validation.
    """
    required = tool_policy.get('resource_required')
    if tool_name in RESOURCE_REQUIRED_LEGACY_TOOLS:
        required = True  # historic protected tools cannot weaken resource checks
    elif required is None:
        required = tool_name not in RESOURCE_OPTIONAL_LEGACY_TOOLS

    if resource is None:
        if required:
            return ('RESOURCE_MISSING', '缺少有效资源')
        return None

    # Exact str only: a subclass can override __eq__/__hash__ and would
    # otherwise "match" any allow-list entry.
    if type(resource) is not str or not resource:
        return ('RESOURCE_INVALID', '资源类型无效')
    if not is_canonical_resource(resource):
        return ('RESOURCE_NOT_CANONICAL', '资源名称不是规范形式')
    # Defence in depth for callers that bypass policy validation: only exact,
    # canonical str entries can ever match, compared with str.__eq__.
    if type(allowed_resources) not in (list, tuple) or not any(
            type(entry) is str and str.__eq__(entry, resource) is True
            and is_canonical_resource(entry)
            for entry in allowed_resources):
        return ('RESOURCE_UNAUTHORIZED', '资源未授权')
    return None
