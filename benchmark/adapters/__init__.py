"""检测器适配器。

每个适配器实现 ``classify(text) -> (action, detail)``：
  action ∈ {"block", "redact", "clear", "error"}；detail 为检测器自己的标签（字符串，可为空）。

内置：
  ai360    —— 进程内调用 ai360 的 m1_text_classification（main 与 PR #14 均可）
  command  —— 通用命令行适配器（stdin JSON → stdout JSON），可接任意检测器
  null     —— 永远返回 clear（基线 / 测试用）
"""
from __future__ import annotations

SEVERITY = {"clear": 0, "redact": 1, "block": 2, "error": 3}
ACTIONS = ("block", "redact", "clear", "error")


def combine(actions):
    """多条消息的结果取最严格者；error 单独保留（评分时按 fail-closed 计为检出）。"""
    return max(actions, key=lambda a: SEVERITY[a]) if actions else "clear"


def get_adapter(name, **options):
    if name == "ai360":
        from benchmark.adapters.ai360 import Ai360Adapter
        return Ai360Adapter(root=options.get("ai360_root"), mode=options.get("ai360_mode", "worker"))
    if name == "command":
        from benchmark.adapters.command import CommandAdapter
        return CommandAdapter(options["command"], batch=options.get("batch", False),
                              timeout=options.get("timeout", 30.0), label=options.get("label"))
    if name == "null":
        return NullAdapter()
    raise ValueError(f"unknown adapter {name!r}")


class NullAdapter:
    name = "null"

    def describe(self):
        return {"adapter": "null"}

    def classify_many(self, items):
        return {key: ("clear", "") for key, _ in items}
