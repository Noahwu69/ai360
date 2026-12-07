"""Reviewed, frozen tool names. Never resolves code paths from Agent input.

A definition without ``executor`` uses the text-only mock. Trusted host code
may attach an opt-in real executor (``tool_executor.ToolExecutor``) to a
definition at startup, e.g. via ``sandboxed_fs.sandboxed_fs_tools``; the
Agent can never choose or supply one.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from agent_request import valid_id
from tool_executor import ToolExecutor


@dataclass(frozen=True)
class MockToolDefinition:
    name: str
    requires_resource: bool = True
    executor: ToolExecutor | None = None


class MockToolRegistry:
    def __init__(self, definitions: tuple[MockToolDefinition, ...]):
        names = {}
        for definition in definitions:
            if (not isinstance(definition, MockToolDefinition)
                or not valid_id(definition.name) or type(definition.requires_resource) is not bool
                or definition.name in names):
                raise ValueError("invalid or duplicate tool definition")
            executor = definition.executor
            if executor is not None and (
                    not isinstance(executor, ToolExecutor) or not executor.check_binding(definition.name)
                    or definition.requires_resource is not True):
                raise ValueError("invalid tool executor binding")
            names[definition.name] = definition
        self._definitions = MappingProxyType(names)

    def get(self, name: str) -> MockToolDefinition | None:
        if type(name) is not str:
            return None
        return self._definitions.get(name)


def default_mock_tools() -> MockToolRegistry:
    # Existing controlled_executor.simulate_operation is a text-only mock.
    return MockToolRegistry((MockToolDefinition("read_file"), MockToolDefinition("search_knowledge"),
                             MockToolDefinition("execute_action")))
