"""Local-only trusted enrollment; NOT real remote Agent authentication.

Enrollment occurs in trusted application startup, not from Agent request data.
A token proves object possession within this demo process only, not OS identity.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from agent_request import valid_id


@dataclass(frozen=True)
class LocalAgentBinding:
    adapter_id: str
    principal_id: str
    source_id: str
    mode: str = "local_simulation"


class LocalBindingProvider:
    def __init__(self):
        self._bindings: dict[object, LocalAgentBinding] = {}
        self._registered: set[str] = set()
        # enroll() is check-then-insert on _registered; without a lock two
        # threads can both enroll the same adapter_id and get two bindings.
        self._lock = threading.Lock()

    def enroll(self, *, adapter_id: str, principal_id: str, source_id: str) -> object:
        if not all(valid_id(v) for v in (adapter_id, principal_id, source_id)):
            raise ValueError("invalid local enrollment")
        with self._lock:
            if adapter_id in self._registered:
                raise ValueError("adapter already enrolled")
            token = object()
            self._bindings[token] = LocalAgentBinding(adapter_id, principal_id, source_id)
            self._registered.add(adapter_id)
        return token

    def resolve(self, token: object) -> LocalAgentBinding | None:
        try:
            return self._bindings.get(token)
        except TypeError:
            return None
