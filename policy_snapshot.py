"""Validated, canonical local-simulator policy snapshot for one decision.

Only fields known to the policy validator are retained. Unknown policy keys,
which may include secrets, must never be copied into decision audit records.
The SHA-256 fingerprint detects change; it is not a signature or proof of trust.
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy

from policy_loader import load_policies

POLICY_SCHEMA_VERSION = "core03-policy-schema-v1"


def capture_policy_snapshot(agent_id, policies=None):
    # The same detached, verified object is passed to both rule engines.
    checked = deepcopy(load_policies(policies))
    load_policies(checked)
    selected = checked.get(agent_id) if isinstance(agent_id, str) else None
    if selected is None:
        projection = None
    else:
        projection = {
            "enabled": selected["enabled"],
            "allowed_resources": list(selected["allowed_resources"]),
            "default_action": selected["default_action"],
            "tools": {
                name: {key: settings[key] for key in (
                    "action", "risk_level", "risk_action", "resource_required",
                    "risk_category"
                ) if key in settings}
                for name, settings in selected["tools"].items()
            },
        }
    text = json.dumps({"schema_version": POLICY_SCHEMA_VERSION,
                       "agent_id": agent_id if isinstance(agent_id, str) else None,
                       "agent_policy": projection},
                      ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return checked, POLICY_SCHEMA_VERSION, digest, text
