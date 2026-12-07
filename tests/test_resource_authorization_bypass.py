"""Regression tests: resource matching against policy allow-lists.

These cover the bypasses / hazards found while auditing how a tool call's
resource string is compared with ``allowed_resources``:

1. A ``str`` subclass with a permissive ``__eq__`` matched ANY allow-list entry
   (type confusion in ``resource_rejection``), so the decision engine and the
   advisory permission API answered ``allow`` for arbitrary resources.
2. The policy validator accepted allow-list entries that are not in canonical
   form (``..`` traversal, absolute / drive / UNC paths, backslashes, trailing
   dots or spaces, NUL / bidi / zero-width characters, NFKC-unstable text).
   Such an entry authorises a string that a reviewer, or any downstream
   resolver, interprets as a DIFFERENT resource.
3. Requests whose resource is an alias of an allowed one must keep failing
   closed, now with an explicit ``RESOURCE_NOT_CANONICAL`` rule.
"""
from copy import deepcopy

import pytest

from agent_policies import AGENT_POLICIES
from permission_query import AgentRequest, check_agent_permission
from policy_loader import load_policies
from risk_engine import evaluate_risk
from security_decision_service import evaluate_security_request
from security_engine import make_decision

AGENT = "Assistant-001"
ALLOWED = "demo_files/guide.txt"


class _MatchesEverything(str):
    def __eq__(self, other):  # noqa: D401 - deliberately hostile
        return True

    __hash__ = str.__hash__


def _policy_with(entry):
    policies = deepcopy(AGENT_POLICIES)
    policies[AGENT]["allowed_resources"] = [entry]
    return policies


# --- 1. type confusion -------------------------------------------------------

def test_str_subclass_resource_cannot_match_allowlist_in_decision_engine():
    hostile = _MatchesEverything("/etc/shadow")
    assert make_decision(AGENT, "read_file", resource=hostile)["decision"] == "deny"


def test_str_subclass_resource_cannot_match_allowlist_in_risk_engine():
    hostile = _MatchesEverything("/etc/shadow")
    assert evaluate_risk(AGENT, "read_file", hostile).action == "deny"


def test_str_subclass_resource_denied_by_advisory_permission_api():
    hostile = _MatchesEverything("/etc/shadow")
    result = check_agent_permission(AgentRequest(AGENT, "read_file", hostile))
    assert result["decision"] == "deny"


def test_str_subclass_policy_entry_is_rejected_by_validator():
    with pytest.raises(ValueError):
        load_policies(_policy_with(_MatchesEverything(ALLOWED)))


# --- 2. non-canonical policy entries -----------------------------------------

NON_CANONICAL_ENTRIES = [
    "demo_files/../../etc/passwd",      # traversal hidden behind an allowed prefix
    "demo_files/./guide.txt",
    "demo_files//guide.txt",
    "demo_files/",                       # trailing separator
    "/etc/passwd",                       # absolute POSIX
    "C:/Windows/win.ini",                # drive letter
    "C:\\Windows\\win.ini",
    "\\\\server\\share\\secret",         # UNC
    "demo_files\\guide.txt",             # Windows separator
    "demo_files/guide.txt.",             # Win32 strips trailing dot
    "demo_files/guide.txt ",             # trailing space
    " demo_files/guide.txt",
    "demo_files/guide.txt::$DATA",       # NTFS alternate data stream
    "demo_files/NUL",                    # Windows reserved device
    "demo_files/con.txt",
    "demo_files/guide\u202etxt.exe",     # bidi override (display spoofing)
    "demo_files/gu\u200bide.txt",        # zero-width space
    "demo_files/guide.txt\x00.png",      # NUL truncation
    "demo_files/guide.txt\n",
    "\uff44emo_files/guide.txt",         # fullwidth 'd' (NFKC -> 'd')
    "demo_files/guide%2Etxt",            # percent-encoded path
    "~/secret",
    "file:///etc/passwd",
    "HTTPS://Example.com/a",
    "https://example.com:443/a",
    "https://user@example.com/a",
    "bob@Example.COM",
]


@pytest.mark.parametrize("entry", NON_CANONICAL_ENTRIES)
def test_validator_rejects_non_canonical_allow_entries(entry):
    with pytest.raises(ValueError):
        load_policies(_policy_with(entry))


@pytest.mark.parametrize("entry", NON_CANONICAL_ENTRIES)
def test_non_canonical_allow_entry_never_grants_access(entry):
    # Previously the policy loaded and an exact request for the entry was allowed.
    assert make_decision(AGENT, "read_file", policies=_policy_with(entry),
                         resource=entry)["decision"] == "deny"


CANONICAL_ENTRIES = [
    "demo_files/guide.txt",
    "knowledge/general",
    "synthetic-receiver",
    "target-a",
    "知识库/通用说明.txt",
    "reports/2026 Q4/summary.pdf",
    "https://example.com/",
    "https://example.com:8443/docs/a%20b?x=1",
    "http://127.0.0.1:8080/receive",
    "bob.smith@example.com",
]


@pytest.mark.parametrize("entry", CANONICAL_ENTRIES)
def test_canonical_entries_keep_working(entry):
    policies = load_policies(_policy_with(entry))
    assert make_decision(AGENT, "read_file", policies=policies,
                         resource=entry)["decision"] == "allow"


def test_default_policies_still_load_and_allow():
    load_policies()
    assert make_decision(AGENT, "read_file", resource=ALLOWED)["decision"] == "allow"
    assert make_decision(AGENT, "search_knowledge",
                         resource="knowledge/general")["decision"] == "allow"
    assert make_decision(AGENT, "read_file",
                         resource="demo_files/secret.txt")["decision"] == "deny"


# --- 3. aliases of an allowed resource ---------------------------------------

ALIASES = [
    "demo_files/../demo_files/guide.txt",
    "demo_files/./guide.txt",
    "./demo_files/guide.txt",
    "demo_files//guide.txt",
    "demo_files\\guide.txt",
    "demo_files/guide.txt/",
    "demo_files/guide.txt.",
    "demo_files/guide.txt::$DATA",
    "demo_files/guide%2etxt",
    "demo_files%2Fguide.txt",
    "\uff44\uff45\uff4d\uff4f_files/guide.txt",
    "demo_files/gu\u200bide.txt",
    "demo_files/guide.txt\x00",
    " demo_files/guide.txt",
    "/demo_files/guide.txt",
]


@pytest.mark.parametrize("alias", ALIASES)
def test_alias_of_allowed_resource_is_denied_as_non_canonical(alias):
    decision = evaluate_security_request(AGENT, "read_file", alias,
                                         permission_checker=make_decision)
    assert decision.decision == "deny"
    assert "RESOURCE_NOT_CANONICAL" in decision.matched_rule_ids


def test_case_variant_is_a_different_resource_and_denied():
    decision = evaluate_security_request(AGENT, "read_file", "DEMO_FILES/GUIDE.TXT",
                                         permission_checker=make_decision)
    assert decision.decision == "deny"
    assert "RESOURCE_UNAUTHORIZED" in decision.matched_rule_ids
