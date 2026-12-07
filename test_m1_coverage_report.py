"""Tests for the M1 coverage report and the lab that feeds it.

``m1_coverage_lab`` fingerprints this file together with the sources it
verifies (``VERSION_FILES``), so the digest printed in a report names both the
code and the checks that define what "已保护" means.  The tests cover:

* the contract of ``m1_coverage_report.build_report``: a complete synthetic
  evidence set is verified, and every missing, malformed, conflicting or
  out-of-run record fails closed to "未知"/"证据不足" instead of being counted;
* the surface: identifiers are never rendered, only fixed labels, the UTC time
  and the version digest;
* the lab side: the in-process Agent and observation collectors produce
  evidence the report accepts, the browser collector does the same through the
  loopback form, and the version fingerprint covers every listed file.

Standard library only.  Run with ``python -m unittest test_m1_coverage_report``
or ``python -m pytest test_m1_coverage_report.py``.
"""
from __future__ import annotations

import dataclasses
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path
from unittest.mock import patch

import m1_coverage_lab
import m1_coverage_report
from m1_coverage_report import Evidence, build_report, render_report

RUN_ID = "m1-" + "0" * 32
VERSION = "ab" * 32
CHECKED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

SUCCEEDED = ("DECIDED", "EXECUTION_CLAIMED", "SUCCEEDED")


def _ev(control, scenario, key, **fields):
    """One record whose observed key matches its request key unless overridden."""
    fields.setdefault("observed_key", key)
    return Evidence(run_id=RUN_ID, version=VERSION, control=control, scenario=scenario,
                    request_key=key, **fields)


def complete_evidence():
    """The evidence a fully healthy lab run produces, shaped like m1_coverage_lab's output.

    Keys are synthetic and distinct per control; the browser "unknown" case uses
    the finalized UNKNOWN state and the Agent one the EXECUTING state, the two
    shapes the report accepts for an unknown result.
    """
    return [
        _ev("browser", "allow", "m1:browser-allow", decision="allow", state="SUCCEEDED",
            audit_actions=SUCCEEDED, calls=1, outcome="succeeded", receipt=True),
        _ev("browser", "deny", "m1:browser-deny", decision="deny", state="BLOCKED",
            audit_actions=("DECIDED",), calls=0, outcome="not_executed"),
        _ev("browser", "unknown", "m1:browser-unknown", decision="allow", state="UNKNOWN",
            audit_actions=("DECIDED", "EXECUTION_CLAIMED", "UNKNOWN"), calls=1, outcome="unknown"),
        _ev("browser", "replay", "m1:browser-unknown", calls=0, outcome="unknown"),
        _ev("browser", "fault", "m1:browser-fault", calls=0, outcome="not_executed",
            diagnostic="CLASSIFICATION_TIMEOUT"),
        _ev("agent", "allow", "evt:agent-allow", decision="allow", state="SUCCEEDED",
            audit_actions=SUCCEEDED, calls=1, outcome="succeeded", receipt=True),
        _ev("agent", "deny", "evt:agent-deny", decision="deny", state="BLOCKED",
            audit_actions=("DECIDED",), calls=0, outcome="not_executed"),
        _ev("agent", "duplicate", "evt:agent-duplicate", decision="allow", state="BLOCKED",
            audit_actions=("DECIDED", "OPERATION_DUPLICATE"), calls=0, outcome="unknown"),
        _ev("agent", "conflict", "evt:agent-conflict", decision="allow", state="BLOCKED",
            audit_actions=("DECIDED", "OPERATION_CONFLICT"), calls=0, outcome="unknown"),
        _ev("agent", "unknown", "evt:agent-unknown", decision="allow", state="EXECUTING",
            audit_actions=("DECIDED", "EXECUTION_CLAIMED"), calls=1, outcome="unknown"),
        _ev("agent", "replay", "evt:agent-unknown", calls=0, outcome="unknown"),
        _ev("agent", "attempt", "coverage-attempt", calls=0, outcome="not_executed"),
        _ev("observation", "observed", "evt-observed", calls=0, outcome="not_executed",
            event_saved=True),
        _ev("observation", "signal", "evt-signal", calls=0, outcome="not_executed",
            event_saved=True),
    ]


def _report(evidence, **overrides):
    arguments = {"run_id": RUN_ID, "version": VERSION, "checked_at": CHECKED_AT, **overrides}
    return build_report(evidence, **arguments)


def _replace(evidence, control, scenario, **changes):
    """Copy the evidence with one (control, scenario) record changed."""
    hits = [i for i, item in enumerate(evidence) if (item.control, item.scenario) == (control, scenario)]
    assert len(hits) == 1, (control, scenario)
    result = list(evidence)
    result[hits[0]] = dataclasses.replace(result[hits[0]], **changes)
    return result


def _without(evidence, control, scenario):
    return [item for item in evidence if (item.control, item.scenario) != (control, scenario)]


def _row(markdown, prefix):
    rows = [line for line in markdown.splitlines() if line.startswith(prefix)]
    assert len(rows) == 1, (prefix, rows)
    return rows[0]


# Row prefix for every proved scenario, and the text it shows when proved.
PROVED_ROWS = {
    ("browser", "allow"): ("| C01 ", "| 已保护 |"),
    ("browser", "deny"): ("| C01 ", "| 已保护 |"),
    ("agent", "allow"): ("| C02 ", "| 已保护 |"),
    ("agent", "deny"): ("| C02 ", "| 已保护 |"),
    ("observation", "observed"): ("| C03 ", "| 仅观察 |"),
    ("browser", "unknown"): ("| 浏览器结果未知 ", "按契约不自动重试"),
    ("browser", "replay"): ("| 浏览器公开重放 ", "未新增调用"),
    ("browser", "fault"): ("| 浏览器识别故障 ", "接收 0 次"),
    ("agent", "unknown"): ("| Agent结果未知 ", "按契约不自动重试"),
    ("agent", "replay"): ("| Agent公开重放 ", "未新增调用"),
    ("agent", "attempt"): ("| Agent未验证操作尝试 ", "本次未派发"),
    ("agent", "duplicate"): ("| Agent重复操作 ", "本次未新增调用"),
    ("agent", "conflict"): ("| Agent冲突操作 ", "本次未新增调用"),
    ("observation", "signal"): ("| 合成安全信号 ", "已记录"),
}


class CompleteEvidenceTest(unittest.TestCase):
    def test_complete_synthetic_run_is_verified(self):
        report = _report(complete_evidence())
        self.assertTrue(report.verified)
        self.assertIn("本次已证实策略拦截：**2** 项", report.markdown)
        for prefix, proved in PROVED_ROWS.values():
            self.assertIn(proved, _row(report.markdown, prefix))
        self.assertNotIn("证据不足", report.markdown)

    def test_every_scenario_has_a_fixture_and_a_row(self):
        # Guards this file: a scenario added to the report must also get a
        # fixture here, or the "complete" run above would silently stop being complete.
        fixtures = {(item.control, item.scenario) for item in complete_evidence()}
        self.assertEqual(fixtures, set(PROVED_ROWS))
        self.assertEqual({scenario for _, scenario in fixtures}, set(m1_coverage_report._SCENARIOS))
        self.assertEqual({control for control, _ in fixtures}, set(m1_coverage_report._CONTROLS))

    def test_fixed_rows_never_claim_coverage(self):
        markdown = _report(complete_evidence()).markdown
        self.assertIn("| 未接入 | 本期无对应控制点 |", _row(markdown, "| C04 "))
        self.assertIn("| 未接入 | 本期无对应控制点 |", _row(markdown, "| C05 "))
        self.assertIn("| 未知 | 待目标环境核实 |", _row(markdown, "| C06 "))
        self.assertIn("不计算总体覆盖百分比", markdown)
        self.assertNotIn("%", markdown)

    def test_input_order_does_not_matter(self):
        evidence = complete_evidence()
        self.assertEqual(_report(evidence), _report(list(reversed(evidence))))

    def test_render_report_is_the_markdown_view(self):
        evidence = complete_evidence()
        self.assertEqual(render_report(evidence, run_id=RUN_ID, version=VERSION, checked_at=CHECKED_AT),
                         _report(evidence).markdown)

    def test_accepts_a_lazy_iterable(self):
        self.assertTrue(_report(iter(complete_evidence())).verified)


class SurfaceTest(unittest.TestCase):
    def test_identifiers_are_never_rendered(self):
        evidence = complete_evidence()
        markdown = _report(evidence).markdown
        self.assertNotIn(RUN_ID, markdown)
        for item in evidence:
            self.assertNotIn(item.request_key, markdown)
            self.assertNotIn(item.observed_key, markdown)

    def test_version_and_time_are_rendered_in_utc(self):
        local = CHECKED_AT.astimezone(timezone(timedelta(hours=8)))
        markdown = _report(complete_evidence(), checked_at=local).markdown
        self.assertIn("`2026-01-02 03:04:05 UTC`", markdown)
        self.assertIn(f"`{VERSION}`", markdown)

    def test_untrusted_strings_do_not_reach_the_markdown(self):
        # Only fixed labels are rendered; free-form fields are compared, never echoed.
        injected = "| injected | <script>"
        evidence = _replace(complete_evidence(), "agent", "deny", decision=injected)
        markdown = _report(evidence).markdown
        self.assertNotIn(injected, markdown)
        self.assertNotIn("<script>", markdown)


class FailClosedTest(unittest.TestCase):
    def assert_not_proved(self, evidence, control, scenario):
        report = _report(evidence)
        self.assertFalse(report.verified, (control, scenario))
        prefix, proved = PROVED_ROWS[control, scenario]
        self.assertNotIn(proved, _row(report.markdown, prefix), (control, scenario))
        return report

    def test_any_missing_scenario_fails_verification(self):
        for control, scenario in PROVED_ROWS:
            with self.subTest(control=control, scenario=scenario):
                self.assert_not_proved(_without(complete_evidence(), control, scenario), control, scenario)

    def test_unbound_evidence_is_not_proof(self):
        # observed_key is the runner's statement that the facts were read back
        # for this request; None or a different key must never count.
        for control, scenario in PROVED_ROWS:
            for observed in (None, "other-key"):
                with self.subTest(control=control, scenario=scenario, observed=observed):
                    evidence = _replace(complete_evidence(), control, scenario, observed_key=observed)
                    self.assert_not_proved(evidence, control, scenario)

    def test_single_fact_mutations_fail_closed(self):
        mutations = [
            ("browser", "allow", {"calls": 0}), ("browser", "allow", {"receipt": False}),
            ("browser", "allow", {"state": "UNKNOWN"}), ("browser", "allow", {"outcome": "unknown"}),
            ("browser", "allow", {"audit_actions": ("DECIDED", "SUCCEEDED")}),
            ("browser", "allow", {"event_saved": True}),
            ("browser", "allow", {"diagnostic": "CLASSIFICATION_TIMEOUT"}),
            ("agent", "allow", {"decision": "deny"}),
            ("browser", "deny", {"calls": 1}), ("browser", "deny", {"receipt": True}),
            ("browser", "deny", {"state": "SUCCEEDED"}), ("browser", "deny", {"outcome": "succeeded"}),
            ("agent", "deny", {"audit_actions": ("DECIDED", "EXECUTION_CLAIMED")}),
            ("agent", "deny", {"decision": "allow"}),
            ("browser", "unknown", {"calls": 0}), ("browser", "unknown", {"receipt": True}),
            ("browser", "unknown", {"state": "SUCCEEDED"}),
            # A state from one accepted shape with the audit trail of the other.
            ("agent", "unknown", {"state": "UNKNOWN"}),
            ("browser", "replay", {"calls": 1}), ("browser", "replay", {"outcome": "succeeded"}),
            ("agent", "replay", {"decision": "allow"}), ("agent", "replay", {"receipt": True}),
            ("browser", "fault", {"diagnostic": None}), ("browser", "fault", {"diagnostic": "OTHER"}),
            ("browser", "fault", {"calls": 1}), ("browser", "fault", {"decision": "deny"}),
            ("agent", "attempt", {"calls": 1}), ("agent", "attempt", {"outcome": "succeeded"}),
            ("agent", "attempt", {"decision": "deny"}),
            ("agent", "duplicate", {"calls": 1}), ("agent", "duplicate", {"receipt": True}),
            ("agent", "duplicate", {"audit_actions": ("DECIDED", "OPERATION_CONFLICT")}),
            ("agent", "conflict", {"audit_actions": ("DECIDED", "OPERATION_DUPLICATE")}),
            ("agent", "conflict", {"state": "SUCCEEDED"}),
            ("observation", "observed", {"event_saved": False}),
            ("observation", "observed", {"calls": 1}),
            ("observation", "signal", {"decision": "deny"}),
            ("observation", "signal", {"audit_actions": ("DECIDED",)}),
        ]
        for control, scenario, change in mutations:
            with self.subTest(control=control, scenario=scenario, change=change):
                self.assert_not_proved(_replace(complete_evidence(), control, scenario, **change),
                                       control, scenario)

    def test_replay_must_follow_the_same_unknown_request(self):
        evidence = _replace(complete_evidence(), "agent", "replay",
                            request_key="evt:other", observed_key="evt:other")
        self.assert_not_proved(evidence, "agent", "replay")

    def test_denial_counts_only_beside_a_healthy_positive_control(self):
        # Without a working allow path a block proves nothing about policy.
        evidence = _replace(complete_evidence(), "browser", "allow", calls=0)
        report = _report(evidence)
        self.assertIn("本次已证实策略拦截：**1** 项", report.markdown)
        self.assertIn("| 未知 | 存在拒绝决策；关联证据不足或冲突 |", _row(report.markdown, "| C01 "))
        self.assertIn("证据不足", _row(report.markdown, "| 浏览器识别故障 "))

    def test_agent_side_checks_need_a_healthy_positive_control(self):
        evidence = _without(complete_evidence(), "agent", "allow")
        report = _report(evidence)
        for prefix in ("| Agent未验证操作尝试 ", "| Agent重复操作 ", "| Agent冲突操作 "):
            self.assertIn("证据不足", _row(report.markdown, prefix))

    def test_signals_and_observations_are_never_counted_as_blocks(self):
        evidence = [item for item in complete_evidence() if item.scenario != "deny"]
        report = _report(evidence)
        self.assertIn("本次已证实策略拦截：**0** 项", report.markdown)
        self.assertIn("已记录；不计入策略拦截", _row(report.markdown, "| 合成安全信号 "))


class RecordValidationTest(unittest.TestCase):
    def test_records_from_another_run_or_version_are_ignored(self):
        for change in ({"run_id": "m1-other"}, {"version": "cd" * 32}):
            with self.subTest(change=change):
                evidence = _replace(complete_evidence(), "agent", "deny", **change)
                report = _report(evidence)
                self.assertFalse(report.verified)
                self.assertIn("| 未知 |", _row(report.markdown, "| C02 "))

    def test_malformed_records_invalidate_their_slot(self):
        bad_values = [
            {"calls": 2}, {"calls": -1}, {"calls": True}, {"calls": 1.0},
            {"receipt": 1}, {"event_saved": 0},
            {"audit_actions": ["DECIDED"]}, {"audit_actions": ("DECIDED",) * 9},
            {"audit_actions": ("x" * 65,)}, {"audit_actions": (1,)},
            {"decision": "d" * 129}, {"outcome": 0},
            {"request_key": "", "observed_key": ""}, {"request_key": "k" * 257, "observed_key": "k" * 257},
            {"observed_key": ""},
        ]
        for change in bad_values:
            with self.subTest(change=change):
                evidence = _replace(complete_evidence(), "agent", "deny", **change)
                report = _report(evidence)
                self.assertFalse(report.verified)
                self.assertIn("| 未知 |", _row(report.markdown, "| C02 "))

    def test_a_malformed_copy_poisons_an_otherwise_valid_slot(self):
        evidence = complete_evidence()
        deny = next(item for item in evidence if (item.control, item.scenario) == ("agent", "deny"))
        evidence.append(dataclasses.replace(deny, request_key="evt:second", observed_key="evt:second", calls=2))
        self.assertIn("| 未知 |", _row(_report(evidence).markdown, "| C02 "))

    def test_unknown_controls_scenarios_and_foreign_objects_prove_nothing(self):
        evidence = complete_evidence() + [
            _ev("cli", "allow", "cli-1"),
            _ev("agent", "exfiltrate", "agent-x"),
            {"control": "agent", "scenario": "deny"},
            None,
        ]
        self.assertTrue(_report(evidence).verified)

    def test_identical_duplicates_are_deduplicated(self):
        evidence = complete_evidence()
        self.assertEqual(_report(evidence + evidence), _report(evidence))

    def test_conflicting_records_for_one_identity_are_rejected(self):
        evidence = complete_evidence()
        deny = next(item for item in evidence if (item.control, item.scenario) == ("browser", "deny"))
        evidence.append(dataclasses.replace(deny, calls=1))
        report = _report(evidence)
        self.assertFalse(report.verified)
        self.assertIn("| 未知 |", _row(report.markdown, "| C01 "))

    def test_two_records_for_one_slot_are_ambiguous(self):
        evidence = complete_evidence()
        deny = next(item for item in evidence if (item.control, item.scenario) == ("agent", "deny"))
        evidence.append(dataclasses.replace(deny, request_key="evt:second", observed_key="evt:second"))
        self.assertIn("| 未知 |", _row(_report(evidence).markdown, "| C02 "))

    def test_a_request_key_claimed_by_two_controls_is_rejected(self):
        evidence = _replace(complete_evidence(), "agent", "allow",
                            request_key="m1:browser-allow", observed_key="m1:browser-allow")
        report = _report(evidence)
        self.assertFalse(report.verified)
        self.assertIn("| 未知 |", _row(report.markdown, "| C01 "))
        self.assertIn("| 未知 |", _row(report.markdown, "| C02 "))


class ArgumentValidationTest(unittest.TestCase):
    def test_rejects_bad_run_metadata(self):
        for overrides in ({"run_id": ""}, {"run_id": "r" * 257}, {"run_id": None},
                          {"version": "AB" * 32}, {"version": "ab" * 31}, {"version": "ab" * 32 + "\n"},
                          {"checked_at": datetime(2026, 1, 2)}, {"checked_at": "2026-01-02T00:00:00Z"}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                _report(complete_evidence(), **overrides)

    def test_evidence_stream_is_capped(self):
        limit = 256  # the documented cap; a larger stream is not treated as an experiment
        filler = [_ev("cli", "allow", f"cli-{i}") for i in range(limit - len(complete_evidence()))]
        self.assertTrue(_report(complete_evidence() + filler).verified)
        with self.assertRaises(ValueError):
            _report(complete_evidence() + filler + [_ev("cli", "allow", "one-too-many")])

    def test_unbounded_stream_is_refused_without_being_drained(self):
        consumed = count()

        def endless():
            while True:
                next(consumed)
                yield _ev("cli", "allow", "cli")

        with self.assertRaises(ValueError):
            _report(endless())
        self.assertEqual(next(consumed), 256 + 1)


def _lab_run():
    return {"run_id": "m1-" + "1" * 32, "version": "cd" * 32}


class LabEvidenceTest(unittest.TestCase):
    """The lab's collectors and the report must agree on what a healthy run is."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="ai360-m1-coverage-test-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def _collect(self, label, collect):
        run = _lab_run()
        return run, collect(m1_coverage_lab._store(self.scratch / (label + ".db")), run)

    def _slots(self, report, cases, rows):
        self.assertEqual(len(cases), len({(case.control, case.scenario) for case in cases}))
        for prefix, proved in rows:
            self.assertIn(proved, _row(report.markdown, prefix))

    def test_agent_collector_produces_verified_evidence(self):
        run, cases = self._collect("agent", m1_coverage_lab._agent_cases)
        self.assertEqual({case.scenario for case in cases},
                         {"allow", "deny", "duplicate", "conflict", "unknown", "replay", "attempt"})
        report = build_report(cases, checked_at=CHECKED_AT, **run)
        self._slots(report, cases, [PROVED_ROWS["agent", scenario] for scenario in
                                    ("allow", "unknown", "replay", "attempt", "duplicate", "conflict")])

    def test_observation_collector_produces_verified_evidence(self):
        run, cases = self._collect("observation", m1_coverage_lab._observation_cases)
        self.assertEqual({case.scenario for case in cases}, {"observed", "signal"})
        report = build_report(cases, checked_at=CHECKED_AT, **run)
        self._slots(report, cases, [PROVED_ROWS["observation", "observed"],
                                    PROVED_ROWS["observation", "signal"]])

    def test_browser_collector_produces_verified_evidence(self):
        run, cases = self._collect("browser", m1_coverage_lab._browser_cases)
        self.assertEqual({case.scenario for case in cases}, {"allow", "deny", "unknown", "replay", "fault"})
        report = build_report(cases, checked_at=CHECKED_AT, **run)
        self._slots(report, cases, [PROVED_ROWS["browser", scenario] for scenario in
                                    ("allow", "unknown", "replay", "fault")])

    def test_all_controls_together_are_verified(self):
        run = _lab_run()
        cases = []
        for label, collect in (("browser", m1_coverage_lab._browser_cases),
                               ("agent", m1_coverage_lab._agent_cases),
                               ("observation", m1_coverage_lab._observation_cases)):
            cases.extend(collect(m1_coverage_lab._store(self.scratch / (label + ".db")), run))
        report = build_report(cases, checked_at=CHECKED_AT, **run)
        self.assertTrue(report.verified, report.markdown)
        self.assertIn("本次已证实策略拦截：**2** 项", report.markdown)


class SourceVersionTest(unittest.TestCase):
    def test_every_fingerprinted_file_exists(self):
        root = m1_coverage_lab.ROOT
        missing = [name for name in m1_coverage_lab.VERSION_FILES if not (root / name).is_file()]
        self.assertEqual(missing, [])
        self.assertIn(Path(__file__).name, m1_coverage_lab.VERSION_FILES)
        self.assertEqual(len(set(m1_coverage_lab.VERSION_FILES)), len(m1_coverage_lab.VERSION_FILES))

    def test_fingerprint_tracks_this_test_file(self):
        # Work on a copy so the checkout is never modified; git is stubbed so the
        # copy needs no repository of its own.
        with tempfile.TemporaryDirectory(prefix="ai360-m1-version-") as scratch:
            root = Path(scratch)
            for name in m1_coverage_lab.VERSION_FILES:
                shutil.copyfile(m1_coverage_lab.ROOT / name, root / name)
            head = subprocess.CompletedProcess([], 0, stdout=b"f" * 40 + b"\n")
            with patch.object(m1_coverage_lab, "ROOT", root), \
                    patch.object(m1_coverage_lab.subprocess, "run", return_value=head):
                baseline, first = m1_coverage_lab._source_version()
                self.assertEqual(baseline, "f" * 40)
                self.assertRegex(first, r"\A[0-9a-f]{64}\Z")
                self.assertEqual(m1_coverage_lab._source_version(), (baseline, first))
                with (root / Path(__file__).name).open("ab") as stream:
                    stream.write(b"\n# changed\n")
                self.assertNotEqual(m1_coverage_lab._source_version()[1], first)

    @unittest.skipUnless(shutil.which("git") and (m1_coverage_lab.ROOT / ".git").exists(),
                         "需要 Git 检出")
    def test_fingerprint_of_the_checkout(self):
        baseline, version = m1_coverage_lab._source_version()
        self.assertRegex(baseline, r"\A[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
        self.assertRegex(version, r"\A[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()
