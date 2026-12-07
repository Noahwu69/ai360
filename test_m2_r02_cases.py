"""The fixed synthetic R02 suite (scripts/m2_r02_cases.json) and how the discovery report reads it."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import m2_discovery_report
import m2_r02_cases_build
from m2_discovery_report import R02SuiteError, ReportError, check_r02_suite, load_r02_suite, verified_r02_evidence


def _verifier_output(suite, **overrides):
    """The JSON a passing normal-mode R02 verifier prints for this suite."""
    cases = {case["id"]: {"state": case["state"], "window": case["window"], "arrivals": case["arrivals"]}
             for case in suite["cases"] if case["id"] in suite["normal_case_order"]}
    value = {
        "status": "passed", "mode": "normal", "suite_id": suite["suite_id"],
        "run_id": "r02-" + "0" * 32, "report_sha256": "1" * 64,
        "case_count": len(suite["normal_case_order"]), "cases": cases,
        "receiver_arrivals": sum(case["arrivals"] for case in cases.values()),
    }
    value.update(overrides)
    return json.dumps(value).encode("utf-8")


class SuiteFileCase(unittest.TestCase):
    """Run each test against a private copy of the suite path."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="ai360-r02-suite-")
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "scripts" / "m2_r02_cases.json"
        self.path.parent.mkdir()
        patcher = patch.object(m2_discovery_report, "R02_SUITE", self.path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, value):
        raw = value if type(value) is bytes else json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.path.write_bytes(raw)


class CommittedSuiteTest(unittest.TestCase):
    def test_committed_suite_matches_generator(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m2_r02_cases_build.main([]), 0)
        self.assertIn("校验通过", out.getvalue())
        self.assertEqual(load_r02_suite(), m2_r02_cases_build.build_suite())

    def test_suite_lives_where_the_report_reads_it(self):
        self.assertEqual(m2_discovery_report.R02_SUITE,
                         Path(m2_discovery_report.__file__).resolve().parent / "scripts" / "m2_r02_cases.json")
        self.assertTrue(m2_discovery_report.R02_SUITE.is_file())

    def test_suite_covers_both_applications_and_every_request_state(self):
        suite = load_r02_suite()
        self.assertEqual({case["state"] for case in suite["cases"]}, set(m2_discovery_report.REQUEST_STATES))
        self.assertEqual({case["app_id"] for case in suite["cases"]}, set(m2_discovery_report.R02_TARGETS))
        self.assertEqual(suite["normal_case_order"], [case["id"] for case in suite["cases"]])

    def test_suite_is_synthetic_and_carries_no_secret_formats(self):
        raw = m2_discovery_report.R02_SUITE.read_text("utf-8")
        for pattern in (r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_", r"AKIA[0-9A-Z]{16}", r"xox[baprs]-",
                        r"sk-[A-Za-z0-9]{20,}", r"AIza[0-9A-Za-z_-]{35}", r"glpat-", r"-----BEGIN",
                        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", r"https?://"):
            self.assertIsNone(re.search(pattern, raw), pattern)
        # Only ids, ordinal windows and counts: no free-form payload a verifier could send.
        fields = {key for case in load_r02_suite()["cases"] for key in case}
        self.assertEqual(fields, {"id", "app_id", "state", "window", "arrivals"})


class ProjectionTest(unittest.TestCase):
    def test_verified_output_projects_onto_the_suite(self):
        suite = load_r02_suite()
        evidence = verified_r02_evidence(_verifier_output(suite))
        self.assertEqual(evidence["cases"], 6)
        self.assertEqual(evidence["audited_request_cases"], 6)
        self.assertEqual(evidence["blocked_request_cases"], 2)
        self.assertEqual(evidence["independent_arrivals"], 3)
        self.assertEqual(evidence["request_states"],
                         {"SUCCEEDED": 2, "BLOCKED": 2, "UNKNOWN": 1, "DUPLICATE": 1})
        self.assertEqual(evidence["window"]["cases_per_r02_window"], {1: 4, 2: 2})
        self.assertEqual(evidence["applications"], {
            "app-a": {"target_id": "target-a", "audited_request_cases": 4,
                      "blocked_request_cases": 1, "independent_arrivals": 2},
            "app-b": {"target_id": "target-b", "audited_request_cases": 2,
                      "blocked_request_cases": 1, "independent_arrivals": 1},
        })
        summary = "\n".join(m2_discovery_report.r02_summary(evidence))
        self.assertIn("总案例 6 个 | 审计请求案例 6 个 | 阻断 2 个 | 独立实收 3 次", summary)
        self.assertIn("回执待核实的请求 unknown-receipt-app-a（UNKNOWN，窗口 2） | 独立实收 1 次", summary)
        self.assertIn("重复请求 duplicate-replay-app-a（DUPLICATE，窗口 2） | 新增实收 0 次", summary)

    def test_verifier_output_that_differs_from_the_suite_is_rejected(self):
        suite = load_r02_suite()
        good = json.loads(_verifier_output(suite))
        drifted = copy.deepcopy(good)
        drifted["cases"]["block-app-a"]["arrivals"] = 1
        drifted["receiver_arrivals"] += 1
        missing = copy.deepcopy(good)
        del missing["cases"]["allow-app-b"]
        for name, value in (
            ("suite_id", dict(good, suite_id="other-suite")),
            ("status", dict(good, status="failed")),
            ("mode", dict(good, mode="fault")),
            ("case_count", dict(good, case_count=5)),
            ("receiver_arrivals", dict(good, receiver_arrivals=2)),
            ("drifted case", drifted),
            ("missing case", missing),
        ):
            with self.subTest(name), self.assertRaises(ReportError):
                verified_r02_evidence(json.dumps(value).encode("utf-8"))


class MissingOrInvalidSuiteTest(SuiteFileCase):
    def test_missing_suite_has_a_clear_chinese_error(self):
        with self.assertRaisesRegex(R02SuiteError, r"缺少 R02 固定样例文件 scripts/m2_r02_cases\.json.*m2_r02_cases_build\.py --write"):
            load_r02_suite()

    def test_unreadable_or_malformed_files(self):
        for raw, reason in (
            (b"\xff\xfe", "不是有效的 UTF-8 JSON"),
            (b"{", "不是有效的 UTF-8 JSON"),
            (b"[]", "顶层应为 JSON 对象"),
            (b'{"suite_id": "a", "suite_id": "b"}', "含重复字段"),
            (b" " * (64 * 1024 + 1), "文件超过 64 KiB"),
        ):
            with self.subTest(reason=reason):
                self.write(raw)
                with self.assertRaisesRegex(R02SuiteError, "无效：" + reason + "。.*重新生成"):
                    load_r02_suite()

    def test_every_consumed_field_is_validated(self):
        def case(index, **changes):
            def apply(suite):
                for key, value in changes.items():
                    if value is KeyError:
                        del suite["cases"][index][key]
                    else:
                        suite["cases"][index][key] = value
            return apply

        def top(key, value):
            def apply(suite):
                if value is KeyError:
                    del suite[key]
                else:
                    suite[key] = value
            return apply

        mutations = [
            (top("suite_id", KeyError), "缺少 suite_id"),
            (top("normal_case_order", KeyError), "缺少 suite_id、normal_case_order"),
            (top("cases", KeyError), "缺少 suite_id、normal_case_order 或 cases"),
            (top("suite_id", ""), "suite_id"), (top("suite_id", "Suite"), "suite_id"),
            (top("suite_id", 1), "suite_id"),
            (top("cases", []), "cases 应为"), (top("cases", {}), "cases 应为"),
            (top("normal_case_order", []), "normal_case_order"),
            (top("normal_case_order", ["allow-app-a", "allow-app-a"]), "normal_case_order"),
            (top("normal_case_order", ["not-defined"]), "normal_case_order"),
            (top("normal_case_order", [["allow-app-a"]]), "normal_case_order"),
            (case(0, id=KeyError), "样例 id"), (case(0, id="Allow"), "样例 id"),
            (case(1, id="allow-app-a"), "样例 id 重复：allow-app-a"),
            (case(0, state=KeyError), "allow-app-a 的 state"), (case(0, state="succeeded"), "state"),
            (case(0, window=0), "window"), (case(0, window=True), "window"), (case(0, window="1"), "window"),
            (case(0, window=17), "window"),
            (case(0, arrivals=2), "arrivals 应为 0 或 1"), (case(0, arrivals=False), "arrivals"),
            (case(0, arrivals=-1), "arrivals"),
            (case(1, arrivals=1), "block-app-a 为 BLOCKED，arrivals 应为 0"),
            (case(5, arrivals=1), "DUPLICATE，arrivals 应为 0"),
            (case(0, app_id=KeyError), "app_id 应为 app-a 或 app-b"),
            (case(0, app_id="app-c"), "app_id"),
        ]
        for mutate, reason in mutations:
            suite = m2_r02_cases_build.build_suite()
            mutate(suite)
            with self.subTest(reason=reason):
                self.write(suite)
                with self.assertRaisesRegex(R02SuiteError, re.escape(reason)):
                    load_r02_suite()
                with self.assertRaises(R02SuiteError):
                    check_r02_suite(suite)

    def test_projection_refuses_an_invalid_suite_even_if_the_verifier_agrees(self):
        # A blocked case that "arrived" must not become verified evidence just
        # because the verifier output echoes the same numbers.
        suite = m2_r02_cases_build.build_suite()
        suite["cases"][1]["arrivals"] = 1
        self.write(suite)
        with self.assertRaisesRegex(R02SuiteError, "BLOCKED，arrivals 应为 0"):
            verified_r02_evidence(_verifier_output(suite))

    def test_fields_owned_by_the_verifier_script_are_tolerated(self):
        # scripts/m2_r02_trial.cjs shares the suite and may carry fields of its own.
        suite = m2_r02_cases_build.build_suite()
        suite["format_version"] = 1
        suite["cases"][0]["submission"] = "synthetic"
        self.write(suite)
        self.assertEqual(load_r02_suite(), suite)

    def test_non_request_states_need_no_application(self):
        suite = m2_r02_cases_build.build_suite()
        suite["cases"].append({"id": "not-submitted", "state": "NOT_SUBMITTED", "window": 2, "arrivals": 0})
        suite["normal_case_order"].append("not-submitted")
        self.write(suite)
        evidence = verified_r02_evidence(_verifier_output(suite))
        self.assertEqual((evidence["cases"], evidence["audited_request_cases"]), (7, 6))
        self.assertNotIn("app_id", evidence["evidence_index"]["not-submitted"])


class CommandLineTest(SuiteFileCase):
    def run_main(self, *argv):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            code = m2_discovery_report.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_r02_without_suite_fails_early_in_chinese(self):
        with patch.object(m2_discovery_report, "run_r02_verifier") as verifier:
            code, out, err = self.run_main("--r02-admission", "admission.json")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("发现报告不可用：缺少 R02 固定样例文件 scripts/m2_r02_cases.json", err)
        verifier.assert_not_called()

    def test_r02_without_verifier_script_fails_early_in_chinese(self):
        self.write(m2_r02_cases_build.build_suite())
        missing = self.path.parent / "m2_r02_trial.cjs"
        with patch.object(m2_discovery_report, "R02_TRIAL", missing), \
                patch.object(m2_discovery_report, "node_runtime", return_value=Path("node")), \
                patch.object(m2_discovery_report, "run_r02_verifier") as verifier:
            code, _, err = self.run_main("--r02-admission", "admission.json")
        self.assertEqual(code, 1)
        self.assertIn("缺少 R02 校验脚本 scripts/m2_r02_trial.cjs", err)
        verifier.assert_not_called()

    def test_a_missing_runtime_is_reported_before_a_missing_script(self):
        # The verifier path owns the runtime message; the script check must not mask it.
        self.write(m2_r02_cases_build.build_suite())
        missing = self.path.parent / "m2_r02_trial.cjs"
        with patch.object(m2_discovery_report, "R02_TRIAL", missing), \
                patch.object(m2_discovery_report, "node_runtime",
                             side_effect=ReportError("trusted local Windows Node runtime unavailable")):
            m2_discovery_report.check_r02_fixtures()
            code, _, err = self.run_main("--r02-admission", "admission.json")
        self.assertEqual(code, 1)
        self.assertNotIn("m2_r02_trial.cjs", err)

    def test_r02_runs_once_fixtures_are_present(self):
        suite = m2_r02_cases_build.build_suite()
        self.write(suite)
        trial = self.path.parent / "m2_r02_trial.cjs"
        trial.write_text("// synthetic placeholder for this test only\n", "utf-8")
        projected = verified_r02_evidence(_verifier_output(suite))
        with patch.object(m2_discovery_report, "R02_TRIAL", trial), \
                patch.object(m2_discovery_report, "run_r02_verifier", return_value=projected) as verifier:
            code, out, err = self.run_main("--r02-admission", "admission.json", "--format", "summary")
        self.assertEqual((code, err), (0, ""))
        verifier.assert_called_once()
        self.assertIn("总案例 6 个", out)

    def test_observation_only_reports_do_not_need_r02_fixtures(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["controlled_r02"], {"coverage": "unavailable", "cases": None})


class GeneratorTest(SuiteFileCase):
    def run_build(self, *argv):
        err, out = io.StringIO(), io.StringIO()
        with patch.object(m2_r02_cases_build, "R02_SUITE", self.path), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            code = m2_r02_cases_build.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_check_reports_missing_and_drifted_files_in_chinese(self):
        self.path.unlink(missing_ok=True)
        code, _, err = self.run_build()
        self.assertEqual(code, 1)
        self.assertIn("缺少 scripts/m2_r02_cases.json；请运行 python m2_r02_cases_build.py --write 生成。", err)
        self.write({"suite_id": "drifted"})
        code, _, err = self.run_build()
        self.assertEqual(code, 1)
        self.assertIn("与生成结果不一致", err)
        self.write(b"\xff")
        self.assertEqual(self.run_build()[0], 1)

    def test_write_is_idempotent_and_crlf_is_not_drift(self):
        self.path.unlink(missing_ok=True)
        self.assertEqual(self.run_build("--write")[0], 0)
        first = self.path.read_bytes()
        self.assertEqual(first, m2_r02_cases_build.render())
        self.assertIn("已是最新", self.run_build("--write")[1])
        self.path.write_bytes(first.replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_build()[0], 0)
        self.assertEqual(load_r02_suite(), m2_r02_cases_build.build_suite())


if __name__ == "__main__":
    unittest.main()
