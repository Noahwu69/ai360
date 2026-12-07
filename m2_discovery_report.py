"""Local G01/G03 report for a dedicated Edge observation and a separate R02 run."""

import argparse
from collections import Counter
import ctypes
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / "scripts"
BASELINE_APPS = frozenset({"demo-a", "demo-b", "unrecognized"})
APP_LABELS = BASELINE_APPS | {"chatgpt"}
OBSERVATION_SOURCE = "dedicated_edge_playwright"
REQUEST_STATES = frozenset({"SUCCEEDED", "BLOCKED", "UNKNOWN", "DUPLICATE"})
R02_TARGETS = {"app-a": "target-a", "app-b": "target-b"}
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
RUN_ID = re.compile(r"r02-[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class ReportError(ValueError):
    pass


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReportError("duplicate JSON field")
        result[key] = value
    return result


def read_object(raw):
    value = json.loads(raw, object_pairs_hook=unique_fields)
    if type(value) is not dict:
        raise ReportError("expected a JSON object")
    return value


def iso_utc(value):
    if type(value) is not str or not UTC_TIME.fullmatch(value):
        raise ReportError("expected an ISO UTC timestamp with milliseconds")
    datetime.fromisoformat(value)
    return value


def browser_evidence(raw):
    source = read_object(raw)
    keys = {"format_version", "source", "started_at", "ended_at", "coverage", "observations"}
    version = source.get("format_version")
    configured = None
    if version == 2:
        keys.add("configured_apps")
        configured = source.get("configured_apps")
        if (type(configured) is not list or len(configured) > 2
                or any(app not in ("demo-a", "demo-b") for app in configured)
                or configured != sorted(set(configured))):
            raise ReportError("invalid configured observation aliases")
    if (source.keys() != keys or type(version) is not int
            or version not in (1, 2) or source["source"] != OBSERVATION_SOURCE
            or source["coverage"] not in ("complete", "partial")
            or type(source["observations"]) is not list or len(source["observations"]) > 10_000):
        raise ReportError("invalid browser observation format")
    start, end = (iso_utc(source[name]) for name in ("started_at", "ended_at"))
    if end < start:
        raise ReportError("browser window ends before it starts")

    observed = {}
    originals = {}
    keys = {"evidence_id", "time", "app", "baseline_app", "action"}
    for row in source["observations"]:
        if (type(row) is not dict or row.keys() != keys
                or row["action"] != "visible_focused_document"
                or type(row["app"]) is not str or row["app"] not in APP_LABELS
                or type(row["baseline_app"]) is not str
                or row["baseline_app"] != ("unrecognized" if row["app"] == "chatgpt" else row["app"])):
            raise ReportError("invalid browser observation row")
        if (configured is not None and row["baseline_app"] != "unrecognized"
                and row["baseline_app"] not in configured):
            raise ReportError("observed local alias missing from configuration")
        identifier = row["evidence_id"]
        if type(identifier) is not str or not re.fullmatch(r"edge-[1-9][0-9]{0,4}", identifier):
            raise ReportError("invalid browser evidence identifier")
        if identifier in originals:
            if originals[identifier] != row:
                raise ReportError("conflicting browser evidence identifier")
            continue
        if identifier != f"edge-{len(observed) + 1}" or not start <= iso_utc(row["time"]) <= end:
            raise ReportError("browser evidence outside the declared sequence or window")
        originals[identifier] = row
        observed[identifier] = dict(row, account_type="UNKNOWN", purpose="UNKNOWN", admission="UNKNOWN")

    labels = Counter(row["app"] for row in observed.values())
    return {
        "source": OBSERVATION_SOURCE,
        "evidence_sha256": sha256(raw).hexdigest(),
        "window": {"start": start, "end": end},
        "coverage": source["coverage"],
        "visible_documents": len(observed),
        "duplicates_ignored": len(source["observations"]) - len(observed),
        "catalog_only_counts": dict(Counter(row["baseline_app"] for row in observed.values())),
        "augmented_label_counts": dict(labels),
        "unseen_fixture_labels": [app for app in ("demo-a", "demo-b") if app not in labels],
        "configured_apps": configured,
        "configured_without_observation": (
            [app for app in configured if app not in labels] if configured is not None else None
        ),
        "limits": [
            "A visible and focused main document is a browser observation.",
            "This source covers the chosen dedicated browser context only.",
            "The chatgpt label comes from an offline synthetic document fixture.",
            "An unseen fixture label conveys no registration or admission information.",
            "Account type, purpose, policy decision, submission and receipt require independent evidence.",
        ],
        "evidence_index": observed,
    }


R02_SUITE = SCRIPTS / "m2_r02_cases.json"
R02_TRIAL = SCRIPTS / "m2_r02_trial.cjs"
R02_SUITE_BUILDER = "python m2_r02_cases_build.py --write"
_R02_SUITE_LIMIT = 64 * 1024
_R02_SUITE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_R02_CASE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_R02_STATE = re.compile(r"[A-Z][A-Z_]{0,31}")


class R02SuiteError(ReportError):
    """The fixed R02 suite or verifier script is unusable; the Chinese message is for the operator."""


def _invalid_r02_suite(reason):
    return R02SuiteError(f"R02 固定样例文件 {R02_SUITE.name} 无效：{reason}。"
                         f"请从仓库重新检出，或运行 {R02_SUITE_BUILDER} 重新生成。")


def check_r02_suite(suite):
    """Validate the fields of the fixed R02 suite that verified_r02_evidence relies on.

    The suite is shared with scripts/m2_r02_trial.cjs, which may read further
    fields of its own, so fields this report does not consume are left alone.
    """
    def check(condition, reason):
        if not condition:
            raise _invalid_r02_suite(reason)

    check(type(suite) is dict, "顶层应为 JSON 对象")
    check({"suite_id", "normal_case_order", "cases"} <= suite.keys(),
          "缺少 suite_id、normal_case_order 或 cases")
    check(type(suite["suite_id"]) is str and _R02_SUITE_ID.fullmatch(suite["suite_id"]),
          "suite_id 应为 1～64 位小写字母、数字、点、下划线或连字符")
    cases = suite["cases"]
    check(type(cases) is list and 0 < len(cases) <= 64, "cases 应为 1～64 个样例的列表")
    defined = set()
    for case in cases:
        check(type(case) is dict and type(case.get("id")) is str and _R02_CASE_ID.fullmatch(case["id"]),
              "样例 id 应为 1～64 位小写字母、数字、下划线或连字符")
        name = case["id"]
        check(name not in defined, f"样例 id 重复：{name}")
        defined.add(name)
        state, window, arrivals = (case.get(key) for key in ("state", "window", "arrivals"))
        check(type(state) is str and _R02_STATE.fullmatch(state), f"{name} 的 state 应为大写状态名")
        check(type(window) is int and 1 <= window <= 16, f"{name} 的 window 应为 1～16 的整数序号")
        # One submission per case: at most one independent arrival, and none for a
        # blocked or duplicate request.
        check(type(arrivals) is int and arrivals in (0, 1), f"{name} 的 arrivals 应为 0 或 1")
        check(state not in ("BLOCKED", "DUPLICATE") or arrivals == 0,
              f"{name} 为 {state}，arrivals 应为 0")
        if state in REQUEST_STATES:
            check(type(case.get("app_id")) is str and case["app_id"] in R02_TARGETS,
                  f"{name} 的 app_id 应为 " + " 或 ".join(sorted(R02_TARGETS)))
    order = suite["normal_case_order"]
    check(type(order) is list and order and all(type(name) is str and name in defined for name in order)
          and len(set(order)) == len(order),
          "normal_case_order 应列出不重复且已定义的样例 id")
    return suite


def load_r02_suite():
    """Read and validate scripts/m2_r02_cases.json with operator-facing Chinese errors."""
    try:
        with R02_SUITE.open("rb") as source:
            raw = source.read(_R02_SUITE_LIMIT + 1)
    except FileNotFoundError:
        raise R02SuiteError(f"缺少 R02 固定样例文件 scripts/{R02_SUITE.name}（应位于 {Path(__file__).name}"
                            f" 同目录的 scripts/ 下）。请从仓库重新检出，或运行 {R02_SUITE_BUILDER} 生成。") from None
    except OSError:
        raise R02SuiteError(f"无法读取 R02 固定样例文件 scripts/{R02_SUITE.name}。") from None
    if len(raw) > _R02_SUITE_LIMIT:
        raise _invalid_r02_suite("文件超过 64 KiB")
    try:
        suite = read_object(raw.decode("utf-8"))
    except ReportError as exc:
        raise _invalid_r02_suite("含重复字段" if "duplicate" in str(exc) else "顶层应为 JSON 对象") from None
    except (UnicodeError, ValueError, RecursionError):
        raise _invalid_r02_suite("不是有效的 UTF-8 JSON") from None
    return check_r02_suite(suite)


def check_r02_fixtures(explicit_node=None):
    """Fail early, in Chinese, when a checked-in R02 file is absent or the suite is invalid.

    A missing or untrusted Node runtime is left to run_r02_verifier, which
    reports it first in its own words; only then is a missing script the cause.
    """
    load_r02_suite()
    if not R02_TRIAL.is_file():
        try:
            node_runtime(explicit_node)
        except (OSError, ReportError):
            return
        raise R02SuiteError(f"缺少 R02 校验脚本 scripts/{R02_TRIAL.name}，无法校验 --r02-admission 证据。"
                            "该脚本未随当前仓库发布；不提供 --r02-admission 时仍可生成浏览器观察报告。")


def verified_r02_evidence(raw):
    """Project the output of the checked-in R02 verifier, after it exits zero."""
    result = read_object(raw)
    suite = load_r02_suite()
    ids = suite["normal_case_order"]
    cases = result.get("cases")
    run_id = result.get("run_id")
    digest = result.get("report_sha256")
    if (result.get("status") != "passed" or result.get("mode") != "normal"
            or result.get("suite_id") != suite["suite_id"]
            or type(run_id) is not str or not RUN_ID.fullmatch(run_id)
            or type(digest) is not str or not DIGEST.fullmatch(digest)
            or type(cases) is not dict or cases.keys() != set(ids)
            or type(result.get("case_count")) is not int or result["case_count"] != len(ids)):
        raise ReportError("expected a verified normal R02 suite")

    expected = {case["id"]: case for case in suite["cases"]}
    evidence = {}
    outcomes = Counter()
    windows = Counter()
    applications = {}
    arrivals = 0
    for identifier in ids:
        case = cases[identifier]
        if type(case) is not dict:
            raise ReportError("invalid verified R02 case")
        state, window, delivered = (case.get(key) for key in ("state", "window", "arrivals"))
        reference = expected[identifier]
        if (type(window) is not int or type(delivered) is not int
                or (state, window, delivered) != (reference["state"], reference["window"], reference["arrivals"])):
            raise ReportError("verified R02 case differs from its fixed suite")
        outcomes[state] += 1
        windows[window] += 1
        arrivals += delivered
        entry = {"case_id": identifier, "window": window, "request_state": state,
                 "independent_arrivals": delivered, "account_type": "UNKNOWN", "purpose": "UNKNOWN"}
        if state in REQUEST_STATES:
            app = reference.get("app_id")
            if type(app) is not str or app not in R02_TARGETS:
                raise ReportError("missing application binding in the R02 suite")
            target = R02_TARGETS[app]
            entry.update(app_id=app, target_id=target)
            counts = applications.setdefault(app, {"target_id": target, "audited_request_cases": 0,
                                                  "blocked_request_cases": 0, "independent_arrivals": 0})
            counts["audited_request_cases"] += 1
            counts["blocked_request_cases"] += int(state == "BLOCKED")
            counts["independent_arrivals"] += delivered
        evidence[identifier] = entry
    if type(result.get("receiver_arrivals")) is not int or result["receiver_arrivals"] != arrivals:
        raise ReportError("inconsistent R02 receiver evidence")

    return {
        "source": "verified_r02_synthetic",
        "coverage": "verified_suite",
        "run_id": run_id,
        "report_sha256": digest,
        "window": {"cases_per_r02_window": dict(windows), "utc_bounds": None},
        "cases": len(ids),
        "audited_request_cases": sum(outcomes[state] for state in REQUEST_STATES),
        "blocked_request_cases": outcomes["BLOCKED"],
        "independent_arrivals": arrivals,
        "request_states": dict(outcomes),
        "applications": applications,
        "limits": [
            "Counts are from a separate synthetic R02 run, with its own case denominator and windows.",
            "The verified R02 output identifies its windows by ordinal and supplies no UTC bounds.",
            "UNKNOWN can have an actual arrival with no success receipt.",
        ],
        "evidence_index": evidence,
    }


def local_input(path):
    """Resolve an operator-owned local path without following network/reparse paths."""
    if os.name != "nt":
        return path.absolute()
    if (path.anchor and not re.fullmatch(r"[A-Za-z]:\\", path.anchor)) or ".." in path.parts:
        raise ReportError("expected a local file path")
    path = path.absolute()
    if (not re.fullmatch(r"[A-Za-z]:\\", path.anchor)
            or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3):
        raise ReportError("expected a fixed local drive")
    for component in (*reversed(path.parents), path):
        if component.lstat().st_file_attributes & 0x400:
            raise ReportError("reparse paths are outside local evidence scope")
    return path


def bounded_read(path):
    path = local_input(path)
    if not path.is_file():
        raise ReportError("evidence file unavailable")
    with path.open("rb") as source:
        raw = source.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ReportError("evidence file exceeds the report size limit")
    return raw


def node_runtime(explicit):
    if os.name != "nt":
        raise ReportError("trusted local Windows Node runtime unavailable")
    if explicit is not None:
        if not explicit.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", explicit.drive):
            raise ReportError("explicit Node executable must be an absolute local path")
        node = local_input(explicit)
        if node.name.lower() != "node.exe" or not node.is_file():
            raise ReportError("explicit path must select a trusted node.exe")
        return node
    local = Path("C:/Program Files/nodejs/node.exe")
    if local.is_file():
        return local.resolve(strict=True)
    found = shutil.which("node.exe")
    if found:
        node = Path(found).resolve(strict=True)
        native_root = Path("C:/Program Files/WindowsApps")
        if node.is_relative_to(native_root):
            package, *rest = node.relative_to(native_root).parts
            if (package.startswith("OpenAI.CodexPrimaryRuntime.")
                    and package.endswith("__3k8sg7r9htsxt")
                    and rest == ["dependencies", "node", "bin", "node.exe"]):
                return node
    raise ReportError("trusted local Windows Node runtime unavailable")


def run_r02_verifier(admission, explicit_node=None):
    # Admission locations are data. The script and runtimes are selected independently.
    node = node_runtime(explicit_node)
    admission = local_input(admission)
    bounded_read(admission)
    local_input(Path(str(admission) + ".used"))
    evidence_dir = local_input(Path(str(admission) + ".evidence"))
    for entry in evidence_dir.iterdir():
        local_input(entry)
    system = os.environ.get("SystemRoot", r"C:\Windows")
    env = {"SystemRoot": system, "PATH": os.pathsep.join((str(Path(system) / "System32"),
                                                          r"C:\Program Files\Git\cmd"))}
    process = subprocess.run(
        [node, SCRIPTS / "m2_r02_trial.cjs", "--verify-report", admission, sys.executable],
        cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=30, check=False)
    if process.returncode:
        raise ReportError("R02 verifier rejected the evidence for this checkout and candidate")
    return verified_r02_evidence(process.stdout)


def browser_summary(evidence):
    lines = ["专用 Edge 浏览器观察"]
    if evidence["coverage"] == "unavailable":
        return lines + ["  覆盖不可用（未提供观察证据）"]

    window = evidence["window"]
    coverage = {"complete": "完整", "partial": "部分"}[evidence["coverage"]]
    labels = "、".join(f"{app} {count} 条" for app, count in sorted(evidence["augmented_label_counts"].items()))
    times_by_app = {}
    for row in evidence["evidence_index"].values():
        times_by_app.setdefault(row["app"], []).append(row["time"])
    observed_times = [
        f"    {app} | 最早 UTC 观察 {min(times)} | 最晚 UTC 观察 {max(times)}"
        for app, times in sorted(times_by_app.items())
    ]
    if observed_times:
        observed_times.append("  观察时间取采集器读回时刻，无法据此推算持续使用时长")
    unseen = evidence["configured_without_observation"]
    configured = evidence["configured_apps"]
    if configured is None:
        unobserved = "UNKNOWN（旧版观察证据缺少配置清单）"
    elif not configured:
        unobserved = "无（配置清单为空）"
    else:
        unobserved = "、".join(unseen) or "无（已配置应用均有观察）"
    return lines + [
        f"  UTC 观察窗口 {window['start']} 至 {window['end']} | 覆盖{coverage}",
        f"  聚焦主文档 {evidence['visible_documents']} 条（按证据编号去重）",
        f"  观察到的应用标签 {labels or '无'}",
        *observed_times,
        f"  已配置但未观察到的应用 {unobserved}",
        "  账号类别、业务用途、应用准入、外发请求及实收均为 UNKNOWN",
    ]


def r02_summary(evidence):
    lines = ["独立 R02 外发验证（本机合成）"]
    if evidence["coverage"] == "unavailable":
        return lines + ["  覆盖不可用（未提供 R02 证据）"]

    windows = evidence["window"]["cases_per_r02_window"]
    window_counts = "、".join(f"窗口 {number} 有 {count} 个案例" for number, count in sorted(windows.items()))
    lines.extend([
        f"  序号窗口 {window_counts}（未提供 UTC 起止）",
        f"  总案例 {evidence['cases']} 个 | 审计请求案例 {evidence['audited_request_cases']} 个"
        f" | 阻断 {evidence['blocked_request_cases']} 个 | 独立实收 {evidence['independent_arrivals']} 次",
    ])
    for app, counts in sorted(evidence["applications"].items()):
        lines.append(
            f"  {app} → {counts['target_id']} | 审计请求案例 {counts['audited_request_cases']} 个"
            f" | 阻断 {counts['blocked_request_cases']} 个 | 独立实收 {counts['independent_arrivals']} 次"
        )
    for row in evidence["evidence_index"].values():
        state = row["request_state"]
        label = {"UNKNOWN": "回执待核实的请求", "DUPLICATE": "重复请求"}.get(state)
        if label:
            arrivals = "新增实收" if state == "DUPLICATE" else "独立实收"
            lines.append(
                f"  {label} {row['case_id']}（{state}，窗口 {row['window']}）"
                f" | {arrivals} {row['independent_arrivals']} 次"
            )
    return lines + ["  账号类别及业务用途均为 UNKNOWN"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observation", action="append", type=Path, default=[],
                        help="JSON output from the dedicated Edge observer")
    parser.add_argument("--r02-admission", action="append", type=Path, default=[],
                        help="R02 admission file for the current fixed candidate and its evidence")
    parser.add_argument("--node-exe", type=Path,
                        help="operator-selected trusted absolute local Windows node.exe for R02")
    parser.add_argument("--format", choices=("json", "summary"), default="json",
                        help="output JSON (default) or a Chinese summary")
    args = parser.parse_args(argv)
    if len(args.observation) > 1:
        parser.error("--observation may only be supplied once. Run separate reports or follow the two-window comparison in the discovery runbook.")
    if len(args.r02_admission) > 1:
        parser.error("--r02-admission may only be supplied once. Verify each admission in a separate report using its fixed candidate.")

    result = {"format_version": 1, "requirements": ["G01", "G03"],
              "browser": {"coverage": "unavailable", "visible_documents": None},
              "controlled_r02": {"coverage": "unavailable", "cases": None}}
    if args.r02_admission:
        try:
            check_r02_fixtures(args.node_exe)
        except R02SuiteError as exc:
            print(f"发现报告不可用：{exc}", file=sys.stderr)
            return 1
    try:
        if args.observation:
            result["browser"] = browser_evidence(bounded_read(args.observation[0]))
        if args.r02_admission:
            result["controlled_r02"] = run_r02_verifier(args.r02_admission[0], args.node_exe)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("Discovery report unavailable: supplied evidence could not be validated.", file=sys.stderr)
        return 1
    if args.format == "summary":
        if __name__ == "__main__":
            sys.stdout.reconfigure(encoding="utf-8")
        print("\n".join(browser_summary(result["browser"]) + [""] + r02_summary(result["controlled_r02"])))
    else:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
