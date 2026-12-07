"""Generate or check scripts/m2_r02_cases.json, the fixed synthetic R02 suite.

m2_discovery_report projects the output of the R02 verifier onto this suite:
the verifier must report the same ``suite_id``, exactly the ids in
``normal_case_order``, and for every case the ``state``, ``window`` and
``arrivals`` listed here.  Request states also bind the case to ``app-a`` or
``app-b`` (receivers ``target-a`` and ``target-b``).

All data is synthetic: case ids, ordinal windows and counts only.  The suite
carries no sample text, account, token or key material.

    python m2_r02_cases_build.py           # 校验仓库中的文件与生成结果一致
    python m2_r02_cases_build.py --write   # 重新生成文件（文件已存在且一致时不改动）
"""
from __future__ import annotations

import argparse
import json
import sys

from m2_discovery_report import R02_SUITE, ReportError, check_r02_suite

SUITE_ID = "m2-r02-synthetic-v1"

# (id, app_id, state, window, arrivals), in normal-mode submission order.
# Window 1 is the plain allow/block pair for both applications.  Window 2 holds
# the cases whose receipt is not a success: an UNKNOWN request that did reach the
# receiver without a success receipt, and a DUPLICATE replay that adds no arrival.
_CASES = (
    ("allow-app-a", "app-a", "SUCCEEDED", 1, 1),
    ("block-app-a", "app-a", "BLOCKED", 1, 0),
    ("allow-app-b", "app-b", "SUCCEEDED", 1, 1),
    ("block-app-b", "app-b", "BLOCKED", 1, 0),
    ("unknown-receipt-app-a", "app-a", "UNKNOWN", 2, 1),
    ("duplicate-replay-app-a", "app-a", "DUPLICATE", 2, 0),
)


def build_suite():
    cases = [{"id": case_id, "app_id": app_id, "state": state, "window": window, "arrivals": arrivals}
             for case_id, app_id, state, window, arrivals in _CASES]
    return check_r02_suite({
        "suite_id": SUITE_ID,
        "description": "R02 本机合成外发验证固定样例；仅含样例编号、序号窗口与计数，不含真实账号、密钥或外发内容。",
        "normal_case_order": [case["id"] for case in cases],
        "cases": cases,
    })


def render(suite=None):
    value = build_suite() if suite is None else suite
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description="生成或校验 R02 本机合成外发验证固定样例文件")
    parser.add_argument("--write", action="store_true", help="写入 scripts/" + R02_SUITE.name)
    args = parser.parse_args(argv)
    expected = render()
    try:
        current = R02_SUITE.read_bytes()
    except FileNotFoundError:
        current = None
    try:
        # Compare parsed values so a CRLF checkout on Windows is not reported as drift.
        same = current is not None and json.loads(current.decode("utf-8")) == json.loads(expected)
    except (UnicodeError, ValueError):
        same = False
    if args.write:
        if same:
            print("scripts/" + R02_SUITE.name + " 已是最新，未改动。")
            return 0
        R02_SUITE.parent.mkdir(exist_ok=True)
        R02_SUITE.write_bytes(expected)
        print("已写入 " + str(R02_SUITE))
        return 0
    if current is None:
        print("缺少 scripts/" + R02_SUITE.name + "；请运行 python m2_r02_cases_build.py --write 生成。",
              file=sys.stderr)
        return 1
    if not same:
        print("scripts/" + R02_SUITE.name + " 与生成结果不一致；请运行 python m2_r02_cases_build.py --write 重新生成。",
              file=sys.stderr)
        return 1
    print("scripts/" + R02_SUITE.name + " 校验通过。")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ReportError as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(1)
