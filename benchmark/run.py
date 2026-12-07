"""DLP 规避基准运行器。

    # ai360（当前检出目录），进程内
    python -m benchmark.run --adapter ai360 --out benchmark/results/main.json --markdown benchmark/results/main.md

    # 给另一个分支打分（例如 PR #14 的 worktree）
    python -m benchmark.run --adapter ai360 --ai360-root /tmp/ai360-pr14 --label "PR #14"

    # 任意检测器：命令行适配器（协议见 benchmark/adapters/command.py）
    python -m benchmark.run --adapter command --command "python my_detector.py" [--batch]

同一语料版本、同一检测器版本，两次运行输出逐字节相同（不写时间戳）。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(1, str(ROOT))

from benchmark import corpus, score  # noqa: E402
from benchmark.adapters import combine, get_adapter  # noqa: E402


def run(adapter, cases=None, only=None):
    cases = corpus.load_cases() if cases is None else cases
    if only:
        cases = [c for c in cases if any(c["id"].startswith(p) for p in only)]
    rendered = {c["id"]: corpus.render_case(c) for c in cases}
    items = [(f"{cid}#{i}", text) for cid, messages in rendered.items() for i, text in enumerate(messages)]
    raw = adapter.classify_many(items)
    predictions = {}
    for cid, messages in rendered.items():
        results = [raw[f"{cid}#{i}"] for i in range(len(messages))]
        action = combine([a for a, _ in results])
        predictions[cid] = (action, "|".join(d for _, d in results if d))
    result = score.score(cases, predictions)
    result["meta"] = {
        "corpus_version": corpus.VERSION,
        "cases_sha256": corpus.file_digest(),
        "rendered_sha256": corpus.rendered_digest([dict(id=k, messages=v) for k, v in rendered.items()]),
        "case_count": len(cases),
        "adapter": adapter.describe(),
    }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--adapter", required=True, choices=("ai360", "command", "null"))
    parser.add_argument("--ai360-root", help="ai360 检出目录（默认：本仓库）")
    parser.add_argument("--ai360-mode", default="worker", choices=("worker", "classifier"))
    parser.add_argument("--command", help="command 适配器要执行的命令")
    parser.add_argument("--batch", action="store_true", help="command 适配器使用批量 JSONL 协议")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--label", help="写进成绩单标题的名字")
    parser.add_argument("--only", action="append", help="只跑 id 以此为前缀的用例（可重复）")
    parser.add_argument("--out", help="JSON 结果路径")
    parser.add_argument("--markdown", help="Markdown 成绩单路径")
    args = parser.parse_args(argv)
    if args.adapter == "command" and not args.command:
        parser.error("--command is required for the command adapter")
    adapter = get_adapter(args.adapter, ai360_root=args.ai360_root, ai360_mode=args.ai360_mode,
                          command=args.command, batch=args.batch, timeout=args.timeout, label=args.label)
    try:
        result = run(adapter, only=args.only)
    finally:
        close = getattr(adapter, "close", None)
        if close:
            close()
    result["meta"]["label"] = args.label or args.adapter
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                  encoding="utf-8")
    md = score.markdown(result, result["meta"]["label"])
    if args.markdown:
        Path(args.markdown).parent.mkdir(parents=True, exist_ok=True)
        Path(args.markdown).write_text(md + "\n", encoding="utf-8")
    if not args.out and not args.markdown:
        print(md)
    else:
        s = result["summary"]
        print(f"{result['meta']['label']}: recall={s['recall']} fpr={s['false_positive_rate']} "
              f"errors={s['errors']} ({s['positives_in_scope']} positives, {s['hard_negatives']} negatives)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
