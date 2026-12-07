"""把多个 run.py 的 JSON 结果并排成 Markdown 对照表。

    python -m benchmark.compare benchmark/results/main.json benchmark/results/pr14.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# ai360 main 已有精确规则覆盖的类别（用来给出「同口径」子集分数）
AI360_SUPPORTED = ("github_token", "private_key_pem", "phone_cn", "email", "resident_id_cn", "mixed_record")


def _pct(num, den):
    return "—" if not den else f"{num / den * 100:.1f}%"


def _subset_recall(result, categories):
    n = d = 0
    for name, g in result["by_category"].items():
        if name in categories:
            n += g["n"]
            d += g["detected"]
    return d, n


def table(results):
    labels = [r["meta"]["label"] for r in results]
    out = ["| 指标 | " + " | ".join(labels) + " |", "| --- |" + " ---: |" * len(results)]

    def row(name, cells):
        out.append(f"| {name} | " + " | ".join(cells) + " |")

    row("检出率（全部 {} 条范围内正例）".format(results[0]["summary"]["positives_in_scope"]),
        [f"**{_pct(r['summary']['detected'], r['summary']['positives_in_scope'])}**"
         f"（{r['summary']['detected']}）" for r in results])
    cells = []
    for r in results:
        d, n = _subset_recall(r, AI360_SUPPORTED)
        cells.append(f"{_pct(d, n)}（{d}/{n}）")
    row("检出率（main 已支持类别子集）", cells)
    row("动作一致率", [_pct(round(r["summary"]["exact_action"] * r["summary"]["positives_in_scope"]),
                            r["summary"]["positives_in_scope"]) for r in results])
    row("难负例误报率（{} 条）".format(results[0]["summary"]["hard_negatives"]),
        [f"**{_pct(r['summary']['false_positives'], r['summary']['hard_negatives'])}**"
         f"（{r['summary']['false_positives']}）" for r in results])
    row("检测器错误（fail-closed）", [str(r["summary"]["errors"]) for r in results])
    row("超出范围用例被检出", [f"{r['summary']['out_of_scope_detected']}/{r['summary']['out_of_scope']}" for r in results])
    out.append("")

    for key, title in (("by_family", "按规避手法族（检出率）"), ("by_category", "按数据类别（检出率）"),
                       ("by_difficulty", "按难度（检出率）"), ("negatives_by_family", "难负例按子类（误报率）")):
        out += ["", f"### {title}", "", "| 分组 | 用例数 | " + " | ".join(labels) + " |",
                "| --- | ---: |" + " ---: |" * len(results)]
        for name in sorted(results[0][key]):
            n = results[0][key][name]["n"]
            cells = [_pct(r[key].get(name, {}).get("detected", 0), n) for r in results]
            out.append(f"| {name} | {n} | " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def main(argv=None):
    paths = (argv if argv is not None else sys.argv[1:])
    if not paths:
        raise SystemExit("usage: python -m benchmark.compare RESULT.json [RESULT.json ...]")
    results = [json.loads(Path(p).read_text(encoding="utf-8")) for p in paths]
    digests = {r["meta"]["rendered_sha256"] for r in results}
    if len(digests) != 1:
        raise SystemExit("results were produced from different corpus renders")
    sys.stdout.write(table(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
