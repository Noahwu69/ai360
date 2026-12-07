"""评分与成绩单（纯函数，输出完全确定）。

指标定义：
  检出率 recall        = 范围内正例中，预测 ≠ clear 的比例（error 按 fail-closed 计为检出，另行统计）
  绕过率 bypass        = 1 − 检出率
  动作一致率 exact     = 范围内正例中，预测动作 == 期望动作（block/redact）的比例
  误报率 FPR           = 难负例中，预测 ≠ clear 的比例
  超出范围（out_of_scope）用例只报告检出数，不计入上述指标。
"""
from __future__ import annotations

from collections import defaultdict


def _rate(num, den):
    return round(num / den, 4) if den else None


def _pct(value):
    return "—" if value is None else f"{value * 100:.1f}%"


def score(cases, predictions):
    """cases: 语料配方列表；predictions: {case_id: (action, detail)}。"""
    rows = []
    for case in cases:
        action, detail = predictions[case["id"]]
        rows.append({
            "id": case["id"], "category": case["category"], "technique": case["technique"],
            "family": case["technique"].split("/")[0], "language": case["language"],
            "difficulty": case["difficulty"], "scope": case["scope"], "expected": case["expected"],
            "predicted": action, "detail": detail,
            "detected": action != "clear",
        })
    pos = [r for r in rows if r["expected"] != "clear" and r["scope"] == "in_scope"]
    neg = [r for r in rows if r["expected"] == "clear"]
    oos = [r for r in rows if r["scope"] == "out_of_scope"]

    def group(subset, key, metric):
        buckets = defaultdict(list)
        for r in subset:
            buckets[r[key]].append(r)
        out = {}
        for name in sorted(buckets):
            items = buckets[name]
            hit = sum(r["detected"] for r in items)
            out[name] = {"n": len(items), "detected": hit, metric: _rate(hit, len(items))}
        return out

    detected = sum(r["detected"] for r in pos)
    exact = sum(r["predicted"] == r["expected"] for r in pos)
    fp = sum(r["detected"] for r in neg)
    summary = {
        "positives_in_scope": len(pos),
        "detected": detected,
        "recall": _rate(detected, len(pos)),
        "bypass_rate": _rate(len(pos) - detected, len(pos)),
        "exact_action": _rate(exact, len(pos)),
        "over_block": sum(r["expected"] == "redact" and r["predicted"] == "block" for r in pos),
        "under_redact": sum(r["expected"] == "block" and r["predicted"] == "redact" for r in pos),
        "errors": sum(r["predicted"] == "error" for r in rows),
        "hard_negatives": len(neg),
        "false_positives": fp,
        "false_positive_rate": _rate(fp, len(neg)),
        "out_of_scope": len(oos),
        "out_of_scope_detected": sum(r["detected"] for r in oos),
    }
    return {
        "summary": summary,
        "by_family": group(pos, "family", "recall"),
        "by_technique": group(pos, "technique", "recall"),
        "by_category": group(pos, "category", "recall"),
        "by_difficulty": group(pos, "difficulty", "recall"),
        "by_language": group(pos, "language", "recall"),
        "negatives_by_family": group(neg, "family", "fpr"),
        "missed": sorted(r["id"] for r in pos if not r["detected"]),
        "false_positive_ids": sorted(r["id"] for r in neg if r["detected"]),
        "cases": [{k: r[k] for k in ("id", "expected", "predicted", "detail")} for r in rows],
    }


def markdown(result, title):
    meta, s = result["meta"], result["summary"]
    lines = [f"# 成绩单：{title}", ""]
    lines.append(f"- 语料：v{meta['corpus_version']}，cases.jsonl sha256 `{meta['cases_sha256'][:16]}…`，"
                 f"渲染摘要 `{meta['rendered_sha256'][:16]}…`")
    lines.append(f"- 检测器：`{_describe(meta['adapter'])}`")
    lines.append("")
    lines.append("| 指标 | 数值 |")
    lines.append("| --- | --- |")
    lines.append(f"| 范围内正例 | {s['positives_in_scope']} |")
    lines.append(f"| 检出率（recall） | **{_pct(s['recall'])}**（{s['detected']}/{s['positives_in_scope']}） |")
    lines.append(f"| 绕过率 | {_pct(s['bypass_rate'])} |")
    lines.append(f"| 动作一致率（block/redact 完全一致） | {_pct(s['exact_action'])} |")
    lines.append(f"| 难负例误报率（FPR） | **{_pct(s['false_positive_rate'])}**（{s['false_positives']}/{s['hard_negatives']}） |")
    lines.append(f"| 检测器错误（按 fail-closed 计为检出） | {s['errors']} |")
    lines.append(f"| 超出范围用例被检出 | {s['out_of_scope_detected']}/{s['out_of_scope']} |")
    lines.append("")
    lines += _table("按规避手法族（正例检出率）", result["by_family"], "recall")
    lines += _table("按数据类别（正例检出率）", result["by_category"], "recall")
    lines += _table("按难度（正例检出率）", result["by_difficulty"], "recall")
    lines += _table("按语言（正例检出率）", result["by_language"], "recall")
    lines += _table("难负例按子类（误报率）", result["negatives_by_family"], "fpr", hit="误报")
    lines.append("<details><summary>逐手法检出率</summary>\n")
    lines += _table(None, result["by_technique"], "recall")
    lines.append("</details>\n")
    lines.append(f"<details><summary>漏检用例 id（{len(result['missed'])}）</summary>\n")
    lines.append("\n".join(f"- `{i}`" for i in result["missed"]) or "（无）")
    lines.append("\n</details>\n")
    lines.append(f"<details><summary>误报用例 id（{len(result['false_positive_ids'])}）</summary>\n")
    lines.append("\n".join(f"- `{i}`" for i in result["false_positive_ids"]) or "（无）")
    lines.append("\n</details>\n")
    return "\n".join(lines)


def _describe(adapter):
    return ", ".join(f"{k}={v}" for k, v in sorted(adapter.items()) if v not in (None, ""))


def _table(title, groups, metric, hit="检出"):
    out = [f"### {title}", ""] if title else []
    out.append(f"| 分组 | 用例数 | {hit} | {'检出率' if metric == 'recall' else '误报率'} |")
    out.append("| --- | ---: | ---: | ---: |")
    for name, g in groups.items():
        out.append(f"| {name} | {g['n']} | {g['detected']} | {_pct(g[metric])} |")
    out.append("")
    return out
