"""构建（渲染）语料：把配方变成检测器要看的文本。

    python -m benchmark.build                      # 写 benchmark/build/rendered-v0.1.jsonl 并校验摘要
    python -m benchmark.build --check              # 只校验渲染摘要与 MANIFEST.json 一致
    python -m benchmark.build --write-manifest     # 语料变更后重写 MANIFEST.json

渲染结果含完整格式的合成机密，只写到已被 .gitignore 忽略的 build/ 目录，**不要提交**。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark import corpus  # noqa: E402

DEFAULT_OUT = corpus.HERE / "build" / "rendered-v0.1.jsonl"


def manifest(cases, rendered):
    return {
        "corpus_version": corpus.VERSION,
        "cases_file": "cases.jsonl",
        "cases_sha256": corpus.file_digest(),
        "rendered_sha256": corpus.rendered_digest(rendered),
        "counts": corpus.counts(cases),
        "license": "CC-BY-4.0（建议，待仓库所有者确认；见 benchmark/README.md）",
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args(argv)
    cases = corpus.load_cases()
    rendered = corpus.render_all(cases)
    current = manifest(cases, rendered)
    text = json.dumps(current, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if args.write_manifest:
        corpus.MANIFEST_PATH.write_text(text, encoding="utf-8")
        print(f"wrote {corpus.MANIFEST_PATH}")
        return 0
    pinned = json.loads(corpus.MANIFEST_PATH.read_text(encoding="utf-8"))
    ok = (pinned["cases_sha256"] == current["cases_sha256"]
          and pinned["rendered_sha256"] == current["rendered_sha256"])
    print(f"cases={current['counts']['total']} rendered_sha256={current['rendered_sha256']} "
          f"{'matches' if ok else 'DIFFERS FROM'} MANIFEST.json")
    if args.check:
        return 0 if ok else 1
    by_id = {c["id"]: c for c in cases}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as handle:
        for item in rendered:
            case = {k: v for k, v in by_id[item["id"]].items() if k != "render"}
            handle.write(json.dumps({**case, "messages": item["messages"]}, ensure_ascii=False) + "\n")
    print(f"wrote {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
