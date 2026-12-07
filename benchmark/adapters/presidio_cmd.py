"""Microsoft Presidio 的命令行适配器（批量 JSONL 协议），用于对照评测。

本文件不是 ai360 的依赖：只有在你自己装了 Presidio 时才需要它。

    python -m venv .venv-presidio
    .venv-presidio/bin/pip install presidio-analyzer
    .venv-presidio/bin/pip install <en_core_web_sm 3.8 wheel>
    python -m benchmark.run --adapter command --batch \
        --command ".venv-presidio/bin/python benchmark/adapters/presidio_cmd.py" --label "Presidio"

映射规则（写死，避免挑选有利阈值）：
  * 使用 Presidio 默认识别器；spaCy 模型 en_core_web_sm（默认的 en_core_web_lg 体积大，结果在本语料上
    基本只影响 PERSON/LOCATION 等与本基准无关的实体）；PhoneRecognizer 额外加入 CN 区域，
    否则 Presidio 默认不认中国手机号，对它不公平。
  * 只看与本基准类别对应的实体：EMAIL_ADDRESS、PHONE_NUMBER、CREDIT_CARD、IBAN_CODE → redact；
    CRYPTO（加密货币钱包）→ block。DATE_TIME、PERSON、URL、IP_ADDRESS 等实体忽略，
    否则大量正常文本会被计为误报，这不是 Presidio 的设计用途。
  * 置信度阈值默认 0（与 AnalyzerEngine 默认 score_threshold 相同，即「开箱即用」）；
    可用 --threshold 0.5 复现更保守的配置。Presidio 的手机号在没有英文上下文词时得分约 0.4，
    所以阈值 0.5 会让它几乎认不出中文语境里的手机号。
"""
from __future__ import annotations

import json
import sys

REDACT = {"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE"}
BLOCK = {"CRYPTO"}


def build_analyzer():
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_analyzer.predefined_recognizers import PhoneRecognizer

    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    })
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["en"])
    registry.remove_recognizer("PhoneRecognizer")
    registry.add_recognizer(PhoneRecognizer(supported_regions=("CN", "US", "UK", "DE", "FE", "IL", "IN", "CA", "BR")))
    return AnalyzerEngine(nlp_engine=provider.create_engine(), registry=registry, supported_languages=["en"])


def classify(analyzer, text, threshold=0.0):
    results = analyzer.analyze(text=text, language="en", entities=sorted(REDACT | BLOCK))
    labels = sorted({r.entity_type for r in results if r.score >= threshold})
    if any(label in BLOCK for label in labels):
        return "block", labels
    if labels:
        return "redact", labels
    return "clear", labels


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--threshold", type=float, default=0.0)
    args = parser.parse_args(argv)
    analyzer = build_analyzer()
    for line in sys.stdin:
        if not line.strip():
            continue
        item = json.loads(line)
        action, labels = classify(analyzer, item["text"], args.threshold)
        sys.stdout.write(json.dumps({"id": item["id"], "action": action, "labels": labels}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
