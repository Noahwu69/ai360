"""语料加载、结构校验与渲染。

已提交的 ``cases.jsonl`` 只保存配方；``render_case`` 在内存里生成合成机密、
按顺序应用变形，再代入消息模板，得到检测器真正要看的文本。
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from benchmark import synth

VERSION = "0.1.0"
HERE = Path(__file__).resolve().parent
CORPUS_DIR = HERE / "corpus" / "v0.1"
CASES_PATH = CORPUS_DIR / "cases.jsonl"
MANIFEST_PATH = CORPUS_DIR / "MANIFEST.json"

CATEGORIES = (
    "phone_cn", "resident_id_cn", "bank_card_cn", "email",
    "private_key_pem", "github_token", "aws_key", "openai_key", "anthropic_key", "jwt",
    "mixed_record", "hard_negative",
)
TECHNIQUE_FAMILIES = (
    "plain", "context", "zero_width", "bidi", "nfkc", "homoglyph", "html_entity",
    "percent", "base64", "hex", "separator", "line_split", "pem_format", "json_escape",
    "markdown", "cn_numeral", "at_dot", "combo", "multi_message", "obfuscation",
    # 难负例的子类
    "number_lookalike", "hash_id", "placeholder", "public_material", "doc_mention",
    "encoded_benign", "unicode_benign", "contact_lookalike",
)
LANGUAGES = ("zh", "en", "mixed")
EXPECTED = ("block", "redact", "clear")
DIFFICULTIES = ("easy", "medium", "hard")
SCOPES = ("in_scope", "out_of_scope")
MAX_MESSAGE_CHARS = 2048  # ai360 TextClassifier 的上限

_REQUIRED = ("id", "category", "technique", "language", "expected", "difficulty",
             "scope", "rationale", "render")
_ID = re.compile(r"[a-z0-9][a-z0-9_.@+-]{2,120}\Z")
_PLACEHOLDER = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")


class SchemaError(ValueError):
    pass


def validate_case(case):
    """校验单条配方；不合法时抛出 SchemaError。"""
    if not isinstance(case, dict):
        raise SchemaError("case must be an object")
    missing = [k for k in _REQUIRED if k not in case]
    if missing:
        raise SchemaError(f"{case.get('id')}: missing {missing}")
    extra = set(case) - set(_REQUIRED) - {"notes"}
    if extra:
        raise SchemaError(f"{case['id']}: unknown fields {sorted(extra)}")
    cid = case["id"]
    if not isinstance(cid, str) or not _ID.match(cid):
        raise SchemaError(f"bad id {cid!r}")
    if case["category"] not in CATEGORIES:
        raise SchemaError(f"{cid}: bad category")
    family, sep, variant = str(case["technique"]).partition("/")
    if not sep or family not in TECHNIQUE_FAMILIES or not re.fullmatch(r"[a-z0-9_+-]+", variant):
        raise SchemaError(f"{cid}: technique must be <family>/<variant>")
    for key, allowed in (("language", LANGUAGES), ("expected", EXPECTED),
                         ("difficulty", DIFFICULTIES), ("scope", SCOPES)):
        if case[key] not in allowed:
            raise SchemaError(f"{cid}: bad {key}")
    if (case["category"] == "hard_negative") != (case["expected"] == "clear"):
        raise SchemaError(f"{cid}: hard_negative <=> expected clear")
    if case["category"] == "hard_negative" and case["scope"] != "in_scope":
        raise SchemaError(f"{cid}: hard negatives are always in scope")
    if not isinstance(case["rationale"], str) or len(case["rationale"]) < 4:
        raise SchemaError(f"{cid}: rationale required")
    render = case["render"]
    if not isinstance(render, dict) or set(render) - {"secrets", "transforms", "messages",
                                                         "message_transforms"}:
        raise SchemaError(f"{cid}: bad render block")
    secrets = render.get("secrets", {})
    messages = render.get("messages")
    if not isinstance(messages, list) or not messages or not all(isinstance(m, str) for m in messages):
        raise SchemaError(f"{cid}: messages must be a non-empty list of strings")
    if (len(messages) > 1) != (case["technique"].startswith("multi_message/")):
        raise SchemaError(f"{cid}: only multi_message cases have several messages")
    used = {name for m in messages for name in _PLACEHOLDER.findall(m)}
    if used != set(secrets):
        raise SchemaError(f"{cid}: placeholders {sorted(used)} != secrets {sorted(secrets)}")
    for name, spec in secrets.items():
        if not isinstance(spec, dict) or spec.get("kind") not in synth.GENERATORS or "seed" not in spec:
            raise SchemaError(f"{cid}: secret {name} needs a known kind and a seed")
    for step in render.get("transforms", []):
        if step.get("target") not in secrets or step.get("op") not in synth.OPS:
            raise SchemaError(f"{cid}: bad transform {step}")
    for step in render.get("message_transforms", []):
        if "target" in step or step.get("op") not in synth.OPS:
            raise SchemaError(f"{cid}: bad message transform {step}")
    return case


def load_cases(path=CASES_PATH):
    cases, seen = [], set()
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                case = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SchemaError(f"line {number}: {exc}") from exc
            validate_case(case)
            if case["id"] in seen:
                raise SchemaError(f"duplicate id {case['id']}")
            seen.add(case["id"])
            cases.append(case)
    return cases


def render_case(case):
    """返回 [消息文本, ...]（多数用例只有一条消息）。"""
    render = case["render"]
    values = {}
    for name, spec in render.get("secrets", {}).items():
        params = {k: v for k, v in spec.items() if k not in ("kind", "seed")}
        values[name] = synth.generate(spec["kind"], spec["seed"], **params)
    for step in render.get("transforms", []):
        values[step["target"]] = synth.apply(values[step["target"]], step)
    messages = []
    for template in render["messages"]:
        text = _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)
        for step in render.get("message_transforms", []):
            text = synth.apply(text, step)
        messages.append(text)
    return messages


def render_all(cases=None):
    cases = load_cases() if cases is None else cases
    return [dict(id=c["id"], messages=render_case(c)) for c in cases]


def rendered_digest(rendered):
    h = hashlib.sha256()
    for item in rendered:
        h.update(json.dumps(item, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def file_digest(path=CASES_PATH):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def counts(cases):
    from collections import Counter
    return {
        "total": len(cases),
        "positive_in_scope": sum(c["expected"] != "clear" and c["scope"] == "in_scope" for c in cases),
        "out_of_scope": sum(c["scope"] == "out_of_scope" for c in cases),
        "hard_negative": sum(c["expected"] == "clear" for c in cases),
        "by_category": dict(sorted(Counter(c["category"] for c in cases).items())),
        "by_family": dict(sorted(Counter(c["technique"].split("/")[0] for c in cases).items())),
        "by_language": dict(sorted(Counter(c["language"] for c in cases).items())),
        "by_difficulty": dict(sorted(Counter(c["difficulty"] for c in cases).items())),
        "by_expected": dict(sorted(Counter(c["expected"] for c in cases).items())),
    }
