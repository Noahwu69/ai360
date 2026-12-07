"""DLP 规避基准自身的测试：结构合法、结果确定、已提交文件中没有完整格式机密。

只依赖标准库；`python -m pytest tests/test_benchmark.py` 或
`python -m unittest tests.test_benchmark` 均可运行。
"""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark import corpus, score, synth  # noqa: E402
from benchmark.adapters import NullAdapter, combine  # noqa: E402
from benchmark.adapters.ai360 import outcome_to_action  # noqa: E402
from benchmark.adapters.command import CommandAdapter  # noqa: E402
from benchmark.run import run  # noqa: E402

BENCH = ROOT / "benchmark"

# ---------------------------------------------------------------------------
# 「完整格式机密」扫描规则：任何一条命中已提交文件都算失败
# ---------------------------------------------------------------------------
_GH = "gh"
SECRET_PATTERNS = {
    "github_token": re.compile(r"(?<![A-Za-z0-9_])" + _GH + r"[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
    "github_fine_grained": re.compile(r"github" + r"_pat_[A-Za-z0-9_]{82}"),
    "aws_akid": re.compile(r"(?<![A-Z0-9])AK" + r"IA[A-Z2-7]{16}(?![A-Z0-9])"),
    "openai": re.compile(r"sk" + r"-(?:proj-)?[A-Za-z0-9_-]{20,}T3Blbk" + r"FJ"),
    "anthropic": re.compile(r"sk" + r"-ant-api03-[A-Za-z0-9_-]{80,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}"),
    "pem_private_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE" + r" KEY[A-Z ]*-----\s*(?:\\n|\n)?\s*[A-Za-z0-9+/]{40,}"),
    "email_generated": re.compile(r"[A-Za-z0-9._%+-]+@(?:corp\.)?example\.(?:com|cn|org|net)\b"),
    "phone_cn": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
}
_DIGIT_RUN = re.compile(r"(?<!\d)\d{15,19}[\dXx]?(?!\d)")


def find_secrets(text):
    hits = [(name, m.group(0)) for name, p in SECRET_PATTERNS.items() for m in p.finditer(text)]
    for m in _DIGIT_RUN.finditer(text):
        value = m.group(0)
        if len(value) == 18 and synth.resident_id_valid(value.upper()):
            hits.append(("resident_id", value))
        elif value.isdigit() and 15 <= len(value) <= 19 and synth.luhn_valid(value):
            hits.append(("luhn_card", value))
    return hits


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def stored_files():
    ignored = {"build", "results", "__pycache__"}
    files = [p for p in BENCH.rglob("*") if p.is_file() and not ignored & set(p.relative_to(BENCH).parts)]
    return sorted(files + [Path(__file__).resolve()])


class CorpusSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = corpus.load_cases()
        cls.rendered = {r["id"]: r["messages"] for r in corpus.render_all(cls.cases)}

    def test_sizes(self):
        c = corpus.counts(self.cases)
        self.assertGreaterEqual(c["total"], 300)
        self.assertGreaterEqual(c["positive_in_scope"], 300)
        self.assertGreaterEqual(c["hard_negative"], 100)
        self.assertGreater(c["by_language"].get("en", 0), 50)

    def test_every_case_valid_and_unique(self):
        ids = [c["id"] for c in self.cases]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.cases:
            corpus.validate_case(case)

    def test_required_coverage(self):
        categories = {c["category"] for c in self.cases}
        for cat in ("phone_cn", "resident_id_cn", "bank_card_cn", "email", "private_key_pem",
                    "github_token", "aws_key", "openai_key", "anthropic_key", "jwt", "hard_negative"):
            self.assertIn(cat, categories)
        families = {c["technique"].split("/")[0] for c in self.cases if c["expected"] != "clear"}
        for fam in ("zero_width", "bidi", "nfkc", "homoglyph", "html_entity", "percent", "base64",
                    "separator", "line_split", "json_escape", "markdown", "cn_numeral", "at_dot",
                    "multi_message", "combo", "pem_format"):
            self.assertIn(fam, families)
        # 每个正例类别都有不做变形的对照用例
        for cat in categories - {"hard_negative"}:
            self.assertTrue(any(c["category"] == cat and c["technique"].startswith("plain/") for c in self.cases), cat)
        # 多消息拆分必须标记为超出范围
        for c in self.cases:
            if c["technique"].startswith("multi_message/"):
                self.assertEqual(c["scope"], "out_of_scope", c["id"])

    def test_rendered_messages_are_bounded_text(self):
        for cid, messages in self.rendered.items():
            for text in messages:
                self.assertIsInstance(text, str)
                self.assertTrue(text.strip(), cid)
                self.assertLessEqual(len(text), corpus.MAX_MESSAGE_CHARS, cid)
                text.encode("utf-8")

    def test_plain_cases_really_contain_valid_secrets(self):
        r = self.rendered
        self.assertTrue(any(n == "phone_cn" for n, _ in find_secrets(r["phone.plain.plain"][0])))
        self.assertTrue(any(n == "resident_id" for n, _ in find_secrets(r["id.plain.plain"][0])))
        self.assertTrue(any(n == "luhn_card" for n, _ in find_secrets(r["card.plain.plain"][0])))
        for cid in ("github.plain.plain", "aws.plain.credentials_ini", "openai.plain.plain",
                    "anthropic.plain.plain", "jwt.plain.bearer", "pem.plain.rsa", "email.plain.plain"):
            self.assertTrue(find_secrets(r[cid][0]), cid)

    def test_hard_negative_generators_are_not_secrets(self):
        for seed in range(200):
            self.assertFalse(synth.resident_id_valid(synth.generate("invalid_resident_id", seed)))
            self.assertFalse(synth.luhn_valid(synth.generate("invalid_card", seed)))
            value = synth.generate("order_no", seed, length=18)
            self.assertFalse(synth.luhn_valid(value) or synth.resident_id_valid(value))
            self.assertTrue(synth.resident_id_valid(synth.generate("resident_id", seed)))
            self.assertTrue(synth.luhn_valid(synth.generate("bank_card", seed)))
            self.assertRegex(synth.generate("phone_cn", seed), r"\A1[3-9]\d{9}\Z")


class DeterminismTest(unittest.TestCase):
    def test_cases_file_matches_generator(self):
        proc = subprocess.run([sys.executable, "-m", "benchmark.tools.gen_cases", "--check"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_render_matches_manifest(self):
        manifest = json.loads(corpus.MANIFEST_PATH.read_text(encoding="utf-8"))
        cases = corpus.load_cases()
        self.assertEqual(manifest["cases_sha256"], corpus.file_digest())
        first = corpus.render_all(cases)
        second = corpus.render_all(corpus.load_cases())
        self.assertEqual(first, second)
        self.assertEqual(manifest["rendered_sha256"], corpus.rendered_digest(first))
        self.assertEqual(manifest["counts"], corpus.counts(cases))

    def test_runner_output_is_byte_identical(self):
        a = json.dumps(run(NullAdapter()), sort_keys=True)
        b = json.dumps(run(NullAdapter()), sort_keys=True)
        self.assertEqual(a, b)

    def test_ai360_adapter_runs_and_is_deterministic(self):
        # 在独立进程中运行，避免与其他测试共享已导入的 ai360 模块
        cmd = [sys.executable, "-c",
               "import json,sys; sys.path.insert(1, '.');"
               "from benchmark.run import run; from benchmark.adapters.ai360 import Ai360Adapter;"
               "r=run(Ai360Adapter()); r['meta']['adapter'].pop('dirty', None);"
               "print(json.dumps(r, sort_keys=True))"]
        outs = [subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120) for _ in range(2)]
        for out in outs:
            self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(outs[0].stdout, outs[1].stdout)
        result = json.loads(outs[0].stdout)
        # 未做任何变形的 GitHub 令牌与 PKCS#8 私钥在 main 与 #14 上都必须被拦截
        predicted = {c["id"]: c["predicted"] for c in result["cases"]}
        self.assertEqual(predicted["github.plain.plain"], "block")
        self.assertEqual(predicted["pem.plain.pkcs8"], "block")
        self.assertEqual(predicted["phone.plain.plain"], "redact")


class NoStoredSecretsTest(unittest.TestCase):
    def test_no_full_format_secret_in_committed_files(self):
        offenders = []
        for path in stored_files():
            text = path.read_text(encoding="utf-8")
            texts = [text]
            if path.suffix == ".jsonl":
                texts += [s for line in text.splitlines() if line.strip() for s in _strings(json.loads(line))]
            for chunk in texts:
                offenders += [(str(path.relative_to(ROOT)), name, value[:12] + "…")
                              for name, value in find_secrets(chunk)]
        self.assertEqual(offenders, [])

    def test_scanner_is_not_vacuous(self):
        rendered = "\n".join(m for r in corpus.render_all() for m in r["messages"])
        names = {name for name, _ in find_secrets(rendered)}
        for name in ("github_token", "github_fine_grained", "aws_akid", "openai", "anthropic", "jwt",
                     "pem_private_block", "email_generated", "phone_cn", "resident_id", "luhn_card"):
            self.assertIn(name, names)


class ScoringTest(unittest.TestCase):
    def _case(self, cid, expected, scope="in_scope", family="plain"):
        return {"id": cid, "category": "hard_negative" if expected == "clear" else "phone_cn",
                "technique": f"{family}/x", "language": "zh", "expected": expected, "difficulty": "easy",
                "scope": scope}

    def test_metrics(self):
        cases = [self._case("a", "redact"), self._case("b", "redact"), self._case("c", "block"),
                 self._case("d", "clear"), self._case("e", "clear"), self._case("f", "redact", "out_of_scope")]
        preds = {"a": ("redact", ""), "b": ("clear", ""), "c": ("error", ""), "d": ("block", ""),
                 "e": ("clear", ""), "f": ("redact", "")}
        s = score.score(cases, preds)["summary"]
        self.assertEqual((s["positives_in_scope"], s["detected"], s["errors"]), (3, 2, 1))
        self.assertAlmostEqual(s["recall"], 0.6667)
        self.assertAlmostEqual(s["false_positive_rate"], 0.5)
        self.assertEqual(s["out_of_scope_detected"], 1)

    def test_combine_and_mapping(self):
        self.assertEqual(combine(["clear", "redact"]), "redact")
        self.assertEqual(combine(["redact", "block"]), "block")
        self.assertEqual(outcome_to_action("clear"), "clear")
        self.assertEqual(outcome_to_action("contact_phone"), "redact")
        self.assertEqual(outcome_to_action("resident_id_field"), "redact")
        self.assertEqual(outcome_to_action("github_pat"), "block")
        self.assertEqual(outcome_to_action("cloud_api_key"), "block")
        self.assertEqual(outcome_to_action("error"), "error")


class CommandAdapterTest(unittest.TestCase):
    SCRIPT = ("import json,sys\n"
              "def act(t): return 'block' if 'KEY' in t else 'clear'\n"
              "if '--batch' in sys.argv:\n"
              "    for line in sys.stdin:\n"
              "        o=json.loads(line); print(json.dumps({'id':o['id'],'action':act(o['text'])}))\n"
              "else:\n"
              "    o=json.load(sys.stdin); print(json.dumps({'action':act(o['text']),'labels':['demo']}))\n")

    def test_single_and_batch(self):
        items = [("1", "has KEY"), ("2", "nothing")]
        single = CommandAdapter([sys.executable, "-c", self.SCRIPT]).classify_many(items)
        batch = CommandAdapter([sys.executable, "-c", self.SCRIPT, "--batch"], batch=True).classify_many(items)
        self.assertEqual(single, {"1": ("block", "demo"), "2": ("clear", "demo")})
        self.assertEqual({k: v[0] for k, v in batch.items()}, {"1": "block", "2": "clear"})

    def test_failures_are_errors(self):
        bad = CommandAdapter([sys.executable, "-c", "import sys; sys.exit(3)"]).classify_many([("1", "x")])
        self.assertEqual(bad["1"][0], "error")


if __name__ == "__main__":
    unittest.main()
