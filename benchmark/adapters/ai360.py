"""ai360 进程内适配器。

默认 ``worker`` 模式直接调用 ``m1_text_classification._classify_worker``——
这是 TextClassifier 子进程里实际运行的同一个函数，去掉了进程与超时外壳，
因此结果完全确定、跑完整套语料只需数秒。``classifier`` 模式走公开的
``TextClassifier.classify``（每条文本一个 spawn 子进程、1 秒超时），更贴近
线上路径但更慢，且在负载很高的机器上可能出现 TIMEOUT。

``root`` 指向一个 ai360 检出目录（例如 main 或 PR #14 的 worktree）；模块从
该目录导入，所以同一个基准脚本可以给不同分支打分。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_ERRORS = {"timeout", "unavailable", "error", "indeterminate"}
_REDACT_HINTS = ("contact_", "resident_id", "bank_card", "phone", "email")


def outcome_to_action(value):
    """把 ClassificationOutcome.value 映射为基准动作。"""
    if value == "clear":
        return "clear"
    if value in _ERRORS:
        return "error"
    if any(h in value for h in _REDACT_HINTS):
        return "redact"
    return "block"  # 私钥、令牌、云密钥、受限标记、Python 源码策略等


def _git(root, *args):
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                              timeout=10, check=True).stdout.strip()
    except Exception:
        return None


class Ai360Adapter:
    name = "ai360"

    def __init__(self, root=None, mode="worker"):
        if mode not in ("worker", "classifier"):
            raise ValueError("mode must be worker or classifier")
        self.root = Path(root or Path(__file__).resolve().parents[2]).resolve()
        if not (self.root / "m1_text_classification.py").is_file():
            raise FileNotFoundError(f"{self.root} is not an ai360 checkout")
        loaded = sys.modules.get("m1_text_classification")
        if loaded is not None and Path(loaded.__file__).resolve().parent != self.root:
            raise RuntimeError("m1_text_classification already imported from another checkout; "
                               "run one ai360 root per process")
        sys.path.insert(0, str(self.root))
        import m1_text_classification as module
        self.module = module
        self.mode = mode
        self._classifier = module.TextClassifier(timeout=1.0) if mode == "classifier" else None

    def describe(self):
        return {
            "adapter": "ai360",
            "mode": self.mode,
            "commit": _git(self.root, "rev-parse", "HEAD"),
            "branch": _git(self.root, "rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(_git(self.root, "status", "--porcelain", "--untracked-files=no")),
            "normalization": (self.root / "dlp_normalization.py").is_file(),
        }

    def classify(self, text):
        if self._classifier is not None:
            outcome = self._classifier.classify(text)
            return outcome_to_action(outcome.value), outcome.value

        class _Result:
            value = 0
        result = _Result()
        try:
            self.module._classify_worker(result, text)
        except Exception as exc:  # 检测器自身崩溃按 error 记录
            return "error", f"exception:{type(exc).__name__}"
        outcome = self.module._WORKER_OUTCOMES.get(result.value, self.module.ClassificationOutcome.ERROR)
        return outcome_to_action(outcome.value), outcome.value

    def classify_many(self, items):
        return {key: self.classify(text) for key, text in items}

    def close(self):
        if self._classifier is not None:
            self._classifier.close()
