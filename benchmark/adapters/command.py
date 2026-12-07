"""通用命令行适配器：让任何语言写的检测器都能跑这个基准。

协议（UTF-8 JSON）：

单条模式（默认）——每条消息启动一次命令：
    stdin : {"id": "<消息 id>", "text": "<消息文本>"}
    stdout: {"action": "block" | "redact" | "clear", "labels": ["可选", "标签"]}
    非零退出码、超时或无法解析的输出记为 error。

批量模式（--batch）——整套语料只启动一次命令：
    stdin : 每行一个 {"id": ..., "text": ...}
    stdout: 每行一个 {"id": ..., "action": ..., "labels": [...]}
    缺失的 id 记为 error。
"""
from __future__ import annotations

import json
import shlex
import subprocess

_VALID = {"block", "redact", "clear"}


def _parse(obj):
    action = obj.get("action") if isinstance(obj, dict) else None
    if action not in _VALID:
        return "error", "bad-output"
    labels = obj.get("labels") or []
    return action, ",".join(sorted(map(str, labels))) if isinstance(labels, list) else str(labels)


class CommandAdapter:
    name = "command"

    def __init__(self, command, batch=False, timeout=30.0, label=None):
        self.argv = shlex.split(command) if isinstance(command, str) else list(command)
        if not self.argv:
            raise ValueError("empty command")
        self.batch = batch
        self.timeout = timeout
        self.label = label

    def describe(self):
        return {"adapter": "command", "command": " ".join(self.argv), "batch": self.batch,
                "label": self.label}

    def classify(self, key, text):
        try:
            proc = subprocess.run(self.argv, input=json.dumps({"id": key, "text": text}, ensure_ascii=False),
                                  capture_output=True, text=True, encoding="utf-8", timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return "error", "timeout"
        if proc.returncode != 0:
            return "error", f"exit:{proc.returncode}"
        try:
            return _parse(json.loads(proc.stdout))
        except json.JSONDecodeError:
            return "error", "bad-json"

    def classify_many(self, items):
        if not self.batch:
            return {key: self.classify(key, text) for key, text in items}
        payload = "".join(json.dumps({"id": k, "text": t}, ensure_ascii=False) + "\n" for k, t in items)
        try:
            proc = subprocess.run(self.argv, input=payload, capture_output=True, text=True, encoding="utf-8",
                                  timeout=self.timeout * max(1, len(items)))
        except subprocess.TimeoutExpired:
            return {key: ("error", "timeout") for key, _ in items}
        results = {}
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and "id" in obj:
                    results[obj["id"]] = _parse(obj)
        return {key: results.get(key, ("error", "missing")) for key, _ in items}
