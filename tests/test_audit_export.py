"""审计导出（哈希链）：导出、校验、篡改检测、增量、HMAC、泄漏防护、Syslog/OTel、停用前导出。"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

import audit_export as ax
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

FIXED = datetime(2026, 12, 7, 8, 0, 0, tzinfo=timezone.utc)
KEY = b"k" * 16 + b"\x00\xff" + b"0123456789abcdef"  # 34 字节，含非 ASCII 字节

# 合成语料：只用于测试，不对应真实个人或真实凭证。
SECRETS = {
    "phone": "13812345678",
    "resident_id": "11010519491231002X",
    "email": "zhangsan.test@example.com",
    "github": "ghp_" + "Ab1" * 12,
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "pem_body": "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAq7BFUpkGp3",
    "marker_phrase": "ai360-synthetic-restricted 项目报价单",
}
DLP_TEXTS = [
    "普通问题：本周例会几点开始？",
    "手机号：" + SECRETS["phone"],
    "身份证号：" + SECRETS["resident_id"],
    "邮箱：" + SECRETS["email"],
    "令牌 " + SECRETS["github"],
    "云密钥 " + SECRETS["aws"],
    "-----BEGIN PRIVATE KEY-----\n" + SECRETS["pem_body"] + "==\n-----END PRIVATE KEY-----\n",
    SECRETS["marker_phrase"],
]


# --------------------------------------------------------------------------
# 构造数据
# --------------------------------------------------------------------------

def new_store(path: Path) -> SQLiteSecurityStore:
    store = SQLiteSecurityStore(path)
    store.initialize()
    return store


def gateway_activity(store, prefix="op"):
    gateway = ToolGateway(store=store)
    agent = gateway.enroll_local_agent(adapter_id="test-adapter", principal_id="Assistant-001",
                                       source_id="test-source")
    results = []
    for index, resource in enumerate(("demo_files/guide.txt", "demo_files/secret.txt")):
        op = gateway.register_local_operation(agent, operation_id=f"{prefix}-{index}", tool_name="read_file",
                                              resource=resource)
        results.append(agent.submit(AgentIntent(f"{prefix}-req-{index}", "read_file", resource), operation=op))
    results.append(agent.submit(AgentIntent(f"{prefix}-req-x", "no_such_tool", "x")))
    return results


@pytest.fixture
def db(tmp_path):
    store = new_store(tmp_path / "authority.db")
    gateway_activity(store)
    store.record_rejection_diagnostic("CLASSIFICATION_TIMEOUT")
    return store.path


@pytest.fixture
def out(tmp_path):
    path = tmp_path / "export"
    path.mkdir()
    return path


def do_export(db_path, out_dir, **kw):
    kw.setdefault("now", FIXED)
    return ax.export_audit(db_path, out_dir, **kw)


def read_lines(result):
    return Path(result["records"]).read_bytes().splitlines(keepends=True)


def write_lines(result, lines):
    Path(result["records"]).write_bytes(b"".join(lines))


def verify(result, key=None):
    return ax.verify_segment(result["manifest"], key=key)


def total_rows(db_path):
    con = sqlite3.connect(db_path)
    try:
        return sum(con.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in ax.KNOWN_TABLES)
    finally:
        con.close()


def item(line: bytes) -> dict:
    return json.loads(line)


def rewrite_hash(obj, key=None):
    obj["hash"] = ax.chain_hash(obj["prev_hash"], obj["seq"], obj["canonical"], key)
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


# --------------------------------------------------------------------------
# 基本导出与格式
# --------------------------------------------------------------------------

def test_empty_database_exports_empty_verifiable_chain(tmp_path, out):
    store = new_store(tmp_path / "empty.db")
    result = do_export(store.path, out)
    assert result["count"] == 0 and result["head_hash"] == ax.GENESIS
    assert Path(result["records"]).read_bytes() == b""
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["chain"]["first_seq"] == 1 and manifest["chain"]["last_seq"] == 0
    assert verify(result)["ok"] is True
    assert ax.verify_against_db([result["manifest"]], store.path)["ok"] is True
    import io
    buffer = io.StringIO()
    assert ax.render([result["manifest"]], "syslog", buffer) == 0 and buffer.getvalue() == ""


def test_full_export_covers_every_row_in_fixed_order(db, out):
    result = do_export(db, out)
    assert result["count"] == total_rows(db) > 0
    lines = read_lines(result)
    records = [json.loads(item(l)["canonical"]) for l in lines]
    assert [item(l)["seq"] for l in lines] == list(range(1, len(lines) + 1))
    order = [ax.KNOWN_TABLES.index(r["table"]) for r in records]
    assert order == sorted(order)
    actions = [r["row"]["action"] for r in records if r["table"] == "audit_records"]
    assert {"DECIDED", "EXECUTION_CLAIMED", "SUCCEEDED", "REJECTED_PRE_REQUEST"} <= set(actions)
    # JSON 文本列以解析后的值嵌入
    decided = next(r for r in records if r["table"] == "audit_records" and r["row"]["action"] == "DECIDED")
    assert isinstance(decided["row"]["details_json"], dict)
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["source"]["schema_version"] == 3
    assert manifest["source"]["tables"]["audit_records"]["rows"] == len(actions)
    assert manifest["source"]["tables"]["security_requests"]["digest_excludes"] == ["state"]
    assert manifest["exported_at"] == "2026-12-07T08:00:00Z"
    assert manifest["records_sha256"] == hashlib.sha256(Path(result["records"]).read_bytes()).hexdigest()
    assert verify(result)["ok"] is True


def test_chain_matches_documented_formula_independently(db, out):
    """不调用模块函数，按文档公式重算整条链。"""
    result = do_export(db, out)
    prev = "0" * 64
    for line in read_lines(result):
        obj = json.loads(line)
        message = ("ai360-audit-chain/v1\n" + prev + "\n" + str(obj["seq"]) + "\n").encode("ascii") \
            + obj["canonical"].encode("utf-8")
        assert obj["prev_hash"] == prev
        assert obj["hash"] == hashlib.sha256(message).hexdigest()
        record = json.loads(obj["canonical"])
        assert obj["canonical"] == json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        prev = obj["hash"]
    assert prev == result["head_hash"]


def test_export_is_read_only(db, out):
    before = hashlib.sha256(Path(db).read_bytes()).hexdigest()
    schema = sqlite3.connect(db).execute("SELECT name,sql FROM sqlite_master ORDER BY name").fetchall()
    do_export(db, out)
    assert hashlib.sha256(Path(db).read_bytes()).hexdigest() == before
    assert sqlite3.connect(db).execute("SELECT name,sql FROM sqlite_master ORDER BY name").fetchall() == schema


def test_refuses_to_overwrite_existing_export(db, out):
    first = do_export(db, out)
    snapshot = Path(first["records"]).read_bytes()
    with pytest.raises(ax.AuditExportError, match="拒绝覆盖"):
        do_export(db, out)
    assert Path(first["records"]).read_bytes() == snapshot
    assert verify(first)["ok"]


def test_rejects_non_v3_and_drifted_schema(tmp_path, out):
    plain = tmp_path / "plain.db"
    sqlite3.connect(plain).execute("CREATE TABLE t(x)").connection.commit()
    with pytest.raises(ax.AuditExportError, match="schema_meta"):
        do_export(plain, out)
    store = new_store(tmp_path / "drift.db")
    con = sqlite3.connect(store.path)
    con.execute("CREATE TRIGGER sneaky AFTER INSERT ON audit_records BEGIN SELECT 1; END")
    con.commit()
    con.close()
    with pytest.raises(ax.AuditExportError, match="校验未通过"):
        do_export(store.path, out)
    assert list(out.iterdir()) == []
    with pytest.raises(ax.AuditExportError, match="不存在"):
        do_export(tmp_path / "missing.db", out)


def test_stored_checksum_mismatch_blocks_export_unless_forensic(db, out):
    con = sqlite3.connect(db)
    con.execute("UPDATE security_events SET payload_json=replace(payload_json,'guide','GUIDE') WHERE rowid=1")
    con.commit()
    con.close()
    with pytest.raises(ax.AuditExportError, match="校验和"):
        do_export(db, out)
    assert list(out.iterdir()) == []
    result = do_export(db, out, allow_integrity_findings=True)
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["integrity_findings"] == [
        {"table": "security_events", "rowid": 1, "issue": "库内校验和与内容不一致", "column": "payload_json"}]
    assert verify(result)["ok"]


# --------------------------------------------------------------------------
# 篡改检测
# --------------------------------------------------------------------------

def test_modified_record_is_detected_at_its_seq(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    obj = item(lines[4])
    obj["canonical"] = obj["canonical"].replace('"rowid":', '"rowid": ', 1)
    lines[4] = (json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
    write_lines(result, lines)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 5 and "修改" in check["reason"]


def test_modified_record_with_recomputed_hash_breaks_next_link(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    index = next(i for i, line in enumerate(lines) if i >= 2 and b"Assistant-001" in line)
    obj = item(lines[index])
    obj["canonical"] = obj["canonical"].replace("Assistant-001", "Assistant-002")
    lines[index] = rewrite_hash(obj)
    write_lines(result, lines)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == index + 2 and "prev_hash" in check["reason"]


def test_deleted_middle_record_reports_missing_seq(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    del lines[6]
    write_lines(result, lines)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 7 and "删除" in check["reason"]


def test_deleted_tail_record_detected_by_manifest(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    write_lines(result, lines[:-1])
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == len(lines) and "末尾" in check["reason"]


def test_inserted_and_appended_records_detected(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    write_lines(result, lines[:3] + [lines[2]] + lines[3:])
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 4
    # 攻击者在末尾按链规则追加一条伪造记录
    last = item(lines[-1])
    forged = {"seq": last["seq"] + 1, "prev_hash": last["hash"], "canonical": last["canonical"]}
    write_lines(result, lines + [rewrite_hash(forged)])
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == len(lines) + 1


def test_reordered_records_detected_with_or_without_renumbering(db, out):
    result = do_export(db, out)
    lines = read_lines(result)
    swapped = list(lines)
    swapped[3], swapped[5] = swapped[5], swapped[3]
    write_lines(result, swapped)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 4
    a, b = item(lines[3]), item(lines[5])
    a["seq"], b["seq"] = b["seq"], a["seq"]
    renumbered = list(lines)
    renumbered[3], renumbered[5] = rewrite_hash(b), rewrite_hash(a)
    write_lines(result, renumbered)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 4


def test_truncated_file_and_garbage_lines_detected(db, out):
    result = do_export(db, out)
    raw = Path(result["records"]).read_bytes()
    Path(result["records"]).write_bytes(raw[:-10])
    check = verify(result)
    assert check["ok"] is False and "截断" in check["reason"]
    Path(result["records"]).write_bytes(b"not json\n" + raw)
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == 1


def test_crlf_conversion_keeps_chain_but_fails_file_digest(db, out):
    result = do_export(db, out)
    raw = Path(result["records"]).read_bytes()
    Path(result["records"]).write_bytes(raw.replace(b"\n", b"\r\n"))
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] is None
    assert "换行" in check["reason"]


def test_manifest_tampering_detected(db, out):
    result = do_export(db, out)
    path = Path(result["manifest"])
    original = json.loads(path.read_text(encoding="utf-8"))
    for mutate in (lambda m: m["chain"].__setitem__("head_hash", "1" * 64),
                   lambda m: m["chain"].update(count=m["chain"]["count"] - 1, last_seq=m["chain"]["last_seq"] - 1),
                   lambda m: m.__setitem__("records_sha256", "2" * 64)):
        manifest = json.loads(json.dumps(original))
        mutate(manifest)
        path.write_bytes(ax.manifest_bytes(manifest))
        assert verify(result)["ok"] is False
    for bad_name in ("../x.jsonl", "C:x.jsonl", "/etc/passwd", "a\\b.jsonl"):
        manifest = dict(original, records_file=bad_name)
        path.write_bytes(ax.manifest_bytes(manifest))
        with pytest.raises(ax.AuditExportError):
            verify(result)
    path.write_bytes(b'{"format":"ai360.audit-export/1","format":"x"}')
    with pytest.raises(ax.AuditExportError, match="JSON"):
        verify(result)


def test_full_rewrite_attack_needs_key(db, out, tmp_path):
    """不带密钥时，能同时重写文件和清单的人能重算整条链；带密钥则不能。"""
    def forge(result, key=None):
        lines = read_lines(result)
        prev = ax.GENESIS
        forged = []
        target = next(i for i, line in enumerate(lines) if b'\\"deny\\"' in line)
        for index, line in enumerate(lines):
            obj = item(line)
            if index == target:
                obj["canonical"] = obj["canonical"].replace('"deny"', '"allow"')
            obj["prev_hash"] = prev
            forged.append(rewrite_hash(obj, key))
            prev = item(forged[-1])["hash"]
        write_lines(result, forged)
        manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
        manifest["chain"]["head_hash"] = prev
        manifest["records_sha256"] = hashlib.sha256(b"".join(forged)).hexdigest()
        Path(result["manifest"]).write_bytes(ax.manifest_bytes(manifest))
        return prev

    plain = do_export(db, out)
    original_head = plain["head_hash"]
    new_head = forge(plain)
    assert verify(plain)["ok"] is True          # 已知限制：须把链头另行保存
    assert new_head != original_head            # 与外部保存的链头比对即可发现
    keyed_dir = tmp_path / "keyed"
    keyed_dir.mkdir()
    keyed = do_export(db, keyed_dir, key=KEY)
    forge(keyed, key=b"attacker-guess-" * 3)
    check = ax.verify_segment(keyed["manifest"], key=KEY)
    assert check["ok"] is False


# --------------------------------------------------------------------------
# HMAC 密钥
# --------------------------------------------------------------------------

def test_hmac_chain_requires_and_checks_key(db, out):
    result = do_export(db, out, key=KEY)
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["chain"]["algorithm"] == "hmac-sha256"
    assert manifest["chain"]["key_id"] == ax.key_id(KEY)
    first = item(read_lines(result)[0])
    assert first["hash"] == hmac.new(KEY, ax.chain_message(ax.GENESIS, 1, first["canonical"]), hashlib.sha256).hexdigest()
    assert ax.verify_segment(result["manifest"], key=KEY)["ok"] is True
    with pytest.raises(ax.AuditExportError, match="必须提供"):
        ax.verify_segment(result["manifest"])
    with pytest.raises(ax.AuditExportError, match="不一致"):
        ax.verify_segment(result["manifest"], key=b"x" * 40)
    manifest["exported_at"] = "2030-01-01T00:00:00Z"
    Path(result["manifest"]).write_bytes(ax.manifest_bytes(manifest))
    check = ax.verify_segment(result["manifest"], key=KEY)
    assert check["ok"] is False and "HMAC" in check["reason"]


def test_key_sources_and_secrecy(db, out, tmp_path, monkeypatch, capsys):
    key_text = "测试用密钥-" + "q" * 40
    key_file = tmp_path / "audit.key"
    key_file.write_bytes(key_text.encode("utf-8") + b"\r\n")
    if os.name == "posix":
        key_file.chmod(0o600)
    assert ax.load_key(key_file=key_file) == key_text.encode("utf-8")
    monkeypatch.setenv("AI360_AUDIT_HMAC_KEY", key_text)
    assert ax.load_key(key_env="AI360_AUDIT_HMAC_KEY") == key_text.encode("utf-8")
    with pytest.raises(ax.AuditExportError, match="长度"):
        ax.load_key(key_env=None, key_file=_write(tmp_path / "short.key", b"short"))
    with pytest.raises(ax.AuditExportError, match="二选一|只能指定一种"):
        ax.load_key(key_file=key_file, key_env="AI360_AUDIT_HMAC_KEY")
    monkeypatch.delenv("AI360_AUDIT_HMAC_KEY")
    with pytest.raises(ax.AuditExportError, match="未设置"):
        ax.load_key(key_env="AI360_AUDIT_HMAC_KEY")
    monkeypatch.setenv("AI360_AUDIT_HMAC_KEY", key_text)
    assert ax.main(["export", "--db", str(db), "--out", str(out), "--key-env",
                    "--syslog", str(out / "s.log"), "--otel", str(out / "o.jsonl")]) == 0
    assert ax.main(["verify", *map(str, out.glob("*.manifest.json")), "--key-file", str(key_file),
                    "--against-db", str(db)]) == 0
    captured = capsys.readouterr()
    needle = key_text.encode("utf-8")
    for path in out.iterdir():
        assert needle not in path.read_bytes()
        assert key_text[:8].encode("utf-8") not in path.read_bytes()
    assert key_text not in captured.out + captured.err


def _write(path, data):
    path.write_bytes(data)
    return path


# --------------------------------------------------------------------------
# 增量导出
# --------------------------------------------------------------------------

def test_incremental_export_continues_chain(db, out):
    first = do_export(db, out)
    store = SQLiteSecurityStore(db)
    gateway_activity(store, prefix="later")
    second = do_export(db, out, continue_from=first["manifest"],
                       now=datetime(2026, 12, 8, 8, 0, 0, tzinfo=timezone.utc))
    assert second["first_seq"] == first["last_seq"] + 1
    assert first["count"] + second["count"] == total_rows(db)
    first_line = item(read_lines(second)[0])
    assert first_line["prev_hash"] == first["head_hash"]
    tables = {json.loads(item(l)["canonical"])["table"] for l in read_lines(second)}
    assert "audit_records" in tables
    rowids = {(json.loads(item(l)["canonical"])["table"], json.loads(item(l)["canonical"])["rowid"])
              for l in read_lines(first)}
    assert not any((json.loads(item(l)["canonical"])["table"], json.loads(item(l)["canonical"])["rowid"]) in rowids
                   for l in read_lines(second))
    chained = ax.verify_chain([first["manifest"], second["manifest"]])
    assert chained["ok"] is True and chained["total"] == total_rows(db)
    assert ax.verify_against_db([first["manifest"], second["manifest"]], db)["ok"] is True
    wrong = ax.verify_chain([second["manifest"], first["manifest"]])
    assert wrong["ok"] is False
    # 没有新记录：生成空段，仍可串联校验
    third = do_export(db, out, continue_from=second["manifest"],
                      now=datetime(2026, 12, 9, 8, 0, 0, tzinfo=timezone.utc))
    assert third["count"] == 0 and third["head_hash"] == second["head_hash"]
    assert ax.verify_chain([first["manifest"], second["manifest"], third["manifest"]])["ok"] is True


def test_replaced_previous_segment_detected_by_manifest_link(db, out, tmp_path):
    first = do_export(db, out)
    SQLiteSecurityStore(db).record_rejection_diagnostic("DECISION_ERROR")
    second = do_export(db, out, continue_from=first["manifest"],
                       now=datetime(2026, 12, 8, tzinfo=timezone.utc))
    manifest = json.loads(Path(first["manifest"]).read_text(encoding="utf-8"))
    manifest["exported_at"] = "2026-12-06T00:00:00Z"
    Path(first["manifest"]).write_bytes(ax.manifest_bytes(manifest))
    check = ax.verify_chain([first["manifest"], second["manifest"]])
    assert check["ok"] is False and "清单摘要" in check["reason"]


def test_incremental_refuses_when_exported_rows_changed_in_db(db, out, tmp_path):
    first = do_export(db, out)
    # 可变列（请求状态）变化不算篡改
    con = sqlite3.connect(db)
    con.execute("UPDATE security_requests SET state='UNKNOWN' WHERE rowid=1")
    con.commit()
    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    do_export(db, ok_dir, continue_from=first["manifest"])
    # 改动已导出的审计行
    con.execute("UPDATE audit_records SET details_json='{}' WHERE audit_id=1")
    con.commit()
    with pytest.raises(ax.AuditExportError, match="被删除或改动"):
        do_export(db, out, continue_from=first["manifest"], now=datetime(2026, 12, 9, tzinfo=timezone.utc))
    con.close()


def test_incremental_refuses_deleted_rows_and_broken_previous(tmp_path, out):
    store = new_store(tmp_path / "a.db")
    for _ in range(5):
        store.record_rejection_diagnostic("DECISION_ERROR")
    first = do_export(store.path, out)
    con = sqlite3.connect(store.path)
    con.execute("DELETE FROM audit_records WHERE audit_id=2")
    con.commit()
    con.close()
    with pytest.raises(ax.AuditExportError, match="被删除或改动"):
        do_export(store.path, out, continue_from=first["manifest"], now=datetime(2026, 12, 9, tzinfo=timezone.utc))
    lines = read_lines(first)
    write_lines(first, lines[:2] + lines[3:])
    with pytest.raises(ax.AuditExportError, match="未通过校验"):
        do_export(store.path, out, continue_from=first["manifest"], now=datetime(2026, 12, 10, tzinfo=timezone.utc))


def test_incremental_key_must_match(db, out):
    first = do_export(db, out, key=KEY)
    with pytest.raises(ax.AuditExportError, match="链类型"):
        do_export(db, out, continue_from=first["manifest"], now=datetime(2026, 12, 9, tzinfo=timezone.utc))
    with pytest.raises(ax.AuditExportError, match="密钥"):
        do_export(db, out, key=b"z" * 40, continue_from=first["manifest"],
                  now=datetime(2026, 12, 9, tzinfo=timezone.utc))
    second = do_export(db, out, key=KEY, continue_from=first["manifest"],
                       now=datetime(2026, 12, 9, tzinfo=timezone.utc))
    assert ax.verify_chain([first["manifest"], second["manifest"]], key=KEY)["ok"] is True


def test_against_db_detects_post_export_changes(db, out):
    result = do_export(db, out)
    con = sqlite3.connect(db)
    con.execute("UPDATE security_requests SET state='FAILED' WHERE rowid=1")
    con.commit()
    assert ax.verify_against_db([result["manifest"]], db)["ok"] is True
    con.execute("UPDATE audit_records SET action='SUCCEEDED' WHERE audit_id=1")
    con.commit()
    check = ax.verify_against_db([result["manifest"]], db)
    assert check["ok"] is False and "audit_records rowid=1" in check["reason"]
    con.execute("UPDATE audit_records SET action='DECIDED' WHERE audit_id=1")
    con.execute("DELETE FROM audit_records WHERE audit_id=(SELECT max(audit_id) FROM audit_records)")
    con.commit()
    con.close()
    check = ax.verify_against_db([result["manifest"]], db)
    assert check["ok"] is False and "已被删除" in check["reason"]


# --------------------------------------------------------------------------
# 不含敏感原文
# --------------------------------------------------------------------------

class InProcessClassifier:
    """直接调用项目分类器的判定函数（同一套规则），避免测试依赖子进程启动时间。"""

    def classify(self, text):
        from types import SimpleNamespace
        from m1_text_classification import ClassificationOutcome, _WORKER_OUTCOMES, _classify_worker
        result = SimpleNamespace(value=0)
        _classify_worker(result, text)
        return _WORKER_OUTCOMES.get(result.value, ClassificationOutcome.ERROR)

    def close(self):
        pass


def _forms(secret: str):
    """原文及其在 JSON 中可能出现的转义形式。"""
    yield secret.encode("utf-8")
    yield json.dumps(secret, ensure_ascii=True)[1:-1].encode("ascii")
    yield json.dumps(json.dumps(secret, ensure_ascii=False), ensure_ascii=False)[3:-3].encode("utf-8")


def test_export_outputs_contain_no_corpus_secrets(tmp_path, out):
    from m1_browser_lab import SubmissionService
    store = new_store(tmp_path / "dlp.db")
    gateway_activity(store)
    received = []
    service = SubmissionService(store, lambda operation, text: received.append(text) or True,
                                classifier=InProcessClassifier())
    try:
        statuses = [service.submit(f"case-{index}", text) for index, text in enumerate(DLP_TEXTS)]
    finally:
        service.close()
    assert statuses[0] == (200, "succeeded")
    assert any(status == 403 for status, _ in statuses[1:])
    raw_db = b"".join(p.read_bytes() for p in tmp_path.glob("dlp.db*"))
    result = do_export(store.path, out)  # 默认 block：真实审计数据不应触发
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["leak_guard"] == {"mode": "block", "findings": []}
    ax.main(["render", result["manifest"], "--format", "syslog", "--out", str(out / "audit.syslog")])
    ax.main(["render", result["manifest"], "--format", "otel", "--out", str(out / "audit.otlp.jsonl")])
    blob = b"".join(p.read_bytes() for p in out.iterdir())
    assert blob.count(b"\n") >= result["count"] * 3
    for name, secret in SECRETS.items():
        for form in _forms(secret):
            assert form not in blob, name
            assert form not in raw_db, name  # 现有审计库本身也只存摘要
    blocked = sum(1 for status, _ in statuses if status == 403)
    assert blocked >= 5  # 手机号、令牌、私钥、受限标记等均被拦截，审计里只有决策与摘要


def test_leak_guard_blocks_unredacted_legacy_content(tmp_path, out, capsys):
    from legacy_migration import import_legacy_jsonl
    store = new_store(tmp_path / "legacy.db")
    events = tmp_path / "events.jsonl"
    events.write_bytes(b"")
    audit = tmp_path / "audit.jsonl"
    row = {"timestamp": "2026-01-01T00:00:00+00:00", "agent_id": "Assistant-001", "tool_name": "read_file",
           "resource": "demo_files/guide.txt", "decision": "allow", "executed": True, "status": "success",
           "note": "手机号：" + SECRETS["phone"], "attached": "token " + SECRETS["github"]}
    audit.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    import_legacy_jsonl(store, events_path=events, audit_path=audit, writers_stopped=True)
    with pytest.raises(ax.LeakGuardError) as caught:
        do_export(store.path, out)
    assert list(out.iterdir()) == []
    categories = {f["category"] for f in caught.value.findings}
    assert {"cn_mobile", "github_token"} <= categories
    assert all(f["table"] == "legacy_audit_records" for f in caught.value.findings)
    assert SECRETS["phone"] not in repr(caught.value.findings)
    assert ax.main(["export", "--db", str(store.path), "--out", str(out)]) == 3
    err = capsys.readouterr().err
    assert "泄漏防护" in err and SECRETS["phone"] not in err and SECRETS["github"] not in err
    assert list(out.iterdir()) == []
    warned = do_export(store.path, out, leak_guard="warn")
    manifest_text = Path(warned["manifest"]).read_text(encoding="utf-8")
    assert "cn_mobile" in manifest_text and SECRETS["phone"] not in manifest_text


@pytest.mark.parametrize("text,category", [
    ("联系 13912345678 即可", "cn_mobile"),
    ("证件 11010519491231002X", "cn_resident_id"),
    ("-----BEGIN RSA PRIVATE KEY-----", "private_key"),
    ("ai360-synthetic-restricted", "synthetic_restricted_marker"),
    ("key AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
    ("mail me a@b.example.org", "email"),
    ("sk-proj-" + "x" * 30, "api_secret_key"),
])
def test_leak_guard_categories(text, category):
    assert category in ax.LeakGuard().categories(text, None)


@pytest.mark.parametrize("text", [
    "0" * 64, "scope-" + "13812345678ab" * 4 + "abcdefghijkl", "evt:a256ddd52d0429ec18cbc35da7783d62f223ba146",
    "2026-12-07 13:29:15", "11010519491231002Y", "110105194913310020", "Assistant-001", "13812345678901",
])
def test_leak_guard_ignores_audit_identifiers(text):
    assert ax.LeakGuard().categories(text, None) == []


def test_leak_guard_allows_identity_emails_but_reports_paths_only():
    guard = ax.LeakGuard()
    found = list(guard.scan({"principal_id": "alice@corp.example", "note": "alice@corp.example",
                             "nested": '{"phone":"13812345678"}'}))
    assert ("$.note", "email") in found
    assert not any(path == "$.principal_id" for path, _ in found)
    assert ("$.nested<json>.phone", "cn_mobile") in found


# --------------------------------------------------------------------------
# Syslog 与 OpenTelemetry
# --------------------------------------------------------------------------

_RFC5424 = re.compile(r'<(\d{1,3})>1 (\S+) (\S+) (\S+) - (\S{1,32}) (\[ai360@32473 [^\n]*?\]) \ufeff(\{.*\})\Z')


def test_syslog_lines_are_rfc5424(db, out):
    result = do_export(db, out)
    target = out / "audit.log"
    assert ax.main(["render", result["manifest"], "--format", "syslog", "--out", str(target),
                    "--syslog-hostname", "audit-host"]) == 0
    lines = target.read_text(encoding="utf-8").split("\n")
    assert lines[-1] == "" and len(lines) - 1 == result["count"]
    severities = set()
    for line in lines[:-1]:
        match = _RFC5424.fullmatch(line)
        assert match, line[:120]
        pri = int(match.group(1))
        assert pri // 8 == 13
        severities.add(pri % 8)
        assert match.group(2) == "-" or re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", match.group(2))
        assert match.group(3) == "audit-host" and match.group(4) == "ai360"
        json.loads(match.group(7))
    assert {4, 6} <= severities  # 拒绝为 warning，其余为 informational
    assert ax._sd_escape('a"b]c\\') == 'a\\"b\\]c\\\\'
    with pytest.raises(ax.AuditExportError):
        ax.render([result["manifest"]], "syslog", open(os.devnull, "w"), hostname="bad host")


def test_otel_output_has_otlp_json_shape(db, out):
    result = do_export(db, out)
    target = out / "audit.otlp.jsonl"
    assert ax.main(["render", result["manifest"], "--format", "otel", "--out", str(target)]) == 0
    requests = [json.loads(l) for l in target.read_text(encoding="utf-8").splitlines()]
    assert len(requests) == 1
    resource_logs = requests[0]["resourceLogs"]
    assert resource_logs[0]["resource"]["attributes"][0] == {"key": "service.name", "value": {"stringValue": "ai360"}}
    records = resource_logs[0]["scopeLogs"][0]["logRecords"]
    assert len(records) == result["count"]
    lines = read_lines(result)
    for record, line in zip(records, lines):
        obj = item(line)
        assert record["body"] == {"stringValue": obj["canonical"]}
        assert isinstance(record["severityNumber"], int) and record["severityText"] in ("INFO", "WARN", "ERROR")
        assert re.fullmatch(r"\d+", record["observedTimeUnixNano"])
        if "timeUnixNano" in record:
            assert re.fullmatch(r"\d{19}", record["timeUnixNano"])
        attrs = {a["key"]: a["value"] for a in record["attributes"]}
        assert attrs["ai360.audit.seq"] == {"intValue": str(obj["seq"])}
        assert attrs["ai360.audit.hash"] == {"stringValue": obj["hash"]}


def test_stdout_output_and_render_refuses_tampered(db, out, capsysbinary):
    assert ax.main(["export", "--db", str(db), "--out", str(out), "--syslog", "-"]) == 0
    captured = capsysbinary.readouterr()
    assert captured.out.count(b"\n") == total_rows(db)
    assert captured.out.startswith(b"<")
    manifest = next(out.glob("*.manifest.json"))
    records = next(out.glob("*.jsonl"))
    raw = records.read_bytes().splitlines(keepends=True)
    records.write_bytes(b"".join(raw[1:]))
    assert ax.main(["render", str(manifest), "--format", "otel", "--out", str(out / "x.json")]) == 2
    assert not (out / "x.json").exists()
    assert ax.main(["export", "--db", str(db), "--out", str(out), "--syslog", "-", "--otel", "-"]) == 2


def test_cli_verify_exit_codes_and_messages(db, out, capsys):
    result = do_export(db, out)
    assert ax.main(["verify", result["manifest"]]) == 0
    assert "校验通过" in capsys.readouterr().err
    lines = read_lines(result)
    del lines[2]
    write_lines(result, lines)
    assert ax.main(["verify", result["manifest"]]) == 1
    assert "首个断点 seq=3" in capsys.readouterr().err
    assert ax.main(["verify", result["manifest"], "--json"]) == 1
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is False and parsed["first_broken_seq"] == 3


# --------------------------------------------------------------------------
# 停用前导出
# --------------------------------------------------------------------------

def test_decommission_export(db, out, capsys):
    before = hashlib.sha256(Path(db).read_bytes()).hexdigest()
    with pytest.raises(ax.AuditExportError, match="停止"):
        ax.decommission_export(db, out)
    assert ax.main(["decommission", "--db", str(db), "--out", str(out)]) == 2
    assert list(out.iterdir()) == []
    result = ax.decommission_export(db, out, workers_stopped=True, now=FIXED)
    backup = Path(result["backup"])
    assert backup.is_file() and not Path(str(backup) + "-wal").exists()
    con = sqlite3.connect(backup)
    try:
        assert con.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert con.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    finally:
        con.close()
    assert result["count"] == total_rows(db)
    assert ax.verify_against_db([result["manifest"]], backup)["ok"] is True
    assert ax.verify_against_db([result["manifest"]], db)["ok"] is True
    manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["source"]["decommission"]["backup_sha256"] == hashlib.sha256(backup.read_bytes()).hexdigest()
    report = Path(result["report"]).read_text(encoding="utf-8")
    assert result["head_hash"] in report and "撤销" in report
    assert hashlib.sha256(Path(db).read_bytes()).hexdigest() == before
    with pytest.raises(ax.AuditExportError, match="拒绝覆盖"):
        ax.decommission_export(db, out, workers_stopped=True, now=FIXED)
    keyed = out / "keyed"
    keyed.mkdir()
    assert ax.main(["decommission", "--db", str(db), "--out", str(keyed), "--confirm-workers-stopped"]) == 0
    assert "停用前导出完成" in capsys.readouterr().err


# --------------------------------------------------------------------------
# 路径（含 Windows 规则）
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name,ok", [
    ("ai360-audit-20261207T080000Z-0000000001.jsonl", True),
    ("审计导出.jsonl", True),
    ("..", False), ("../a.jsonl", False), ("a/b.jsonl", False), ("a\\b.jsonl", False),
    ("C:a.jsonl", False), ("C:\\a.jsonl", False), ("\\\\server\\share\\a.jsonl", False),
    ("/abs.jsonl", False), ("CON.jsonl", False), ("nul", False), ("com1.txt", False),
    ("trailing.", False), ("trailing ", False), ("a:b.jsonl", False), ("a\x00b", False), ("", False),
])
def test_manifest_filenames_are_portable(name, ok):
    assert ax._safe_filename(name) is ok


def test_unusual_paths_and_relocated_export(tmp_path):
    odd = tmp_path / ("审计 目录 #1 %20" + ("" if os.name == "nt" else " ?x"))
    odd.mkdir()
    store = new_store(odd / "权威 库#.db")
    gateway_activity(store)
    target = odd / "导出 结果"
    target.mkdir()
    result = do_export(store.path, target)
    assert ":" not in Path(result["records"]).name and ":" not in Path(result["manifest"]).name
    manifest_text = Path(result["manifest"]).read_text(encoding="utf-8")
    assert str(tmp_path) not in manifest_text  # 清单不含绝对路径
    assert json.loads(manifest_text)["source"]["file_name"] == "权威 库#.db"
    moved = tmp_path / "moved"
    target.rename(moved)
    relocated = moved / Path(result["manifest"]).name
    assert ax.verify_segment(relocated)["ok"] is True
    assert ax.verify_against_db([relocated], store.path)["ok"] is True


def test_output_files_use_lf_only(db, out):
    result = do_export(db, out)
    ax.main(["render", result["manifest"], "--format", "syslog", "--out", str(out / "s.log")])
    for path in out.iterdir():
        assert b"\r\n" not in path.read_bytes()


# --------------------------------------------------------------------------
# 规模
# --------------------------------------------------------------------------

def test_large_database_performance(tmp_path, out):
    store = new_store(tmp_path / "large.db")
    n = 50_000
    con = sqlite3.connect(store.path)
    con.executemany("INSERT INTO audit_records(request_id,event_id,action,details_json) VALUES (NULL,NULL,?,?)",
                    (("REJECTED_PRE_REQUEST", json.dumps({"reason_code": "DECISION_ERROR", "n": i}))
                     for i in range(n)))
    con.commit()
    con.close()
    started = time.perf_counter()
    result = do_export(store.path, out)
    exported = time.perf_counter() - started
    assert result["count"] == n
    started = time.perf_counter()
    assert verify(result)["ok"] is True
    verified = time.perf_counter() - started
    started = time.perf_counter()
    target = out / "large.otlp.jsonl"
    assert ax.main(["render", result["manifest"], "--format", "otel", "--out", str(target)]) == 0
    rendered = time.perf_counter() - started
    assert sum(1 for _ in target.open(encoding="utf-8")) == -(-n // ax.OTEL_BATCH)
    print(f"\n{n} 条：导出 {exported:.2f}s，校验 {verified:.2f}s，OTel 渲染 {rendered:.2f}s",
          file=sys.stderr)
    assert exported < 120 and verified < 60 and rendered < 120
    # 中间一条被改动仍能定位
    with Path(result["records"]).open("r+b") as stream:
        lines = stream.read().splitlines(keepends=True)
        lines[n // 2] = lines[n // 2].replace(b"DECISION_ERROR", b"DECISION_ERRAR")
        stream.seek(0)
        stream.write(b"".join(lines))
    check = verify(result)
    assert check["ok"] is False and check["first_broken_seq"] == n // 2 + 1
