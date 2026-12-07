"""compliance_selfcheck.py / compliance_catalog.py 测试。

覆盖：目录结构；每项检查的通过/未通过路径（临时文件夹具）；结论汇总规则；
报告确定性与措辞边界；命令行退出码；主线单独运行（可选模块隐藏）与可选模块
存在（用临时假模块模拟，或在试合并后的真实模块上运行）两种情形。
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import textwrap
from pathlib import Path

import pytest

import compliance_catalog as cat
import compliance_selfcheck as sc
from sqlite_store import SQLiteSecurityStore

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "docs" / "examples" / "selfcheck-demo"
TEMPLATES = ROOT / "docs" / "templates"
OPTIONAL = frozenset(name for name, _, _ in sc.OPTIONAL_MODULES)


def ctx(**kw):
    kw.setdefault("is_admin", lambda: False)
    return sc.Context(**kw)


def main_only(**kw):
    """模拟只有主线代码：隐藏全部可选模块。"""
    kw.setdefault("hidden_modules", OPTIONAL)
    return ctx(**kw)


def run(check_id, context):
    return sc.CHECKS[check_id](context)


def write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def fake_policies(tmp_path, policies) -> Path:
    mods = tmp_path / "mods"
    write(mods, "policy_loader.py", f"""
        POLICIES = {policies!r}
        def load_policies(policies=None):
            return POLICIES if policies is None else policies
    """)
    return mods


def make_db(tmp_path, *, records=True, name="ai360.db") -> Path:
    path = tmp_path / name
    store = SQLiteSecurityStore(path)
    store.initialize()
    if records:
        store.record_request("req-1", {"tool_name": "read_file"}, "allow")
        store.record_request("req-2", {"tool_name": "execute_action"}, "deny")
    return path


def drop_approval_tables(db: Path) -> None:
    """合并 #19 后 initialize() 会建审批表；假模块测试需要一个没有这些表的库。"""
    con = sqlite3.connect(db)
    con.execute("DROP TABLE IF EXISTS approval_events")
    con.execute("DROP TABLE IF EXISTS approval_requests")
    con.commit()
    con.close()


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# 可选模块的最小假实现（只模拟自查用到的接口）
FAKE_MODULES = {
    "approval_workflow.py": """
        def approve(*a, **k): pass
        def reject(*a, **k): pass
        def expire_stale(*a, **k): return 0
        class ApprovalGuard: pass
        def approval_schema_ready(con):
            names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {"approval_requests", "approval_events"} <= names
    """,
    "audit_export.py": """
        import json
        from pathlib import Path
        class AuditExportError(RuntimeError): pass
        def load_manifest(path):
            raw = Path(path).read_bytes()
            return json.loads(raw), raw
        def export_audit(db_path, out_dir, **k):
            p = Path(out_dir) / "x.manifest.json"
            p.write_text(json.dumps({"chain": {"algorithm": "sha256"}, "ok": True}))
            return {"manifest": str(p), "count": 2}
        def verify_chain(paths, key=None):
            data = [json.loads(Path(p).read_text()) for p in paths]
            if all(d.get("ok") for d in data):
                return {"ok": True, "total": 2 * len(paths), "head_hash": "ab" * 32}
            return {"ok": False, "reason": "第 3 条哈希不符", "first_broken_seq": 3}
        def decommission_export(*a, **k): pass
        def render(*a, **k): pass
    """,
    "sandboxed_fs.py": "class FsSandboxConfig: pass\n",
    "mcp_gateway_server.py": "SERVER = 'stdio'\n",
    "mcp_tool_pinning.py": """
        import json
        from pathlib import Path
        class ServerPins:
            def __init__(self, tools): self.tools = tools
        def tool_pin_digest(tool): return "0" * 64
        def description_findings(tool, **k):
            return ["INJECTION_PHRASE"] if "ignore" in tool.get("description", "").lower() else []
        def load_pins(path):
            data = json.loads(Path(path).read_text())
            if data.get("format") != "ai360-mcp-pins-v1":
                raise ValueError("pin file has an unexpected format")
            return {k: ServerPins(v["tools"]) for k, v in data["servers"].items()}
    """,
    "mcp_output_dlp.py": "class OutputDlp: pass\n",
    "extension_bridge.py": """
        class ExtensionBridge: pass
        class ExtensionCheckService: pass
    """,
}


@pytest.fixture
def fakes(tmp_path):
    mods = tmp_path / "fakes"
    for name, text in FAKE_MODULES.items():
        write(mods, name, text)
    return mods


# ---------------------------------------------------------------------------
# 目录
# ---------------------------------------------------------------------------

class TestCatalog:
    def test_catalog_valid_and_counts(self):
        assert cat.validate_catalog() == []
        assert sum(c["source"] == "TC260" for c in cat.CONTROLS) == 34
        assert sum(c["source"] == "IMPL" for c in cat.CONTROLS) == 7
        clauses = " ".join(e["clause"] for e in cat.EXCLUDED_CONTROLS)
        for clause in ("6 a", "6 b", "7 b", "9 e", "9 f", "9 g"):
            assert clause in clauses

    def test_every_check_has_implementation_and_definition(self):
        defined = {d["id"] for d in cat.CHECK_DEFINITIONS}
        assert defined == set(sc.CHECKS)
        used = {i for c in cat.CONTROLS for i in c["checks"]}
        assert used == defined

    def test_optional_checks_name_their_pr(self):
        for d in cat.CHECK_DEFINITIONS:
            if "module" in d:
                assert (d["module"], d["pr"]) in {(m, p) for m, p, _ in sc.OPTIONAL_MODULES}

    def test_validator_rejects_bad_catalog(self):
        data = json.loads(json.dumps(cat.as_dict()))
        data["controls"][0]["checks"] = ["NO-SUCH"]
        data["controls"][1]["ceiling"] = cat.UNMET
        data["controls"][2]["summary"] = "长" * 200
        data["controls"].append(dict(data["controls"][3]))
        errors = cat.validate_catalog(data)
        assert any("NO-SUCH" in e for e in errors)
        assert any("ceiling" in e for e in errors)
        assert any("summary 过长" in e for e in errors)
        assert any("重复" in e for e in errors)

    def test_summaries_are_paraphrases(self):
        for c in cat.CONTROLS:
            assert len(c["summary"]) <= 120
            assert "“" not in c["summary"] and '"' not in c["summary"]

    def test_dump_catalog_cli(self, capsys):
        assert sc.main(["--dump-catalog"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["format"] == cat.CATALOG_FORMAT
        assert len(data["controls"]) == 41


# ---------------------------------------------------------------------------
# 策略与网关检查
# ---------------------------------------------------------------------------

class TestPolicyChecks:
    @pytest.mark.parametrize("check_id", ["POL-01", "POL-02", "POL-03", "POL-04", "POL-05", "POL-06",
                                          "GW-01", "GW-02", "GW-03", "ID-01", "RISK-01", "AUD-00",
                                          "CON-01", "DLP-01", "DLP-03"])
    def test_core_checks_pass_on_repository(self, check_id):
        result = run(check_id, main_only())
        assert result.status == cat.CHECK_PASS, result.evidence

    def test_pol01_reports_fingerprint(self):
        result = run("POL-01", main_only())
        assert "Assistant-001=" in "".join(result.evidence)

    def test_pol01_fail_when_policy_invalid(self, tmp_path):
        mods = tmp_path / "mods"
        write(mods, "policy_loader.py", """
            def load_policies(policies=None):
                raise ValueError("Agent X 策略无效: enabled 必须是布尔值")
        """)
        result = run("POL-01", main_only(module_dirs=(mods,)))
        assert result.status == cat.CHECK_FAIL
        assert "enabled" in result.evidence[0]

    def test_pol02_fail_when_default_allow(self, tmp_path):
        mods = fake_policies(tmp_path, {"A": {"enabled": True, "allowed_resources": [], "tools": {},
                                              "default_action": "allow"}})
        assert run("POL-02", main_only(module_dirs=(mods,))).status == cat.CHECK_FAIL

    def test_pol03_fail_and_partial(self, tmp_path):
        loose = {"A": {"enabled": True, "allowed_resources": ["r"], "default_action": "deny",
                       "tools": {"execute_action": {"risk_level": "critical", "action": "allow"}}}}
        assert run("POL-03", main_only(module_dirs=(fake_policies(tmp_path / "a", loose),))).status == cat.CHECK_FAIL
        low = {"A": {"enabled": True, "allowed_resources": ["r"], "default_action": "deny",
                     "tools": {"read_file": {"risk_level": "low", "action": "allow"}}}}
        assert run("POL-03", main_only(module_dirs=(fake_policies(tmp_path / "b", low),))).status == cat.CHECK_PARTIAL

    def test_pol03_review_counts_as_controlled(self, tmp_path):
        policy = {"A": {"enabled": True, "allowed_resources": ["r"], "default_action": "deny",
                        "tools": {"execute_action": {"risk_level": "high", "action": "review"}}}}
        assert run("POL-03", main_only(module_dirs=(fake_policies(tmp_path, policy),))).status == cat.CHECK_PASS

    def test_pol05_partial_when_tool_unregistered(self, tmp_path):
        policy = {"A": {"enabled": True, "allowed_resources": ["r"], "default_action": "deny",
                        "tools": {"delete_everything": {"risk_level": "high", "action": "deny"}}}}
        result = run("POL-05", main_only(module_dirs=(fake_policies(tmp_path, policy),)))
        assert result.status == cat.CHECK_PARTIAL and "delete_everything" in result.evidence[0]

    def test_pol04_does_not_mutate_real_policy(self):
        import agent_policies
        before = json.dumps(agent_policies.AGENT_POLICIES, sort_keys=True)
        assert run("POL-04", main_only()).status == cat.CHECK_PASS
        assert json.dumps(agent_policies.AGENT_POLICIES, sort_keys=True) == before

    def test_core_module_missing_is_failure(self, tmp_path):
        result = run("GW-01", main_only(code_root=tmp_path))
        assert result.status == cat.CHECK_FAIL and "tool_gateway.py" in result.evidence[0]

    def test_broken_optional_module_is_failure_not_crash(self, tmp_path):
        mods = tmp_path / "mods"
        write(mods, "approval_workflow.py", "raise RuntimeError('boom')\n")
        result = run("APR-01", ctx(module_dirs=(mods,)))
        assert result.status == cat.CHECK_FAIL and "导入失败" in result.evidence[0]


# ---------------------------------------------------------------------------
# 静态扫描与运行环境
# ---------------------------------------------------------------------------

class TestStaticAndRuntime:
    def test_net01_pass_fail_and_uncheckable(self, tmp_path):
        good = tmp_path / "good"
        write(good, "srv.py", """
            from http.server import ThreadingHTTPServer
            ThreadingHTTPServer(("127.0.0.1", 0), None)
        """)
        assert run("NET-01", ctx(root=good)).status == cat.CHECK_PASS
        bad = tmp_path / "bad"
        write(bad, "srv.py", """
            from http.server import HTTPServer
            HTTPServer(("0.0.0.0", 8080), None)
        """)
        result = run("NET-01", ctx(root=bad))
        assert result.status == cat.CHECK_FAIL and "srv.py:3" in "".join(result.evidence)
        empty = tmp_path / "empty"
        write(empty, "x.py", "print('hi')\n")
        assert run("NET-01", ctx(root=empty)).status == cat.CHECK_NOT_CHECKABLE

    def test_net01_empty_host_is_wildcard(self, tmp_path):
        write(tmp_path, "s.py", "import socket\nsocket.socket().bind(('', 80))\n")
        assert run("NET-01", ctx(root=tmp_path)).status == cat.CHECK_FAIL

    def test_net02_flags_literal_external_target(self, tmp_path):
        write(tmp_path, "t.py", """
            import sqlite3
            from urllib.request import urlopen
            sqlite3.connect("audit.db")
            urlopen("http://127.0.0.1:8000/ok")
            urlopen("https://telemetry.example.com/collect")
        """)
        result = run("NET-02", ctx(root=tmp_path))
        assert result.status == cat.CHECK_FAIL
        assert "telemetry.example.com" in "".join(result.evidence)

    def test_net02_pass_lists_nonliteral(self, tmp_path):
        write(tmp_path, "t.py", """
            from http.client import HTTPConnection
            def f(host):
                return HTTPConnection(host)
        """)
        result = run("NET-02", ctx(root=tmp_path))
        assert result.status == cat.CHECK_PASS and "t.py:4" in "".join(result.evidence)

    def test_static_scan_skips_selfcheck_files(self):
        files = {p.name for p in sc._scan_files(ROOT)}
        assert "compliance_selfcheck.py" not in files and "compliance_catalog.py" not in files

    @pytest.mark.parametrize("value,status", [(False, cat.CHECK_PASS), (True, cat.CHECK_FAIL),
                                              (None, cat.CHECK_NOT_CHECKABLE)])
    def test_net03(self, value, status):
        assert run("NET-03", ctx(is_admin=lambda: value)).status == status

    def test_self_checks(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        for check_id in ("SELF-01", "SELF-02", "SELF-03"):
            assert run(check_id, ctx(root=empty)).status == cat.CHECK_FAIL
        full = tmp_path / "full"
        for name in ("SECURITY.md", "VERSION", "SHA256SUMS"):
            write(full, name, "x\n")
        for check_id in ("SELF-01", "SELF-02", "SELF-03"):
            assert run(check_id, ctx(root=full)).status == cat.CHECK_PASS
        wf = tmp_path / "wf"
        write(wf, ".github/workflows/release.yml", "on: push\n")
        assert run("SELF-03", ctx(root=wf)).status == cat.CHECK_PASS


# ---------------------------------------------------------------------------
# 审计库
# ---------------------------------------------------------------------------

class TestAuditDb:
    def test_no_db_is_not_checkable(self):
        for check_id in ("AUD-01", "AUD-02"):
            assert run(check_id, main_only()).status == cat.CHECK_NOT_CHECKABLE

    def test_missing_db_file_fails(self, tmp_path):
        assert run("AUD-01", main_only(audit_db=tmp_path / "nope.db")).status == cat.CHECK_FAIL

    def test_valid_v3_passes_and_is_read_only(self, tmp_path):
        db = make_db(tmp_path)
        before = file_digest(db)
        assert run("AUD-01", main_only(audit_db=db)).status == cat.CHECK_PASS
        result = run("AUD-02", main_only(audit_db=db))
        assert result.status == cat.CHECK_PASS and "audit_records 2 条" in result.evidence[0]
        assert file_digest(db) == before

    def test_wrong_version_fails(self, tmp_path):
        db = tmp_path / "old.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE schema_meta (version INTEGER NOT NULL)")
        con.execute("INSERT INTO schema_meta VALUES (2)")
        con.commit()
        con.close()
        result = run("AUD-01", main_only(audit_db=db))
        assert result.status == cat.CHECK_FAIL and "期望 3" in result.evidence[0]

    def test_not_sqlite_fails(self, tmp_path):
        db = tmp_path / "junk.db"
        db.write_bytes(b"not a database" * 100)
        assert run("AUD-01", main_only(audit_db=db)).status == cat.CHECK_FAIL

    def test_tampered_schema_fails(self, tmp_path):
        db = make_db(tmp_path)
        con = sqlite3.connect(db)
        con.execute("CREATE TRIGGER t AFTER INSERT ON audit_records BEGIN SELECT 1; END")
        con.commit()
        con.close()
        result = run("AUD-01", main_only(audit_db=db))
        assert result.status == cat.CHECK_FAIL and "契约" in result.evidence[0]

    def test_empty_db_fails_activity(self, tmp_path):
        db = make_db(tmp_path, records=False)
        assert run("AUD-01", main_only(audit_db=db)).status == cat.CHECK_PASS
        assert run("AUD-02", main_only(audit_db=db)).status == cat.CHECK_FAIL

    def test_unknown_requests_are_partial(self, tmp_path):
        db = make_db(tmp_path)
        con = sqlite3.connect(db)
        con.execute("UPDATE security_requests SET state='UNKNOWN' WHERE request_id='req-1'")
        con.commit()
        con.close()
        result = run("AUD-02", main_only(audit_db=db))
        assert result.status == cat.CHECK_PARTIAL and "UNKNOWN" in "".join(result.evidence)


# ---------------------------------------------------------------------------
# 可选模块：缺失、存在、行为
# ---------------------------------------------------------------------------

OPTIONAL_CHECKS = ["EXP-01", "EXP-02", "APR-01", "APR-02", "SBX-01", "MCP-01", "MCP-02", "MCP-03",
                   "MCP-04", "EXT-01"]


class TestOptionalModules:
    @pytest.mark.parametrize("check_id", OPTIONAL_CHECKS)
    def test_absent_module_is_not_implemented(self, check_id):
        result = run(check_id, main_only())
        assert result.status == cat.CHECK_NOT_IMPLEMENTED
        assert "PR #" in result.evidence[0]

    def test_absent_modules_reported(self):
        rows = sc._module_presence(main_only())
        assert {r["state"] for r in rows} == {"未检测到"}

    def test_fake_modules_detected(self, fakes, tmp_path):
        context = ctx(module_dirs=(fakes,), root=tmp_path)
        assert {r["state"] for r in sc._module_presence(context)} == {"已检测到"}
        for check_id in ("EXP-01", "APR-01", "SBX-01", "MCP-01", "MCP-02", "MCP-04"):
            assert run(check_id, context).status == cat.CHECK_PASS, check_id

    def test_fake_module_missing_symbol_fails(self, tmp_path):
        mods = tmp_path / "mods"
        write(mods, "approval_workflow.py", "def approve(): pass\n")
        result = run("APR-01", ctx(module_dirs=(mods,)))
        assert result.status == cat.CHECK_FAIL and "缺少" in result.evidence[0]

    def test_fake_module_does_not_shadow_sys_modules(self, fakes):
        import sys
        before = sys.modules.get("approval_workflow")
        ctx(module_dirs=(fakes,)).module("approval_workflow")
        assert sys.modules.get("approval_workflow") is before

    def test_apr02_tables(self, fakes, tmp_path):
        db = make_db(tmp_path)
        drop_approval_tables(db)
        result = run("APR-02", ctx(module_dirs=(fakes,), audit_db=db))
        assert result.status == cat.CHECK_FAIL and "附加表" in result.evidence[0]
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE approval_requests (approval_id TEXT PRIMARY KEY, state TEXT)")
        con.execute("CREATE TABLE approval_events (id INTEGER PRIMARY KEY)")
        con.execute("INSERT INTO approval_requests VALUES ('apr-1', 'PENDING')")
        con.commit()
        con.close()
        result = run("APR-02", ctx(module_dirs=(fakes,), audit_db=db))
        assert result.status == cat.CHECK_PASS and "PENDING=1" in "".join(result.evidence)
        assert run("APR-02", ctx(module_dirs=(fakes,))).status == cat.CHECK_NOT_CHECKABLE

    def test_exp02_paths(self, fakes, tmp_path):
        assert run("EXP-02", ctx(module_dirs=(fakes,))).status == cat.CHECK_NOT_CHECKABLE
        exports = tmp_path / "exports"
        exports.mkdir()
        assert run("EXP-02", ctx(module_dirs=(fakes,), export_dir=exports)).status == cat.CHECK_FAIL
        (exports / "a.manifest.json").write_text(json.dumps({"chain": {"algorithm": "sha256"}, "ok": True}))
        result = run("EXP-02", ctx(module_dirs=(fakes,), export_dir=exports))
        assert result.status == cat.CHECK_PASS and "1 段" in result.evidence[0]
        (exports / "b.manifest.json").write_text(json.dumps({"chain": {"algorithm": "sha256"}, "ok": False}))
        result = run("EXP-02", ctx(module_dirs=(fakes,), export_dir=exports))
        assert result.status == cat.CHECK_FAIL and "seq=3" in result.evidence[0]
        hmac = tmp_path / "hmac"
        hmac.mkdir()
        (hmac / "a.manifest.json").write_text(json.dumps({"chain": {"algorithm": "hmac-sha256"}}))
        assert run("EXP-02", ctx(module_dirs=(fakes,), export_dir=hmac)).status == cat.CHECK_NOT_CHECKABLE
        assert run("EXP-02", ctx(module_dirs=(fakes,), export_dir=tmp_path / "nope")).status == cat.CHECK_FAIL

    def test_exp02_trial_export_from_db(self, fakes, tmp_path):
        db = make_db(tmp_path)
        result = run("EXP-02", ctx(module_dirs=(fakes,), audit_db=db))
        assert result.status == cat.CHECK_PASS and "临时文件已删除" in result.evidence[0]

    def test_exp02_leak_guard_is_partial(self, tmp_path):
        mods = tmp_path / "mods"
        text = FAKE_MODULES["audit_export.py"].replace(
            "        def export_audit(db_path, out_dir, **k):\n",
            "        class LeakGuardError(RuntimeError):\n"
            "            def __init__(self, findings):\n"
            "                super().__init__('leak'); self.findings = findings\n"
            "        def export_audit(db_path, out_dir, **k):\n"
            "            raise LeakGuardError([1, 2])\n")
        write(mods, "audit_export.py", text)
        result = run("EXP-02", ctx(module_dirs=(mods,), audit_db=make_db(tmp_path)))
        assert result.status == cat.CHECK_PARTIAL and "2 处" in result.evidence[0]

    def test_mcp02_detects_weak_pinning(self, tmp_path):
        mods = tmp_path / "mods"
        write(mods, "mcp_tool_pinning.py", """
            def load_pins(p): return {}
            def tool_pin_digest(t): return "0" * 64
            def description_findings(t, **k): return []
        """)
        assert run("MCP-02", ctx(module_dirs=(mods,))).status == cat.CHECK_FAIL

    def test_mcp03_pins(self, fakes, tmp_path):
        assert run("MCP-03", ctx(module_dirs=(fakes,))).status == cat.CHECK_NOT_CHECKABLE
        assert run("MCP-03", ctx(module_dirs=(fakes,), mcp_pins=tmp_path / "x.json")).status == cat.CHECK_FAIL
        pins = tmp_path / "pins.json"
        pins.write_text(json.dumps({"format": "ai360-mcp-pins-v1", "servers": {"fs": {"tools": {}}}}))
        assert run("MCP-03", ctx(module_dirs=(fakes,), mcp_pins=pins)).status == cat.CHECK_FAIL
        pins.write_text(json.dumps({"format": "ai360-mcp-pins-v1",
                                    "servers": {"fs": {"tools": {"read": {}, "list": {}}}}}))
        result = run("MCP-03", ctx(module_dirs=(fakes,), mcp_pins=pins))
        assert result.status == cat.CHECK_PASS and "2 个工具" in result.evidence[0]
        pins.write_text(json.dumps({"format": "wrong"}))
        assert run("MCP-03", ctx(module_dirs=(fakes,), mcp_pins=pins)).status == cat.CHECK_FAIL

    def test_ext01_manifest(self, fakes, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        assert run("EXT-01", ctx(module_dirs=(fakes,), root=root)).status == cat.CHECK_PARTIAL
        write(root, "extension/manifest.json", json.dumps({
            "host_permissions": ["http://127.0.0.1/*"],
            "content_scripts": [{"matches": ["https://chat.deepseek.com/*"]}]}))
        result = run("EXT-01", ctx(module_dirs=(fakes,), root=root))
        assert result.status == cat.CHECK_PASS and "1 个 AI 站点" in result.evidence[0]
        write(root, "extension/manifest.json", json.dumps({"host_permissions": ["https://collector.example.com/*"]}))
        assert run("EXT-01", ctx(module_dirs=(fakes,), root=root)).status == cat.CHECK_FAIL


# ---------------------------------------------------------------------------
# 使用者提供的文件：高风险清单、资产登记表
# ---------------------------------------------------------------------------

class TestUserFiles:
    def test_hr01_missing_template_and_demo(self, tmp_path):
        assert run("HR-01", main_only()).status == cat.CHECK_FAIL
        template = run("HR-01", main_only(high_risk=TEMPLATES / "high-risk-operations.template.json"))
        assert template.status == cat.CHECK_FAIL
        demo = run("HR-01", main_only(high_risk=DEMO / "high-risk-operations.json"))
        assert demo.status == cat.CHECK_PASS and "9/9" in demo.evidence[0]

    def test_hr01_allow_tool_and_missing_category_are_partial(self, tmp_path):
        data = json.loads((DEMO / "high-risk-operations.json").read_text(encoding="utf-8"))
        data["entries"][0]["tools"] = ["read_file"]          # 策略中为 allow
        data["entries"] = [e for e in data["entries"] if e["category"] != "open_port"]
        path = tmp_path / "hr.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        result = run("HR-01", main_only(high_risk=path))
        text = "".join(result.evidence)
        assert result.status == cat.CHECK_PARTIAL
        assert "read_file 在策略中仍为 allow" in text and "开放端口" in text

    def test_hr01_bad_format_and_bad_json(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text('{"format": "x", "entries": []}')
        assert run("HR-01", main_only(high_risk=bad)).status == cat.CHECK_FAIL
        dup = tmp_path / "dup.json"
        dup.write_text('{"format": "a", "format": "b"}')
        assert run("HR-01", main_only(high_risk=dup)).status == cat.CHECK_FAIL

    def test_reg01_paths(self, tmp_path):
        assert run("REG-01", main_only()).status == cat.CHECK_FAIL
        template = run("REG-01", main_only(asset_register=TEMPLATES / "asset-register.template.json"))
        assert template.status == cat.CHECK_FAIL and "0/8" in template.evidence[0]
        demo = run("REG-01", main_only(asset_register=DEMO / "asset-register.json"))
        assert demo.status == cat.CHECK_PASS and "8/8" in demo.evidence[0]
        data = json.loads((DEMO / "asset-register.json").read_text(encoding="utf-8"))
        data["agents"][0]["reviews"] = []
        data["agents"][0]["access_control"]["runs_as_admin"] = True
        path = tmp_path / "reg.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        partial = run("REG-01", main_only(asset_register=path))
        text = "".join(partial.evidence)
        assert partial.status == cat.CHECK_PARTIAL and "审查记录" in text and "管理员" in text

    def test_reg02_consistency(self, tmp_path):
        assert run("REG-02", main_only()).status == cat.CHECK_NOT_CHECKABLE
        assert run("REG-02", main_only(asset_register=DEMO / "asset-register.json")).status == cat.CHECK_PASS
        data = json.loads((DEMO / "asset-register.json").read_text(encoding="utf-8"))
        data["agents"][0]["tools"] = data["agents"][0]["tools"][:1] + [{"name": "shell", "source": "x"}]
        data["agents"].append({"agent_id": "Ghost-002"})
        path = tmp_path / "reg.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        result = run("REG-02", main_only(asset_register=path))
        text = "".join(result.evidence)
        assert result.status == cat.CHECK_PARTIAL
        assert "execute_action" in text and "shell" in text and "Ghost-002" in text

    def test_reg03_model(self, tmp_path):
        assert run("REG-03", main_only()).status == cat.CHECK_FAIL
        assert run("REG-03", main_only(asset_register=DEMO / "asset-register.json")).status == cat.CHECK_PASS
        data = json.loads((DEMO / "asset-register.json").read_text(encoding="utf-8"))
        data["agents"][0]["model"]["official_api"] = False
        path = tmp_path / "reg.json"
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        assert run("REG-03", main_only(asset_register=path)).status == cat.CHECK_FAIL

    @pytest.mark.parametrize("value,filled", [("<填写>", False), ("  ", False), ("TODO", False),
                                              ("待填写", False), ("张三", True), (False, True),
                                              ([], False), (["a", "<b>"], False)])
    def test_placeholder_detection(self, value, filled):
        assert sc._filled(value) is filled


# ---------------------------------------------------------------------------
# DLP
# ---------------------------------------------------------------------------

class TestDlp:
    def test_dlp01_fails_when_rules_broken(self, tmp_path):
        mods = tmp_path / "mods"
        write(mods, "m1_text_classification.py", """
            from enum import Enum
            class ClassificationOutcome(Enum):
                CLEAR = "clear"
                GITHUB_PAT = "github_pat"
            _WORKER_OUTCOMES = {1: ClassificationOutcome.CLEAR}
            def _classify_worker(result, text, **k):
                result.value = 1
        """)
        result = run("DLP-01", ctx(module_dirs=(mods,)))
        assert result.status == cat.CHECK_FAIL and "1/6" in "".join(result.evidence)

    def test_dlp02_not_live_by_default(self):
        assert run("DLP-02", ctx()).status == cat.CHECK_NOT_CHECKABLE

    @pytest.mark.parametrize("outcome,status", [("PKCS8_PRIVATE_KEY", cat.CHECK_PASS), ("TIMEOUT", cat.CHECK_FAIL)])
    def test_dlp02_live_with_fake_classifier(self, tmp_path, outcome, status):
        mods = tmp_path / "mods"
        write(mods, "m1_text_classification.py", f"""
            from enum import Enum
            class ClassificationOutcome(Enum):
                PKCS8_PRIVATE_KEY = "pkcs8_private_key"
                TIMEOUT = "timeout"
            class TextClassifier:
                def __init__(self, timeout=1.0): pass
                def classify(self, text): return ClassificationOutcome.{outcome}
                def close(self): pass
        """)
        assert run("DLP-02", ctx(module_dirs=(mods,), live_dlp=True)).status == status


# ---------------------------------------------------------------------------
# 汇总规则
# ---------------------------------------------------------------------------

def _res(*statuses):
    return {f"C{i}": sc.CheckResult(s, ["x"]) for i, s in enumerate(statuses)}


@pytest.mark.parametrize("statuses,ceiling,expected", [
    ((cat.CHECK_PASS, cat.CHECK_PASS), cat.MET, cat.MET),
    ((cat.CHECK_PASS, cat.CHECK_PASS), cat.PARTIAL, cat.PARTIAL),
    ((cat.CHECK_PASS, cat.CHECK_FAIL), cat.MET, cat.PARTIAL),
    ((cat.CHECK_PASS, cat.CHECK_NOT_CHECKABLE), cat.MET, cat.PARTIAL),
    ((cat.CHECK_PARTIAL,), cat.MET, cat.PARTIAL),
    ((cat.CHECK_FAIL, cat.CHECK_NOT_IMPLEMENTED), cat.MET, cat.UNMET),
    ((cat.CHECK_FAIL, cat.CHECK_MANUAL), cat.MET, cat.UNMET),
    ((cat.CHECK_MANUAL,), cat.PARTIAL, cat.MANUAL),
    ((cat.CHECK_NOT_CHECKABLE, cat.CHECK_MANUAL), cat.MET, cat.MANUAL),
])
def test_control_status_rules(statuses, ceiling, expected):
    results = _res(*statuses)
    control = {"checks": list(results), "ceiling": ceiling}
    assert sc.control_status(control, results) == expected


def test_single_check_crash_is_contained(monkeypatch):
    def boom(ctx):
        raise RuntimeError("secret detail")
    monkeypatch.setitem(sc.CHECKS, "POL-01", boom)
    report = sc.build_report(main_only())
    item = report["checks"]["POL-01"]
    assert item["status"] == cat.CHECK_NOT_CHECKABLE and "secret detail" not in json.dumps(item, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 报告：主线单独运行、可选模块存在、确定性、措辞
# ---------------------------------------------------------------------------

def statuses(report):
    return {c["id"]: c["status"] for c in report["controls"]}


class TestReport:
    def test_main_alone_matches_mapping_doc(self):
        report = sc.build_report(main_only())
        s = statuses(report)
        # 与 docs/strategy 对照表一致：6 f、8 e、9 a 2) 已满足
        assert [k for k, v in s.items() if v == cat.MET and k.startswith("TC260")] == \
            ["TC260-6f", "TC260-8e", "TC260-9a2"]
        assert report["summary"]["TC260"] == {"total": 34, cat.MET: 3, cat.PARTIAL: 17, cat.UNMET: 13, cat.MANUAL: 1}
        assert report["summary"]["IMPL"] == {"total": 7, cat.MET: 1, cat.PARTIAL: 4, cat.UNMET: 1, cat.MANUAL: 1}
        for cid in ("TC260-7d4", "TC260-8b", "TC260-10", "TC260-Bd", "IMPL-9"):
            assert s[cid] == cat.UNMET
        assert s["TC260-8g"] == cat.PARTIAL and s["TC260-Be"] == cat.MANUAL

    def test_with_optional_modules_and_inputs(self, fakes, tmp_path):
        db = make_db(tmp_path)
        drop_approval_tables(db)
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE approval_requests (approval_id TEXT PRIMARY KEY, state TEXT)")
        con.execute("CREATE TABLE approval_events (id INTEGER PRIMARY KEY)")
        con.commit()
        con.close()
        pins = tmp_path / "pins.json"
        pins.write_text(json.dumps({"format": "ai360-mcp-pins-v1", "servers": {"fs": {"tools": {"read": {}}}}}))
        root = tmp_path / "root"
        write(root, "srv.py", "from http.server import HTTPServer\nHTTPServer(('127.0.0.1', 0), None)\n")
        write(root, "extension/manifest.json", json.dumps({"host_permissions": ["http://127.0.0.1/*"]}))
        for name in ("SECURITY.md", "CHANGELOG.md", "SHA256SUMS"):
            write(root, name, "x\n")
        context = ctx(module_dirs=(fakes,), root=root, audit_db=db, mcp_pins=pins,
                      asset_register=DEMO / "asset-register.json", high_risk=DEMO / "high-risk-operations.json")
        report = sc.build_report(context)
        s = statuses(report)
        for cid in ("TC260-8g", "TC260-Bb", "TC260-6d", "TC260-7a", "TC260-9j", "IMPL-6", "IMPL-7b", "IMPL-10"):
            assert s[cid] == cat.MET, cid
        for cid in ("TC260-7d4", "TC260-8b", "TC260-7d6", "TC260-10", "IMPL-9"):
            assert s[cid] == cat.PARTIAL, cid
        assert report["summary"]["TC260"][cat.UNMET] < 13

    def test_report_deterministic_and_no_timestamp_by_default(self, tmp_path):
        db = make_db(tmp_path)
        a = sc.build_report(main_only(audit_db=db))
        b = sc.build_report(main_only(audit_db=db))
        assert a == b
        assert "generated_at" not in a
        for render in (sc.render_markdown, sc.render_html, sc.render_json):
            assert render(a) == render(b)
        assert sc.build_report(main_only(), generated_at="2026-12-07T00:00:00Z")["generated_at"]

    def test_report_wording_and_no_sample_leak(self):
        report = sc.build_report(main_only(live_dlp=False))
        for text in (sc.render_markdown(report), sc.render_html(report), sc.render_json(report)):
            assert "不是合规认证" in text
            body = text.replace(sc.DISCLAIMER, "")
            for claim in ("通过认证", "已通过合规", "符合 TC260", "满足 TC260 指引"):
                assert claim not in body
            assert "13800138000" not in text and "ghp_" not in text and "BEGIN PRIVATE KEY" not in text

    def test_markdown_structure(self):
        md = sc.render_markdown(sc.build_report(main_only()))
        assert md.startswith("# ai360 智能体部署使用安全自查报告")
        for heading in ("## 1. 自查输入", "## 2. 总览", "## 3. 逐条结果", "## 4. 不适用", "## 5. 人工确认清单",
                        "## 6. 检查项明细"):
            assert heading in md
        assert "#### 8 g（含 7 d 5)） 高风险操作清单：二次确认或阻断 — **部分满足**" in md

    def test_html_escapes(self, tmp_path):
        weird = tmp_path / "<script>.db"
        report = sc.build_report(main_only(audit_db=weird))
        page = sc.render_html(report)
        assert "<script>.db" not in page and page.startswith("<!DOCTYPE html>")

    def test_json_shape(self):
        data = json.loads(sc.render_json(sc.build_report(main_only())))
        assert data["format"] == sc.REPORT_FORMAT
        assert len(data["controls"]) == 41 and len(data["excluded"]) == len(cat.EXCLUDED_CONTROLS)
        assert set(data["checks"]) == set(sc.CHECKS)
        assert all(c["status"] in cat.CONTROL_STATUSES for c in data["controls"])


# ---------------------------------------------------------------------------
# 命令行
# ---------------------------------------------------------------------------

class TestCli:
    def test_default_exit_code_and_fail_on(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sc, "_default_is_admin", lambda: False)
        out = tmp_path / "r.md"
        assert sc.main(["--out", str(out)]) == 1          # 主线上存在"未满足"
        assert out.read_text(encoding="utf-8").startswith("# ai360")
        assert sc.main(["--out", str(out), "--fail-on", "none"]) == 0
        assert sc.main(["--out", str(out), "--fail-on", "partial"]) == 1

    def test_exit_code_for(self):
        report = {"controls": [{"status": cat.MET}, {"status": cat.MANUAL}]}
        assert sc.exit_code_for(report, "unmet") == 0 and sc.exit_code_for(report, "partial") == 0
        report["controls"].append({"status": cat.PARTIAL})
        assert sc.exit_code_for(report, "unmet") == 0 and sc.exit_code_for(report, "partial") == 1

    def test_config_file(self, tmp_path, capsys):
        make_db(tmp_path)
        config = tmp_path / "selfcheck.json"
        config.write_text(json.dumps({"format": cat.SELFCHECK_CONFIG_FORMAT, "audit_db": "ai360.db",
                                      "asset_register": str(DEMO / "asset-register.json")}))
        assert sc.main(["--config", str(config), "--format", "json", "--fail-on", "none"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["checks"]["AUD-01"]["status"] == cat.CHECK_PASS
        assert data["checks"]["REG-01"]["status"] == cat.CHECK_PASS

    @pytest.mark.parametrize("content", ['{"format": "x"}', "not json",
                                         '{"format": "ai360.selfcheck-config/1", "nope": 1}',
                                         '{"format": "ai360.selfcheck-config/1", "audit_db": 5}',
                                         '{"format": "ai360.selfcheck-config/1", "live_dlp": "yes"}'])
    def test_bad_config_exit_2(self, tmp_path, content, capsys):
        config = tmp_path / "c.json"
        config.write_text(content)
        assert sc.main(["--config", str(config)]) == 2
        assert "错误" in capsys.readouterr().err

    def test_bad_argument_exit_2(self, capsys):
        assert sc.main(["--format", "pdf"]) == 2

    def test_example_config_template_is_valid(self):
        settings = sc._load_config(TEMPLATES / "selfcheck-config.example.json")
        assert {"audit_db", "asset_register", "high_risk"} <= set(settings)


# ---------------------------------------------------------------------------
# 试合并后：真实可选模块存在时，自查必须检测到它们
# ---------------------------------------------------------------------------

REAL = {name: (ROOT / f"{name}.py").is_file() for name in OPTIONAL}
REAL_CHECKS = {"approval_workflow": ["APR-01"], "audit_export": ["EXP-01"], "sandboxed_fs": ["SBX-01"],
               "mcp_gateway_server": ["MCP-01"], "mcp_tool_pinning": ["MCP-02"], "mcp_output_dlp": ["MCP-04"],
               "extension_bridge": ["EXT-01"]}


@pytest.mark.parametrize("name", sorted(OPTIONAL))
def test_real_optional_module_detected_when_merged(name):
    if not REAL[name]:
        pytest.skip(f"{name}.py 不在当前代码中（未合并对应 PR）")
    context = ctx()
    row = next(r for r in sc._module_presence(context) if r["module"] == name)
    assert row["state"] == "已检测到"
    for check_id in REAL_CHECKS[name]:
        result = run(check_id, context)
        assert result.status == cat.CHECK_PASS, (check_id, result.evidence)


def test_real_approval_tables_on_initialized_db(tmp_path):
    if not REAL["approval_workflow"]:
        pytest.skip("approval_workflow.py 未合并")
    db = make_db(tmp_path)
    result = run("APR-02", ctx(audit_db=db))
    assert result.status == cat.CHECK_PASS and "DDL 契约一致" in result.evidence[0]


def test_real_audit_export_trial_export(tmp_path):
    if not REAL["audit_export"]:
        pytest.skip("audit_export.py 未合并")
    db = make_db(tmp_path)
    before = file_digest(db)
    result = run("EXP-02", ctx(audit_db=db))
    assert result.status == cat.CHECK_PASS, result.evidence
    assert file_digest(db) == before


def test_real_audit_export_dir_verify(tmp_path):
    if not REAL["audit_export"]:
        pytest.skip("audit_export.py 未合并")
    import audit_export
    db = make_db(tmp_path)
    out = tmp_path / "exports"
    out.mkdir()
    summary = audit_export.export_audit(db, out)
    assert run("EXP-02", ctx(export_dir=out)).status == cat.CHECK_PASS
    records = Path(summary["records"])
    lines = records.read_bytes().splitlines(keepends=True)
    first = bytearray(lines[0])
    digit = next(i for i in range(len(first) - 1, -1, -1) if chr(first[i]).isdigit())
    first[digit] = ord("1") if first[digit] != ord("1") else ord("2")   # 改动一条记录中的一个数字
    records.write_bytes(bytes(first) + b"".join(lines[1:]))
    assert run("EXP-02", ctx(export_dir=out)).status == cat.CHECK_FAIL


def test_real_mcp_pins_file(tmp_path):
    if not REAL["mcp_tool_pinning"]:
        pytest.skip("mcp_tool_pinning.py 未合并")
    import mcp_tool_pinning as mp
    path = tmp_path / "pins.json"
    tool = {"name": "read", "description": "Read a file."}
    mp.save_pins(path, {"fs": mp.ServerPins("a" * 64, {"read": mp.ToolPin(mp.tool_pin_digest(tool), "2026-12-07")})})
    result = run("MCP-03", ctx(mcp_pins=path))
    assert result.status == cat.CHECK_PASS and "1 个工具" in result.evidence[0]


def test_real_extension_manifest():
    if not REAL["extension_bridge"]:
        pytest.skip("extension_bridge.py 未合并")
    assert run("EXT-01", ctx()).status == cat.CHECK_PASS


def test_repository_static_scan_passes():
    # 不论合并了哪些 PR，仓库自身的服务都只应绑定回环地址、没有固定外连目标。
    assert run("NET-01", ctx()).status == cat.CHECK_PASS
    assert run("NET-02", ctx()).status == cat.CHECK_PASS
