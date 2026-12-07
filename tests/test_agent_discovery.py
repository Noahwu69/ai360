"""未审批智能体发现：假 /proc、假家目录、假命令输出上的端到端与单元测试。

所有"密钥"都在运行时拼出来，仓库里没有任何像真凭证的字面量。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

import agent_discovery as ad

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "agent_discovery"
POSIX = os.name != "nt"

# 合成凭证：只用于测试，不对应任何真实账号。
SECRETS = {
    "anthropic": "sk-ant-api03-" + "Zx9" * 14,
    "openai": "sk-proj-" + "Qw3" * 12,
    "github": "ghp_" + "Ab1" * 12,
    "pg_password": "PgPass" + "w0rd" * 3,
    "bearer": "tok" + "Mn7" * 12,
    "query": "qv" + "Lk5" * 8,
    "env_plain": "hunter2-correct-horse",
}


# ---------------------------------------------------------------------------
# 构造假环境
# ---------------------------------------------------------------------------

def _hex4(ip):
    return ipaddress.IPv4Address(ip).packed[::-1].hex().upper()


def _hex16(ip):
    packed = ipaddress.IPv6Address(ip).packed
    return b"".join(packed[i:i + 4][::-1] for i in range(0, 16, 4)).hex().upper()


def tcp_line(index, local, lport, remote, rport, state, inode, v6=False):
    enc = _hex16 if v6 else _hex4
    return (f"{index:4d}: {enc(local)}:{lport:04X} {enc(remote)}:{rport:04X} {state} "
            f"00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0")


TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"


def make_proc(root, processes, tcp=(), tcp6=()):
    root.mkdir(parents=True, exist_ok=True)
    for proc in processes:
        directory = root / str(proc["pid"])
        directory.mkdir()
        (directory / "comm").write_text(proc.get("comm", "") + "\n", encoding="utf-8")
        (directory / "cmdline").write_bytes(b"".join(a.encode("utf-8") + b"\0" for a in proc.get("argv", [])))
        (directory / "status").write_text(f"Name:\t{proc.get('comm', '')}\nUid:\t{proc.get('uid', 1000)}\t1000\t1000\t1000\n", encoding="utf-8")
        fd = directory / "fd"
        fd.mkdir()
        for number, inode in enumerate(proc.get("sockets", []), start=3):
            os.symlink(f"socket:[{inode}]", fd / str(number))
    net = root / "net"
    net.mkdir()
    (net / "tcp").write_text("\n".join([TCP_HEADER, *tcp]) + "\n", encoding="utf-8")
    (net / "tcp6").write_text("\n".join([TCP_HEADER, *tcp6]) + "\n", encoding="utf-8")
    return root


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def build_home(home, project):
    s = SECRETS
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": s["github"]}},
        "remote-docs": {"url": f"https://alice:{s['pg_password']}@mcp.example.com/sse?key={s['query']}",
                        "headers": {"Authorization": "Bearer " + s["bearer"]}},
    }})
    write_json(home / ".config" / "Claude" / "claude_desktop_config.json", {"mcpServers": {
        "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres",
                                                 f"postgresql://admin:{s['pg_password']}@db.internal:5432/prod"]},
    }})
    settings = home / ".config" / "Code" / "User" / "settings.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(
        '{\n  "editor.fontSize": 14, // 用户注释\n  "http.proxy": "http://proxy.local:8080",\n'
        '  /* 块注释 */\n  "mcp": {"servers": {"playwright": {"type": "stdio", "command": "npx",'
        ' "args": ["@playwright/mcp@latest"],},},},\n}\n', encoding="utf-8")
    codex = home / ".codex" / "config.toml"
    codex.parent.mkdir(parents=True, exist_ok=True)
    codex.write_text('[mcp_servers.context7]\ncommand = "npx"\nargs = ["-y", "@upstash/context7-mcp"]\n'
                     f'[mcp_servers.context7.env]\nAPI_KEY = "{s["env_plain"]}"\n', encoding="utf-8")
    write_json(home / ".claude.json", {"numStartups": 3, "mcpServers": {
        "memory": {"type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"],
                   "env": {"NOTE": s["env_plain"]}}},
        "projects": {str(project): {"mcpServers": {"sentry": {"type": "http", "url": "https://mcp.sentry.dev/mcp"}}}}})
    (home / ".vscode" / "extensions" / "saoudrizwan.claude-dev-3.20.0").mkdir(parents=True)
    (home / ".vscode" / "extensions" / "github.copilot-chat-0.30.1").mkdir(parents=True)
    (home / ".vscode" / "extensions" / "ms-python.python-2026.1.0").mkdir(parents=True)
    write_json(project / ".mcp.json", {"mcpServers": {
        "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]}}})


REGISTRY_COMPLETE = {
    "agent_info": {"name": "Claude Code（研发组）", "purpose": "代码编写辅助", "version": "2.x"},
    "deployment": {"location": "研发终端", "hosts": ["*"]},
    "owner": {"developer": "Anthropic", "responsible_person": "张三"},
    "model": {"provider": "Anthropic", "endpoint": "api.anthropic.com"},
    "tools": {"mcp_servers": [{"name": "filesystem", "package": "@modelcontextprotocol/server-filesystem"}]},
    "access_control": {"allowed_resources": ["项目目录"]},
    "authorization": {"approved_by": "信息安全部", "approval_id": "SP-2026-001"},
    "review_records": [{"date": "2026-12-01", "reviewer": "李四", "result": "通过"}],
}


def build_registry(path):
    cursor_entry = dict(REGISTRY_COMPLETE, agent_info={"name": "Cursor（GitHub 集成）"},
                        tools={"mcp_servers": ["github"]}, discovery_match={"signatures": ["cursor"]})
    write_json(path, {"registry_version": "2026-12-07.1", "agents": [
        dict(REGISTRY_COMPLETE, asset_id="AG-001", discovery_match={"signatures": ["claude-code"]}),
        {"asset_id": "AG-002", "agent_info": {"name": "Ollama 本地模型"}, "deployment": {"hosts": ["*"]},
         "owner": {"responsible_person": "王五"}, "tools": {"mcp_servers": []}, "access_control": {"bind": "127.0.0.1"},
         "authorization": {"approved_by": "信息安全部"}, "discovery_match": {"signatures": ["ollama"]}},
        dict(cursor_entry, asset_id="AG-003"),
        dict(REGISTRY_COMPLETE, asset_id="AG-009", agent_info={"name": "Gemini CLI 试点"}, discovery_match={"signatures": ["gemini-cli"]}),
    ]})
    return path


def realistic_env(tmp_path, *, resolver=None):
    s = SECRETS
    home, project = tmp_path / "home" / "alice", tmp_path / "home" / "alice" / "project"
    project.mkdir(parents=True)
    build_home(home, project)
    processes = [
        {"pid": 100, "comm": "bash", "argv": ["-bash"]},
        {"pid": 200, "comm": "node", "argv": ["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                                               "--api-key", s["anthropic"]], "sockets": [9101]},
        {"pid": 300, "comm": "ollama", "argv": ["/usr/local/bin/ollama", "serve"], "sockets": [9001, 9002]},
        {"pid": 400, "comm": "npm exec @model", "argv": ["npm", "exec", "@modelcontextprotocol/server-filesystem", str(project)]},
        {"pid": 500, "comm": "python3", "argv": ["/usr/bin/python3", "/home/alice/.local/bin/aider", "--openai-api-key", s["openai"],
                                                  "--model", "gpt-4o"], "sockets": [9501]},
        {"pid": 600, "comm": "python3", "argv": ["python3", "-m", "http.server", "8000"], "sockets": [9600]},
        {"pid": 999, "comm": "python3", "argv": ["python3", "agent_discovery.py", "--note", "@anthropic-ai/claude-code"]},
    ]
    tcp = [
        tcp_line(0, "127.0.0.1", 11434, "0.0.0.0", 0, "0A", 9001),
        tcp_line(1, "0.0.0.0", 8000, "0.0.0.0", 0, "0A", 9600),
        tcp_line(2, "0.0.0.0", 1234, "0.0.0.0", 0, "0A", 7777),  # 没有进程能对上的 inode
        tcp_line(3, "10.0.0.5", 50100, "203.0.113.10", 443, "01", 9101),
        tcp_line(4, "10.0.0.5", 50200, "198.51.100.200", 443, "01", 9501),
        tcp_line(5, "10.0.0.5", 50300, "192.0.2.1", 443, "06", 0),
    ]
    tcp6 = [tcp_line(0, "::1", 11434, "::", 0, "0A", 9002, v6=True)]
    proc = make_proc(tmp_path / "proc", processes, tcp, tcp6)
    table = {"api.anthropic.com": ["203.0.113.10"], "openrouter.ai": ["198.51.100.200"]}

    def fake_resolver(domain):
        if domain not in table:
            raise OSError("NXDOMAIN")
        return table[domain]

    env = ad.ScanEnvironment(platform="linux", home=home, proc_root=proc, environ={}, project_dirs=[project],
                             resolver=resolver or fake_resolver, use_psutil=False, own_pid=999, hostname="lab-pc-01",
                             runner=lambda argv, timeout=None: None)
    return env, home, project


def assert_no_secrets(text):
    for name, value in SECRETS.items():
        assert value not in text, f"secret {name} leaked"


def by_id(report):
    return {f["finding_id"]: f for f in report["findings"]}


# ---------------------------------------------------------------------------
# 端到端：真实形态的假环境
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not POSIX, reason="假 /proc 需要符号链接（POSIX）")
def test_realistic_environment_end_to_end(tmp_path):
    env, _, _ = realistic_env(tmp_path)
    signatures = ad.load_signatures()
    registry = ad.load_registry(build_registry(tmp_path / "registry.json"))
    report = ad.scan(env, signatures, registry=registry, connections=True)
    found = by_id(report)

    # 至少两种智能体被识别（验收：在测试机上识别出预先启动的 2 种 Agent）。
    agent_types = set(report["summary"]["agent_types"])
    assert {"claude-code", "ollama", "aider"} <= agent_types
    assert len(agent_types) >= 2

    claude = found["claude-code"]
    assert claude["confidence"] == "high"
    assert claude["registration"] == {"status": "已登记", "registry_id": "AG-001"}
    command = claude["evidence"][0]["command_redacted"]
    assert command[-2:] == ["--api-key", ad.REDACTED]

    ollama = found["ollama"]
    assert ollama["confidence"] == "high"  # 进程 + 端口互证
    ports = {(e["address"], e["port"], e["owner_matched"]) for e in ollama["evidence"] if e["type"] == "listening_port"}
    assert ("127.0.0.1", 11434, True) in ports and ("::1", 11434, True) in ports
    assert ollama["warnings"] == []
    assert ollama["registration"]["status"] == "登记不完整"
    assert set(ollama["registration"]["missing_sections"]) == {"模型信息", "审查记录"}

    aider = found["aider"]
    assert aider["registration"]["status"] == "未登记"
    assert ad.REDACTED in aider["evidence"][0]["command_redacted"]

    lm = found["lm-studio"]
    assert lm["confidence"] == "low"
    assert any("0.0.0.0:1234" in w for w in lm["warnings"])

    mcp_proc = found["mcp-server-process:@modelcontextprotocol/server-filesystem"]
    assert mcp_proc["kind"] == "mcp_server"
    assert mcp_proc["registration"]["status"] == "已登记"

    # 通用端口（8000）只用于互证：一个普通 http.server 不应被报告成 vLLM。
    assert "vllm" not in found
    # 扫描器自身进程被排除（pid 999 的命令行里故意带了特征）。
    assert all(e.get("pid") != 999 for f in report["findings"] for e in f["evidence"])

    # MCP 配置：名称与命令，秘密只剩脱敏标记。
    assert found["mcp-config:cursor:github"]["registration"]["status"] == "已登记"
    remote = found["mcp-config:cursor:remote-docs"]
    ev = remote["evidence"][0]
    assert ev["url_host"] == "mcp.example.com" and ev["header_keys"] == ["Authorization"]
    assert ev["url_redacted"] == f"https://{ad.REDACTED}@mcp.example.com/sse?key={ad.REDACTED}"
    assert any("远程 MCP 服务器" in w for w in remote["warnings"])
    pg = found["mcp-config:claude-desktop:postgres"]["evidence"][0]
    assert pg["package"] == "@modelcontextprotocol/server-postgres"
    assert pg["args_redacted"][-1] == f"postgresql://{ad.REDACTED}@db.internal:5432/prod"
    assert found["mcp-config:vscode:playwright"]["evidence"][0]["package"] == "@playwright/mcp"
    context7 = found["mcp-config:codex-cli:context7"]["evidence"][0]
    assert context7["env_keys"] == ["API_KEY"] and context7["package"] == "@upstash/context7-mcp"
    assert found["mcp-config:claude-code:memory"]["evidence"][0]["env_keys"] == ["NOTE"]
    sentry = found["mcp-config:claude-code:sentry"]["evidence"][0]
    assert sentry["project"] == "~/project" and sentry["transport"] == "http"
    assert found["mcp-config:claude-code:filesystem"]["registration"]["status"] == "已登记"  # 项目级 .mcp.json

    # 已安装的编辑器扩展。
    assert found["cline"]["evidence"][0]["type"] == "installed_extension"
    assert found["cline"]["confidence"] == "medium"
    assert "github-copilot" in found

    # 到已知大模型 API 的连接。
    anthropic = found["llm-api:api.anthropic.com"]
    assert anthropic["evidence"][0]["owner_signatures"] == ["claude-code"]
    assert anthropic["confidence"] == "medium"
    assert any("7 c" in w for w in found["llm-api:openrouter.ai"]["warnings"])

    # 登记表中有、但本次没有发现的条目。
    assert report["registered_not_seen"] == [{"asset_id": "AG-009", "name": "Gemini CLI 试点"}]

    summary = report["summary"]
    assert summary["total"] == summary["registered"] + summary["unregistered"] + summary["incomplete"]
    assert report["collectors"]["processes"]["status"] == "ok"
    assert report["collectors"]["ports"]["status"] == "ok"  # 唯一对不上的 inode 不是权限问题

    text = ad.render_text(report)
    dumped = json.dumps(report, ensure_ascii=False)
    for blob in (text, dumped):
        assert_no_secrets(blob)
    assert "【未登记】" in text and "【登记不完整】" in text and "【已登记】" in text
    assert "缺少登记信息：模型信息、审查记录" in text
    # 未登记的项排在前面。
    statuses = [f["registration"]["status"] for f in report["findings"]]
    assert statuses.index("已登记") > statuses.index("未登记")


@pytest.mark.skipif(not POSIX, reason="假 /proc 需要符号链接（POSIX）")
def test_cli_json_audit_and_exit_code(tmp_path, capsys):
    env, _, _ = realistic_env(tmp_path)
    registry = build_registry(tmp_path / "registry.json")
    audit = tmp_path / "logs" / "audit.jsonl"
    code = ad.main(["--registry", str(registry), "--json", "--audit-jsonl", str(audit), "--fail-on-unregistered"], env=env)
    assert code == 3
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["registry"]["entries"] == 4 and len(report["registry"]["sha256"]) == 64
    assert_no_secrets(out)

    lines = audit.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["agent_id"] == "ai360-agent-discovery" and event["decision"] == "report"
    assert event["status"] == "unregistered_found"
    assert "aider" in event["discovery"]["unregistered_ids"]
    assert event["discovery"]["registry_sha256"] == report["registry"]["sha256"]
    raw = lines[0]
    assert_no_secrets(raw)
    # 摘要里没有命令行、路径和 IP。
    assert "cli.js" not in raw and "/home/alice" not in raw and "203.0.113.10" not in raw

    out_file = tmp_path / "report.txt"
    assert ad.main(["--output", str(out_file), "--skip", "ports", "--skip", "extensions"], env=env) == 0
    text = out_file.read_text(encoding="utf-8")
    assert "登记表：未提供" in text and "监听端口与连接" not in text
    assert_no_secrets(text)


@pytest.mark.skipif(not POSIX, reason="假 /proc 需要符号链接（POSIX）")
def test_connections_are_opt_in_and_dns_timeout_is_bounded(tmp_path, monkeypatch):
    calls = []

    def exploding(domain):
        calls.append(domain)
        raise AssertionError("should not resolve")

    env, _, _ = realistic_env(tmp_path, resolver=exploding)
    report = ad.scan(env, ad.load_signatures())
    assert calls == [] and "api_connections" not in report["collectors"]

    def slow(domain):
        time.sleep(5)
        return []

    env.resolver = slow
    monkeypatch.setattr(ad, "DNS_TIMEOUT", 0.2)
    started = time.monotonic()
    mapping, failed = ad.resolve_domains(env, ad.load_signatures()["domains"], timeout=0.2)
    assert time.monotonic() - started < 2
    assert mapping == {} and failed > 0


@pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="需要非 root 才能模拟权限不足")
def test_partial_results_without_privileges(tmp_path):
    processes = [
        {"pid": 10, "comm": "ollama", "argv": ["ollama", "serve"], "sockets": [1]},
        {"pid": 11, "comm": "node", "argv": ["node", "/x/@openai/codex/bin/codex.js"]},
    ]
    proc = make_proc(tmp_path / "proc", processes, [tcp_line(0, "127.0.0.1", 11434, "0.0.0.0", 0, "0A", 555)])
    (proc / "11" / "cmdline").chmod(0)
    (proc / "10" / "fd").chmod(0)
    try:
        env = ad.ScanEnvironment(platform="linux", home=tmp_path / "nohome", proc_root=proc, environ={}, project_dirs=[],
                                 use_psutil=False, own_pid=1, hostname="h")
        report = ad.scan(env, ad.load_signatures())
    finally:
        (proc / "11" / "cmdline").chmod(0o644)
        (proc / "10" / "fd").chmod(0o755)
    assert report["collectors"]["processes"]["status"] == "partial"
    assert report["collectors"]["ports"]["status"] == "partial"
    found = by_id(report)
    # 命令行读不到时仍按进程名命中 ollama；端口没有归属但仍按默认端口报告。
    assert found["ollama"]["confidence"] == "high"
    assert {e["type"] for e in found["ollama"]["evidence"]} == {"process", "listening_port"}
    assert "codex-cli" not in found  # 进程名是 node、命令行不可读：如实漏报，在局限里写明


# ---------------------------------------------------------------------------
# 平台夹具：Windows / macOS
# ---------------------------------------------------------------------------

def _fixture(name):
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return text.replace("{GITHUB_TOKEN}", SECRETS["github"]).replace("{ANTHROPIC_KEY}", SECRETS["anthropic"])


def test_windows_fixture_scan(tmp_path):
    outputs = {"powershell": _fixture("windows_cim.json"), "netstat": _fixture("netstat_windows.txt"),
               "ipconfig": _fixture("ipconfig_displaydns_zh.txt")}
    seen = []

    def runner(argv, timeout=None):
        seen.append(argv[0])
        return outputs.get(argv[0])

    home = tmp_path / "Users" / "alice"
    write_json(home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
               {"mcpServers": {"fs": {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}})
    env = ad.ScanEnvironment(platform="win32", home=home, environ={"APPDATA": str(home / "AppData" / "Roaming")},
                             runner=runner, resolver=lambda d: {"api.anthropic.com": ["203.0.113.10"]}.get(d, []),
                             project_dirs=[], use_psutil=False, own_pid=1, hostname="WIN-LAB")
    report = ad.scan(env, ad.load_signatures(), connections=True)
    found = by_id(report)
    assert {"codex-cli", "ollama", "lm-studio", "mcp-server-process:@modelcontextprotocol/server-github"} <= set(found)
    assert found["ollama"]["confidence"] == "high"
    assert any("0.0.0.0:1234" in w for w in found["lm-studio"]["warnings"])
    assert found["lm-studio"]["evidence"][0]["reason"] == "进程名匹配"  # CommandLine 为空时按 Name 匹配
    assert report["collectors"]["processes"]["status"] == "partial"
    assert found["mcp-config:claude-desktop:fs"]["evidence"][0]["command"] == "npx.cmd"
    api = found["llm-api:api.anthropic.com"]
    assert {e["via"] for e in api["evidence"]} == {"socket", "dns_cache"}
    assert api["evidence"][0]["owner_signatures"] == ["codex-cli"]
    assert "llm-api:openrouter.ai" in found  # 只在 DNS 缓存里出现
    assert "ipconfig" in seen
    dumped = json.dumps(report, ensure_ascii=False)
    assert_no_secrets(dumped)
    gh = found["mcp-server-process:@modelcontextprotocol/server-github"]["evidence"][0]["command_redacted"]
    assert gh[-1] == f"GITHUB_PERSONAL_ACCESS_TOKEN={ad.REDACTED}"


def test_windows_tasklist_fallback(tmp_path):
    def runner(argv, timeout=None):
        return _fixture("tasklist.csv") if argv[0] == "tasklist" else None

    env = ad.ScanEnvironment(platform="win32", home=tmp_path, environ={}, runner=runner, project_dirs=[], use_psutil=False,
                             own_pid=1, hostname="w")
    report = ad.scan(env, ad.load_signatures(), collectors=("processes", "ports"))
    assert report["collectors"]["processes"]["status"] == "partial"
    assert "tasklist" in report["collectors"]["processes"]["detail"]
    assert report["collectors"]["ports"]["status"] == "skipped"
    assert {"ollama", "cursor"} <= set(by_id(report))


def test_macos_fixture_scan(tmp_path):
    outputs = {("ps", "pid=,user=,comm="): _fixture("ps_comm_macos.txt"), ("ps", "pid=,args="): _fixture("ps_args_macos.txt"),
               ("lsof",): _fixture("lsof_macos.txt")}

    def runner(argv, timeout=None):
        key = (argv[0], argv[-1]) if argv[0] == "ps" else (argv[0],)
        return outputs.get(key)

    env = ad.ScanEnvironment(platform="darwin", home=tmp_path, environ={}, runner=runner, project_dirs=[], use_psutil=False,
                             own_pid=1, hostname="mac")
    report = ad.scan(env, ad.load_signatures())
    found = by_id(report)
    assert {"claude-code", "claude-desktop", "ollama", "lm-studio"} <= set(found)
    # Claude Desktop 进程名也是 Claude，但被排除规则挡在 Claude Code 之外。
    assert [e["pid"] for e in found["claude-code"]["evidence"]] == [1337]
    assert [e["pid"] for e in found["claude-desktop"]["evidence"]] == [1400]
    assert found["lm-studio"]["confidence"] == "high"  # lsof 给出 PID 905，与进程互证
    assert report["collectors"]["ports"]["status"] == "partial"
    assert_no_secrets(json.dumps(report, ensure_ascii=False))


# ---------------------------------------------------------------------------
# 解析器
# ---------------------------------------------------------------------------

def test_parse_netstat_windows_fixture():
    sockets = ad.parse_netstat_windows(_fixture("netstat_windows.txt"))
    listen = sorted((s["local_ip"], s["local_port"], s["pid"]) for s in sockets if s["state"] == "LISTEN")
    assert listen == [("0.0.0.0", 135, 1100), ("0.0.0.0", 1234, 5150), ("127.0.0.1", 11434, 4242), ("::", 135, 1100), ("::1", 11434, 4242)]
    established = [(s["remote_ip"], s["pid"]) for s in sockets if s["state"] == "ESTABLISHED"]
    assert established == [("203.0.113.10", 6060), ("198.51.100.7", 7070)]


def test_parse_lsof_fixture():
    sockets = ad.parse_lsof(_fixture("lsof_macos.txt"))
    assert [(s["local_ip"], s["local_port"], s["pid"], s["state"]) for s in sockets] == [
        ("127.0.0.1", 11434, 812, "LISTEN"), ("0.0.0.0", 1234, 905, "LISTEN"),
        ("10.0.0.5", 61001, 1337, "ESTABLISHED"), ("::1", 9222, 2001, "LISTEN")]
    assert sockets[2]["remote_ip"] == "203.0.113.10"


def test_parse_proc_net_tcp_ipv4_and_ipv6():
    text = "\n".join([TCP_HEADER, tcp_line(0, "127.0.0.1", 11434, "0.0.0.0", 0, "0A", 42),
                      tcp_line(1, "10.1.2.3", 40000, "203.0.113.10", 443, "01", 43), tcp_line(2, "10.1.2.3", 1, "1.1.1.1", 2, "06", 0)])
    sockets = ad.parse_proc_net_tcp(text)
    assert [(s["local_ip"], s["local_port"], s["state"], s["inode"]) for s in sockets] == [
        ("127.0.0.1", 11434, "LISTEN", "42"), ("10.1.2.3", 40000, "ESTABLISHED", "43")]
    v6 = ad.parse_proc_net_tcp("\n".join([TCP_HEADER, tcp_line(0, "::1", 1234, "::", 0, "0A", 7, v6=True),
                                          tcp_line(1, "::ffff:10.0.0.1", 5, "::ffff:203.0.113.10", 443, "01", 8, v6=True)]), "tcp6")
    assert (v6[0]["local_ip"], v6[0]["local_port"]) == ("::1", 1234)
    assert v6[1]["remote_ip"] == "203.0.113.10"


def test_parse_displaydns_matches_only_known_domains():
    domains = ad.load_signatures()["domains"]
    names = sorted(i["domain"] for i in ad.parse_displaydns(_fixture("ipconfig_displaydns_zh.txt"), domains))
    assert names == ["api.anthropic.com", "openrouter.ai"]


def test_windows_cmdline_split():
    assert ad._split_windows_cmdline('"C:\\Program Files\\x\\a.exe" --flag "two words" ""') == [
        "C:\\Program Files\\x\\a.exe", "--flag", "two words", ""]


def test_loads_jsonc_keeps_urls_and_strips_comments():
    data = ad.loads_jsonc('\ufeff{"a": "http://x//y", /* c */ "b": [1, 2,], // tail\n "c": "/* not */",}')
    assert data == {"a": "http://x//y", "b": [1, 2], "c": "/* not */"}


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("argv, expected", [
    (["tool", "--api-key", "abc123"], ["tool", "--api-key", ad.REDACTED]),
    (["tool", "--token=abc123"], ["tool", f"--token={ad.REDACTED}"]),
    (["tool", "OPENAI_API_KEY=abc123", "MODE=fast"], ["tool", f"OPENAI_API_KEY={ad.REDACTED}", "MODE=fast"]),
    (["curl", "-H", "Authorization: Bearer abcdefghijk"], ["curl", "-H", f"Authorization: {ad.REDACTED}"]),
    (["curl", "--header=X-Api-Key: abc"], ["curl", f"--header=X-Api-Key: {ad.REDACTED}"]),
    (["tool", "--model", "gpt-4o"], ["tool", "--model", "gpt-4o"]),
])
def test_redact_argv(argv, expected):
    assert ad.redact_argv(argv) == expected


def test_redact_known_token_formats_and_urls():
    for value in (SECRETS["anthropic"], SECRETS["openai"], SECRETS["github"], "AKIA" + "ABCDEFGHIJKLMNOP",
                  "AIza" + "x1" * 18, "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10, "Zq" + "Ab3Cd4Ef5Gh6" * 3):
        assert value not in ad.redact_text(f"prefix {value} suffix"), value
    assert ad.redact_url("https://u:p@h.example:8443/p?token=x&y=1#frag") == \
        f"https://{ad.REDACTED}@h.example:8443/p?token={ad.REDACTED}&y={ad.REDACTED}"
    assert ad.redact_text("password=hunter2 ok") == f"password={ad.REDACTED} ok"
    sha = "a" * 32 + "0123456789abcdef" * 2
    assert ad.redact_text(sha) == sha  # 十六进制摘要不当作令牌
    assert ad.redact_text("/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js") == "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"


def test_long_arguments_are_clipped():
    result = ad.redact_argv(["x"] * 60 + ["y" * 500])
    assert len(result) == ad.MAX_ARGS + 1 and result[-1].startswith("（另有")
    assert len(ad.redact_argv(["a" * 500])[0]) == ad.MAX_ARG_CHARS + 1


def test_describe_server_never_reports_values():
    record = ad.describe_server("x", {"command": ["npx", "-y", "@scope/thing-mcp@1.2.3"], "environment": {"K": "v-secret-1"},
                                      "type": "local", "enabled": False})
    assert record == {"server_name": "x", "transport": "stdio", "command": "npx", "args_redacted": ["-y", "@scope/thing-mcp@1.2.3"],
                      "package": "@scope/thing-mcp", "env_keys": ["K"], "disabled": True}
    zed = ad.describe_server("z", {"command": {"path": "/usr/bin/uvx", "args": ["mcp-server-git"], "env": {"T": "v"}}})
    assert zed["command"] == "uvx" and zed["package"] == "mcp-server-git" and zed["env_keys"] == ["T"]
    codex_http = ad.describe_server("h", {"url": "https://mcp.example.com/mcp", "bearer_token_env_var": "EX_TOKEN",
                                          "env_vars": ["A", {"name": "B"}]})
    assert codex_http["transport"] == "http" and codex_http["env_keys"] == ["A", "B", "EX_TOKEN"]


# ---------------------------------------------------------------------------
# 特征库与登记表
# ---------------------------------------------------------------------------

def test_signature_file_is_well_formed():
    data = json.loads(ad.DEFAULT_SIGNATURES.read_text(encoding="utf-8"))
    ids = [a["id"] for a in data["agents"]]
    assert len(ids) == len(set(ids)) >= 20
    for entry in data["agents"]:
        assert entry["source"].startswith("http"), entry["id"]
        for pattern in entry.get("cmdline_patterns", []) + entry.get("exclude_patterns", []):
            re.compile(pattern)
        for port in entry.get("ports", []):
            assert 0 < port["port"] < 65536 and port.get("confidence", "low") in ad.CONFIDENCE_RANK
        assert entry.get("name_confidence", "high") in ad.CONFIDENCE_RANK
    for item in data["llm_api_domains"]:
        assert item["source"].startswith("http") and item["kind"] in ("official", "aggregator")
    sigs = ad.load_signatures()
    assert len(sigs["domains"]) >= 20


def test_signature_loader_rejects_bad_files(tmp_path):
    bad = tmp_path / "s.json"
    write_json(bad, {"format_version": 1, "agents": [{"id": "a", "name": "A", "source": "x"}, {"id": "a", "name": "B", "source": "y"}]})
    with pytest.raises(ad.DiscoveryError, match="重复"):
        ad.load_signatures(bad)
    write_json(bad, {"format_version": 1, "agents": [{"id": "a", "name": "A"}]})
    with pytest.raises(ad.DiscoveryError, match="来源"):
        ad.load_signatures(bad)
    write_json(bad, {"format_version": 1, "agents": [{"id": "a", "name": "A", "source": "x", "cmdline_patterns": ["("]}]})
    with pytest.raises(ad.DiscoveryError, match="正则"):
        ad.load_signatures(bad)


def test_registry_validation_and_host_scope(tmp_path):
    path = tmp_path / "r.json"
    write_json(path, {"agents": [{"agent_info": {}}]})
    with pytest.raises(ad.DiscoveryError, match="asset_id"):
        ad.load_registry(path)
    write_json(path, {"registry_version": "v1", "agents": [
        dict(REGISTRY_COMPLETE, asset_id="A", deployment={"hosts": ["build-01"]}, discovery_match={"signatures": ["ollama"]})]})
    registry = ad.load_registry(path)
    finding = {"kind": "agent", "signature_id": "ollama"}
    assert ad.registration_for(finding, registry, "build-01")["status"] == "已登记"
    assert ad.registration_for(finding, registry, "BUILD-01")["status"] == "已登记"
    other = ad.registration_for(finding, registry, "laptop-7")
    assert other["status"] == "未登记" and "部署主机不包括本机" in other["note"]
    assert ad.registration_for(finding, None, "x")["note"] == "未提供登记表"


def test_example_registry_is_complete():
    registry = ad.load_registry(ad.ROOT / "agent_registry.example.json")
    assert registry["entries"] and all(not e["missing"] for e in registry["entries"])


def test_cli_rejects_bad_registry(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    assert ad.main(["--registry", str(path)], env=None) == 1
    assert "登记表" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 本机真实运行（冒烟：不崩溃、每个采集器都有状态、无网络动作）
# ---------------------------------------------------------------------------

def test_real_host_smoke():
    env = ad.ScanEnvironment(project_dirs=[], resolver=lambda d: (_ for _ in ()).throw(AssertionError("no DNS")))
    report = ad.scan(env, ad.load_signatures())
    assert set(report["collectors"]) == {"processes", "ports", "mcp_configs", "extensions"}
    for value in report["collectors"].values():
        assert value["status"] in ("ok", "partial", "skipped")
    assert ad.render_text(report).startswith("ai360 未审批智能体发现报告")
    assert all(e.get("pid") != os.getpid() for f in report["findings"] for e in f["evidence"])


def test_shell_script_text_is_not_a_running_agent():
    """真实运行时发现的误报：``bash -c '<脚本>'`` 的脚本文本里提到包名，不代表它在运行。"""
    sigs = ad.load_signatures()
    script = {"pid": 1, "name": "bash", "argv": ["/bin/bash", "-c", "echo mcp-server-process && npx @anthropic-ai/claude-code"]}
    assert ad.match_process(script, sigs) == []
    child = {"pid": 2, "name": "node", "argv": ["node", "/n/@anthropic-ai/claude-code/cli.js"]}
    assert [hit[0]["id"] for hit in ad.match_process(child, sigs)] == ["claude-code"]
    login_shell = {"pid": 3, "name": "zsh", "argv": ["-zsh"]}
    assert ad.match_process(login_shell, sigs) == []
    powershell = {"pid": 4, "name": "powershell", "argv": ["powershell.exe", "-Command", "ollama serve"]}
    assert ad.match_process(powershell, sigs) == []


def test_control_characters_are_escaped():
    assert ad.redact_argv(["a\nb\tc\x07"]) == ["a\\nb\\tc?"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="真实 /proc 只在 Linux 上有")
def test_real_proc_detects_two_prestarted_agent_types(tmp_path):
    """在本机真实启动两个"智能体"替身进程，用真实 /proc 和套接字识别（不需要管理员权限）。"""
    import socket
    import subprocess

    stub = tmp_path / "lib" / "node_modules" / "@anthropic-ai" / "claude-code" / "cli.js"
    stub.parent.mkdir(parents=True)
    stub.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    ollama = tmp_path / "bin" / "ollama"
    ollama.parent.mkdir()
    os.symlink(sys.executable, ollama)
    server = ("import socket,sys,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
              "s.bind(('127.0.0.1',int(sys.argv[2])));s.listen();print('ready',flush=True);time.sleep(30)\n")
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    children = [subprocess.Popen([sys.executable, str(stub), "--api-key", SECRETS["anthropic"]]),
                subprocess.Popen([str(ollama), "-c", server, "serve", str(port)], stdout=subprocess.PIPE, text=True)]
    try:
        assert children[1].stdout.readline().strip() == "ready"
        signatures = ad.load_signatures()
        for sig in signatures["agents"]:  # 把替身监听的随机端口当作 Ollama 的默认端口
            if sig["id"] == "ollama":
                sig["ports"] = [{"port": port, "confidence": "medium"}]
        env = ad.ScanEnvironment(home=tmp_path / "home", project_dirs=[], use_psutil=False)
        report = ad.scan(env, signatures, collectors=("processes", "ports"))
        found = by_id(report)
        pids = {sig: {e["pid"] for e in found[sig]["evidence"] if e["type"] == "process"} for sig in ("claude-code", "ollama")}
        assert children[0].pid in pids["claude-code"]
        assert children[1].pid in pids["ollama"]
        listen = [e for e in found["ollama"]["evidence"] if e["type"] == "listening_port"]
        assert any(e["port"] == port and e["pid"] == children[1].pid and e["owner_matched"] for e in listen)
        assert_no_secrets(json.dumps(report, ensure_ascii=False))
    finally:
        for child in children:
            child.kill()
            child.wait()
