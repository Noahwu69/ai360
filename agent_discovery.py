"""未审批智能体发现（只读、只报告）。

对应 TC260-PG-20266A 附录 B d（未审批智能体发现）与 9 d（检查非必要暴露的接口），
并按附录 B b 的资产登记表比对"已登记 / 未登记"。

设计约束：
- 只读：不结束进程、不改配置、不连接被发现的服务；唯一的网络动作是可选的
  ``--connections``，它只做 DNS 解析，用来把已知大模型 API 域名换成 IP。
- 只报告：输出中文文本与 JSON；可选把一条摘要写入现有 JSONL 审计
  （``audit_logger.py:save_audit_event``），摘要不含任何命令行。
- 不需要管理员权限：拿不到的部分（他人进程的命令行、套接字归属）会在
  "采集状态"里写成"部分完成"，而不是报错退出。
- 不泄露秘密：原始命令行只在内存中用于匹配；报告里的命令行、参数、URL 先脱敏；
  MCP 配置里的 env / headers 只报告变量名，从不报告值。
- 只用标准库；装了 psutil 时在非 Linux 平台上用它枚举进程（可选）。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

SCANNER_VERSION = "0.1.0"
ROOT = Path(__file__).resolve().parent
DEFAULT_SIGNATURES = ROOT / "agent_discovery_signatures.json"
REDACTED = "<已脱敏>"
MAX_ARG_CHARS = 200
MAX_ARGS = 48
MAX_CONFIG_BYTES = 8 * 1024 * 1024
COMMAND_TIMEOUT = 20
DNS_TIMEOUT = 4.0

STATUS_REGISTERED = "已登记"
STATUS_UNREGISTERED = "未登记"
STATUS_INCOMPLETE = "登记不完整"

# 附录 B b 资产登记表的 8 类信息，对应登记表里每条记录必须有的 8 个非空字段。
REGISTRY_SECTIONS = {
    "agent_info": "智能体信息",
    "deployment": "部署位置",
    "owner": "开发者/责任人",
    "model": "模型信息",
    "tools": "工具组件",
    "access_control": "访问控制",
    "authorization": "授权信息",
    "review_records": "审查记录",
}

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_LABEL = {"low": "低", "medium": "中", "high": "高"}
CATEGORY_LABEL = {
    "coding_agent": "编码智能体",
    "ai_ide": "AI 编辑器",
    "ai_desktop_app": "AI 桌面应用",
    "agent_framework": "智能体框架",
    "local_llm_server": "本地大模型服务",
    "mcp_server": "MCP 服务器进程",
    "mcp_server_config": "已配置的 MCP 服务器",
    "llm_api_connection": "大模型 API 连接",
}
CLIENT_LABEL = {"vscode": "VS Code", "zed": "Zed", "claude-desktop": "Claude Desktop", "claude-code": "Claude Code",
                "windsurf": "Windsurf / Devin Desktop", "github-copilot": "GitHub Copilot", "cursor": "Cursor", "cline": "Cline",
                "gemini-cli": "Gemini CLI", "codex-cli": "Codex", "roo-code": "Roo Code", "opencode": "OpenCode"}
COLLECTOR_LABEL = {
    "processes": "进程与命令行",
    "ports": "监听端口与连接",
    "mcp_configs": "MCP 配置文件",
    "extensions": "编辑器扩展",
    "api_connections": "到大模型 API 的连接",
}


class DiscoveryError(ValueError):
    """Invalid signatures, registry, or arguments."""


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------

_SECRET_NAME = re.compile(
    r"(?i)(api[_-]?key|apikey|access[_-]?key|secret|token|passw(or)?d|passwd|pwd|auth|credential|"
    r"bearer|cookie|session|private[_-]?key|signature)"
)
_ENV_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", re.S)
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s'\"<>]+")
_TOKEN_FORMATS = [
    re.compile(r"sk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
]
_KEY_VALUE = re.compile(
    r"(?i)(?P<key>[A-Za-z0-9_.-]*(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|credential)[A-Za-z0-9_.-]*)"
    r"(?P<sep>\s*[=:]\s*)(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
# 通用不透明令牌：32 位以上、同时含大写、小写和数字（base62 风格）。纯十六进制摘要（如 SHA-256）不算。
_LONG_OPAQUE = re.compile(
    r"(?<![A-Za-z0-9/._\\-])(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[A-Z])"
    r"[A-Za-z0-9_-]{32,}(?![A-Za-z0-9/._\\-])"
)
_SENSITIVE_HEADER = re.compile(r"(?i)^\s*(authorization|proxy-authorization|cookie|x-api-key|api-key|[a-z0-9-]*(token|secret|key))\s*:")


def redact_url(url):
    """Keep scheme, host, port and path; drop credentials, fragment and query values."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        if ":" in (parts.hostname or "") and parts.hostname:
            host = f"[{parts.hostname}]" + (f":{parts.port}" if parts.port else "")
    except ValueError:
        return REDACTED
    netloc = host
    if parts.username or parts.password:
        netloc = f"{REDACTED}@{host}"
    query = ""
    if parts.query:
        keys = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True)]
        query = "&".join(f"{_redact_plain(key)}={REDACTED}" for key in keys) if keys else REDACTED
    path = _redact_plain(parts.path)
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def url_host(url):
    try:
        return (urlsplit(url).hostname or "").lower() or None
    except ValueError:
        return None


def _redact_plain(text):
    for pattern in _TOKEN_FORMATS:
        if pattern.groups:
            text = pattern.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    text = _KEY_VALUE.sub(lambda m: f"{m.group('key')}{m.group('sep')}{REDACTED}", text)
    text = _LONG_OPAQUE.sub(REDACTED, text)
    return text


def redact_text(text):
    """Redact secrets inside one free-form string (an argument, a URL, a value)."""
    if not isinstance(text, str):
        return text
    pieces, last = [], 0
    for match in _URL.finditer(text):
        pieces.append(_redact_plain(text[last:match.start()]))
        pieces.append(redact_url(match.group(0)))
        last = match.end()
    pieces.append(_redact_plain(text[last:]))
    return "".join(pieces)


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clip(text):
    text = _CONTROL.sub(lambda m: {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(m.group(0), "?"), text)
    return text if len(text) <= MAX_ARG_CHARS else text[:MAX_ARG_CHARS] + "…"


def redact_argv(argv):
    """Redact a command line given as a list of arguments.

    Flag values whose flag name looks secret (``--api-key x``, ``--token=x``),
    ``NAME=value`` pairs whose name looks secret, sensitive HTTP headers, URL
    credentials and query values, and well-known token formats are replaced.
    """
    result = []
    redact_next = False
    header_next = False
    for raw in list(argv)[: MAX_ARGS * 4]:
        arg = str(raw)
        if redact_next:
            result.append(REDACTED)
            redact_next = False
            continue
        if header_next:
            header_next = False
            if _SENSITIVE_HEADER.match(arg):
                result.append(arg.split(":", 1)[0] + ": " + REDACTED)
                continue
        if arg.startswith("-") and len(arg) > 1:
            name, sep, value = arg.partition("=")
            bare = name.lstrip("-")
            if _SECRET_NAME.search(bare):
                if sep:
                    result.append(f"{name}={REDACTED}")
                else:
                    result.append(arg)
                    redact_next = True
                continue
            if name in ("-H", "--header"):
                if sep and _SENSITIVE_HEADER.match(value):
                    result.append(f"{name}={value.split(':', 1)[0]}: {REDACTED}")
                    continue
                if not sep:
                    header_next = True
        assign = _ENV_ASSIGN.match(arg)
        if assign and not arg.startswith("-") and _SECRET_NAME.search(assign.group(1)) and "://" not in assign.group(1):
            result.append(f"{assign.group(1)}={REDACTED}")
            continue
        if _SENSITIVE_HEADER.match(arg):
            result.append(arg.split(":", 1)[0] + ": " + REDACTED)
            continue
        result.append(_clip(redact_text(arg)))
    if len(result) > MAX_ARGS:
        omitted = len(result) - MAX_ARGS
        result = result[:MAX_ARGS] + [f"（另有 {omitted} 个参数省略）"]
    return result


def scrub(value):
    """Final belt-and-braces pass over a report: redact every string again."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    return value


# ---------------------------------------------------------------------------
# 特征库
# ---------------------------------------------------------------------------

def load_signatures(path=None):
    path = Path(path) if path else DEFAULT_SIGNATURES
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DiscoveryError(f"无法读取特征库 {path}: {exc}") from exc
    if type(data) is not dict or data.get("format_version") != 1 or type(data.get("agents")) is not list:
        raise DiscoveryError("特征库格式不正确（需要 format_version=1 与 agents 列表）")
    seen = set()
    compiled = []
    for entry in data["agents"]:
        if type(entry) is not dict or not isinstance(entry.get("id"), str) or not entry.get("name"):
            raise DiscoveryError("特征库条目缺少 id 或 name")
        if entry["id"] in seen:
            raise DiscoveryError(f"特征库 id 重复: {entry['id']}")
        if not entry.get("source"):
            raise DiscoveryError(f"特征库条目 {entry['id']} 没有写来源 source")
        seen.add(entry["id"])
        try:
            patterns = [re.compile(p) for p in entry.get("cmdline_patterns", [])]
            excludes = [re.compile(p) for p in entry.get("exclude_patterns", [])]
        except re.error as exc:
            raise DiscoveryError(f"特征库条目 {entry['id']} 的正则无效: {exc}") from exc
        compiled.append({
            **entry,
            "_names": {n.lower() for n in entry.get("process_names", [])},
            "_patterns": patterns,
            "_excludes": excludes,
            "_extensions": [e.lower() for e in entry.get("extension_ids", [])],
            "name_confidence": entry.get("name_confidence", "high"),
        })
    domains = []
    for item in data.get("llm_api_domains", []):
        for domain in item.get("domains", []):
            domains.append({"domain": domain.lower(), "provider": item.get("provider"), "kind": item.get("kind", "official"),
                            "shared_ip": bool(item.get("shared_ip")), "source": item.get("source")})
    return {"version": data.get("signatures_version"), "agents": compiled, "domains": domains}


# ---------------------------------------------------------------------------
# 运行环境（便于测试时注入假 /proc、假家目录与假命令输出）
# ---------------------------------------------------------------------------

def _decode(raw):
    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def default_runner(argv, timeout=COMMAND_TIMEOUT):
    """Run a read-only listing command; return stdout text or None."""
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=timeout, check=False,
                                   stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0 and not completed.stdout:
        return None
    return _decode(completed.stdout)


def default_resolver(domain):
    infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _platform_name(value=None):
    value = value or sys.platform
    if value.startswith("win"):
        return "win32"
    if value == "darwin":
        return "darwin"
    return "linux"


class ScanEnvironment:
    def __init__(self, *, platform=None, home=None, proc_root=None, environ=None, runner=None,
                 resolver=None, project_dirs=None, use_psutil=True, own_pid=None, hostname=None):
        self.platform = _platform_name(platform)
        self.environ = dict(os.environ if environ is None else environ)
        self.home = Path(home) if home else Path.home()
        self.proc_root = Path(proc_root) if proc_root else Path("/proc")
        self.runner = runner or default_runner
        self.resolver = resolver or default_resolver
        self.project_dirs = [Path(p) for p in (project_dirs if project_dirs is not None else [Path.cwd()])]
        self.use_psutil = use_psutil
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.hostname = hostname or socket.gethostname()

    @property
    def appdata(self):
        value = self.environ.get("APPDATA")
        return Path(value) if value else self.home / "AppData" / "Roaming"

    @property
    def xdg_config(self):
        value = self.environ.get("XDG_CONFIG_HOME")
        return Path(value) if value else self.home / ".config"

    def app_support(self, name):
        if self.platform == "win32":
            return self.appdata / name
        if self.platform == "darwin":
            return self.home / "Library" / "Application Support" / name
        return self.xdg_config / name

    def display_path(self, path):
        text = str(path)
        home = str(self.home)
        if home and text.startswith(home):
            return "~" + text[len(home):]
        return text


def _status(status, detail=""):
    return {"status": status, "detail": detail}


# ---------------------------------------------------------------------------
# 进程
# ---------------------------------------------------------------------------

def _base_name(text):
    text = (text or "").strip().strip('"')
    name = re.split(r"[\\/]", text)[-1] if text else ""
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name


def processes_from_proc(proc_root):
    """Enumerate processes from a Linux /proc tree. Returns (processes, status)."""
    root = Path(proc_root)
    processes, denied, total = [], 0, 0
    try:
        entries = [p for p in root.iterdir() if p.name.isdigit()]
    except OSError as exc:
        return [], _status("skipped", f"无法读取 {root}: {exc.__class__.__name__}")
    for entry in entries:
        total += 1
        pid = int(entry.name)
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            comm = ""
        try:
            raw = (entry / "cmdline").read_bytes()
            argv = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
        except OSError:
            argv, denied = [], denied + 1
        uid = None
        try:
            for line in (entry / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        except (OSError, ValueError, IndexError):
            pass
        if not comm and not argv:
            continue
        processes.append({"pid": pid, "name": comm or _base_name(argv[0] if argv else ""), "argv": argv,
                          "user": None if uid is None else f"uid:{uid}"})
    if total == 0:
        return [], _status("skipped", f"{root} 下没有进程目录")
    if denied:
        return processes, _status("partial", f"{denied} 个进程的命令行无法读取（权限不足），只按进程名匹配")
    return processes, _status("ok", f"读取了 {len(processes)} 个进程")


def parse_ps_output(comm_text, args_text):
    """Parse ``ps -axww -o pid=,user=,comm=`` and ``ps -axww -o pid=,args=`` (macOS/BSD)."""
    names = {}
    for line in (comm_text or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) >= 3 and parts[0].isdigit():
            names[int(parts[0])] = (parts[1], parts[2])
    processes = []
    for line in (args_text or "").splitlines():
        parts = line.strip().split(None, 1)
        if not parts or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        argv = parts[1].split() if len(parts) > 1 else []
        user, comm = names.get(pid, (None, argv[0] if argv else ""))
        processes.append({"pid": pid, "name": _base_name(comm), "argv": argv, "user": user})
    known = {p["pid"] for p in processes}
    for pid, (user, comm) in names.items():
        if pid not in known:
            processes.append({"pid": pid, "name": _base_name(comm), "argv": [], "user": user})
    return processes


def _split_windows_cmdline(text):
    """Split a Windows command line roughly like CommandLineToArgvW (quotes only)."""
    args, current, quoted, has = [], [], False, False
    for char in text or "":
        if char == '"':
            quoted, has = not quoted, True
        elif char in " \t" and not quoted:
            if current or has:
                args.append("".join(current))
            current, has = [], False
        else:
            current.append(char)
            has = True
    if current or has:
        args.append("".join(current))
    return args


def parse_windows_cim_json(text):
    """Parse ``Get-CimInstance Win32_Process | Select ProcessId,Name,CommandLine | ConvertTo-Json``."""
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    processes, missing = [], 0
    for item in data or []:
        if not isinstance(item, dict) or item.get("ProcessId") is None:
            continue
        cmdline = item.get("CommandLine")
        if not cmdline:
            missing += 1
        processes.append({"pid": int(item["ProcessId"]), "name": _base_name(item.get("Name") or ""),
                          "argv": _split_windows_cmdline(cmdline) if cmdline else [], "user": None})
    return processes, missing


def parse_tasklist_csv(text):
    import csv
    processes = []
    for row in csv.reader((text or "").splitlines()):
        if len(row) >= 2 and row[1].strip().isdigit():
            processes.append({"pid": int(row[1]), "name": _base_name(row[0]), "argv": [], "user": None})
    return processes


def _processes_psutil():
    import psutil  # optional dependency
    processes, denied = [], 0
    for proc in psutil.process_iter(["pid", "name", "cmdline", "username"]):
        info = proc.info
        argv = info.get("cmdline")
        if argv is None:
            denied += 1
        processes.append({"pid": info["pid"], "name": _base_name(info.get("name") or ""), "argv": argv or [],
                          "user": info.get("username")})
    status = _status("partial", f"{denied} 个进程的命令行无法读取（权限不足）") if denied else _status("ok", f"psutil 读取了 {len(processes)} 个进程")
    return processes, status


def collect_processes(env):
    if env.platform == "linux":
        if env.proc_root.is_dir():
            return processes_from_proc(env.proc_root)
    if env.use_psutil:
        try:
            return _processes_psutil()
        except ImportError:
            pass
        except Exception as exc:  # psutil present but failing: fall back to commands
            _ = exc
    if env.platform == "win32":
        script = ("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | "
                  "ConvertTo-Json -Compress")
        text = env.runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
        if text and text.strip():
            try:
                processes, missing = parse_windows_cim_json(text)
            except ValueError:
                processes, missing = None, 0
            if processes is not None:
                if missing:
                    return processes, _status("partial", f"{missing} 个进程的命令行为空（通常是其他用户或系统进程，需要管理员权限）")
                return processes, _status("ok", f"读取了 {len(processes)} 个进程")
        text = env.runner(["tasklist", "/fo", "csv", "/nh"])
        if text:
            processes = parse_tasklist_csv(text)
            return processes, _status("partial", "PowerShell 不可用，只用 tasklist 得到进程名，没有命令行")
        return [], _status("skipped", "PowerShell 与 tasklist 都不可用")
    comm = env.runner(["ps", "-axww", "-o", "pid=,user=,comm="])
    args = env.runner(["ps", "-axww", "-o", "pid=,args="])
    if comm is None and args is None:
        return [], _status("skipped", "ps 不可用")
    processes = parse_ps_output(comm, args)
    return processes, _status("ok", f"ps 读取了 {len(processes)} 个进程")


_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "fish", "ksh", "cmd", "powershell", "pwsh"})
_SHELL_SCRIPT_FLAGS = frozenset({"-c", "-lc", "-ic", "/c", "/k", "-command", "-encodedcommand"})


def _is_shell_script(argv):
    """``bash -c '<script>'`` and friends: the script text is not the program that runs."""
    if not argv or _base_name(argv[0]).lower().lstrip("-") not in _SHELLS:
        return False
    return any(str(a).lower() in _SHELL_SCRIPT_FLAGS for a in argv[1:4])


def match_process(proc, signatures):
    """Return list of (signature, confidence, reason, detail) for one process."""
    name = (proc.get("name") or "").lower()
    argv = proc.get("argv") or []
    exe = _base_name(argv[0]).lower() if argv else ""
    # 不在 shell 脚本文本里找命令行特征：脚本里提到某个包名不等于它在运行；
    # 真正启动的子进程（node / python / npx ...）会单独出现在进程表里。
    joined = "" if _is_shell_script(argv) else " ".join(argv).lower()
    hits = []
    for sig in signatures["agents"]:
        if joined and any(p.search(joined) for p in sig["_excludes"]):
            continue
        if name in sig["_names"] or (exe and exe in sig["_names"]):
            hits.append((sig, sig["name_confidence"], "进程名匹配", None))
            continue
        for pattern in sig["_patterns"]:
            match = pattern.search(joined) if joined else None
            if match:
                detail = match.groupdict().get("pkg") if pattern.groupindex else None
                if detail:
                    detail = detail.replace("\\", "/")
                hits.append((sig, "high", "命令行特征匹配", detail))
                break
    return hits


# ---------------------------------------------------------------------------
# 端口与连接
# ---------------------------------------------------------------------------

_TCP_STATES = {"01": "ESTABLISHED", "0A": "LISTEN"}


def _hex_ip(text):
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    address = ipaddress.IPv6Address(words)
    return str(address.ipv4_mapped) if address.ipv4_mapped else str(address)


def parse_proc_net_tcp(text, proto="tcp"):
    sockets = []
    for line in (text or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        state = _TCP_STATES.get(fields[3].upper())
        if not state:
            continue
        try:
            local_ip, local_port = fields[1].split(":")
            remote_ip, remote_port = fields[2].split(":")
            sockets.append({"proto": proto, "state": state, "local_ip": _hex_ip(local_ip), "local_port": int(local_port, 16),
                            "remote_ip": _hex_ip(remote_ip), "remote_port": int(remote_port, 16), "inode": fields[9], "pid": None})
        except (ValueError, IndexError):
            continue
    return sockets


def _socket_owner_map(proc_root):
    owners, denied = {}, 0
    try:
        entries = [p for p in Path(proc_root).iterdir() if p.name.isdigit()]
    except OSError:
        return owners, 0
    for entry in entries:
        try:
            fds = list((entry / "fd").iterdir())
        except OSError:
            denied += 1
            continue
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:["):
                owners.setdefault(target[8:-1], int(entry.name))
    return owners, denied


def sockets_from_proc(proc_root):
    root = Path(proc_root)
    sockets, read_any = [], False
    for name in ("tcp", "tcp6"):
        try:
            text = (root / "net" / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        read_any = True
        sockets.extend(parse_proc_net_tcp(text, name))
    if not read_any:
        return [], _status("skipped", f"无法读取 {root / 'net'}")
    owners, denied = _socket_owner_map(root)
    for item in sockets:
        item["pid"] = owners.get(item["inode"])
    unowned = sum(1 for s in sockets if s["state"] == "LISTEN" and s["pid"] is None)
    if unowned and denied:
        return sockets, _status("partial", f"{unowned} 个监听端口无法关联到进程（其他用户的进程需要更高权限）")
    return sockets, _status("ok", f"读取了 {len(sockets)} 个 TCP 套接字")


def _split_host_port(text):
    text = text.strip()
    if text.startswith("["):
        host, _, port = text[1:].partition("]:")
    else:
        host, _, port = text.rpartition(":")
    host = host.split("%")[0]
    if host == "*":
        host = "0.0.0.0"
    return host, int(port) if port.isdigit() else None


_NETSTAT_STATE = {"LISTENING": "LISTEN", "LISTEN": "LISTEN", "ESTABLISHED": "ESTABLISHED", "侦听": "LISTEN", "已建立": "ESTABLISHED"}


def parse_netstat_windows(text):
    sockets = []
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0].upper() != "TCP":
            continue
        state = _NETSTAT_STATE.get(fields[3].upper(), _NETSTAT_STATE.get(fields[3]))
        if not state or not fields[4].isdigit():
            continue
        local_ip, local_port = _split_host_port(fields[1])
        remote_ip, remote_port = _split_host_port(fields[2])
        if local_port is None:
            continue
        sockets.append({"proto": "tcp", "state": state, "local_ip": local_ip, "local_port": local_port,
                        "remote_ip": remote_ip, "remote_port": remote_port, "inode": None, "pid": int(fields[4])})
    return sockets


def parse_lsof(text):
    sockets = []
    for line in (text or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) < 9 or not fields[1].isdigit():
            continue
        match = re.search(r"(\S+?)(?:->(\S+))?\s+\((LISTEN|ESTABLISHED)\)\s*$", line)
        if not match:
            continue
        local_ip, local_port = _split_host_port(match.group(1))
        remote_ip, remote_port = _split_host_port(match.group(2)) if match.group(2) else ("", None)
        if local_port is None:
            continue
        sockets.append({"proto": "tcp", "state": match.group(3), "local_ip": local_ip, "local_port": local_port,
                        "remote_ip": remote_ip, "remote_port": remote_port, "inode": None, "pid": int(fields[1]),
                        "process": fields[0]})
    return sockets


def collect_sockets(env):
    if env.platform == "linux" and (env.proc_root / "net").is_dir():
        return sockets_from_proc(env.proc_root)
    if env.platform == "win32":
        text = env.runner(["netstat", "-ano", "-p", "TCP"]) or env.runner(["netstat", "-ano"])
        if not text:
            return [], _status("skipped", "netstat 不可用")
        sockets = parse_netstat_windows(text)
        return sockets, _status("ok", f"netstat 读取了 {len(sockets)} 个 TCP 套接字")
    text = env.runner(["lsof", "-nP", "-iTCP"])
    if text is None:
        return [], _status("skipped", "lsof 不可用；macOS 上可安装 psutil 或以管理员身份运行")
    sockets = parse_lsof(text)
    return sockets, _status("partial", f"lsof 读取了 {len(sockets)} 个 TCP 套接字；非管理员只能看到自己用户的进程")


def _is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return ip in ("localhost",)


# ---------------------------------------------------------------------------
# MCP 配置文件
# ---------------------------------------------------------------------------

def loads_jsonc(text):
    """Parse JSON with // and /* */ comments and trailing commas (VS Code settings)."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        char = text[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(char)
            i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    if cleaned.startswith("\ufeff"):
        cleaned = cleaned[1:]
    return json.loads(cleaned)


def _load_toml(text):
    try:
        import tomllib
    except ImportError as exc:  # Python < 3.11
        raise DiscoveryError("需要 Python 3.11+ 的 tomllib 才能读取 TOML") from exc
    return tomllib.loads(text)


def config_locations(env):
    """Known MCP configuration files: (client_id, path, shape, scope)."""
    home, items = env.home, []

    def add(client, path, shape, scope="user"):
        items.append((client, Path(path), shape, scope))

    add("claude-desktop", env.app_support("Claude") / "claude_desktop_config.json", "mcpServers")
    add("claude-code", home / ".claude.json", "claude_json")
    add("cursor", home / ".cursor" / "mcp.json", "mcpServers")
    add("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "mcpServers")
    add("windsurf", home / ".codeium" / "windsurf-next" / "mcp_config.json", "mcpServers")
    devin = env.appdata / "devin" if env.platform == "win32" else env.xdg_config / "devin"
    add("windsurf", devin / "mcp_config.json", "mcpServers")
    add("gemini-cli", home / ".gemini" / "settings.json", "mcpServers")
    codex_home = Path(env.environ["CODEX_HOME"]) if env.environ.get("CODEX_HOME") else home / ".codex"
    add("codex-cli", codex_home / "config.toml", "codex_toml")
    add("github-copilot", home / ".copilot" / "mcp-config.json", "mcpServers")
    add("cline", home / ".cline" / "data" / "settings" / "cline_mcp_settings.json", "mcpServers")
    add("opencode", env.xdg_config / "opencode" / "opencode.json", "opencode")
    add("opencode", env.xdg_config / "opencode" / "opencode.jsonc", "opencode")
    zed = env.appdata / "Zed" if env.platform == "win32" else env.xdg_config / "zed"
    add("zed", zed / "settings.json", "zed")
    editors = {"Code": "vscode", "Code - Insiders": "vscode", "VSCodium": "vscode", "Cursor": "cursor", "Windsurf": "windsurf"}
    user_dirs = [(client, env.app_support(name) / "User") for name, client in editors.items()]
    user_dirs.append(("vscode", home / ".vscode-server" / "data" / "User"))
    for client, user_dir in user_dirs:
        add(client, user_dir / "settings.json", "vscode_settings")
        add(client, user_dir / "mcp.json", "servers")
        storage = user_dir / "globalStorage"
        add("cline", storage / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", "mcpServers")
        add("roo-code", storage / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", "mcpServers")
    for project in env.project_dirs:
        add("claude-code", project / ".mcp.json", "mcpServers", "project")
        add("cursor", project / ".cursor" / "mcp.json", "mcpServers", "project")
        add("vscode", project / ".vscode" / "mcp.json", "servers", "project")
        add("gemini-cli", project / ".gemini" / "settings.json", "mcpServers", "project")
        add("codex-cli", project / ".codex" / "config.toml", "codex_toml", "project")
        add("windsurf", project / ".devin" / "mcp_config.json", "mcpServers", "project")
        add("roo-code", project / ".roo" / "mcp.json", "mcpServers", "project")
        add("opencode", project / "opencode.json", "opencode", "project")
    unique, seen = [], set()
    for item in items:
        key = str(item[1])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _server_maps(data, shape):
    """Yield (context, {name: server}) pairs for a parsed configuration file."""
    if not isinstance(data, dict):
        return
    if shape == "mcpServers":
        yield None, data.get("mcpServers")
    elif shape == "servers":
        yield None, data.get("servers")
    elif shape == "vscode_settings":
        mcp = data.get("mcp")
        if isinstance(mcp, dict):
            yield None, mcp.get("servers")
        yield None, data.get("mcp.servers")
    elif shape == "claude_json":
        yield None, data.get("mcpServers")
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project_path, project in projects.items():
                if isinstance(project, dict):
                    yield project_path, project.get("mcpServers")
    elif shape == "codex_toml":
        yield None, data.get("mcp_servers")
    elif shape == "zed":
        yield None, data.get("context_servers")
    elif shape == "opencode":
        yield None, data.get("mcp")


_PKG_PATTERN = re.compile(
    r"(@modelcontextprotocol/server-[a-z0-9._-]+|@[a-z0-9._-]+/[a-z0-9._-]*mcp[a-z0-9._-]*|mcp-server-[a-z0-9._-]+|"
    r"[a-z0-9._-]+-mcp(?:-server)?|mcp-remote)"
)


def _package_of(command, args):
    for token in [command] + list(args):
        if not isinstance(token, str):
            continue
        match = _PKG_PATTERN.search(token.lower())
        if match:
            name = match.group(1)
            return re.sub(r"(?<=.)@[^/]*$", "", name)  # drop @version
    return None


def describe_server(name, server):
    """Reduce one MCP server entry to names and commands, never secret values."""
    record = {"server_name": str(name)}
    if not isinstance(server, dict):
        record["transport"] = "unknown"
        return record
    command, args = server.get("command"), server.get("args") or []
    if isinstance(command, dict):  # zed: {"command": {"path": ..., "args": [...], "env": {...}}}
        args = command.get("args") or []
        env = command.get("env")
        command = command.get("path")
    else:
        env = server.get("env") or server.get("environment")
    if isinstance(command, list):  # opencode: "command": ["npx", "-y", "pkg"]
        command, args = (command[0] if command else None), command[1:]
    url = server.get("url") or server.get("serverUrl") or server.get("httpUrl")
    transport = str(server.get("type") or server.get("transport") or "").lower()
    if not transport:
        transport = "stdio" if command else ("http" if url else "unknown")
    if transport in ("local",):
        transport = "stdio"
    if transport in ("remote", "streamablehttp", "streamable-http"):
        transport = "http"
    record["transport"] = transport
    if isinstance(command, str):
        record["command"] = _clip(redact_text(_base_name(command)))
        record["args_redacted"] = redact_argv([str(a) for a in args]) if isinstance(args, list) else []
        package = _package_of(command, [str(a) for a in args] if isinstance(args, list) else [])
        if package:
            record["package"] = package
    if isinstance(url, str):
        record["url_redacted"] = redact_url(url)
        record["url_host"] = url_host(url)
    if isinstance(env, dict) and env:
        record["env_keys"] = sorted(str(k) for k in env)
    headers = server.get("headers") or server.get("http_headers")
    if isinstance(headers, dict) and headers:
        record["header_keys"] = sorted(str(k) for k in headers)
    extra_env = [server.get("bearer_token_env_var")] + list(server.get("env_vars") or [])
    extra_env = {str(v.get("name") if isinstance(v, dict) else v) for v in extra_env if v}
    if extra_env:
        record["env_keys"] = sorted(set(record.get("env_keys", [])) | extra_env)
    disabled = server.get("disabled") is True or server.get("enabled") is False
    record["disabled"] = disabled
    return record


def collect_mcp_configs(env):
    found, read, errors = [], 0, []
    for client, path, shape, scope in config_locations(env):
        try:
            if not path.is_file():
                continue
            if path.stat().st_size > MAX_CONFIG_BYTES:
                errors.append(f"{env.display_path(path)}：文件过大，跳过")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{env.display_path(path)}：无法读取（{exc.__class__.__name__}）")
            continue
        try:
            data = _load_toml(text) if shape == "codex_toml" else loads_jsonc(text)
        except (ValueError, DiscoveryError) as exc:
            errors.append(f"{env.display_path(path)}：解析失败（{exc.__class__.__name__}）")
            continue
        read += 1
        for context, servers in _server_maps(data, shape):
            if not isinstance(servers, dict):
                continue
            for name, server in servers.items():
                record = describe_server(name, server)
                record.update({"client": client, "config_path": env.display_path(path), "scope": scope})
                if context:
                    record["project"] = env.display_path(context)
                found.append(record)
    if errors:
        return found, _status("partial", f"读取了 {read} 个配置文件；" + "；".join(errors[:5]))
    return found, _status("ok", f"读取了 {read} 个配置文件")


# ---------------------------------------------------------------------------
# 编辑器扩展
# ---------------------------------------------------------------------------

def collect_extensions(env, signatures):
    roots = [env.home / d / "extensions" for d in (".vscode", ".vscode-insiders", ".vscode-oss", ".cursor", ".windsurf", ".vscode-server")]
    by_id = {}
    for sig in signatures["agents"]:
        for ext in sig["_extensions"]:
            by_id[ext] = sig
    hits, scanned = [], 0
    for root in roots:
        try:
            names = [p.name for p in root.iterdir() if p.is_dir()]
        except OSError:
            continue
        scanned += 1
        for dirname in names:
            match = re.match(r"^([a-z0-9-]+\.[a-z0-9._-]+?)-(\d[\w.+-]*)$", dirname.lower())
            if match and match.group(1) in by_id:
                hits.append({"signature": by_id[match.group(1)], "extension_id": match.group(1), "version": match.group(2),
                             "path": env.display_path(root / dirname)})
    return hits, _status("ok", f"检查了 {scanned} 个扩展目录")


# ---------------------------------------------------------------------------
# 到已知大模型 API 域名的连接（可选，只做 DNS 解析）
# ---------------------------------------------------------------------------

def resolve_domains(env, domains, timeout=DNS_TIMEOUT):
    mapping, failed = {}, 0
    pool = ThreadPoolExecutor(max_workers=8)
    try:
        futures = {pool.submit(env.resolver, item["domain"]): item for item in domains}
        done, pending = wait(futures, timeout=timeout)
        for future in done:
            item = futures[future]
            try:
                for ip in future.result():
                    mapping.setdefault(ip, []).append(item)
            except Exception:
                failed += 1
        failed += len(pending)
    finally:
        # 不等待卡住的 DNS 查询；它们在后台线程里结束，不影响报告。
        pool.shutdown(wait=False, cancel_futures=True)
    return mapping, failed


def parse_displaydns(text, domains):
    """Names in ``ipconfig /displaydns`` (Windows DNS client cache) that are known LLM API domains."""
    wanted = {item["domain"]: item for item in domains}
    seen = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        value = line.rsplit(":", 1)[1].strip().lower().rstrip(".")
        if value in wanted:
            seen[value] = wanted[value]
    return list(seen.values())


def collect_api_connections(env, signatures, sockets):
    domains = signatures["domains"]
    mapping, failed = resolve_domains(env, domains)
    hits = []
    for sock in sockets:
        if sock["state"] != "ESTABLISHED":
            continue
        for item in mapping.get(sock["remote_ip"], []):
            hits.append({"domain": item["domain"], "provider": item["provider"], "kind": item["kind"], "shared_ip": item["shared_ip"],
                         "remote_ip": sock["remote_ip"], "remote_port": sock["remote_port"], "pid": sock["pid"], "via": "socket"})
    if env.platform == "win32":
        text = env.runner(["ipconfig", "/displaydns"])
        for item in parse_displaydns(text, domains):
            hits.append({"domain": item["domain"], "provider": item["provider"], "kind": item["kind"], "shared_ip": item["shared_ip"],
                         "remote_ip": None, "remote_port": None, "pid": None, "via": "dns_cache"})
    detail = f"解析了 {len(domains) - failed}/{len(domains)} 个域名"
    return hits, _status("partial" if failed else "ok", detail + ("；部分域名解析失败或超时" if failed else ""))


# ---------------------------------------------------------------------------
# 资产登记表（附录 B b）
# ---------------------------------------------------------------------------

def _nonempty(value):
    if value is None:
        return False
    if isinstance(value, (str, list, dict)):
        return bool(value if not isinstance(value, str) else value.strip())
    return True


def load_registry(path):
    raw = Path(path).read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DiscoveryError(f"登记表不是有效的 JSON: {exc}") from exc
    if type(data) is not dict or type(data.get("agents")) is not list:
        raise DiscoveryError("登记表需要 agents 列表")
    entries = []
    for index, entry in enumerate(data["agents"]):
        if type(entry) is not dict or not isinstance(entry.get("asset_id"), str) or not entry["asset_id"].strip():
            raise DiscoveryError(f"登记表第 {index + 1} 条缺少 asset_id")
        missing = [label for key, label in REGISTRY_SECTIONS.items() if not _nonempty(entry.get(key))]
        match = entry.get("discovery_match") if isinstance(entry.get("discovery_match"), dict) else {}
        tools = entry.get("tools") if isinstance(entry.get("tools"), dict) else {}
        mcp_names = set()
        for item in tools.get("mcp_servers", []) or []:
            if isinstance(item, str):
                mcp_names.add(item.lower())
            elif isinstance(item, dict):
                for key in ("name", "package"):
                    if isinstance(item.get(key), str):
                        mcp_names.add(item[key].lower())
        deployment = entry.get("deployment") if isinstance(entry.get("deployment"), dict) else {}
        hosts = match.get("hosts") or deployment.get("hosts") or []
        entries.append({
            "asset_id": entry["asset_id"],
            "name": (entry.get("agent_info") or {}).get("name") if isinstance(entry.get("agent_info"), dict) else None,
            "signatures": {s.lower() for s in match.get("signatures", []) if isinstance(s, str)},
            "mcp_servers": mcp_names,
            "hosts": [h.lower() for h in (hosts or []) if isinstance(h, str)],
            "missing": missing,
        })
    return {"version": data.get("registry_version"), "sha256": hashlib.sha256(raw).hexdigest(), "entries": entries,
            "path": str(path)}


def _host_ok(entry, hostname):
    return not entry["hosts"] or "*" in entry["hosts"] or hostname.lower() in entry["hosts"]


def registration_for(finding, registry, hostname):
    if registry is None:
        return {"status": STATUS_UNREGISTERED, "registry_id": None, "note": "未提供登记表"}
    sig_id = finding["signature_id"]
    candidates, other_hosts = [], []
    for entry in registry["entries"]:
        if not _host_ok(entry, hostname):
            if sig_id in entry["signatures"]:
                other_hosts.append(entry["asset_id"])
            continue
        if finding["kind"] == "mcp_server_config":
            names = {finding.get("server_name", "").lower(), (finding.get("package") or "").lower()} - {""}
            client_ok = not entry["signatures"] or finding.get("client") in entry["signatures"]
            if names & entry["mcp_servers"] and client_ok:
                candidates.append(entry)
        elif sig_id == "mcp-server-process":
            if (finding.get("detail") or "").lower() in entry["mcp_servers"]:
                candidates.append(entry)
        elif sig_id in entry["signatures"]:
            candidates.append(entry)
    if not candidates:
        result = {"status": STATUS_UNREGISTERED, "registry_id": None}
        if other_hosts:
            result["note"] = f"登记表中 {'、'.join(other_hosts)} 登记了同类智能体，但部署主机不包括本机"
        return result
    complete = [e for e in candidates if not e["missing"]]
    chosen = complete[0] if complete else candidates[0]
    if chosen["missing"]:
        return {"status": STATUS_INCOMPLETE, "registry_id": chosen["asset_id"], "missing_sections": chosen["missing"]}
    return {"status": STATUS_REGISTERED, "registry_id": chosen["asset_id"]}


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------

def _home_relative(text, env):
    home = str(env.home)
    return text.replace(home, "~") if home and len(home) > 1 else text


def _max_conf(a, b):
    return a if CONFIDENCE_RANK[a] >= CONFIDENCE_RANK[b] else b


def _is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return None


def scan(env, signatures, *, registry=None, collectors=("processes", "ports", "mcp_configs", "extensions"), connections=False):
    started = time.monotonic()
    status = {}
    findings = {}
    by_id = {sig["id"]: sig for sig in signatures["agents"]}

    def finding_for(sig, detail=None):
        key = (sig["id"], detail or "")
        if key not in findings:
            findings[key] = {"finding_id": f"{sig['id']}" + (f":{detail}" if detail else ""), "kind": "agent",
                             "signature_id": sig["id"], "name": sig["name"] + (f"：{detail}" if detail else ""),
                             "category": sig.get("category", "coding_agent"), "detail": detail, "confidence": "low",
                             "evidence": [], "warnings": [], "source": sig.get("source")}
        return findings[key]

    processes, pid_hits = [], {}
    if "processes" in collectors:
        processes, status["processes"] = collect_processes(env)
        for proc in processes:
            if proc["pid"] == env.own_pid:
                continue
            for sig, confidence, reason, detail in match_process(proc, signatures):
                finding = finding_for(sig, detail)
                finding["confidence"] = _max_conf(finding["confidence"], confidence)
                pid_hits.setdefault(proc["pid"], set()).add(sig["id"])
                finding["evidence"].append({"type": "process", "pid": proc["pid"], "process_name": proc.get("name"),
                                            "user": proc.get("user"), "reason": reason,
                                            "command_redacted": [_home_relative(arg, env) for arg in redact_argv(proc.get("argv") or [])]})
    sockets = []
    if "ports" in collectors or connections:
        sockets, socket_status = collect_sockets(env)
        if "ports" in collectors:
            status["ports"] = socket_status
    if "ports" in collectors:
        port_sigs = {}
        for sig in signatures["agents"]:
            for port in sig.get("ports", []):
                port_sigs.setdefault(port["port"], []).append((sig, port))
        seen_listen = set()
        for sock in sockets:
            if sock["state"] != "LISTEN" or sock["local_port"] not in port_sigs:
                continue
            key = (sock["local_ip"], sock["local_port"], sock["pid"])
            if key in seen_listen:
                continue
            seen_listen.add(key)
            owner_sigs = pid_hits.get(sock["pid"], set())
            for sig, port in port_sigs[sock["local_port"]]:
                corroborated = sig["id"] in owner_sigs
                if port.get("corroborate_only") and not corroborated:
                    continue
                finding = finding_for(sig)
                finding["confidence"] = _max_conf(finding["confidence"], "high" if corroborated else port.get("confidence", "low"))
                evidence = {"type": "listening_port", "address": sock["local_ip"], "port": sock["local_port"], "pid": sock["pid"],
                            "owner_matched": corroborated,
                            "reason": "监听端口属于已匹配的进程" if corroborated else "已知默认端口（未确认进程归属）"}
                finding["evidence"].append(evidence)
                if not _is_loopback(sock["local_ip"]):
                    finding["warnings"].append(f"监听 {sock['local_ip']}:{sock['local_port']}，不是仅本机可访问（指引 8 e / 9 d）")
    if "mcp_configs" in collectors:
        servers, status["mcp_configs"] = collect_mcp_configs(env)
        for record in servers:
            key = ("mcp-config", f"{record['client']}:{record['server_name']}")
            if key not in findings:
                client_name = CLIENT_LABEL.get(record["client"]) or (by_id[record["client"]]["name"] if record["client"] in by_id else record["client"])
                findings[key] = {"finding_id": f"mcp-config:{record['client']}:{record['server_name']}", "kind": "mcp_server_config",
                                 "signature_id": "mcp-config", "name": f"{client_name} 配置的 MCP 服务器“{record['server_name']}”",
                                 "category": "mcp_server_config", "client": record["client"], "server_name": record["server_name"],
                                 "package": record.get("package"), "detail": None, "confidence": "high", "evidence": [], "warnings": [],
                                 "source": None}
            finding = findings[key]
            if record.get("package") and not finding.get("package"):
                finding["package"] = record["package"]
            evidence = {"type": "mcp_config", **{k: v for k, v in record.items() if k != "server_name"}}
            finding["evidence"].append(evidence)
            if record.get("transport") in ("http", "sse") and record.get("url_host") and not _is_loopback(record["url_host"]) \
                    and record["url_host"] != "localhost":
                finding["warnings"].append(f"远程 MCP 服务器：{record['url_host']}（数据会发往第三方，需在登记表中写明）")
    if "extensions" in collectors:
        extensions, status["extensions"] = collect_extensions(env, signatures)
        for hit in extensions:
            finding = finding_for(hit["signature"])
            finding["confidence"] = _max_conf(finding["confidence"], "medium")
            finding["evidence"].append({"type": "installed_extension", "extension_id": hit["extension_id"], "version": hit["version"],
                                        "path": hit["path"], "reason": "已安装编辑器扩展（不代表正在运行）"})
    if connections:
        hits, status["api_connections"] = collect_api_connections(env, signatures, sockets)
        for hit in hits:
            key = ("llm-api", hit["domain"])
            if key not in findings:
                findings[key] = {"finding_id": f"llm-api:{hit['domain']}", "kind": "llm_api_connection", "signature_id": "llm-api",
                                 "name": f"到 {hit['provider']}（{hit['domain']}）的连接", "category": "llm_api_connection",
                                 "detail": hit["domain"], "confidence": "low", "evidence": [], "warnings": [], "source": None}
            finding = findings[key]
            confidence = "low" if hit["shared_ip"] or hit["via"] == "dns_cache" else "medium"
            finding["confidence"] = _max_conf(finding["confidence"], confidence)
            owners = sorted(pid_hits.get(hit["pid"], set())) if hit["pid"] else []
            finding["evidence"].append({"type": "api_connection", "via": hit["via"], "remote_ip": hit["remote_ip"],
                                        "remote_port": hit["remote_port"], "pid": hit["pid"], "owner_signatures": owners,
                                        "provider_kind": hit["kind"],
                                        "reason": "本机 DNS 缓存中出现该域名" if hit["via"] == "dns_cache" else "已建立连接的远端 IP 与该域名解析结果相同"})
            if hit["kind"] == "aggregator":
                finding["warnings"].append("第三方聚合/转发服务，不是模型提供方官方接口（指引 7 c）")
    hostname = env.hostname
    result = []
    for finding in findings.values():
        finding["warnings"] = sorted(set(finding["warnings"]))
        if finding["kind"] == "agent" and finding["category"] == "mcp_server":
            finding["kind"] = "mcp_server"
        finding["registration"] = registration_for(finding, registry, hostname)
        finding["confidence_label"] = CONFIDENCE_LABEL[finding["confidence"]]
        result.append(finding)
    result.sort(key=lambda f: (f["registration"]["status"] == STATUS_REGISTERED, -CONFIDENCE_RANK[f["confidence"]], f["finding_id"]))
    counts = {s: sum(1 for f in result if f["registration"]["status"] == s) for s in (STATUS_REGISTERED, STATUS_UNREGISTERED, STATUS_INCOMPLETE)}
    seen_registry = {f["registration"].get("registry_id") for f in result}
    not_seen = [{"asset_id": e["asset_id"], "name": e["name"]} for e in (registry or {}).get("entries", []) if e["asset_id"] not in seen_registry]
    report = {
        "format_version": 1,
        "scanner": {"name": "ai360 agent_discovery", "version": SCANNER_VERSION, "signatures_version": signatures.get("version")},
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_seconds": round(time.monotonic() - started, 3),
        "host": {"hostname": hostname, "platform": env.platform, "is_admin": _is_admin()},
        "registry": None if registry is None else {"version": registry["version"], "sha256": registry["sha256"],
                                                   "entries": len(registry["entries"])},
        "collectors": status,
        "summary": {"total": len(result), "registered": counts[STATUS_REGISTERED], "unregistered": counts[STATUS_UNREGISTERED],
                    "incomplete": counts[STATUS_INCOMPLETE],
                    "agent_types": sorted({f["signature_id"] for f in result if f["kind"] in ("agent", "mcp_server")})},
        "findings": result,
        "registered_not_seen": not_seen,
        "limits": [
            "只读本机信息；看不到其他主机、容器内部和远程开发环境里的智能体。",
            "非管理员运行时，其他用户进程的命令行与套接字归属可能拿不到，采集状态会写成“部分完成”。",
            "进程名与默认端口可以被改名或改端口绕过；未匹配不等于没有智能体。",
            "到大模型 API 的连接按 IP 比对，CDN 共享 IP 会误报，走代理或中转站的连接看不到。",
        ],
    }
    return scrub(report)


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

_STATUS_TEXT = {"ok": "完成", "partial": "部分完成", "skipped": "跳过", "error": "出错"}


def _evidence_line(item):
    kind = item["type"]
    if kind == "process":
        command = " ".join(item.get("command_redacted") or []) or "（命令行不可读）"
        return f"进程 PID {item['pid']}（{item.get('process_name')}）{item['reason']}：{command}"
    if kind == "listening_port":
        owner = f"PID {item['pid']}" if item.get("pid") else "进程未知"
        return f"监听 {item['address']}:{item['port']}（{owner}）{item['reason']}"
    if kind == "mcp_config":
        target = item.get("url_redacted") or " ".join([item.get("command") or ""] + (item.get("args_redacted") or [])).strip()
        extra = []
        if item.get("env_keys"):
            extra.append("环境变量名 " + ", ".join(item["env_keys"]) + "（值未读取）")
        if item.get("header_keys"):
            extra.append("请求头名 " + ", ".join(item["header_keys"]) + "（值未读取）")
        if item.get("disabled"):
            extra.append("已禁用")
        scope = "项目级" if item.get("scope") == "project" else "用户级"
        tail = ("；" + "；".join(extra)) if extra else ""
        return f"{scope}配置 {item['config_path']}（{item.get('transport')}）：{target}{tail}"
    if kind == "installed_extension":
        return f"扩展 {item['extension_id']} {item['version']}：{item['path']}（{item['reason']}）"
    if kind == "api_connection":
        where = f"{item['remote_ip']}:{item['remote_port']}" if item.get("remote_ip") else "DNS 缓存"
        owner = f"，PID {item['pid']}" if item.get("pid") else ""
        return f"{where}{owner}：{item['reason']}"
    return json.dumps(item, ensure_ascii=False)


def registry_given(report):
    return bool(report.get("registry"))


def render_text(report):
    lines = ["ai360 未审批智能体发现报告（只读、只报告）", "=" * 40]
    host = report["host"]
    admin = {True: "是", False: "否", None: "未知"}[host.get("is_admin")]
    lines.append(f"主机：{host['hostname']}（{host['platform']}），管理员权限：{admin}")
    lines.append(f"扫描时间（UTC）：{report['scanned_at']}；特征库：{report['scanner']['signatures_version']}")
    if report.get("registry"):
        reg = report["registry"]
        lines.append(f"登记表：版本 {reg['version']}，{reg['entries']} 条，SHA-256 {reg['sha256'][:16]}…")
    else:
        lines.append("登记表：未提供，所有发现都记为“未登记”")
    lines.append("")
    lines.append("采集状态：")
    for key, value in report["collectors"].items():
        lines.append(f"  - {COLLECTOR_LABEL.get(key, key)}：{_STATUS_TEXT.get(value['status'], value['status'])}；{value['detail']}")
    summary = report["summary"]
    lines.append("")
    lines.append(f"汇总：共发现 {summary['total']} 项；未登记 {summary['unregistered']}，登记不完整 {summary['incomplete']}，已登记 {summary['registered']}。")
    groups = [(STATUS_UNREGISTERED, "未登记"), (STATUS_INCOMPLETE, "登记不完整"), (STATUS_REGISTERED, "已登记")]
    for status, title in groups:
        items = [f for f in report["findings"] if f["registration"]["status"] == status]
        if not items:
            continue
        lines.append("")
        lines.append(f"【{title}】{len(items)} 项")
        for index, finding in enumerate(items, 1):
            category = CATEGORY_LABEL.get(finding["category"], finding["category"])
            reg = finding["registration"]
            ref = f"，登记编号 {reg['registry_id']}" if reg.get("registry_id") else ""
            lines.append(f"{index}. {finding['name']}（{category}，置信度{finding['confidence_label']}{ref}）")
            if reg.get("note") and registry_given(report):
                lines.append(f"   说明：{reg['note']}")
            if reg.get("missing_sections"):
                lines.append("   缺少登记信息：" + "、".join(reg["missing_sections"]) + "（附录 B b）")
            for warning in finding["warnings"]:
                lines.append(f"   注意：{warning}")
            for item in finding["evidence"][:6]:
                lines.append("   - " + _evidence_line(item))
            if len(finding["evidence"]) > 6:
                lines.append(f"   - （另有 {len(finding['evidence']) - 6} 条证据，见 JSON）")
    if report.get("registered_not_seen"):
        lines.append("")
        lines.append("登记表中有、但本次未发现：" + "、".join(f"{e['asset_id']}（{e.get('name') or ''}）" for e in report["registered_not_seen"]))
    lines.append("")
    lines.append("局限：")
    for item in report["limits"]:
        lines.append(f"  - {item}")
    return "\n".join(lines) + "\n"


def audit_event_for(report):
    """A summary-only audit event for audit_logger.save_audit_event: no command lines, paths or IPs."""
    from audit_logger import create_audit_event

    summary = report["summary"]
    status = "unregistered_found" if summary["unregistered"] or summary["incomplete"] else "all_registered"
    event = create_audit_event(agent_id="ai360-agent-discovery", tool_name="agent_discovery.scan",
                               resource=f"host:{report['host']['hostname']}", decision="report", executed=True, status=status)
    unregistered = sorted({f["finding_id"] for f in report["findings"] if f["registration"]["status"] != STATUS_REGISTERED})
    event["discovery"] = {
        "scanner_version": report["scanner"]["version"],
        "signatures_version": report["scanner"]["signatures_version"],
        "registry_sha256": (report.get("registry") or {}).get("sha256"),
        "total": summary["total"], "registered": summary["registered"], "unregistered": summary["unregistered"],
        "incomplete": summary["incomplete"], "unregistered_ids": unregistered[:50],
        "collectors": {k: v["status"] for k, v in report["collectors"].items()},
    }
    return scrub(event)


def write_audit(report, path):
    from audit_logger import save_audit_event

    event = audit_event_for(report)
    save_audit_event(event, path)
    return event


# ---------------------------------------------------------------------------
# 命令行
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(prog="agent_discovery", description="未审批智能体发现（只读、只报告；TC260-PG-20266A 附录 B d / 9 d）")
    parser.add_argument("--registry", help="资产登记表 JSON（附录 B b，管理员维护）")
    parser.add_argument("--signatures", help="特征库 JSON，默认使用仓库里的 agent_discovery_signatures.json")
    parser.add_argument("--json", action="store_true", help="输出 JSON 而不是中文文本")
    parser.add_argument("--output", help="把报告写到文件（文本或 JSON），否则打印到标准输出")
    parser.add_argument("--project-dir", action="append", default=None, help="额外检查的项目目录（可多次指定，默认当前目录）")
    parser.add_argument("--connections", action="store_true", help="检查到已知大模型 API 域名的连接（会做 DNS 解析）")
    parser.add_argument("--skip", action="append", default=[], choices=["processes", "ports", "mcp_configs", "extensions"], help="跳过某个采集器")
    parser.add_argument("--audit-jsonl", help="把一条不含命令行的摘要写入该 JSONL 审计文件（audit_logger 格式）")
    parser.add_argument("--fail-on-unregistered", action="store_true", help="发现未登记或登记不完整的项时以退出码 3 结束")
    parser.add_argument("--home", help="把另一个目录当作家目录检查（离线检查挂载的磁盘或测试用）")
    parser.add_argument("--proc-root", help="Linux：把另一个目录当作 /proc（离线检查或测试用）")
    return parser


def main(argv=None, env=None):
    args = build_parser().parse_args(argv)
    try:
        signatures = load_signatures(args.signatures)
        registry = load_registry(args.registry) if args.registry else None
    except (DiscoveryError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    if env is None:
        env = ScanEnvironment(home=args.home, proc_root=args.proc_root, project_dirs=args.project_dir)
    collectors = tuple(c for c in ("processes", "ports", "mcp_configs", "extensions") if c not in args.skip)
    report = scan(env, signatures, registry=registry, collectors=collectors, connections=args.connections)
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_text(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:
            sys.stdout.buffer.write(text.encode("utf-8"))
    if args.audit_jsonl:
        write_audit(report, args.audit_jsonl)
    if args.fail_on_unregistered and (report["summary"]["unregistered"] or report["summary"]["incomplete"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
