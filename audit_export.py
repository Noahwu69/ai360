"""AI 360 审计导出（哈希链）与校验工具。

只读地把 V3 SQLite 权威库中的审计相关表导出为 JSONL，每条记录带序号
``seq``、规范化 JSON ``canonical``、前一条的哈希 ``prev_hash`` 和本条哈希
``hash``，形成 SHA-256 哈希链；可选用 HMAC-SHA256 密钥让链成为“带密钥链”。

设计要点（详见 docs/audit-export.md）：

* 只读：以 ``mode=ro`` 打开数据库，在同一个读事务里完成结构校验、校验和
  核对和全部读取，不建表、不迁移、不修复、不改 schema。
* 规范化：记录先按固定规则序列化成 ``canonical`` 字符串再计算哈希；校验方
  只需对该字符串的 UTF-8 字节重新计算哈希，无需自己再做 JSON 规范化。
* 校验：``verify`` 能发现任一条记录被修改、删除、插入或重排，并报告第一个
  断点的 seq；还能把多个增量段串起来校验，或与当前数据库逐条比对。
* 增量：``--continue-from`` 以上一段清单的链头为锚点继续，并先核对上一段
  已导出的行在数据库中没有被删改。
* 不含敏感原文：导出前对每条记录做泄漏防护扫描（手机号、身份证号、令牌、
  私钥、合成受限标记等），发现即拒绝导出，报告只给位置不给内容。
* 输出：JSONL + 清单；可选 RFC 5424 Syslog 行和 OpenTelemetry 日志
  （OTLP/JSON 形状），只写文件或标准输出，默认不做任何网络发送。
* 停用前导出：``decommission`` 先做一致性备份，再从备份完整导出并校验。

这是原型工具：未加密钥的哈希链只能证明“与清单链头一致”，能重写整份文件和
清单的人也能重算整条链；请把链头哈希另行保存（纸面、工单、另一台机器），
或使用 HMAC 密钥。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Iterable, Iterator

FORMAT = "ai360.audit-export/1"
RECORD_VERSION = 1
CHAIN_DOMAIN = "ai360-audit-chain/v1"
MANIFEST_MAC_DOMAIN = b"ai360-audit-manifest/v1\n"
KEY_ID_DOMAIN = b"ai360-audit-key-id/v1"
GENESIS = "0" * 64
TOOL_VERSION = "1"
MIN_KEY_BYTES = 32
MAX_KEY_BYTES = 4096
MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
DEFAULT_KEY_ENV = "AI360_AUDIT_HMAC_KEY"
OTEL_BATCH = 512
SYSLOG_FACILITY_LOG_AUDIT = 13      # RFC 5424 表 1：log audit
SD_ID = "ai360@32473"                # 32473 是 RFC 5612 留作文档示例的企业号

# 固定导出顺序；schema_meta 只进入清单。
KNOWN_TABLES = (
    "security_events", "security_requests", "audit_records", "tool_result_receipts",
    "business_operations", "operation_attempts", "legacy_success_requests",
    "legacy_import_batches", "legacy_audit_records",
)
# 导出后仍可能被业务更新的列：不参与“已导出前缀”摘要和 --against-db 比对。
MUTABLE_COLUMNS = {"security_requests": frozenset({"state"})}
TIMESTAMP_COLUMNS = {
    "security_events": "recorded_at", "audit_records": "created_at",
    "tool_result_receipts": "created_at", "business_operations": "created_at",
    "operation_attempts": "recorded_at", "legacy_import_batches": "imported_at",
}
# 与 sqlite_store 中的哈希列一一对应：导出前核对，防止带着已被篡改的行出链。
CHECKSUM_COLUMNS = {
    "security_events": ("payload_json", "content_sha256"),
    "legacy_audit_records": ("body_json", "content_sha256"),
    "tool_result_receipts": ("receipt_json", "receipt_sha256"),
}
_SQL_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_WINDOWS_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)]
)


class AuditExportError(RuntimeError):
    """导出或校验无法可靠完成；调用方应视为失败。"""


class LeakGuardError(AuditExportError):
    """导出内容疑似含敏感原文；未写出任何文件。"""

    def __init__(self, findings):
        self.findings = findings
        super().__init__(f"泄漏防护拦截：发现 {len(findings)} 处疑似敏感原文，已中止导出")


# --------------------------------------------------------------------------
# 规范化与哈希
# --------------------------------------------------------------------------

def _reject_constant(name):
    raise ValueError("non-finite number")


def _strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def strict_loads(text: str) -> Any:
    """严格解析：拒绝重复键、NaN/Infinity。"""
    return json.loads(text, object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)


def canonical_json(value: Any) -> str:
    """规范化序列化：键按 Unicode 码点排序、无多余空白、UTF-8 原样输出非 ASCII。

    与 ``sqlite_store._json`` 的参数一致。字符串内的控制字符和换行按 JSON
    规则转义，因此结果总是一行。
    """
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False,
                          sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise AuditExportError("记录无法规范化为 JSON") from exc


def chain_message(prev_hash: str, seq: int, canonical: str) -> bytes:
    return (CHAIN_DOMAIN + "\n" + prev_hash + "\n" + str(seq) + "\n").encode("ascii") + canonical.encode("utf-8")


def chain_hash(prev_hash: str, seq: int, canonical: str, key: bytes | None = None) -> str:
    message = chain_message(prev_hash, seq, canonical)
    if key is None:
        return hashlib.sha256(message).hexdigest()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def key_id(key: bytes) -> str:
    """密钥指纹：用于区分“密钥不对”和“内容被改”，不泄露密钥本身。"""
    return hmac.new(key, KEY_ID_DOMAIN, hashlib.sha256).hexdigest()[:32]


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


# --------------------------------------------------------------------------
# 密钥
# --------------------------------------------------------------------------

def _check_key(raw: bytes) -> bytes:
    if not MIN_KEY_BYTES <= len(raw) <= MAX_KEY_BYTES:
        raise AuditExportError(f"HMAC 密钥长度需在 {MIN_KEY_BYTES}至{MAX_KEY_BYTES} 字节之间")
    return raw


def load_key(*, key_file: str | os.PathLike | None = None, key_env: str | None = None,
             warn: Callable[[str], None] | None = None) -> bytes | None:
    """从文件或环境变量读取 HMAC 密钥；两者都未指定时返回 None（无密钥链）。

    文件内容按字节读取，只去掉末尾一个换行（LF 或 CRLF）。密钥本身永不
    写入日志、清单或异常信息。
    """
    if key_file is not None and key_env is not None:
        raise AuditExportError("只能指定一种密钥来源：--key-file 或 --key-env")
    if key_file is not None:
        path = Path(key_file)
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise AuditExportError("密钥文件必须是普通文件")
            if info.st_size > MAX_KEY_BYTES + 2:
                raise AuditExportError("密钥文件过大")
            if os.name == "posix" and info.st_mode & 0o077 and warn is not None:
                warn("提示：密钥文件对同组或其他用户可读，建议 chmod 600")
            raw = path.read_bytes()
        except OSError as exc:
            raise AuditExportError("无法读取密钥文件") from None
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
        return _check_key(raw)
    if key_env is not None:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key_env):
            raise AuditExportError("环境变量名无效")
        value = os.environ.get(key_env)
        if not value:
            raise AuditExportError(f"环境变量 {key_env} 未设置或为空")
        return _check_key(value.encode("utf-8"))
    return None


# --------------------------------------------------------------------------
# 泄漏防护
# --------------------------------------------------------------------------

_MOBILE = re.compile(r"(?<![0-9A-Za-z])1[3-9][0-9]{9}(?![0-9A-Za-z])")
_RESIDENT = re.compile(r"(?<![0-9A-Za-z])[1-9][0-9]{16}[0-9Xx](?![0-9A-Za-z])")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63}(?![A-Za-z0-9-])")
_AWS_KEY = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")
_OPENAI_KEY = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")
_GITHUB_FALLBACK = re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})(?![A-Za-z0-9_])")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
# 身份类字段可能合法地是邮箱（如企业账号），邮箱类别在这些键上不拦截。
_IDENTITY_KEYS = frozenset({"principal_id", "first_principal_ref", "principal_ref", "agent_id", "id"})


def _resident_id_valid(text: str) -> bool:
    try:
        datetime.strptime(text[6:14], "%Y%m%d")
    except ValueError:
        return False
    total = sum(int(c) * w for c, w in zip(text[:17], _ID_WEIGHTS))
    return _ID_CHECK[total % 11] == text[17].upper()


def _restricted_marker() -> str:
    try:
        from m1_text_classification import RESTRICTED_MARKER
        return RESTRICTED_MARKER
    except Exception:  # 独立使用时保持同一取值
        return "ai360-synthetic-restricted"


def _project_detectors():
    """尽量复用项目自身的 DLP 识别函数；不可用时退回本模块的正则。"""
    detectors = []
    try:
        from m1_text_classification import contact_spans, github_token_spans
        detectors.append(("github_token", lambda s: bool(github_token_spans(s))))
        detectors.append(("contact_field", lambda s: bool(contact_spans(s, include_resident_id=True))))
    except Exception:
        pass
    return detectors


class LeakGuard:
    """逐条扫描导出记录中的字符串值；只报告位置与类别，绝不回显命中内容。"""

    def __init__(self, extra_detectors: Iterable[tuple[str, Callable[[str], bool]]] = ()):
        self.marker = _restricted_marker()
        self.detectors = _project_detectors() + list(extra_detectors)

    def categories(self, text: str, key: str | None) -> list[str]:
        found = []
        if self.marker in text:
            found.append("synthetic_restricted_marker")
        if _PRIVATE_KEY.search(text):
            found.append("private_key")
        if _MOBILE.search(text):
            found.append("cn_mobile")
        if any(_resident_id_valid(m.group(0)) for m in _RESIDENT.finditer(text)):
            found.append("cn_resident_id")
        if _GITHUB_FALLBACK.search(text):
            found.append("github_token")
        if _AWS_KEY.search(text):
            found.append("aws_access_key")
        if _OPENAI_KEY.search(text):
            found.append("api_secret_key")
        if key not in _IDENTITY_KEYS and _EMAIL.search(text):
            found.append("email")
        for name, detector in self.detectors:
            try:
                if name not in found and detector(text):
                    found.append(name)
            except Exception:
                found.append("detector_error")
        return found

    def scan(self, value: Any, path: str = "$", key: str | None = None) -> Iterator[tuple[str, str]]:
        if isinstance(value, str):
            for category in self.categories(value, key):
                yield path, category
            # 字符串里嵌套的 JSON（如 policy_snapshot）一并展开扫描。
            stripped = value.strip()
            if stripped[:1] in ("{", "[") and len(stripped) <= 1024 * 1024:
                try:
                    nested = strict_loads(stripped)
                except (ValueError, RecursionError):
                    return
                if isinstance(nested, (dict, list)):
                    yield from self.scan(nested, path + "<json>", key)
        elif isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str):
                    for category in self.categories(k, None):
                        yield path + ".<key>", category
                yield from self.scan(v, f"{path}.{k}" if _TABLE_NAME.fullmatch(str(k)) else f"{path}[?]", str(k))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from self.scan(item, f"{path}[{index}]", key)


# --------------------------------------------------------------------------
# 数据库读取
# --------------------------------------------------------------------------

def _open_readonly(db_path: Path) -> sqlite3.Connection:
    try:
        resolved = db_path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise AuditExportError("数据库文件不存在或不可访问") from None
    if not resolved.is_file():
        raise AuditExportError("数据库路径不是普通文件")
    try:
        # as_uri() 会对 #、?、%、空格和非 ASCII 字符做百分号编码，并正确处理 Windows 盘符。
        con = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True, timeout=10, isolation_level=None)
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA busy_timeout=10000")
    except sqlite3.Error as exc:
        raise AuditExportError("无法以只读方式打开数据库") from exc
    return con


def _value(v: Any) -> Any:
    if isinstance(v, bytes):
        return {"$blob_base64": base64.b64encode(v).decode("ascii")}
    if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
        raise AuditExportError("数据库含非有限浮点数")
    return v


def _table_columns(con: sqlite3.Connection, table: str) -> list[str]:
    return [row[1] for row in con.execute(f'PRAGMA table_xinfo("{table}")') if row[6] == 0]


def _tables_to_export(con: sqlite3.Connection) -> tuple[list[str], list[str]]:
    names = sorted(row[0] for row in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'") if not row[0].startswith("sqlite_"))
    extra, skipped = [], []
    for name in names:
        if name in KNOWN_TABLES or name == "schema_meta":
            continue
        sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()[0] or ""
        if not _TABLE_NAME.fullmatch(name) or "withoutrowid" in "".join(sql.lower().split()):
            skipped.append(name)
        else:
            extra.append(name)
    return [t for t in KNOWN_TABLES if t in names] + extra, skipped


class _Row:
    __slots__ = ("table", "rowid", "record", "canonical", "stable", "timestamp")


def _build_row(table: str, columns: list[str], raw: tuple, findings: list) -> _Row:
    rowid, values = raw[0], raw[1:]
    data = {}
    for column, value in zip(columns, values):
        value = _value(value)
        if column.endswith("_json") and isinstance(value, str):
            try:
                value = strict_loads(value)
            except (ValueError, RecursionError):
                findings.append({"table": table, "rowid": rowid, "issue": "JSON 列无法解析", "column": column})
                value = {"$unparsed_json_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
        data[column] = value
    check = CHECKSUM_COLUMNS.get(table)
    if check is not None:
        body_col, sum_col = check
        body = values[columns.index(body_col)]
        expected = values[columns.index(sum_col)]
        if not isinstance(body, str) or hashlib.sha256(body.encode("utf-8")).hexdigest() != expected:
            findings.append({"table": table, "rowid": rowid, "issue": "库内校验和与内容不一致", "column": body_col})
    row = _Row()
    row.table, row.rowid = table, rowid
    row.record = {"v": RECORD_VERSION, "table": table, "rowid": rowid, "row": data}
    row.canonical = canonical_json(row.record)
    mutable = MUTABLE_COLUMNS.get(table)
    if mutable:
        stable = dict(row.record, row={k: v for k, v in data.items() if k not in mutable})
        row.stable = canonical_json(stable)
    else:
        row.stable = row.canonical
    stamp_col = TIMESTAMP_COLUMNS.get(table)
    row.timestamp = data.get(stamp_col) if stamp_col else None
    return row


def _iter_rows(con: sqlite3.Connection, table: str, findings: list, *, after: int | None = None,
               upto: int | None = None) -> Iterator[_Row]:
    columns = _table_columns(con, table)
    sql = f'SELECT rowid,{",".join(chr(34) + c + chr(34) for c in columns)} FROM "{table}"'
    clauses, args = [], []
    if after is not None:
        clauses.append("rowid>?")
        args.append(after)
    if upto is not None:
        clauses.append("rowid<=?")
        args.append(upto)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY rowid"
    for raw in con.execute(sql, args):
        yield _build_row(table, columns, raw, findings)


def _validate_schema(con: sqlite3.Connection) -> int:
    try:
        version = con.execute("SELECT version FROM schema_meta").fetchall()
    except sqlite3.Error:
        raise AuditExportError("数据库缺少 schema_meta，不是 ai360 V3 权威库") from None
    if version != [(3,)]:
        raise AuditExportError("仅支持 V3 权威库（schema_meta.version=3）")
    try:
        from sqlite_store import SecurityStoreError, _validate_existing_v3
    except ImportError:  # pragma: no cover - 仓库内总是可用
        return 3
    try:
        _validate_existing_v3(con)
    except SecurityStoreError as exc:
        raise AuditExportError("权威库结构或完整性校验未通过：" + str(exc)) from None
    return 3


def _source_file_fingerprint(db_path: Path) -> dict:
    resolved = db_path.resolve()
    digest, size = _sha256_file(resolved)
    info = {"file_name": resolved.name, "file_sha256": digest, "file_bytes": size}
    wal = resolved.with_name(resolved.name + "-wal")
    if wal.is_file():
        info["wal_bytes"] = wal.stat().st_size
    return info


# --------------------------------------------------------------------------
# 清单
# --------------------------------------------------------------------------

def _safe_filename(name: Any) -> bool:
    """清单里只允许同目录下的普通文件名，跨平台一致（拒绝 Windows 盘符、UNC、保留名）。"""
    if type(name) is not str or not 1 <= len(name) <= 200:
        return False
    if any(c in name for c in '<>:"/\\|?*') or any(ord(c) < 32 for c in name):
        return False
    if name in (".", "..") or name.endswith((" ", ".")):
        return False
    win, posix = PureWindowsPath(name), PurePosixPath(name)
    if win.is_absolute() or win.drive or posix.is_absolute() or len(win.parts) != 1 or len(posix.parts) != 1:
        return False
    return name.split(".")[0].upper() not in _WINDOWS_RESERVED


def manifest_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _manifest_mac(manifest: dict, key: bytes) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_mac"}
    return hmac.new(key, MANIFEST_MAC_DOMAIN + canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def load_manifest(path: str | os.PathLike) -> tuple[dict, bytes]:
    p = Path(path)
    try:
        info = p.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
            raise AuditExportError("清单必须是不超过 4 MiB 的普通文件")
        raw = p.read_bytes()
    except OSError:
        raise AuditExportError("无法读取清单文件") from None
    try:
        manifest = strict_loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        raise AuditExportError("清单不是合法 JSON") from None
    if type(manifest) is not dict or manifest.get("format") != FORMAT:
        raise AuditExportError("清单格式不受支持")
    chain = manifest.get("chain")
    ok = (type(chain) is dict
          and chain.get("algorithm") in ("sha256", "hmac-sha256")
          and chain.get("domain") == CHAIN_DOMAIN
          and all(type(chain.get(k)) is int and chain.get(k) >= 0 for k in ("first_seq", "last_seq", "count"))
          and all(type(chain.get(k)) is str and _HEX64.fullmatch(chain.get(k)) for k in ("anchor_prev_hash", "head_hash"))
          and _safe_filename(manifest.get("records_file"))
          and type(manifest.get("records_sha256")) is str and _HEX64.fullmatch(manifest["records_sha256"])
          and type(manifest.get("source")) is dict and type(manifest["source"].get("tables")) is dict)
    if not ok:
        raise AuditExportError("清单字段缺失或取值无效")
    if chain["count"] and chain["last_seq"] - chain["first_seq"] + 1 != chain["count"]:
        raise AuditExportError("清单中的序号范围与条数不一致")
    if chain["count"] == 0 and chain["last_seq"] != chain["first_seq"] - 1:
        raise AuditExportError("空段的序号范围无效")
    if chain["first_seq"] < 1:
        raise AuditExportError("清单中的起始序号无效")
    if chain["count"] == 0 and chain["head_hash"] != chain["anchor_prev_hash"]:
        raise AuditExportError("空段的链头必须等于锚点")
    return manifest, raw


# --------------------------------------------------------------------------
# 导出
# --------------------------------------------------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    """RFC 3339 UTC（手工格式化，不依赖 strftime 的区域设置）。"""
    d = dt.astimezone(timezone.utc)
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}Z"


def _compact(dt: datetime) -> str:
    """文件名用的紧凑 UTC 时间，不含冒号（Windows 文件名不允许冒号）。"""
    d = dt.astimezone(timezone.utc)
    return f"{d.year:04d}{d.month:02d}{d.day:02d}T{d.hour:02d}{d.minute:02d}{d.second:02d}Z"


def _open_exclusive(path: Path):
    try:
        return path.open("xb")
    except FileExistsError:
        raise AuditExportError(f"输出文件已存在，拒绝覆盖：{path.name}") from None
    except OSError:
        raise AuditExportError(f"无法创建输出文件：{path.name}") from None


def _fsync(stream) -> None:
    stream.flush()
    os.fsync(stream.fileno())


def export_audit(db_path: str | os.PathLike, out_dir: str | os.PathLike, *, key: bytes | None = None,
                 continue_from: str | os.PathLike | None = None, leak_guard: str = "block",
                 allow_integrity_findings: bool = False, now: datetime | None = None,
                 name_prefix: str = "ai360-audit", extra_source: dict | None = None,
                 _guard: LeakGuard | None = None) -> dict:
    """只读导出全部审计表到 ``out_dir``；返回结果摘要（含清单路径）。

    失败时不留下任何部分文件。``leak_guard`` 取 ``block``（默认，发现即中止）、
    ``warn``（只在清单中记录位置）或 ``off``。
    """
    if leak_guard not in ("block", "warn", "off"):
        raise AuditExportError("leak_guard 只能是 block、warn 或 off")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name_prefix):
        raise AuditExportError("文件名前缀无效")
    db_path = Path(db_path)
    out = Path(out_dir)
    if not out.is_dir():
        raise AuditExportError("输出目录不存在，请先创建")
    if key is not None:
        _check_key(key)
    previous, previous_raw, prev_verified = None, None, None
    if continue_from is not None:
        previous, previous_raw = load_manifest(continue_from)
        prev_algorithm = previous["chain"]["algorithm"]
        if (prev_algorithm == "hmac-sha256") != (key is not None):
            raise AuditExportError("增量导出必须沿用上一段的链类型（同为带密钥或同为不带密钥）")
        if key is not None and previous["chain"].get("key_id") != key_id(key):
            raise AuditExportError("增量导出使用的密钥与上一段不一致")
        if key is not None and not hmac.compare_digest(str(previous.get("manifest_mac", "")), _manifest_mac(previous, key)):
            raise AuditExportError("上一段清单的 HMAC 不匹配，可能被改动")
        records_path = Path(continue_from).parent / previous["records_file"]
        if records_path.is_file():
            prev_verified = verify_segment(continue_from, key=key)
            if not prev_verified["ok"]:
                raise AuditExportError("上一段导出未通过校验，不能在其上继续："
                                       + (prev_verified.get("reason") or ""))
    guard = None if leak_guard == "off" else (_guard or LeakGuard())
    stamp = now.astimezone(timezone.utc).replace(microsecond=0) if now else _utc_now()
    start_seq = previous["chain"]["last_seq"] + 1 if previous else 1
    anchor = previous["chain"]["head_hash"] if previous else GENESIS
    prev_tables = previous["source"]["tables"] if previous else {}

    con = _open_readonly(db_path)
    findings: list[dict] = []
    leak_findings: list[dict] = []
    created: list[Path] = []
    try:
        con.execute("BEGIN")  # 一个读事务内完成全部读取，得到一致快照
        schema_version = _validate_schema(con)
        tables, skipped = _tables_to_export(con)
        for table in prev_tables:
            if table not in tables:
                raise AuditExportError(f"上一段导出的表 {table} 已不在数据库中")

        base = f"{name_prefix}-{_compact(stamp)}-{start_seq:010d}"
        records_path = out / (base + ".jsonl")
        manifest_path = out / (base + ".manifest.json")
        if manifest_path.exists():
            raise AuditExportError(f"输出文件已存在，拒绝覆盖：{manifest_path.name}")
        stream = _open_exclusive(records_path)
        created.append(records_path)
        file_digest = hashlib.sha256()
        logical = hashlib.sha256()
        seq, prev_hash, count, size = start_seq - 1, anchor, 0, 0
        table_info: dict[str, dict] = {}
        with stream:
            for table in tables:
                prior = prev_tables.get(table)
                prior_max = int(prior["max_rowid"]) if prior else 0
                t_digest, p_digest = hashlib.sha256(), hashlib.sha256()
                rows = exported = 0
                max_rowid = 0
                checked_prefix = prior is None
                for row in _iter_rows(con, table, findings):
                    rows += 1
                    max_rowid = row.rowid
                    line_stable = row.stable.encode("utf-8") + b"\n"
                    t_digest.update(line_stable)
                    logical.update(line_stable)
                    if row.rowid <= prior_max:
                        p_digest.update(line_stable)
                        continue
                    if not checked_prefix:
                        _check_prefix(table, prior, p_digest, rows - 1)
                        checked_prefix = True
                    if guard is not None:
                        for path, category in guard.scan(row.record["row"], "$.row"):
                            leak_findings.append({"seq": seq + 1, "table": table, "rowid": row.rowid,
                                                  "path": path, "category": category})
                        if leak_findings and leak_guard == "block":
                            continue  # 继续统计全部命中，但不再写出
                    seq += 1
                    digest = chain_hash(prev_hash, seq, row.canonical, key)
                    line = canonical_json({"seq": seq, "prev_hash": prev_hash, "hash": digest,
                                           "canonical": row.canonical}).encode("utf-8") + b"\n"
                    if not leak_findings or leak_guard != "block":
                        stream.write(line)
                        file_digest.update(line)
                        size += len(line)
                    prev_hash = digest
                    count += 1
                    exported += 1
                if not checked_prefix:
                    _check_prefix(table, prior, p_digest, rows)
                table_info[table] = {"rows": rows, "max_rowid": max_rowid,
                                     "digest": t_digest.hexdigest(), "exported": exported}
                if table in MUTABLE_COLUMNS:
                    table_info[table]["digest_excludes"] = sorted(MUTABLE_COLUMNS[table])
            if leak_findings and leak_guard == "block":
                raise LeakGuardError(leak_findings)
            if findings and not allow_integrity_findings:
                first = findings[0]
                raise AuditExportError(f"数据库完整性问题：表 {first['table']} rowid={first['rowid']} {first['issue']}"
                                       f"（共 {len(findings)} 处）；如需取证导出请加 --allow-integrity-findings")
            _fsync(stream)
        con.execute("COMMIT")

        source = {"schema_version": schema_version, "logical_sha256": logical.hexdigest(),
                  "tables": table_info, "skipped_tables": skipped}
        source.update(_source_file_fingerprint(db_path))
        if extra_source:
            source.update(extra_source)
        chain = {"algorithm": "hmac-sha256" if key is not None else "sha256", "domain": CHAIN_DOMAIN,
                 "anchor_prev_hash": anchor, "first_seq": start_seq,
                 "last_seq": seq if count else start_seq - 1, "count": count, "head_hash": prev_hash}
        if key is not None:
            chain["key_id"] = key_id(key)
        manifest = {
            "format": FORMAT, "tool": {"name": "audit_export.py", "version": TOOL_VERSION},
            "exported_at": _iso(stamp), "chain": chain,
            "records_file": records_path.name, "records_sha256": file_digest.hexdigest(), "records_bytes": size,
            "source": source,
            "previous": ({"manifest_file": Path(continue_from).name,
                          "manifest_sha256": hashlib.sha256(previous_raw).hexdigest(),
                          "head_hash": previous["chain"]["head_hash"],
                          "records_verified": prev_verified is not None} if previous else None),
            "leak_guard": {"mode": leak_guard, "findings": leak_findings},
            "integrity_findings": findings,
        }
        if key is not None:
            manifest["manifest_mac"] = _manifest_mac(manifest, key)
        with _open_exclusive(manifest_path) as mstream:
            created.append(manifest_path)
            mstream.write(manifest_bytes(manifest))
            _fsync(mstream)
        created.clear()
        return {"manifest": str(manifest_path), "records": str(records_path), "count": count,
                "first_seq": chain["first_seq"], "last_seq": chain["last_seq"], "head_hash": prev_hash,
                "algorithm": chain["algorithm"], "leak_findings": len(leak_findings),
                "integrity_findings": len(findings)}
    except sqlite3.Error as exc:
        raise AuditExportError("读取数据库失败") from exc
    finally:
        try:
            con.close()
        finally:
            for path in created:
                try:
                    path.unlink()
                except OSError:
                    pass


def _check_prefix(table: str, prior: dict, digest, rows: int) -> None:
    if rows != prior.get("rows") or digest.hexdigest() != prior.get("digest"):
        raise AuditExportError(f"表 {table} 中上一段已导出的行在数据库里被删除或改动，拒绝继续增量导出")


# --------------------------------------------------------------------------
# 校验
# --------------------------------------------------------------------------

def _break(result: dict, seq: int | None, reason: str) -> dict:
    result.update(ok=False, first_broken_seq=seq, reason=reason)
    return result


def iter_segment_lines(records_path: Path) -> Iterator[tuple[int, bytes]]:
    with records_path.open("rb") as stream:
        number = 0
        while True:
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            number += 1
            yield number, line


def verify_segment(manifest_path: str | os.PathLike, *, key: bytes | None = None,
                   on_record: Callable[[int, str, str, str], None] | None = None) -> dict:
    """校验一段导出：逐条重算哈希链，核对条数、链头和文件摘要。

    返回 ``{"ok": bool, "first_broken_seq": int|None, "reason": str|None, ...}``。
    ``on_record(seq, prev_hash, hash, canonical)`` 在每条验证通过的记录上回调。
    """
    manifest, _ = load_manifest(manifest_path)
    chain = manifest["chain"]
    result = {"ok": True, "manifest": str(manifest_path), "count": chain["count"],
              "first_seq": chain["first_seq"], "last_seq": chain["last_seq"], "head_hash": chain["head_hash"],
              "algorithm": chain["algorithm"], "first_broken_seq": None, "reason": None, "warnings": []}
    keyed = chain["algorithm"] == "hmac-sha256"
    if keyed and key is None:
        raise AuditExportError("该导出使用了 HMAC 密钥链，校验时必须提供同一密钥")
    if not keyed and key is not None:
        result["warnings"].append("该导出未使用密钥，已忽略提供的密钥")
        key = None
    if keyed:
        if chain.get("key_id") != key_id(key):
            raise AuditExportError("提供的密钥与导出时的密钥不一致，或清单中的 key_id 被改动")
        if not hmac.compare_digest(str(manifest.get("manifest_mac", "")), _manifest_mac(manifest, key)):
            return _break(result, None, "清单 HMAC 不匹配：清单被改动")
    records_path = Path(manifest_path).parent / manifest["records_file"]
    if not records_path.is_file():
        return _break(result, chain["first_seq"] if chain["count"] else None, "记录文件缺失")
    expected_seq, prev = chain["first_seq"], chain["anchor_prev_hash"]
    file_digest = hashlib.sha256()
    seen = 0
    line_keys = {"seq", "prev_hash", "hash", "canonical"}
    for number, line in iter_segment_lines(records_path):
        file_digest.update(line)
        if len(line) > MAX_LINE_BYTES:
            return _break(result, expected_seq, f"第 {number} 行过长")
        if not line.endswith(b"\n"):
            return _break(result, expected_seq, f"第 {number} 行不完整（文件被截断）")
        body = line[:-1]
        crlf = body.endswith(b"\r")
        if crlf:
            body = body[:-1]
        try:
            item = strict_loads(body.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            return _break(result, expected_seq, f"第 {number} 行不是合法 JSON")
        if (type(item) is not dict or set(item) != line_keys or type(item["seq"]) is not int
                or type(item["canonical"]) is not str
                or not all(type(item[k]) is str and _HEX64.fullmatch(item[k]) for k in ("prev_hash", "hash"))):
            return _break(result, expected_seq, f"第 {number} 行字段无效")
        seq = item["seq"]
        if seq > expected_seq:
            return _break(result, expected_seq, f"缺少 seq={expected_seq}（记录被删除），下一条为 seq={seq}")
        if seq < expected_seq:
            return _break(result, expected_seq, f"在 seq={expected_seq} 处出现 seq={seq}（记录重复、插入或顺序被打乱）")
        if item["prev_hash"] != prev:
            return _break(result, seq, "prev_hash 与前一条哈希不衔接（记录被插入、删除或重排）")
        if not hmac.compare_digest(chain_hash(prev, seq, item["canonical"], key), item["hash"]):
            return _break(result, seq, "哈希不匹配（记录内容被修改）")
        try:
            record = strict_loads(item["canonical"])
        except (ValueError, RecursionError):
            return _break(result, seq, "canonical 不是合法 JSON")
        if (type(record) is not dict or record.get("v") != RECORD_VERSION or type(record.get("table")) is not str
                or type(record.get("rowid")) is not int or type(record.get("row")) is not dict
                or canonical_json(record) != item["canonical"]):
            return _break(result, seq, "canonical 不符合规范化格式")
        if crlf and not result["warnings"]:
            result["warnings"].append("记录文件的换行被转换为 CRLF")
        if on_record is not None:
            on_record(seq, prev, item["hash"], item["canonical"])
        prev = item["hash"]
        expected_seq += 1
        seen += 1
    if seen < chain["count"]:
        return _break(result, expected_seq, f"记录少于清单所述（{seen}/{chain['count']}），末尾记录被删除")
    if seen > chain["count"] or (chain["count"] and expected_seq - 1 != chain["last_seq"]):
        return _break(result, chain["last_seq"] + 1, "记录多于清单所述（末尾被追加）")
    if prev != chain["head_hash"]:
        return _break(result, chain["last_seq"] if chain["count"] else None, "末条哈希与清单链头不一致")
    if file_digest.hexdigest() != manifest["records_sha256"]:
        return _break(result, None, "逐条哈希链完整，但记录文件字节与清单摘要不一致（如换行符被转换）")
    return result


def verify_chain(manifest_paths: list[str | os.PathLike], *, key: bytes | None = None) -> dict:
    """依次校验多个增量段，并核对段与段之间的锚点、序号和清单摘要。"""
    if not manifest_paths:
        raise AuditExportError("至少需要一个清单")
    segments = []
    previous_manifest, previous_raw = None, None
    for path in manifest_paths:
        manifest, raw = load_manifest(path)
        if previous_manifest is not None:
            link = manifest.get("previous")
            pchain, chain = previous_manifest["chain"], manifest["chain"]
            expected_first = pchain["last_seq"] + 1
            if (type(link) is not dict or link.get("head_hash") != pchain["head_hash"]
                    or chain["anchor_prev_hash"] != pchain["head_hash"] or chain["first_seq"] != expected_first):
                return {"ok": False, "segments": segments, "first_broken_seq": chain["first_seq"],
                        "reason": f"{Path(path).name} 与上一段的链头或序号不衔接"}
            if link.get("manifest_sha256") != hashlib.sha256(previous_raw).hexdigest():
                return {"ok": False, "segments": segments, "first_broken_seq": chain["first_seq"],
                        "reason": f"{Path(path).name} 记录的上一段清单摘要不一致（上一段清单被改动或替换）"}
        result = verify_segment(path, key=key)
        segments.append(result)
        if not result["ok"]:
            return {"ok": False, "segments": segments, "first_broken_seq": result["first_broken_seq"],
                    "reason": f"{Path(path).name}：{result['reason']}"}
        previous_manifest, previous_raw = manifest, raw
    last = segments[-1]
    return {"ok": True, "segments": segments, "first_broken_seq": None, "reason": None,
            "head_hash": last["head_hash"], "total": sum(s["count"] for s in segments)}


def verify_against_db(manifest_paths: list[str | os.PathLike], db_path: str | os.PathLike, *,
                      key: bytes | None = None) -> dict:
    """先校验导出链，再逐条与当前数据库比对（忽略可变列），发现导出后库内的删改。"""
    chain_result = verify_chain(manifest_paths, key=key)
    if not chain_result["ok"]:
        return chain_result
    con = _open_readonly(Path(db_path))
    mismatch: dict = {}
    try:
        con.execute("BEGIN")
        _validate_schema(con)
        columns_cache: dict[str, list[str]] = {}
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        def compare(seq, prev, digest, canonical):
            if mismatch:
                return
            record = json.loads(canonical)
            table, rowid = record["table"], record["rowid"]
            if table not in tables or not _TABLE_NAME.fullmatch(table):
                mismatch.update(seq=seq, reason=f"数据库中已没有表 {table}")
                return
            columns = columns_cache.setdefault(table, _table_columns(con, table))
            cols = ",".join('"' + c + '"' for c in columns)
            raw = con.execute(f'SELECT rowid,{cols} FROM "{table}" WHERE rowid=?', (rowid,)).fetchone()
            if raw is None:
                mismatch.update(seq=seq, reason=f"数据库中 {table} rowid={rowid} 已被删除")
                return
            current = _build_row(table, columns, raw, [])
            mutable = MUTABLE_COLUMNS.get(table)
            exported = record if not mutable else dict(record, row={k: v for k, v in record["row"].items()
                                                                  if k not in mutable})
            if canonical_json(exported) != current.stable:
                mismatch.update(seq=seq, reason=f"数据库中 {table} rowid={rowid} 与导出时不一致（导出后被改动）")

        for path in manifest_paths:
            verify_segment(path, key=key, on_record=compare)
            if mismatch:
                break
        con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise AuditExportError("读取数据库失败") from exc
    finally:
        con.close()
    if mismatch:
        return dict(chain_result, ok=False, first_broken_seq=mismatch["seq"], reason=mismatch["reason"])
    return dict(chain_result, against_db=True)


# --------------------------------------------------------------------------
# Syslog（RFC 5424）与 OpenTelemetry（OTLP/JSON）渲染
# --------------------------------------------------------------------------

def _severity(record: dict) -> tuple[int, int, str]:
    """返回 (syslog 严重级, OTel severityNumber, OTel severityText)。"""
    row = record.get("row", {})
    if record.get("table") == "audit_records":
        action = row.get("action")
        details = row.get("details_json") if isinstance(row.get("details_json"), dict) else {}
        if action in ("FAILED", "UNKNOWN", "RECOVERED_UNKNOWN"):
            return 3, 17, "ERROR"
        if action in ("REJECTED_PRE_REQUEST", "OPERATION_CONFLICT", "OPERATION_DUPLICATE"):
            return 4, 13, "WARN"
        if action == "DECIDED" and details.get("decision") in ("deny", "review", "restrict"):
            return 4, 13, "WARN"
    return 6, 9, "INFO"


def _event_time(record: dict) -> datetime | None:
    column = TIMESTAMP_COLUMNS.get(record.get("table"))
    value = record.get("row", {}).get(column) if column else None
    if type(value) is not str:
        return None
    match = _SQL_TIME.fullmatch(value)
    if not match:
        return None
    try:
        return datetime(*map(int, match.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None


def _sd_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _msgid(record: dict) -> str:
    action = record.get("row", {}).get("action") if record.get("table") == "audit_records" else None
    text = action if isinstance(action, str) else record.get("table", "-")
    text = re.sub(r"[^\x21-\x7e]", "_", text)[:32]
    return text or "-"


def syslog_line(seq: int, prev: str, digest: str, canonical: str, *, hostname: str = "-",
                app_name: str = "ai360") -> str:
    """RFC 5424 一行：<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] BOM+MSG。"""
    record = json.loads(canonical)
    severity, _, _ = _severity(record)
    when = _event_time(record)
    timestamp = _iso(when) if when else "-"
    sd = (f'[{SD_ID} seq="{seq}" table="{_sd_escape(str(record.get("table")))}" '
          f'rowid="{record.get("rowid")}" hash="{digest}" prev="{prev}"]')
    return (f"<{SYSLOG_FACILITY_LOG_AUDIT * 8 + severity}>1 {timestamp} {hostname} {app_name} - "
            f"{_msgid(record)} {sd} \ufeff{canonical}")


def _otel_record(seq: int, prev: str, digest: str, canonical: str, observed_ns: str) -> dict:
    record = json.loads(canonical)
    _, number, text = _severity(record)
    when = _event_time(record)
    attributes = [
        {"key": "ai360.audit.seq", "value": {"intValue": str(seq)}},
        {"key": "ai360.audit.table", "value": {"stringValue": str(record.get("table"))}},
        {"key": "ai360.audit.rowid", "value": {"intValue": str(record.get("rowid"))}},
        {"key": "ai360.audit.hash", "value": {"stringValue": digest}},
        {"key": "ai360.audit.prev_hash", "value": {"stringValue": prev}},
    ]
    row = record.get("row", {})
    for name in ("action", "request_id", "event_id", "event_type"):
        if isinstance(row.get(name), str):
            attributes.append({"key": f"ai360.audit.{name}", "value": {"stringValue": row[name]}})
    item = {"observedTimeUnixNano": observed_ns, "severityNumber": number, "severityText": text,
            "body": {"stringValue": canonical}, "attributes": attributes}
    if when is not None:
        item["timeUnixNano"] = str(int(when.timestamp()) * 1_000_000_000)
    return item


def _otel_request(records: list[dict]) -> dict:
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "ai360"}}]},
        "scopeLogs": [{"scope": {"name": "ai360.audit_export", "version": TOOL_VERSION},
                       "logRecords": records}],
    }]}


def render(manifest_paths: list[str | os.PathLike], fmt: str, output, *, key: bytes | None = None,
           hostname: str = "-", now: datetime | None = None) -> int:
    """先校验，再把记录渲染成 Syslog 行或 OTLP/JSON 行写入 ``output``（文本流）。

    OTLP/JSON 输出为“每行一个 ExportLogsServiceRequest”（与 OpenTelemetry
    Collector 的 otlpjsonfile 接收器格式一致），每行最多 512 条日志。
    """
    if fmt not in ("syslog", "otel"):
        raise AuditExportError("格式只能是 syslog 或 otel")
    if hostname != "-" and not re.fullmatch(r"[\x21-\x7e]{1,255}", hostname):
        raise AuditExportError("Syslog 主机名只能是 1至255 个可打印 ASCII 字符")
    checked = verify_chain(list(manifest_paths), key=key)
    if not checked["ok"]:
        raise AuditExportError(f"导出未通过校验，拒绝渲染：{checked['reason']}")
    observed = str(int((now or _utc_now()).timestamp()) * 1_000_000_000)
    written = 0
    batch: list[dict] = []

    def flush():
        if batch:
            output.write(canonical_json(_otel_request(batch)) + "\n")
            batch.clear()

    def emit(seq, prev, digest, canonical):
        nonlocal written
        if fmt == "syslog":
            output.write(syslog_line(seq, prev, digest, canonical, hostname=hostname) + "\n")
        else:
            batch.append(_otel_record(seq, prev, digest, canonical, observed))
            if len(batch) >= OTEL_BATCH:
                flush()
        written += 1

    for path in manifest_paths:
        result = verify_segment(path, key=key, on_record=emit)
        if not result["ok"]:  # 文件在两次读取之间被改动
            raise AuditExportError(f"渲染过程中校验失败：{result['reason']}")
    flush()
    return written


def _render_to(target: str, manifest_paths, fmt, *, key, hostname, now=None) -> int:
    if target == "-":
        sys.stdout.flush()
        stream = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n", write_through=True)
        try:
            return render(manifest_paths, fmt, stream, key=key, hostname=hostname, now=now)
        finally:
            stream.detach()
    path = Path(target)
    try:
        handle = path.open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise AuditExportError(f"输出文件已存在，拒绝覆盖：{path.name}") from None
    except OSError:
        raise AuditExportError(f"无法创建输出文件：{path.name}") from None
    ok = False
    try:
        with handle:
            count = render(manifest_paths, fmt, handle, key=key, hostname=hostname, now=now)
            handle.flush()
            os.fsync(handle.fileno())
        ok = True
        return count
    finally:
        if not ok:
            try:
                path.unlink()
            except OSError:
                pass


# --------------------------------------------------------------------------
# 停用前导出（TC260 指引第 10 章）
# --------------------------------------------------------------------------

def decommission_export(db_path: str | os.PathLike, out_dir: str | os.PathLike, *, workers_stopped: bool = False,
                        key: bytes | None = None, now: datetime | None = None) -> dict:
    """停用前导出：一致性备份 → 从备份完整导出 → 校验导出 → 与备份逐条比对 → 写说明。

    不删除、不修改源库；撤销凭证等后续步骤只写进说明清单，由操作者执行。
    """
    if workers_stopped is not True:
        raise AuditExportError("请先停止所有使用该数据库的 Agent、网关和演示进程，再加 --confirm-workers-stopped")
    out = Path(out_dir)
    if not out.is_dir():
        raise AuditExportError("输出目录不存在，请先创建")
    stamp = now.astimezone(timezone.utc).replace(microsecond=0) if now else _utc_now()
    backup = out / f"ai360-backup-{_compact(stamp)}.sqlite3"
    if backup.exists():
        raise AuditExportError(f"备份文件已存在，拒绝覆盖：{backup.name}")
    source = _open_readonly(Path(db_path))
    created = [backup]
    try:
        if source.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise AuditExportError("源库 integrity_check 未通过")
        with closing(sqlite3.connect(str(backup), isolation_level=None)) as target:
            source.backup(target)
            # 备份单文件化：不依赖 -wal/-shm，便于只读打开和离线归档。
            target.execute("PRAGMA journal_mode=DELETE")
        with closing(sqlite3.connect(backup.resolve().as_uri() + "?mode=ro", uri=True)) as check:
            if check.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise AuditExportError("备份 integrity_check 未通过")
        backup_sha, backup_bytes = _sha256_file(backup)
        result = export_audit(backup, out, key=key, now=stamp, name_prefix="ai360-decommission",
                              extra_source={"decommission": {"source_file_name": Path(db_path).name,
                                                             "backup_file": backup.name,
                                                             "backup_sha256": backup_sha,
                                                             "backup_bytes": backup_bytes}})
        created += [Path(result["manifest"]), Path(result["records"])]
        checked = verify_against_db([result["manifest"]], backup, key=key)
        if not checked["ok"]:
            raise AuditExportError("停用前导出校验失败：" + checked["reason"])
        report_path = out / f"ai360-decommission-{_compact(stamp)}.README.txt"
        report = "\n".join([
            "AI 360 停用前导出说明",
            "",
            f"导出时间（UTC）：{_iso(stamp)}",
            f"源数据库：{Path(db_path).name}（未被修改）",
            f"一致性备份：{backup.name}  SHA-256 {backup_sha}",
            f"审计导出：{Path(result['records']).name}，共 {result['count']} 条",
            f"清单：{Path(result['manifest']).name}",
            f"链类型：{result['algorithm']}",
            f"链头哈希：{result['head_hash']}",
            "",
            "已完成：备份 integrity_check、导出哈希链校验、导出与备份逐条比对。",
            "",
            "请操作者继续完成（TC260 指引第 10 章）：",
            "  [ ] 把链头哈希抄录到工单或另一台机器（未加密钥时这是唯一的外部锚点）",
            "  [ ] 把备份、导出与清单复制到受控的离线介质，并再次运行 verify",
            "  [ ] 撤销该 Agent 使用的 API 密钥、令牌等凭证（10 c）",
            "  [ ] 确认主程序与后台进程均已停止（10 a），再按制度清理会话记录、配置与日志",
            "",
            "复核命令：python audit_export.py verify " + Path(result["manifest"]).name
            + (" --key-file <密钥文件>" if key is not None else ""),
            "",
        ])
        with _open_exclusive(report_path) as stream:
            created.append(report_path)
            stream.write(report.encode("utf-8"))
            _fsync(stream)
        created.clear()
        return dict(result, backup=str(backup), backup_sha256=backup_sha, report=str(report_path))
    finally:
        source.close()
        for path in created:
            try:
                path.unlink()
            except OSError:
                pass


# --------------------------------------------------------------------------
# 命令行
# --------------------------------------------------------------------------

def _add_key_options(parser):
    group = parser.add_argument_group("HMAC 密钥（可选，二选一；密钥不会被打印或写入清单）")
    group.add_argument("--key-file", help="密钥文件路径（至少 32 字节）")
    group.add_argument("--key-env", nargs="?", const=DEFAULT_KEY_ENV, metavar="变量名",
                       help=f"从环境变量读取密钥（不写变量名时为 {DEFAULT_KEY_ENV}）")


def _key_from(args) -> bytes | None:
    return load_key(key_file=args.key_file, key_env=args.key_env,
                    warn=lambda m: print(m, file=sys.stderr))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_export.py",
        description="AI 360 审计导出（SHA-256 哈希链）与校验。只读访问数据库，默认不做任何网络发送。")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("export", help="导出全部审计表为带哈希链的 JSONL 与清单")
    p.add_argument("--db", required=True, help="V3 SQLite 权威库路径")
    p.add_argument("--out", required=True, help="输出目录（需已存在；不会覆盖已有文件）")
    p.add_argument("--continue-from", metavar="上一段清单", help="增量导出：以上一段清单的链头为锚点继续")
    p.add_argument("--leak-guard", choices=("block", "warn", "off"), default="block",
                   help="泄漏防护：block 发现疑似敏感原文即中止（默认）；warn 只记录位置；off 关闭")
    p.add_argument("--allow-integrity-findings", action="store_true",
                   help="库内校验和不一致时仍导出（取证用），问题写入清单")
    p.add_argument("--syslog", metavar="文件或-", help="另外输出 RFC 5424 Syslog 行到文件或标准输出（-）")
    p.add_argument("--otel", metavar="文件或-", help="另外输出 OTLP/JSON 日志到文件或标准输出（-）")
    p.add_argument("--syslog-hostname", default="-", help="Syslog HOSTNAME 字段（默认 -，不暴露主机名）")
    _add_key_options(p)

    v = sub.add_parser("verify", help="校验一段或多段导出；可选与当前数据库逐条比对")
    v.add_argument("manifests", nargs="+", help="清单文件；多段时按导出先后顺序给出")
    v.add_argument("--against-db", metavar="数据库", help="再与该数据库逐条比对（发现导出后库内删改）")
    v.add_argument("--json", action="store_true", help="以 JSON 输出校验结果")
    _add_key_options(v)

    r = sub.add_parser("render", help="校验后把导出渲染为 Syslog 或 OTLP/JSON（只写文件或标准输出）")
    r.add_argument("manifests", nargs="+")
    r.add_argument("--format", choices=("syslog", "otel"), required=True)
    r.add_argument("--out", required=True, metavar="文件或-")
    r.add_argument("--syslog-hostname", default="-")
    _add_key_options(r)

    d = sub.add_parser("decommission", help="停用前导出：一致性备份 + 完整导出 + 校验 + 说明清单")
    d.add_argument("--db", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--confirm-workers-stopped", action="store_true",
                   help="确认已停止所有使用该数据库的进程（必填）")
    _add_key_options(d)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    out = sys.stderr
    try:
        if args.command == "export":
            if args.syslog == "-" and args.otel == "-":
                raise AuditExportError("--syslog 与 --otel 不能同时输出到标准输出")
            key = _key_from(args)
            result = export_audit(args.db, args.out, key=key, continue_from=args.continue_from,
                                  leak_guard=args.leak_guard,
                                  allow_integrity_findings=args.allow_integrity_findings)
            print(f"已导出 {result['count']} 条（seq {result['first_seq']}至{result['last_seq']}），"
                  f"链类型 {result['algorithm']}", file=out)
            print(f"链头哈希：{result['head_hash']}", file=out)
            print(f"清单：{result['manifest']}", file=out)
            if result["leak_findings"]:
                print(f"警告：泄漏防护记录了 {result['leak_findings']} 处疑似敏感内容，详见清单", file=out)
            for fmt, target in (("syslog", args.syslog), ("otel", args.otel)):
                if target:
                    n = _render_to(target, [result["manifest"]], fmt, key=key, hostname=args.syslog_hostname)
                    print(f"{fmt} 输出 {n} 条", file=out)
            return 0
        if args.command == "verify":
            key = _key_from(args)
            if args.against_db:
                result = verify_against_db(args.manifests, args.against_db, key=key)
            else:
                result = verify_chain(args.manifests, key=key)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            elif result["ok"]:
                print(f"校验通过：{len(result['segments'])} 段，共 {result['total']} 条，链头 {result['head_hash']}"
                      + ("；与数据库逐条一致" if result.get("against_db") else ""), file=out)
                for seg in result["segments"]:
                    for warning in seg.get("warnings", []):
                        print("提示：" + warning, file=out)
            else:
                where = f"首个断点 seq={result['first_broken_seq']}" if result["first_broken_seq"] is not None else "断点"
                print(f"校验失败：{where}；{result['reason']}", file=out)
            return 0 if result["ok"] else 1
        if args.command == "render":
            key = _key_from(args)
            n = _render_to(args.out, args.manifests, args.format, key=key, hostname=args.syslog_hostname)
            print(f"已渲染 {n} 条（{args.format}）", file=out)
            return 0
        if args.command == "decommission":
            key = _key_from(args)
            result = decommission_export(args.db, args.out, workers_stopped=args.confirm_workers_stopped, key=key)
            print(f"停用前导出完成：{result['count']} 条，链头 {result['head_hash']}", file=out)
            print(f"备份：{result['backup']}", file=out)
            print(f"说明清单：{result['report']}", file=out)
            return 0
    except LeakGuardError as exc:
        print(str(exc), file=out)
        for item in exc.findings[:20]:
            print(f"  seq={item['seq']} 表={item['table']} rowid={item['rowid']} 位置={item['path']} 类别={item['category']}",
                  file=out)
        print("未写出任何文件。确认这些内容可以出库后，可用 --leak-guard warn 导出并在清单中留痕。", file=out)
        return 3
    except AuditExportError as exc:
        print("错误：" + str(exc), file=out)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
