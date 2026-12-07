"""Core 0.3 local simulation SQLite state and offline recovery.

The database stores execution claims, not an unforgeable permission token.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager, closing
from pathlib import Path
from typing import Any

from behavior_event import BehaviorEvent, validate_event
from event_registry import EventRegistry, create_default_registry
from result_receipt import canonical_receipt, receipt_digest

DB_SCHEMA_VERSION = 3
C2_SCHEMA_VERSION = 2
LEGACY_SCHEMA_VERSION = 1
MAX_RESULTS = 100
DECISIONS = frozenset({"allow", "deny", "review", "restrict"})
TERMINAL = frozenset({"BLOCKED", "SUCCEEDED", "FAILED", "UNKNOWN"})


class SecurityStoreError(RuntimeError):
    """Persistence cannot be trusted; caller must fail closed."""


class DuplicateRecordError(SecurityStoreError):
    """A primary identifier was already used (including different content)."""


class InvalidTransitionError(SecurityStoreError):
    """An illegal state transition was requested."""


def _json(obj: Any) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError) as exc:
        raise SecurityStoreError("invalid JSON document") from exc


def _id(text: str) -> str:
    if not isinstance(text, str) or not text or len(text) > 128 or any(c.isspace() for c in text):
        raise SecurityStoreError("invalid identifier")
    return text


# Core 0.4-R6.1: authority schema contract for an already existing V3 DB.
# Compare actual SQLite-enforced constraints instead of trusting version=3 alone.
# Names and shapes are taken from the existing V3 CREATE TABLE statements above/below;
# no database migrations or automatic repair are performed by this validator.
_V3_COLUMNS = {
    "schema_meta": (("version", "INTEGER", 1, 0),),
    "security_events": (
        ("event_id", "TEXT", 0, 1), ("event_type", "TEXT", 1, 0),
        ("correlation_id", "TEXT", 0, 0), ("payload_json", "TEXT", 1, 0),
        ("content_sha256", "TEXT", 1, 0), ("recorded_at", "TEXT", 1, 0),
    ),
    "security_requests": (
        ("request_id", "TEXT", 0, 1), ("event_id", "TEXT", 0, 0),
        ("input_sha256", "TEXT", 1, 0), ("decision", "TEXT", 1, 0),
        ("state", "TEXT", 1, 0),
    ),
    "audit_records": (
        ("audit_id", "INTEGER", 0, 1), ("request_id", "TEXT", 0, 0),
        ("event_id", "TEXT", 0, 0), ("action", "TEXT", 1, 0),
        ("details_json", "TEXT", 1, 0), ("created_at", "TEXT", 1, 0),
    ),
    "tool_result_receipts": (
        ("request_id", "TEXT", 0, 1), ("receipt_version", "INTEGER", 1, 0),
        ("receipt_json", "TEXT", 1, 0), ("receipt_sha256", "TEXT", 1, 0),
        ("created_at", "TEXT", 1, 0),
    ),
    "legacy_success_requests": (("request_id", "TEXT", 0, 1),),
    "business_operations": (
        ("scope_id", "TEXT", 1, 1), ("operation_id", "TEXT", 1, 2),
        ("operation_kind", "TEXT", 1, 0), ("fingerprint_version", "INTEGER", 1, 0),
        ("parameter_sha256", "TEXT", 1, 0), ("leader_request_id", "TEXT", 1, 0),
        ("first_principal_ref", "TEXT", 1, 0), ("created_at", "TEXT", 1, 0),
    ),
    "operation_attempts": (
        ("attempt_request_id", "TEXT", 0, 1), ("scope_id", "TEXT", 1, 0),
        ("operation_id", "TEXT", 1, 0), ("principal_ref", "TEXT", 1, 0),
        ("disposition", "TEXT", 1, 0), ("recorded_at", "TEXT", 1, 0),
    ),
    "legacy_import_batches": (
        ("source_key", "TEXT", 0, 1), ("event_sha256", "TEXT", 1, 0),
        ("audit_sha256", "TEXT", 1, 0), ("event_count", "INTEGER", 1, 0),
        ("audit_count", "INTEGER", 1, 0), ("imported_at", "TEXT", 1, 0),
    ),
    "legacy_audit_records": (
        ("source_key", "TEXT", 1, 1), ("line_number", "INTEGER", 1, 2),
        ("request_id", "TEXT", 0, 0), ("event_id", "TEXT", 0, 0),
        ("correlation_id", "TEXT", 0, 0), ("body_json", "TEXT", 1, 0),
        ("content_sha256", "TEXT", 1, 0),
    ),
}

# Unique indexes include SQLite-created PRIMARY KEY indexes for non-INTEGER keys.
# The special INTEGER PRIMARY KEY on audit_records is validated as a column PK.
_V3_UNIQUE = {
    "schema_meta": set(),
    "security_events": {(("event_id",), "pk")},
    "security_requests": {(("request_id",), "pk"), (("event_id",), "u")},
    "audit_records": set(),
    "tool_result_receipts": {(("request_id",), "pk")},
    "legacy_success_requests": {(("request_id",), "pk")},
    "business_operations": {
        (("scope_id", "operation_id"), "pk"), (("leader_request_id",), "u"),
    },
    "operation_attempts": {(("attempt_request_id",), "pk")},
    "legacy_import_batches": {(("source_key",), "pk")},
    "legacy_audit_records": {(("source_key", "line_number"), "pk")},
}
_V3_FKS = {
    "security_requests": {("security_events", (("event_id", "event_id"),))},
    "audit_records": {
        ("security_requests", (("request_id", "request_id"),)),
        ("security_events", (("event_id", "event_id"),)),
    },
    "tool_result_receipts": {("security_requests", (("request_id", "request_id"),))},
    "legacy_success_requests": {("security_requests", (("request_id", "request_id"),))},
    "business_operations": {("security_requests", (("leader_request_id", "request_id"),))},
    "operation_attempts": {
        ("security_requests", (("attempt_request_id", "request_id"),)),
        ("business_operations", (("scope_id", "scope_id"), ("operation_id", "operation_id"))),
    },
    "legacy_audit_records": {("legacy_import_batches", (("source_key", "source_key"),))},
}
_V3_NON_UNIQUE_INDEXES = {
    "security_events": {"ix_events_correlation": ("correlation_id",)},
    "operation_attempts": {"ix_operation_attempts_key": ("scope_id", "operation_id")},
}
_V3_CHECKS = {
    "security_requests": (
        "check(decisionin('allow','deny','review','restrict'))",
        "check(statein('blocked','ready','executing','succeeded','failed','unknown'))",
    ),
    "tool_result_receipts": (
        "check(receipt_version=1)", "check(length(receipt_json)<=512)",
        "check(length(receipt_sha256)=64)",
    ),
    "business_operations": (
        "check(fingerprint_version=1)", "check(length(parameter_sha256)=64)",
    ),
    "operation_attempts": ("check(dispositionin('leader','duplicate','conflict'))",),
    "legacy_audit_records": ("deferrableinitiallydeferred",),
}
_V3_TIMESTAMP_COLUMNS = {
    ("security_events", "recorded_at"), ("audit_records", "created_at"),
    ("tool_result_receipts", "created_at"), ("business_operations", "created_at"),
    ("operation_attempts", "recorded_at"), ("legacy_import_batches", "imported_at"),
}


def _validate_existing_v3(con: sqlite3.Connection) -> None:
    """Reject malformed V3 authority metadata and integrity violations before DDL.

    This runs only during explicit initialize(), not on every request; the
    current process-local prototype cannot stop OS-level direct DB tampering.
    """
    tables = {name: sql for name, sql in con.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='table'"
    ) if not name.startswith('sqlite_')}
    if not _V3_COLUMNS.keys() <= tables.keys():
        raise SecurityStoreError('incomplete V3 authority schema')

    for table, expected in _V3_COLUMNS.items():
        # Static manifest names only. Hidden/generated columns are disallowed.
        rows = con.execute(f'PRAGMA table_xinfo("{table}")').fetchall()
        actual = tuple((r[1], str(r[2]).upper(), r[3], r[5]) for r in rows if r[6] == 0)
        if actual != expected or any(r[6] != 0 for r in rows):
            raise SecurityStoreError('V3 authority column contract mismatch: ' + table)
        for r in rows:
            default = r[4]
            expected_default = 'CURRENT_TIMESTAMP' if (table, r[1]) in _V3_TIMESTAMP_COLUMNS else None
            if default != expected_default:
                raise SecurityStoreError('V3 authority default mismatch: ' + table)

        indexes = con.execute(f'PRAGMA index_list("{table}")').fetchall()
        unique = set()
        by_name = {}
        for index in indexes:
            name, is_unique, origin, partial = index[1], index[2], index[3], index[4]
            cols = tuple(r[2] for r in con.execute(f'PRAGMA index_info("{name}")'))
            by_name[name] = (cols, is_unique, partial)
            if is_unique:
                if partial:
                    raise SecurityStoreError('partial authority unique index: ' + table)
                unique.add((cols, origin))
        if unique != _V3_UNIQUE[table]:
            raise SecurityStoreError('V3 authority uniqueness contract mismatch: ' + table)
        for index_name, columns in _V3_NON_UNIQUE_INDEXES.get(table, {}).items():
            if by_name.get(index_name) != (columns, 0, 0):
                raise SecurityStoreError('V3 authority index missing or changed: ' + index_name)

        foreign = {}
        for item in con.execute(f'PRAGMA foreign_key_list("{table}")'):
            identifier, sequence, target, source, target_col, update, delete, match = item
            if (update, delete, match) != ('NO ACTION', 'NO ACTION', 'NONE'):
                raise SecurityStoreError('V3 foreign key action mismatch: ' + table)
            foreign.setdefault(identifier, []).append((sequence, target, source, target_col))
        actual_fks = set()
        for group in foreign.values():
            ordered = sorted(group)
            if [x[0] for x in ordered] != list(range(len(ordered))):
                raise SecurityStoreError('V3 foreign key sequence invalid: ' + table)
            actual_fks.add((ordered[0][1], tuple((r[2], r[3]) for r in ordered)))
        if actual_fks != _V3_FKS.get(table, set()):
            raise SecurityStoreError('V3 foreign key contract mismatch: ' + table)

        # SQLite exposes no table CHECK-constraint introspection pragma.
        # Compare the compact SQL of expected constraints; this is startup
        # schema drift detection, not proof against malicious sqlite_master edits.
        compact_sql = ''.join(str(tables[table]).lower().split())
        if any(check not in compact_sql for check in _V3_CHECKS.get(table, ())):
            raise SecurityStoreError('V3 authority check constraint mismatch: ' + table)
        if 'withoutrowid' in compact_sql:
            raise SecurityStoreError('V3 authority rowid layout mismatch: ' + table)

    # Triggers can inject additional writes even when table columns match.
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN ("
                   + ','.join('?' for _ in _V3_COLUMNS) + ") LIMIT 1", tuple(_V3_COLUMNS)).fetchone():
        raise SecurityStoreError('unexpected authority trigger')
    if con.execute('PRAGMA integrity_check(1)').fetchone() != ('ok',):
        raise SecurityStoreError('SQLite authority integrity check failed')
    if con.execute('PRAGMA foreign_key_check').fetchone() is not None:
        raise SecurityStoreError('SQLite authority foreign key check failed')


class SQLiteSecurityStore:
    """Short-lived transactions, SQLite-enforced uniqueness across processes.

    Callers choose their own database path. Legacy JSONL is not changed.
    Caller MUST NOT infer execution completion from database state alone.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        if self.path.name in ("", ".", "..") or self.path == Path(":memory:"):
            raise SecurityStoreError("a persistent database file path is required")

    @contextmanager
    def _connection(self, *, write: bool = False, create: bool = False):
        con = None
        try:
            # Directory creation is explicit via initialize(), not a hidden side effect of reads.
            if create:
                con = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
            else:
                con = sqlite3.connect(self.path.resolve().as_uri() + '?mode=rw',
                                      uri=True, timeout=10, isolation_level=None)
            con.execute("PRAGMA busy_timeout=10000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA synchronous=FULL")
            if write:
                con.execute("BEGIN IMMEDIATE")
            yield con
            if write:
                con.execute("COMMIT")
        except sqlite3.Error as exc:
            if write and con is not None and con.in_transaction:
                con.execute("ROLLBACK")
            raise SecurityStoreError("SQLite operation failed") from exc
        except Exception:
            if write and con is not None and con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            if con is not None:
                con.close()

    def initialize(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._connection(create=True) as con:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("PRAGMA synchronous=FULL")
            with self._connection(write=True) as con:
                # Differentiate an uninitialized database from a damaged/legacy one.
                # Never manufacture missing V3 authority tables or metadata in place.
                tables = {
                    row[0] for row in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                    if not row[0].startswith("sqlite_")
                }
                required_v3_tables = {
                    "schema_meta", "security_events", "security_requests",
                    "audit_records", "tool_result_receipts",
                    "legacy_success_requests", "business_operations",
                    "operation_attempts", "legacy_import_batches",
                    "legacy_audit_records",
                }
                if not tables:
                    # Only an empty database may be bootstrapped as fresh V3.
                    con.execute("CREATE TABLE schema_meta (version INTEGER NOT NULL)")
                    con.execute("INSERT INTO schema_meta (version) VALUES (?)", (DB_SCHEMA_VERSION,))
                else:
                    if "schema_meta" not in tables:
                        raise SecurityStoreError("existing SQLite database lacks schema metadata")
                    present = con.execute("SELECT version FROM schema_meta").fetchall()
                    if present != [(DB_SCHEMA_VERSION,)]:
                        raise SecurityStoreError("unsupported or corrupted database schema")
                    if required_v3_tables - tables:
                        raise SecurityStoreError("existing V3 database has missing authority tables")
                    # Read-only validation before any CREATE TABLE/INDEX IF NOT EXISTS.
                    # Never silently repair changed constraints or missing indexes.
                    _validate_existing_v3(con)
                con.execute("""CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
                    correlation_id TEXT, payload_json TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL, recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
                con.execute("CREATE INDEX IF NOT EXISTS ix_events_correlation ON security_events(correlation_id)")
                con.execute("""CREATE TABLE IF NOT EXISTS security_requests (
                    request_id TEXT PRIMARY KEY, event_id TEXT UNIQUE,
                    input_sha256 TEXT NOT NULL, decision TEXT NOT NULL
                      CHECK(decision IN ('allow','deny','review','restrict')),
                    state TEXT NOT NULL CHECK(state IN
                      ('BLOCKED','READY','EXECUTING','SUCCEEDED','FAILED','UNKNOWN')),
                    FOREIGN KEY(event_id) REFERENCES security_events(event_id)
                )""")
                con.execute("""CREATE TABLE IF NOT EXISTS audit_records (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT, event_id TEXT, action TEXT NOT NULL,
                    details_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(request_id) REFERENCES security_requests(request_id),
                    FOREIGN KEY(event_id) REFERENCES security_events(event_id)
                )""")
                # Additive history schema: historical audits are preserved as
                # untrusted records, never as new execution authorizations.
                con.execute("""CREATE TABLE IF NOT EXISTS tool_result_receipts (
                    request_id TEXT PRIMARY KEY REFERENCES security_requests(request_id),
                    receipt_version INTEGER NOT NULL CHECK(receipt_version=1),
                    receipt_json TEXT NOT NULL CHECK(length(receipt_json)<=512),
                    receipt_sha256 TEXT NOT NULL CHECK(length(receipt_sha256)=64),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
                con.execute("""CREATE TABLE IF NOT EXISTS legacy_success_requests (
                    request_id TEXT PRIMARY KEY REFERENCES security_requests(request_id)
                )""")
                self._create_operation_tables(con)
                con.execute("""CREATE TABLE IF NOT EXISTS legacy_import_batches (
                    source_key TEXT PRIMARY KEY, event_sha256 TEXT NOT NULL,
                    audit_sha256 TEXT NOT NULL, event_count INTEGER NOT NULL,
                    audit_count INTEGER NOT NULL,
                    imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
                con.execute("""CREATE TABLE IF NOT EXISTS legacy_audit_records (
                    source_key TEXT NOT NULL, line_number INTEGER NOT NULL,
                    request_id TEXT, event_id TEXT, correlation_id TEXT,
                    body_json TEXT NOT NULL, content_sha256 TEXT NOT NULL,
                    PRIMARY KEY(source_key,line_number),
                    FOREIGN KEY(source_key) REFERENCES legacy_import_batches(source_key)
                        DEFERRABLE INITIALLY DEFERRED
                )""")
                # 审批附加表（approval_workflow）：不改 schema_meta 版本，不触碰 V3 表；
                # 已存在时逐条比对 DDL，不一致即拒绝，绝不自动修补。
                from approval_workflow import ensure_approval_schema
                ensure_approval_schema(con)
        except OSError as exc:
            raise SecurityStoreError("cannot initialize SQLite directory") from exc

    def migrate_v1_to_v2(self, backup_path: str | Path, *, workers_stopped: bool = False) -> None:
        """Offline migration only, using a consistent SQLite backup before writing.

        The backup is kept for an operator-controlled rollback. No migration
        runs implicitly during initialization or a security request.
        """
        if workers_stopped is not True:
            raise SecurityStoreError('stop all workers before migration')
        target = Path(backup_path)
        if not self.path.is_file() or target.exists() or target.resolve() == self.path.resolve():
            raise SecurityStoreError('missing source or unsafe backup destination')
        if not target.parent.is_dir():
            raise SecurityStoreError('backup directory does not exist')
        try:
            # Read preflight and consistent online backup while all workers are stopped.
            with closing(sqlite3.connect(str(self.path), timeout=10)) as source:
                if source.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                    raise SecurityStoreError('source integrity check failed')
                if source.execute('PRAGMA foreign_key_check').fetchall():
                    raise SecurityStoreError('source foreign key check failed')
                if source.execute('SELECT version FROM schema_meta').fetchall() != [(LEGACY_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('source is not V1')
                with closing(sqlite3.connect(str(target))) as backup:
                    source.backup(backup)
            with closing(sqlite3.connect(str(target))) as check:
                if check.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                    raise SecurityStoreError('backup integrity check failed')
                if check.execute('SELECT version FROM schema_meta').fetchall() != [(LEGACY_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('backup schema mismatch')
            with self._connection(write=True) as con:
                if con.execute('SELECT version FROM schema_meta').fetchall() != [(LEGACY_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('schema changed while migrating')
                if con.execute('PRAGMA foreign_key_check').fetchall():
                    raise SecurityStoreError('foreign key check failed')
                con.execute("""CREATE TABLE tool_result_receipts (
                    request_id TEXT PRIMARY KEY REFERENCES security_requests(request_id),
                    receipt_version INTEGER NOT NULL CHECK(receipt_version=1),
                    receipt_json TEXT NOT NULL CHECK(length(receipt_json)<=512),
                    receipt_sha256 TEXT NOT NULL CHECK(length(receipt_sha256)=64),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
                con.execute("""CREATE TABLE legacy_success_requests (
                    request_id TEXT PRIMARY KEY REFERENCES security_requests(request_id)
                )""")
                con.execute("INSERT INTO legacy_success_requests(request_id) SELECT request_id FROM security_requests WHERE state='SUCCEEDED'")
                con.execute('UPDATE schema_meta SET version=?', (C2_SCHEMA_VERSION,))
        except sqlite3.Error as exc:
            raise SecurityStoreError('V1 migration failed; backup retained') from exc

    @staticmethod
    def _create_operation_tables(con):
        con.execute("""CREATE TABLE IF NOT EXISTS business_operations (
            scope_id TEXT NOT NULL, operation_id TEXT NOT NULL,
            operation_kind TEXT NOT NULL, fingerprint_version INTEGER NOT NULL CHECK(fingerprint_version=1),
            parameter_sha256 TEXT NOT NULL CHECK(length(parameter_sha256)=64),
            leader_request_id TEXT NOT NULL UNIQUE REFERENCES security_requests(request_id),
            first_principal_ref TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(scope_id,operation_id)
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS operation_attempts (
            attempt_request_id TEXT PRIMARY KEY REFERENCES security_requests(request_id),
            scope_id TEXT NOT NULL, operation_id TEXT NOT NULL,
            principal_ref TEXT NOT NULL,
            disposition TEXT NOT NULL CHECK(disposition IN ('LEADER','DUPLICATE','CONFLICT')),
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(scope_id,operation_id) REFERENCES business_operations(scope_id,operation_id)
        )""")
        con.execute("CREATE INDEX IF NOT EXISTS ix_operation_attempts_key ON operation_attempts(scope_id,operation_id)")

    def migrate_v2_to_v3(self, backup_path: str | Path, *, workers_stopped: bool = False) -> None:
        """Explicit offline migration. No source/backup overwrite or implicit schema creation."""
        if workers_stopped is not True:
            raise SecurityStoreError('stop all workers before migration')
        target = Path(backup_path)
        if not self.path.is_file() or target.exists() or target.resolve() == self.path.resolve():
            raise SecurityStoreError('unsafe V2 backup destination or missing source')
        if not target.parent.is_dir():
            raise SecurityStoreError('backup directory must already exist')
        try:
            with closing(sqlite3.connect(str(self.path), timeout=10)) as source:
                if source.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                    raise SecurityStoreError('V2 integrity failed')
                if source.execute('PRAGMA foreign_key_check').fetchall():
                    raise SecurityStoreError('V2 foreign keys invalid')
                if source.execute('SELECT version FROM schema_meta').fetchall() != [(C2_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('source not V2')
                with closing(sqlite3.connect(str(target))) as backup:
                    source.backup(backup)
            with closing(sqlite3.connect(str(target))) as backup:
                if backup.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                    raise SecurityStoreError('backup verification failed')
                if backup.execute('SELECT version FROM schema_meta').fetchall() != [(C2_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('backup version mismatch')
            with self._connection(write=True) as con:
                if con.execute('SELECT version FROM schema_meta').fetchall() != [(C2_SCHEMA_VERSION,)]:
                    raise SecurityStoreError('schema changed before migration')
                self._create_operation_tables(con)
                con.execute('UPDATE schema_meta SET version=?', (DB_SCHEMA_VERSION,))
                if con.execute('PRAGMA foreign_key_check').fetchall():
                    raise SecurityStoreError('V3 foreign keys invalid')
        except sqlite3.Error as exc:
            raise SecurityStoreError('V2 migration failed; backup retained if created') from exc

    def register_and_claim_operation(self, request_id: str, request_data: dict, decision: str,
                                     operation_context, *, event_id: str | None = None,
                                     decision_details: dict | None = None,
                                     authorization_check=None, approval_guard=None) -> str:
        """Single SQLite transaction for the decision, operation leader and execution claim.

        ``approval_guard``（approval_workflow.ApprovalGuard）只用于"凭审批执行"：
        在插入请求行之前校验审批，校验失败返回 ``APPROVAL_REJECTED:<原因码>``
        且不写入任何请求/操作行；只有本请求成为业务操作 leader 时才消费审批，
        与执行申领同处一个 BEGIN IMMEDIATE 事务，保证审批最多被用一次。
        """
        from operation_identity import is_issued
        if not is_issued(operation_context):
            raise SecurityStoreError('trusted operation required')
        op = operation_context
        for val in (request_id, op.scope_id, op.operation_id, op.operation_kind, op.principal_id):
            _id(val)
        if event_id is not None:
            _id(event_id)
        if (len(op.parameter_sha256) != 64 or
            any(c not in '0123456789abcdef' for c in op.parameter_sha256)):
            raise SecurityStoreError('invalid operation fingerprint')
        if decision not in DECISIONS or type(request_data) is not dict:
            raise SecurityStoreError('invalid request decision')
        if approval_guard is not None and decision != 'allow':
            raise SecurityStoreError('approval guard requires an allow decision')
        details = decision_details if decision_details is not None else {'decision': decision}
        if type(details) is not dict or details.get('decision') != decision:
            raise SecurityStoreError('invalid decision details')
        digest = hashlib.sha256(_json({'request': request_data, 'decision_details': details}).encode()).hexdigest()
        with self._connection(write=True) as con:
            self._require_schema(con)
            if authorization_check is not None and authorization_check() is not True:
                return 'AUTHORIZATION_EXPIRED'
            existing = con.execute('SELECT input_sha256,decision,event_id FROM security_requests WHERE request_id=?', (request_id,)).fetchone()
            if existing:
                if existing != (digest, decision, event_id):
                    raise DuplicateRecordError('conflicting request identity')
                return 'REQUEST_EXISTS'
            if approval_guard is not None:
                verdict = approval_guard.check(con)
                if verdict is not None:
                    return 'APPROVAL_REJECTED:' + str(verdict)
            state = 'BLOCKED' if decision != 'allow' else 'READY'
            con.execute('INSERT INTO security_requests(request_id,event_id,input_sha256,decision,state) VALUES (?,?,?,?,?)',
                        (request_id, event_id, digest, decision, state))
            # This projection is derived exclusively from the already-issued
            # operation binding.  It is intentionally excluded from the
            # historical request digest and cannot be supplied by a caller.
            audit_context = {'version': 1, 'scope_id': op.scope_id,
                             'principal_id': op.principal_id, 'adapter_id': op.adapter_id,
                             'source_id': op.source_id, 'operation_kind': op.operation_kind}
            con.execute('INSERT INTO audit_records(request_id,event_id,action,details_json) VALUES (?,?,?,?)',
                        (request_id, event_id, 'DECIDED', _json({**details, 'state': state,
                                                                  'audit_context': audit_context})))
            if decision != 'allow':
                return 'BLOCKED'
            prior = con.execute('SELECT operation_kind,parameter_sha256,first_principal_ref FROM business_operations WHERE scope_id=? AND operation_id=?',
                                (op.scope_id, op.operation_id)).fetchone()
            disposition = 'LEADER'
            if prior is not None:
                disposition = 'DUPLICATE' if prior == (op.operation_kind, op.parameter_sha256, op.principal_id) else 'CONFLICT'
            else:
                con.execute('INSERT INTO business_operations(scope_id,operation_id,operation_kind,fingerprint_version,parameter_sha256,leader_request_id,first_principal_ref) VALUES (?,?,?,?,?,?,?)',
                            (op.scope_id, op.operation_id, op.operation_kind, 1, op.parameter_sha256, request_id, op.principal_id))
            con.execute('INSERT INTO operation_attempts(attempt_request_id,scope_id,operation_id,principal_ref,disposition) VALUES (?,?,?,?,?)',
                        (request_id, op.scope_id, op.operation_id, op.principal_id, disposition))
            if disposition != 'LEADER':
                con.execute("UPDATE security_requests SET state='BLOCKED' WHERE request_id=?", (request_id,))
                con.execute('INSERT INTO audit_records(request_id,event_id,action,details_json) VALUES (?,?,?,?)',
                            (request_id,event_id,'OPERATION_'+disposition,'{}'))
                return 'OPERATION_'+disposition
            if approval_guard is not None:
                approval_guard.consume(con)
            changed = con.execute("UPDATE security_requests SET state='EXECUTING' WHERE request_id=? AND state='READY' AND decision='allow'", (request_id,)).rowcount
            if changed != 1:
                raise SecurityStoreError('could not claim leader')
            con.execute("INSERT INTO audit_records(request_id,action,details_json) VALUES (?,?,?)",
                        (request_id, 'EXECUTION_CLAIMED', '{}'))
            return 'CLAIMED'

    def get_request_operation(self, request_id: str) -> dict | None:
        """Read the bound V3 operation for a particular request (not an authorization)."""
        _id(request_id)
        with self._connection() as con:
            self._require_schema(con)
            row = con.execute("""SELECT a.scope_id,a.operation_id,o.operation_kind,
                o.parameter_sha256,a.principal_ref,a.disposition
                FROM operation_attempts a JOIN business_operations o
                ON a.scope_id=o.scope_id AND a.operation_id=o.operation_id
                WHERE a.attempt_request_id=?""", (request_id,)).fetchone()
        return dict(zip(('scope_id','operation_id','operation_kind','parameter_sha256',
                         'principal_ref','disposition'), row)) if row else None

    def query_operation_attempts(self, scope_id: str, operation_id: str, *, limit: int = MAX_RESULTS) -> list[dict]:
        """Trusted administrative audit accessor; do not expose directly to Agents."""
        _id(scope_id); _id(operation_id)
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            raise ValueError('invalid limit')
        with self._connection() as con:
            self._require_schema(con)
            rows = con.execute("""SELECT a.attempt_request_id,a.disposition,r.state
                FROM operation_attempts a JOIN security_requests r
                  ON r.request_id=a.attempt_request_id
                WHERE a.scope_id=? AND a.operation_id=?
                ORDER BY a.recorded_at ASC,a.rowid ASC LIMIT ?""",
                (scope_id,operation_id,limit)).fetchall()
        return [dict(zip(('request_id','disposition','request_state'),row)) for row in rows]

    def get_operation(self, scope_id: str, operation_id: str) -> dict | None:
        _id(scope_id); _id(operation_id)
        with self._connection() as con:
            self._require_schema(con)
            row = con.execute('SELECT operation_kind,parameter_sha256,leader_request_id FROM business_operations WHERE scope_id=? AND operation_id=?',
                              (scope_id, operation_id)).fetchone()
        return dict(zip(('operation_kind','parameter_sha256','leader_request_id'), row)) if row else None

    def _require_schema(self, con):
        try:
            values = con.execute("SELECT version FROM schema_meta").fetchall()
        except sqlite3.Error as exc:
            raise SecurityStoreError("database schema unavailable") from exc
        if values != [(DB_SCHEMA_VERSION,)]:
            raise SecurityStoreError("unsupported or corrupted database schema")

    def insert_event(self, event: BehaviorEvent, registry: EventRegistry | None = None) -> None:
        active = registry if registry is not None else create_default_registry()
        if not isinstance(active, EventRegistry) or not isinstance(event, BehaviorEvent):
            raise SecurityStoreError("invalid event")
        try:
            normalized = validate_event(event.to_dict(), active).to_dict()
        except Exception as exc:
            raise SecurityStoreError("invalid event") from exc
        body = _json(normalized)
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        with self._connection(write=True) as con:
            self._require_schema(con)
            try:
                con.execute("INSERT INTO security_events(event_id,event_type,correlation_id,payload_json,content_sha256) VALUES (?,?,?,?,?)",
                            (normalized["event_id"], normalized["event_type"], normalized["correlation_id"], body, digest))
            except sqlite3.IntegrityError as exc:
                raise DuplicateRecordError("duplicate event_id") from exc

    def query_events(self, *, event_id=None, event_type=None, correlation_id=None, limit=MAX_RESULTS,
                     registry: EventRegistry | None = None) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            raise ValueError("invalid limit")
        for val in (event_id, event_type, correlation_id):
            if val is not None:
                _id(val)
        active = registry if registry is not None else create_default_registry()
        if not isinstance(active, EventRegistry):
            raise SecurityStoreError("invalid event registry")
        conditions, args = [], []
        for col, value in (("event_id", event_id), ("event_type", event_type), ("correlation_id", correlation_id)):
            if value is not None:
                conditions.append(col + "=?")
                args.append(value)
        sql = "SELECT payload_json,content_sha256 FROM security_events"
        if conditions:
            sql += " WHERE " + " AND ".join(conditions)
        sql += " ORDER BY rowid ASC LIMIT ?"
        with self._connection() as con:
            self._require_schema(con)
            rows = con.execute(sql, [*args, limit]).fetchall()
        result = []
        for body, digest in rows:
            if hashlib.sha256(body.encode("utf-8")).hexdigest() != digest:
                raise SecurityStoreError("stored event checksum mismatch")
            try:
                raw = json.loads(body)
                result.append(validate_event(raw, active).to_dict())
            except Exception as exc:
                raise SecurityStoreError("invalid stored event") from exc
        return result

    def record_rejection_diagnostic(self, reason_code: str) -> None:
        """Record a bounded pre-request rejection without trusting raw input.

        No execution slot or security request is ever created by this method.
        It deliberately avoids user-supplied IDs to prevent FK violations and
        accidental recording of sensitive unvalidated content.
        """
        if reason_code not in {"DECISION_ERROR", "EVENT_BINDING_INVALID",
                               "CLASSIFICATION_TIMEOUT", "CLASSIFICATION_UNAVAILABLE",
                               "CLASSIFICATION_ERROR", "CLASSIFICATION_INDETERMINATE"}:
            raise SecurityStoreError("unsupported rejection diagnostic")
        with self._connection(write=True) as con:
            self._require_schema(con)
            con.execute("INSERT INTO audit_records(request_id,event_id,action,details_json) VALUES (NULL,NULL,?,?)",
                        ("REJECTED_PRE_REQUEST", _json({"reason_code": reason_code})))

    def query_rejection_diagnostics(self, *, limit: int = MAX_RESULTS) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            raise ValueError("invalid limit")
        with self._connection() as con:
            self._require_schema(con)
            records = con.execute("SELECT details_json FROM audit_records WHERE action='REJECTED_PRE_REQUEST' ORDER BY audit_id DESC LIMIT ?", (limit,)).fetchall()
        try:
            return [json.loads(row[0]) for row in records]
        except (ValueError, TypeError) as exc:
            raise SecurityStoreError("corrupt rejection diagnostic") from exc

    def record_request(self, request_id: str, request_data: dict, decision: str, *,
                       event_id: str | None = None, decision_details: dict | None = None, strict_duplicate: bool = False) -> str:
        """Atomically record a decision. Duplicate identity NEVER gets a fresh execution slot."""
        _id(request_id)
        if event_id is not None:
            _id(event_id)
        if decision not in DECISIONS:
            raise SecurityStoreError("invalid decision")
        if type(request_data) is not dict:
            raise SecurityStoreError("invalid request")
        details = decision_details if decision_details is not None else {"decision": decision}
        if type(details) is not dict or details.get("decision") != decision:
            raise SecurityStoreError("invalid decision audit details")
        detail_text = _json(details)
        digest = hashlib.sha256(_json({"request": request_data, "decision_details": details}).encode("utf-8")).hexdigest()
        state = "READY" if decision == "allow" else "BLOCKED"
        with self._connection(write=True) as con:
            self._require_schema(con)
            existing = con.execute("SELECT input_sha256,decision,state,event_id FROM security_requests WHERE request_id=?", (request_id,)).fetchone()
            if existing:
                if existing[0] != digest or existing[1] != decision or existing[3] != event_id:
                    raise DuplicateRecordError("request ID reused with conflicting content")
                return "EXISTS:" + existing[2] if strict_duplicate else existing[2]
            try:
                con.execute("INSERT INTO security_requests(request_id,event_id,input_sha256,decision,state) VALUES (?,?,?,?,?)",
                            (request_id, event_id, digest, decision, state))
            except sqlite3.IntegrityError as exc:
                raise DuplicateRecordError("event already associated with a request or missing") from exc
            con.execute("INSERT INTO audit_records(request_id,event_id,action,details_json) VALUES (?,?,?,?)",
                        (request_id, event_id, "DECIDED", _json({**{k: v for k, v in details.items()
                                                                       if k != 'audit_context'},
                                                                  "state": state})))
        return state

    def claim_execution(self, request_id: str) -> bool:
        """Retired request-only V2 claim path. Never executable on V3."""
        raise SecurityStoreError('direct request-level execution claim retired in V3')

    def finalize_execution(self, request_id: str, state: str, details: dict | None = None, *, receipt: dict | None = None) -> None:
        _id(request_id)
        if state not in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise InvalidTransitionError("invalid final state")
        detail_text = _json(details if details is not None else {})
        if state == 'SUCCEEDED' and receipt is None:
            raise SecurityStoreError('V2 success requires a receipt')
        if receipt is not None and state != 'SUCCEEDED':
            raise SecurityStoreError('receipt only permitted for success')
        try:
            safe_json = canonical_receipt(receipt, request_id=request_id) if receipt is not None else None
        except ValueError as exc:
            raise SecurityStoreError('invalid receipt') from exc
        with self._connection(write=True) as con:
            self._require_schema(con)
            changed = con.execute("UPDATE security_requests SET state=? WHERE request_id=? AND state='EXECUTING'", (state, request_id)).rowcount
            if changed != 1:
                raise InvalidTransitionError("execution is not in EXECUTING state")
            if safe_json is not None:
                con.execute("INSERT INTO tool_result_receipts(request_id,receipt_version,receipt_json,receipt_sha256) VALUES (?,?,?,?)",
                            (request_id, 1, safe_json, receipt_digest(safe_json)))
            con.execute("INSERT INTO audit_records(request_id,action,details_json) VALUES (?,?,?)", (request_id, state, detail_text))

    def get_result_receipt(self, request_id: str) -> dict | None:
        """Read checked receipt only when the matching request is SUCCEEDED."""
        _id(request_id)
        with self._connection() as con:
            self._require_schema(con)
            state_row = con.execute("SELECT state FROM security_requests WHERE request_id=?", (request_id,)).fetchone()
            row = con.execute("""SELECT r.receipt_version,r.receipt_json,r.receipt_sha256,s.state
                    FROM tool_result_receipts r JOIN security_requests s ON s.request_id=r.request_id
                    WHERE r.request_id=?""", (request_id,)).fetchone()
            legacy = con.execute("SELECT 1 FROM legacy_success_requests WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            if state_row and state_row[0] == 'SUCCEEDED' and legacy is None:
                raise SecurityStoreError('successful V2 request is missing its receipt')
            return None  # Only marked V1 historical successes may lack receipts.
        version, raw, digest, state = row
        if version != 1 or state != 'SUCCEEDED' or receipt_digest(raw) != digest:
            raise SecurityStoreError('receipt integrity or state mismatch')
        try:
            result = json.loads(raw)
            if canonical_receipt(result, request_id=request_id) != raw:
                raise ValueError('noncanonical receipt')
        except (TypeError, ValueError) as exc:
            raise SecurityStoreError('invalid stored receipt') from exc
        return result

    def get_request(self, request_id: str) -> dict | None:
        _id(request_id)
        with self._connection() as con:
            self._require_schema(con)
            row = con.execute("SELECT request_id,event_id,decision,state FROM security_requests WHERE request_id=?", (request_id,)).fetchone()
        return dict(zip(("request_id", "event_id", "decision", "state"), row)) if row else None

    def audit_for_request(self, request_id: str) -> list[dict]:
        _id(request_id)
        with self._connection() as con:
            self._require_schema(con)
            rows = con.execute("SELECT action,details_json FROM audit_records WHERE request_id=? ORDER BY audit_id", (request_id,)).fetchall()
        try:
            return [{"action": action, "details": json.loads(details)} for action, details in rows]
        except (ValueError, TypeError) as exc:
            raise SecurityStoreError("corrupt audit record") from exc

    def recover_interrupted(self, *, workers_stopped: bool = False) -> int:
        """Explicit offline reconciliation: EXECUTING -> UNKNOWN atomically.

        MUST only be called after ALL executors using this DB have stopped.
        There is no process liveness detector or automatic replay. READY
        remains READY but is not automatically claimed by this operation.
        """
        if workers_stopped is not True:
            raise SecurityStoreError("workers must be stopped before recovery")
        with self._connection(write=True) as con:
            self._require_schema(con)
            identifiers = [row[0] for row in con.execute(
                "SELECT request_id FROM security_requests WHERE state='EXECUTING' ORDER BY request_id"
            ).fetchall()]
            for request_id in identifiers:
                con.execute("UPDATE security_requests SET state='UNKNOWN' WHERE request_id=? AND state='EXECUTING'", (request_id,))
                con.execute("INSERT INTO audit_records(request_id,action,details_json) VALUES (?,?,?)",
                            (request_id, "RECOVERED_UNKNOWN", _json({"reason": "interrupted_execution_unverified"})))
        return len(identifiers)

    def query_legacy_audits(self, *, request_id: str | None = None, limit: int = MAX_RESULTS) -> list[dict]:
        """Read validated JSONL archive without treating it as current audit."""
        if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
            raise ValueError("invalid limit")
        if request_id is not None:
            _id(request_id)
        sql = "SELECT body_json,content_sha256 FROM legacy_audit_records"
        args = []
        if request_id is not None:
            sql += " WHERE request_id=?"
            args.append(request_id)
        sql += " ORDER BY source_key,line_number LIMIT ?"
        with self._connection() as con:
            self._require_schema(con)
            rows = con.execute(sql, (*args, limit)).fetchall()
        result = []
        for body, digest in rows:
            if hashlib.sha256(body.encode("utf-8")).hexdigest() != digest:
                raise SecurityStoreError("historical audit checksum mismatch")
            try:
                result.append(json.loads(body))
            except ValueError as exc:
                raise SecurityStoreError("invalid historical audit") from exc
        return result
