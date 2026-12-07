"""AI 360 审批命令行工具：查看、批准、驳回 `review` 待审记录（本机可信管理面）。

用法示例::

    python approval_cli.py list                       # 列出待审批（默认只看 PENDING）
    python approval_cli.py list --state ALL --json    # 全部记录，JSON 输出
    python approval_cli.py show apr-…                 # 详情与审批审计
    python approval_cli.py approve apr-… --approver admin-zhang --note "已电话确认" --ttl 600
    python approval_cli.py reject  apr-… --approver admin-zhang --note "非业务需要"
    python approval_cli.py expire                     # 把已过期的记录标记为 EXPIRED

数据库路径默认取 ``AI360_SQLITE_DB`` 环境变量（与网关相同），也可用 ``--db`` 指定。
本工具只连接已存在的数据库，不会创建库或表；审批附加表由
``python -m execution_runtime init`` 创建。

退出码：0 成功；1 操作被拒（打印结果码，如 APPROVAL_SELF_APPROVAL_FORBIDDEN）；
2 参数错误；3 数据库或审批表不可用。

注意：``--approver`` 是运行本工具的管理员自报的身份，目前**不做认证**。
职责分离只保证"审批人 ≠ 发起 Agent"；谁能运行本工具，由部署方用操作系统
权限（数据库文件的读写权限）控制。
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

import approval_workflow as aw

EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_UNAVAILABLE = 0, 1, 2, 3

STATE_LABELS = {
    "PENDING": "待审批", "APPROVED": "已批准（未使用）", "REJECTED": "已驳回",
    "EXPIRED": "已过期", "CONSUMED": "已使用", "INVALIDATED": "已作废",
}
ACTION_LABELS = {
    "PENDING": "生成待审", "APPROVED": "批准", "REJECTED": "驳回/撤销", "EXPIRED": "过期",
    "CONSUMED": "凭审批执行", "INVALIDATED": "作废", "CONSUME_REJECTED": "凭审批执行被拒",
    "DECISION_REFUSED": "审批操作被拒",
}


def _time(value) -> str:
    if value is None:
        return "—"
    return datetime.fromtimestamp(value).astimezone().isoformat(timespec="seconds")


def _effective_state(row: dict, now: float) -> str:
    label = STATE_LABELS.get(row["state"], row["state"])
    if row["state"] in ("PENDING", "APPROVED") and not now < row["expires_at"]:
        label += "（已到期，待清理）"
    return label


def _store(path: str | None):
    from execution_runtime import configured_path
    from sqlite_store import SQLiteSecurityStore
    target = Path(path).resolve() if path else configured_path()
    if not target.is_file():
        raise aw.ApprovalStoreUnavailable("数据库不存在：" + str(target))
    store = SQLiteSecurityStore(target)
    store.get_request("__schema_healthcheck__")
    return store


def _current_fingerprint(principal_id: str) -> str | None:
    """按本进程加载的 Agent 策略计算发起方当前的策略指纹；失败返回 None。"""
    try:
        from policy_snapshot import capture_policy_snapshot
        return capture_policy_snapshot(principal_id)[2]
    except Exception:
        return None


def _print_row(row: dict, now: float) -> None:
    print(f"审批编号：{row['approval_id']}")
    print(f"  状态：{_effective_state(row, now)}")
    print(f"  发起 Agent：{row['principal_id']}（适配器 {row['adapter_id']}，来源 {row['source_id']}）")
    print(f"  工具：{row['tool_name']}    资源：{row['resource'] if row['resource'] is not None else '（无）'}")
    print(f"  风险等级：{row['risk_level']}    判定原因：{row['reason']}（{row['reason_code']}）")
    print(f"  业务操作：{row['operation_id']}    参数指纹：{row['parameter_sha256'][:16]}…")
    print(f"  策略：{row['policy_version']}  指纹 {row['policy_fingerprint'][:16]}…")
    print(f"  创建：{_time(row['created_at'])}    到期：{_time(row['expires_at'])}")
    if row["decided_by"]:
        print(f"  审批人：{row['decided_by']}    时间：{_time(row['decided_at'])}")
    if row["decision_note"]:
        print(f"  备注：{row['decision_note']}")
    if row["consumed_request_id"]:
        print(f"  已用于请求：{row['consumed_request_id']}    时间：{_time(row['consumed_at'])}")
    print(f"  原拦截请求：{row['review_request_id']}")


def cmd_list(args) -> int:
    store = _store(args.db)
    state = None if args.state == "ALL" else args.state
    rows = aw.list_approvals(store, state=state, limit=args.limit)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return EXIT_OK
    now = aw._now()
    if not rows:
        print("没有符合条件的审批记录。")
        return EXIT_OK
    print(f"共 {len(rows)} 条（最多显示 {args.limit} 条）：")
    for row in rows:
        resource = row["resource"] if row["resource"] is not None else "（无）"
        print(f"- {row['approval_id']}  {_effective_state(row, now)}  "
              f"{row['principal_id']} → {row['tool_name']}({resource})  "
              f"风险 {row['risk_level']}  到期 {_time(row['expires_at'])}")
    return EXIT_OK


def cmd_show(args) -> int:
    store = _store(args.db)
    row = aw.get_approval(store, args.approval_id)
    if row is None:
        print("结果：APPROVAL_NOT_FOUND —", aw.RESULT_MESSAGES[aw.APPROVAL_NOT_FOUND], file=sys.stderr)
        return EXIT_REFUSED
    events = aw.approval_events(store, args.approval_id)
    current = _current_fingerprint(row["principal_id"])
    if args.json:
        print(json.dumps({"approval": row, "events": events,
                          "current_policy_matches": current == row["policy_fingerprint"]},
                         ensure_ascii=False, indent=2))
        return EXIT_OK
    _print_row(row, aw._now())
    if current is None:
        print("  当前策略：无法加载（批准时会失败即拒绝）")
    elif current == row["policy_fingerprint"]:
        print("  当前策略：与发起时一致")
    else:
        print("  当前策略：已变化（批准将作废该审批）")
    print("审批审计：")
    for event in events:
        actor = event["actor_id"] or "系统"
        target = f"  请求 {event['request_id']}" if event["request_id"] else ""
        print(f"  #{event['event_seq']} {_time(event['created_at'])}  "
              f"{ACTION_LABELS.get(event['action'], event['action'])}  "
              f"{actor}  {event['reason_code']}{target}")
    return EXIT_OK


def _report(result: aw.ApprovalActionResult, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"code": result.code, "ok": result.ok, "message": result.message,
                          "approval": result.approval}, ensure_ascii=False, indent=2))
    else:
        stream = sys.stdout if result.ok else sys.stderr
        print(f"结果：{result.code} — {result.message}", file=stream)
        if result.ok and result.approval:
            print(f"有效期至：{_time(result.approval['expires_at'])}", file=stream)
    if result.code == aw.APPROVAL_STORE_UNAVAILABLE:
        return EXIT_UNAVAILABLE
    return EXIT_OK if result.ok else EXIT_REFUSED


def cmd_approve(args) -> int:
    store = _store(args.db)
    row = aw.get_approval(store, args.approval_id)
    if row is None:
        return _report(aw.ApprovalActionResult(aw.APPROVAL_NOT_FOUND), as_json=args.json)
    current = _current_fingerprint(row["principal_id"])
    if current is None:
        # 无法确认当前策略时不批准（失败即拒绝），也不改动记录。
        print("结果：APPROVAL_STORE_UNAVAILABLE — 无法加载当前 Agent 策略，未批准", file=sys.stderr)
        return EXIT_UNAVAILABLE
    result = aw.approve(store, args.approval_id, args.approver, note=args.note,
                        ttl_seconds=args.ttl, current_policy_fingerprint=current)
    return _report(result, as_json=args.json)


def cmd_reject(args) -> int:
    store = _store(args.db)
    return _report(aw.reject(store, args.approval_id, args.approver, note=args.note),
                   as_json=args.json)


def cmd_expire(args) -> int:
    store = _store(args.db)
    count = aw.expire_stale(store)
    print(f"已将 {count} 条到期记录标记为 EXPIRED。")
    return EXIT_OK


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # 中文提示，退出码 2
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"参数错误：{message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="approval_cli.py",
                     description="AI 360 审批工具：处理策略判定为 review 的工具调用。")
    parser.add_argument("--db", help="SQLite 权威库路径（默认取 AI360_SQLITE_DB）")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser,
                                metavar="{list,show,approve,reject,expire}")

    p = sub.add_parser("list", help="列出审批记录")
    p.add_argument("--state", default="PENDING", choices=("ALL",) + aw.STATES,
                   help="按状态筛选，默认 PENDING；ALL 为全部")
    p.add_argument("--limit", type=int, default=50, choices=range(1, aw.MAX_LIST + 1),
                   metavar="N", help=f"最多显示条数（1–{aw.MAX_LIST}，默认 50）")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="查看一条审批的详情与审计")
    p.add_argument("approval_id", help="审批编号（apr-…）")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("approve", help="批准（单次有效，有效期从现在起算）")
    p.add_argument("approval_id", help="审批编号（apr-…）")
    p.add_argument("--approver", required=True, help="审批人主体（不得是发起 Agent）")
    p.add_argument("--note", help=f"备注（不超过 {aw.MAX_NOTE_CHARS} 字）")
    p.add_argument("--ttl", type=float, default=None,
                   help=f"批准后的有效期，秒（默认 {int(aw.DEFAULT_APPROVAL_TTL_SECONDS)}，"
                        f"最大 {int(aw.MAX_TTL_SECONDS)}）")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("reject", help="驳回待审批，或撤销尚未使用的批准")
    p.add_argument("approval_id", help="审批编号（apr-…）")
    p.add_argument("--approver", required=True, help="审批人主体（不得是发起 Agent）")
    p.add_argument("--note", help=f"备注（不超过 {aw.MAX_NOTE_CHARS} 字）")
    p.add_argument("--json", action="store_true", help="以 JSON 输出")
    p.set_defaults(func=cmd_reject)

    p = sub.add_parser("expire", help="把已到期的 PENDING/APPROVED 记录标记为 EXPIRED")
    p.set_defaults(func=cmd_expire)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except aw.ApprovalStoreUnavailable as exc:
        print(f"结果：APPROVAL_STORE_UNAVAILABLE — {aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE]}"
              f"（{exc}）", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except Exception as exc:  # 数据库损坏、schema 不符等：不猜测、不重试
        from sqlite_store import SecurityStoreError
        if isinstance(exc, SecurityStoreError):
            print("结果：APPROVAL_STORE_UNAVAILABLE — 数据库不可用或结构不符", file=sys.stderr)
            return EXIT_UNAVAILABLE
        raise


if __name__ == "__main__":
    sys.exit(main())
