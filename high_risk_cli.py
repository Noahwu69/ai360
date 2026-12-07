"""Command line tool for the TC260 8 g high-risk operation template.

    python high_risk_cli.py categories
    python high_risk_cli.py validate [TEMPLATE] [--agent ID ...] [--registered-tool NAME ...]
    python high_risk_cli.py render   [TEMPLATE] --agent ID [--registered-tool NAME ...]
    python high_risk_cli.py suggest  TOOL_NAME [--description TEXT]

``validate`` checks the template on its own and, with ``--agent``, also checks
that applying it to the built-in ``AGENT_POLICIES`` produces policies that pass
the normal policy validator. ``--registered-tool`` lists the names in the
host's tool registry; when given, every declared tool must be one of them.
Exit status: 0 valid, 1 invalid, 2 usage error.

``suggest`` is advisory only (keyword guessing). It never writes anything and
its output is clearly labelled as a suggestion.
"""
from __future__ import annotations

import argparse
import json
import sys

from high_risk_taxonomy import CATEGORIES, CLAUSE
from high_risk_templates import (DEFAULT_TEMPLATE_PATH, HighRiskTemplateError, apply_template,
                                 load_template)
from tool_registry import MockToolDefinition, MockToolRegistry


def _registry(names, template):
    if not names:
        return None
    declared = template["tools"]
    try:
        return MockToolRegistry(tuple(
            MockToolDefinition(n, declared[n].get("resource_required", True) if n in declared else True)
            for n in dict.fromkeys(names)))
    except ValueError:
        raise HighRiskTemplateError("--registered-tool 含无效工具名") from None


def _cmd_categories(_args, out):
    print(f"高风险操作类别（{CLAUSE}）", file=out)
    for cid, c in CATEGORIES.items():
        print(f"  {cid:<24} {c['label']:<12} 依据:{c['basis']}  默认:{c['default_action']}/"
              f"{c['default_risk_level']}", file=out)
    return 0


def _cmd_validate(args, out):
    template = load_template(args.template)
    registry = _registry(args.registered_tool, template)
    if args.agent:
        apply_template(template, agents=args.agent, registry=registry)
    elif registry is not None:
        for name in template["tools"]:
            if registry.get(name) is None:
                raise HighRiskTemplateError(f"工具 {name} 未在工具注册表登记")
    print(f"模板有效: {template['template_id']}（{len(template['categories'])} 类，"
          f"{len(template['tools'])} 个已声明工具）", file=out)
    return 0


def _cmd_render(args, out):
    template = load_template(args.template)
    policies = apply_template(template, agents=args.agent,
                              registry=_registry(args.registered_tool, template))
    shown = {a: {"tools": {n: c for n, c in policies[a]["tools"].items() if "risk_category" in c}}
             for a in args.agent}
    print(json.dumps(shown, ensure_ascii=False, indent=2, sort_keys=True), file=out)
    return 0


def _cmd_suggest(args, out):
    from high_risk_suggest import NOTICE, suggest
    print(NOTICE, file=out)
    found = suggest(args.tool_name, args.description or "")
    if not found:
        print("  （没有关键词命中；这不代表该工具低风险）", file=out)
    for item in found:
        print(f"  建议: {item['category']}（{item['label']}） 依据关键词: {', '.join(item['evidence'])}",
              file=out)
    return 0


def main(argv=None, out=None) -> int:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(prog="high_risk_cli", description="TC260 8 g 高风险操作模板工具")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("categories", help="列出高风险操作类别")
    for name in ("validate", "render"):
        p = sub.add_parser(name)
        p.add_argument("template", nargs="?", default=str(DEFAULT_TEMPLATE_PATH))
        p.add_argument("--agent", action="append", default=[])
        p.add_argument("--registered-tool", action="append", default=[])
    p = sub.add_parser("suggest", help="【仅建议】按关键词推测类别")
    p.add_argument("tool_name")
    p.add_argument("--description", default="")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.command == "render" and not args.agent:
        print("render 需要至少一个 --agent", file=sys.stderr)
        return 2
    handler = {"categories": _cmd_categories, "validate": _cmd_validate,
               "render": _cmd_render, "suggest": _cmd_suggest}[args.command]
    try:
        return handler(args, out)
    except HighRiskTemplateError as error:
        print(f"模板无效: {error}", file=out)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
