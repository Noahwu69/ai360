"""ADVISORY ONLY: keyword hints for which 8 g category a tool *might* belong to.

This module is never imported by policy loading, validation or decision code.
Its output is a suggestion for an administrator to review; it does not create
a declaration, does not change any policy and has no effect on any decision.
A tool is in a category only if an administrator writes it into a template's
``tools`` section. Names are easy to choose misleadingly (``cleanup`` can be a
bulk delete, ``sync`` can be a payment), so an empty result proves nothing.
"""
from __future__ import annotations

import re

from high_risk_taxonomy import CATEGORIES

NOTICE = "【仅为建议】以下结果由工具名/描述关键词推测，不会写入策略、不参与任何判定；请管理员核实后在模板 tools 中显式声明。"

# Lower-case tokens (English) or substrings (Chinese). Deliberately small and readable.
KEYWORDS = {
    "stop_service": ({"systemctl", "service", "daemon", "unit"}, {"stop", "disable", "halt", "shutdown"},
                     ("停止服务", "停用服务", "关闭服务")),
    "terminate_process": ({"process", "proc", "pid", "task"}, {"kill", "terminate", "pkill", "taskkill", "end"},
                          ("终止进程", "结束进程", "杀进程")),
    "disk_format_overwrite": ({"disk", "volume", "partition", "drive", "mkfs", "dd", "wipe"},
                              {"format", "mkfs", "wipe", "overwrite", "erase", "dd", "shred"},
                              ("格式化", "复写磁盘", "擦除磁盘")),
    "bulk_delete": ({"files", "rows", "records", "bulk", "batch", "all", "dir", "directory", "rm"},
                    {"delete", "remove", "purge", "drop", "truncate", "rm", "rmdir", "cleanup"},
                    ("批量删除", "清空", "删除全部")),
    "permission_change": ({"acl", "permission", "permissions", "chmod", "chown", "role", "grant", "sudoers"},
                          {"set", "change", "grant", "revoke", "chmod", "chown", "modify", "update"},
                          ("权限修改", "修改权限", "授权")),
    "credential_change": ({"key", "keys", "secret", "token", "password", "credential", "cert", "ssh"},
                          {"rotate", "change", "reset", "set", "update", "revoke", "regenerate"},
                          ("密钥更改", "修改密码", "重置密钥")),
    "open_port": ({"port", "listen", "socket", "expose", "tunnel"}, {"open", "listen", "expose", "bind", "forward"},
                  ("开放端口", "端口映射")),
    "firewall_rule_change": ({"firewall", "fw", "iptables", "nftables", "ufw", "netsh", "security_group"},
                             {"add", "delete", "set", "change", "allow", "disable", "rule", "modify"},
                             ("防火墙",)),
    "system_settings_change": ({"sysctl", "registry", "regedit", "settings", "config", "gpo", "system"},
                               {"set", "write", "change", "modify", "edit", "update"},
                               ("系统设置", "注册表")),
    "password_manager_access": ({"vault", "keychain", "keepass", "1password", "bitwarden", "lastpass",
                                 "password_manager", "credential_manager", "passwords"},
                                set(), ("密码管理器", "钥匙串")),
    "payment_transfer": ({"pay", "payment", "transfer", "wire", "refund", "wallet", "alipay", "wechatpay"},
                         set(), ("转账", "支付", "付款", "汇款")),
}

_SPLIT = re.compile(r"[^0-9a-z]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _tokens(text: str) -> set[str]:
    spaced = _CAMEL.sub(" ", text)
    return {t for t in _SPLIT.split(spaced.lower()) if t}


def suggest(tool_name: str, description: str = "") -> list[dict]:
    """Return candidate categories with the evidence; may be empty or wrong."""
    if type(tool_name) is not str or type(description) is not str:
        return []
    text = f"{tool_name} {description}"
    tokens = _tokens(text)
    results = []
    for category, (objects, verbs, chinese) in KEYWORDS.items():
        hits = sorted(tokens & objects)
        verb_hits = sorted(tokens & verbs)
        zh_hits = [w for w in chinese if w in text]
        # An object word alone is enough only for categories without verbs.
        if zh_hits or (hits and (verb_hits or not verbs)):
            results.append({"category": category, "label": CATEGORIES[category]["label"],
                            "evidence": zh_hits + hits + verb_hits, "status": "suggestion"})
    return results
