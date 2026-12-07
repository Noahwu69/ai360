# 自查示例

演示用合成数据，不是真实部署。

- `asset-register.json`：按附录 B b 填好的演示资产登记表（对应 `agent_policies.py` 中的 Assistant-001）
- `high-risk-operations.json`：按 8 g 填好的演示高风险操作清单
- `report.md`、`report.html`：用上面两个文件和一个新建的 V3 审计库（含 2 条合成判定记录）在 `main` + 本 PR 上生成的报告

重新生成：

```bash
cd docs/examples/selfcheck-demo
python -c "import sys; sys.path.insert(0, '../../..'); from sqlite_store import SQLiteSecurityStore as S; s = S('demo-audit.db'); s.initialize(); s.record_request('demo-req-1', {'agent_id': 'Assistant-001', 'tool_name': 'read_file', 'resource': 'demo_files/guide.txt'}, 'allow'); s.record_request('demo-req-2', {'agent_id': 'Assistant-001', 'tool_name': 'execute_action', 'resource': 'demo'}, 'deny')"
python ../../../compliance_selfcheck.py --audit-db demo-audit.db --asset-register asset-register.json --high-risk high-risk-operations.json --out report.md
rm demo-audit.db*
```

报告随代码变化：合并其他 PR 后重新生成，"可选模块"表与相关条目会变化。NET-03 检查的是运行自查的账户，在不同机器上结果可能不同。
