"""在当前代码上跑 DLP 绕过语料，输出每条用例在 text / csv / tsv / 脱敏 四条路径上的结果。

直接调用识别 worker（不起子进程），因此快且确定；与 tests/characterization 的做法一致。
可单独运行：python tests/dlp_evasion_harness.py  —— 打印 Markdown 绕过率表。
"""
import sys
from pathlib import Path

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import contextlib  # noqa: E402

import dlp_evasion_corpus as corpus  # noqa: E402

CLEAR = 1
ERROR = 0


class _Result:
    value = 0


def classify_text(text):
    from m1_text_classification import _classify_worker
    result = _Result()
    _classify_worker(result, text)
    return result.value


def _table(cell, fmt):
    if fmt == 'csv':
        quoted = '"' + cell.replace('"', '""') + '"'
        return f'name,email,company\nA,,{quoted}\n'.encode('utf-8')
    return f'name\temail\tcompany\nA\t\t{cell}\n'.encode('utf-8')


def classify_table(cell, fmt):
    from m1_text_classification import _classify_worker
    result = _Result()
    raw = _table(cell, fmt)
    _classify_worker(result, ('contacts.' + fmt, raw, *(['tsv'] if fmt == 'tsv' else [])))
    return result.value


# 脱敏路径上附带一条未规避的邮箱：这样基线上脱敏会「成功」（替换掉邮箱），
# 能暴露出「规避后的机密被原样留在脱敏结果里、确认后被提交」的真实泄露路径。
COMPANION = '\n邮箱: bob.synthetic@example.invalid'


def redact(text, core, *, companion=True):
    """返回 'redacted' / 'refused'（抛错，未产生可提交文本）/ 'LEAK'（产生了仍含机密的文本）。"""
    from m2_text_redaction import scan_redaction
    try:
        candidate, _ = scan_redaction(text + COMPANION if companion else text)
    except Exception:  # noqa: BLE001 - 任何拒绝都是 fail-closed
        return 'refused'
    window = min(len(core), 12)
    if any(core[i:i + window] in candidate for i in range(0, len(core) - window + 1)):
        return 'LEAK'
    return 'redacted'


@contextlib.contextmanager
def baseline():
    """Temporarily switch the normalization off to reproduce the pre-fix behaviour.

    The exact grammars are untouched by the fix, so with the detection view
    replaced by the identity view (and the new residual check disabled) the
    classifier and redactor behave exactly as before. Without the module (on an
    older branch) this is a no-op, i.e. the code under test *is* the baseline.
    """
    try:
        import dlp_normalization
        import m2_text_redaction
    except ImportError:
        yield
        return
    if not hasattr(m2_text_redaction, 'residual_sensitive'):
        yield
        return

    def identity_view(text):
        return dlp_normalization.DetectionView(text, list(text), list(range(len(text))),
                                               list(range(1, len(text) + 1)))
    saved = (dlp_normalization.classify_with_views, m2_text_redaction.detection_view,
             m2_text_redaction.residual_sensitive)
    dlp_normalization.classify_with_views = lambda classify_one, text: classify_one(text)
    m2_text_redaction.detection_view = identity_view
    m2_text_redaction.residual_sensitive = lambda candidate: False
    try:
        yield
    finally:
        (dlp_normalization.classify_with_views, m2_text_redaction.detection_view,
         m2_text_redaction.residual_sensitive) = saved


def run(cases=None):
    rows = []
    for case in cases or corpus.cases():
        row = {'case': case.case_id, 'family': case.family, 'technique': case.technique,
               'text': classify_text(case.text)}
        for fmt in ('csv', 'tsv'):
            row[fmt] = classify_table(case.cell, fmt) if case.cell is not None else None
        row['redaction'] = redact(case.text, case.core)
        rows.append(row)
    return rows


def summarize(rows):
    """绕过 = 判为 CLEAR。只统计该族「未规避对照组」在同一路径上能被识别的用例；
    没有对照组的族（DSA/PGP 私钥）视为必须识别。"""
    controls = {(r['family'], p): r[p] for r in rows if r['technique'] == 'plain'
                for p in ('text', 'csv', 'tsv')}
    summary = {}
    for path in ('text', 'csv', 'tsv'):
        considered = [r for r in rows if r['technique'] != 'plain' and r[path] is not None
                      and controls.get((r['family'], path), 3) not in (CLEAR, None)]
        bypass = [r['case'] for r in considered if r[path] == CLEAR]
        summary[path] = (len(bypass), len(considered), bypass)
    evasions = [r for r in rows if r['technique'] != 'plain']
    leaks = [r['case'] for r in evasions if r['redaction'] == 'LEAK']
    summary['redaction_leak'] = (len(leaks), len(evasions), leaks)
    summary['controls'] = {k: v for k, v in controls.items() if v is not None}
    return summary


def rate_table(before, after):
    """Markdown 绕过率对照表（before/after 为 summarize() 的结果）。"""
    lines = ['| 路径 | 修复前绕过 | 修复后绕过 |', '|---|---|---|']
    names = {'text': '文本 / TXT 附件（判定为 CLEAR）', 'csv': 'CSV 附件（判定为 CLEAR）',
             'tsv': 'TSV 附件（判定为 CLEAR）', 'redaction_leak': '脱敏后仍残留机密'}
    for key in ('text', 'csv', 'tsv', 'redaction_leak'):
        b, a = before[key], after[key]
        lines.append(f'| {names[key]} | {b[0]}/{b[1]} ({100 * b[0] / max(b[1], 1):.0f}%) '
                     f'| {a[0]}/{a[1]} ({100 * a[0] / max(a[1], 1):.0f}%) |')
    return '\n'.join(lines)


def markdown(rows):
    lines = ['| 用例 | text | csv | tsv | 脱敏 |', '|---|---|---|---|---|']
    for r in rows:
        cells = []
        for path in ('text', 'csv', 'tsv'):
            value = r[path]
            cells.append('—' if value is None else ('**绕过**' if value == CLEAR else
                                                     ('拒绝' if value == ERROR else f'拦截({value})')))
        lines.append(f"| {r['case']} | {' | '.join(cells)} | {r['redaction']} |")
    return '\n'.join(lines)


if __name__ == '__main__':
    import json
    if '--baseline' in sys.argv:
        with baseline():
            rows = run()
    else:
        rows = run()
    summary = summarize(rows)
    if '--json' in sys.argv:
        print(json.dumps({'rows': rows, 'summary': {k: v for k, v in summary.items() if k != 'controls'}},
                         ensure_ascii=False))
    else:
        print(markdown(rows))
        for key in ('text', 'csv', 'tsv', 'redaction_leak'):
            n, d, _ = summary[key]
            print(f'{key}: {n}/{d}')
