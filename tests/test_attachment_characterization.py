"""特征测试：TXT/CSV/TSV 附件解析、脱敏与识别结果码必须与提交的快照逐项一致。

快照由 tests/characterization/generate_golden.py 在重构前的代码上生成。
"""
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent / 'characterization'
sys.path.insert(0, str(HERE))

from corpus import build_snapshot  # noqa: E402

GOLDEN = json.loads((HERE / 'attachments_golden.json').read_text(encoding='ascii'))
CURRENT = json.loads(json.dumps(build_snapshot(), ensure_ascii=True, sort_keys=True))


def test_corpus_shape_is_stable():
    assert len(CURRENT) == len(GOLDEN)
    assert [(e['call'], e['case']) for e in CURRENT] == [(e['call'], e['case']) for e in GOLDEN]


def test_corpus_covers_success_and_failure():
    for call in ('parse_attachment', 'parse_csv_attachment', 'parse_tsv_attachment',
                 'redact_csv', 'redact_tsv', '_decode_contact_attachment'):
        results = [e['result'] for e in GOLDEN if e['call'] == call]
        assert any('ok' in r for r in results), call
        assert any('error' in r for r in results), call


@pytest.mark.parametrize('index', range(len(GOLDEN)))
def test_matches_golden(index):
    expected, actual = GOLDEN[index], CURRENT[index]
    assert actual['call'] == expected['call']
    assert actual['result'] == expected['result'], expected['case']
