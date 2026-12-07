"""重新生成附件特征快照：python tests/characterization/generate_golden.py

只应在有意改变附件解析/脱敏行为时运行，并在 PR 中说明快照差异。
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE))

from corpus import build_snapshot  # noqa: E402

GOLDEN = HERE / 'attachments_golden.json'

if __name__ == '__main__':
    entries = build_snapshot()
    # 每条快照一行，方便在 diff 中定位具体变化的用例。
    lines = (json.dumps(entry, ensure_ascii=True, sort_keys=True, separators=(',', ':'))
             for entry in entries)
    GOLDEN.write_text('[\n' + ',\n'.join(lines) + '\n]\n', encoding='ascii', newline='\n')
    print(f'wrote {len(entries)} entries to {GOLDEN.name}')
