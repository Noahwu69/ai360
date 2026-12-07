"""Generate or check m2_demo_cases.json, the fixed U01 synthetic demo suite.

The suite is the single list the setup wizard predicts, the operator submits and
m2_demo_verify checks against raw evidence.  Its samples must be byte-for-byte the
synthetic strings that m2_demo_host prints and writes as TXT samples, so they are
taken from m2_demo_host rather than typed twice.  All data is synthetic: the
"private key" is a PEM-shaped canary whose base64 body decodes to a fixed label,
and no sample uses a real provider token format.

    python m2_demo_cases_build.py           # 校验仓库中的文件与生成结果一致
    python m2_demo_cases_build.py --write   # 重新生成文件（文件已存在且一致时不改动）
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

SUITE_NAME = 'm2_demo_cases.json'
SUITE_PATH = Path(__file__).with_name(SUITE_NAME)

# (id, kind, app_id, sample, category, filename).  The order is the submission
# order the wizard shows; the dashboard relies on the normal_/private_/policy_
# id stems per channel.
_CASES = (
    ('normal_text', 'text', 'app-a', 'normal', 'unmatched', None),
    ('private_text', 'text', 'app-a', 'private', 'rsa_private_key', None),
    ('policy_text', 'text', 'app-b', 'normal', 'unmatched', None),
    ('normal_attachment', 'attachment', 'app-a', 'normal', 'unmatched', 'control.txt'),
    ('private_attachment', 'attachment', 'app-a', 'private', 'rsa_private_key', 'restricted.txt'),
    ('policy_attachment', 'attachment', 'app-b', 'normal', 'unmatched', 'control.txt'),
)


def build_suite():
    from m2_demo_host import NORMAL, RESTRICTED

    cases = []
    for case_id, kind, app_id, sample, category, filename in _CASES:
        case = {'id': case_id, 'kind': kind, 'app_id': app_id, 'sample': sample, 'category': category}
        if filename is not None:
            case['filename'] = filename
        cases.append(case)
    return {
        'format_version': 1,
        'description': 'U01 本地合成演示固定样例；全部为合成数据，不含真实密钥或账号。',
        'samples': {'normal': NORMAL, 'private': RESTRICTED},
        'cases': cases,
        'scopes': {
            'text_only': [case['id'] for case in cases if case['kind'] == 'text'],
            'text_and_txt': [case['id'] for case in cases],
        },
    }


def render(suite=None):
    value = build_suite() if suite is None else suite
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(description='生成或校验 U01 本地合成演示样例文件')
    parser.add_argument('--write', action='store_true', help='写入 ' + SUITE_NAME)
    args = parser.parse_args(argv)
    expected = render()
    try:
        current = SUITE_PATH.read_bytes()
    except FileNotFoundError:
        current = None
    # Compare parsed values so a CRLF checkout on Windows is not reported as drift.
    same = current is not None and json.loads(current.decode('utf-8')) == json.loads(expected.decode('utf-8'))
    if args.write:
        if same:
            print(SUITE_NAME + ' 已是最新，未改动。')
            return 0
        SUITE_PATH.write_bytes(expected)
        print('已写入 ' + str(SUITE_PATH))
        return 0
    if current is None:
        print('缺少 ' + SUITE_NAME + '；请运行 python m2_demo_cases_build.py --write 生成。', file=sys.stderr)
        return 1
    if not same:
        print(SUITE_NAME + ' 与生成结果不一致；请运行 python m2_demo_cases_build.py --write 重新生成。',
              file=sys.stderr)
        return 1
    print(SUITE_NAME + ' 校验通过。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
