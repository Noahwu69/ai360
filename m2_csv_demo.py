"""Manual Windows CSV demonstration; no Node or browser automation dependency."""
from __future__ import annotations
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
import time
from typing import NamedTuple

from m1_browser_lab import evaluate_submission_policy, is_restricted_classification
from m1_text_classification import ClassificationOutcome
from local_executables import EDGE_ENV, ExecutableNotFound, find_edge
from m2_csv_demo_host import CsvDemoHost, DemoError, EMPLOYEE, _safe_path, reviewed_bytes, sample_files, table_suite
from m2_policy_templates import rules_for
from m2_setup_wizard import FINAL_STATUSES, bounded_input, show_audit_command, show_existing_active, show_exit_record
from security_decision_service import evaluate_security_request

_TABLE_RUN_PATTERN = re.compile(r'csvdemo-[0-9a-f]{32}')
_TABLE_FINAL_LABELS = {**FINAL_STATUSES, 'incomplete': '样例尚未齐全'}
_EXPECTED_STATUSES = {'cancel': ('cancelled',), 'quit': ('cancelled',),
                      'failed': ('failed',), 'verify': ('passed', 'incomplete')}


class TablePrediction(NamedTuple):
    app_id: str
    filename: str
    action: str
    text: str


def table_predictions(preview, fmt, redact):
    if preview['template'] != 'a_only' or preview['rules'] != rules_for('a_only'):
        raise DemoError('表格演示的发布模板不一致。')
    reasons = {
        ('allow', 'RISK_POLICY_ALLOW'): '允许｜应用和数据规则均允许',
        ('deny', 'POLICY_DENY'): '阻断｜应用准入禁止',
        ('deny', 'RISK_POLICY_DENY'): '阻断｜数据规则禁止',
    }
    classifications = {
        'unmatched': (ClassificationOutcome.CLEAR, '普通'),
        'contact_phone': (ClassificationOutcome.CONTACT_PHONE, '手机字段受限'),
        'contact_email': (ClassificationOutcome.CONTACT_EMAIL, '邮箱字段受限'),
        'github_pat': (ClassificationOutcome.GITHUB_PAT, '令牌受限'),
    }
    principal = 'windows-lab:' + sha256(EMPLOYEE.sid.encode('ascii')).hexdigest()
    rules = {rule['app_id']: rule for rule in preview['rules']}
    predictions = []
    for number, (app_id, filename, category) in enumerate(table_suite(fmt, redact=redact), 1 + int(redact)):
        rule = rules[app_id]
        outcome, classification = classifications[category]
        decision = evaluate_submission_policy(
            evaluate_security_request, principal, 'submit_attachment', rule['target_id'], rule['action'],
            restricted=is_restricted_classification(outcome),
        )
        file_label = ('确认副本' if redact else '原件') + ' ' + filename
        evaluation = reasons[decision.decision, decision.reason_code]
        text = f'预测 {number}｜应用 {app_id[-1].upper()}｜{file_label}｜{evaluation}（{classification}）'
        predictions.append(TablePrediction(app_id, filename, decision.decision, text))
    return predictions


def table_actual_lines(report, predictions, *, fmt, redact, run_id, release_id, activation):
    """Pair the already verified submissions with this run's published plan."""
    table = report['table_summary']
    cleanup = report['cleanup']
    if (report['status'] not in ('passed', 'unknown')
            or report['run_id'] != run_id or report['activation'] != activation
            or activation['status'] != 'activated' or activation['release_id'] != release_id
            or activation['catalog_version'] != release_id or activation['input_scope'] != f'text_and_txt_{fmt}'
            or cleanup['run_id'] != run_id
            or any(cleanup[field] is not True for field in ('services_exit_zero', 'profile_removed', 'scratch_removed'))
            or table['format'] != fmt or table['redact'] is not redact):
        raise DemoError('封存结果与本次已激活的演示不一致。')

    remaining = iter(predictions)
    samples = sample_files(fmt, redact=redact)
    if redact:
        samples[f'redacted.{fmt}'] = reviewed_bytes(fmt)
    lines = []
    observed = []
    unknown = False
    seen_duplicate = False
    arrivals = successes = 0
    for index, row in enumerate(table['rows'], 1):
        app_id, filename, state = row['app_id'], row['filename'], row['state']
        received = row['received_bytes']
        observed.append({'index': index, 'app_id': app_id, 'state': state})
        file_label = '原件'
        if row['duplicate']:
            if not (redact and unknown and not seen_duplicate and state == 'BLOCKED'
                    and (app_id, filename) == ('app-a', f'redacted.{fmt}')):
                raise DemoError('重复提交记录与本批副本不一致。')
            seen_duplicate = True
            file_label = '重复提交'
        elif redact and index == 1 and (app_id, filename) == ('app-a', f'review.{fmt}'):
            if state != 'BLOCKED':
                raise DemoError('审阅原件的封存状态不一致。')
        else:
            prediction = next(remaining, None)
            if prediction is None:
                raise DemoError('封存结果含有未计划的样例。')
            expected = ('SUCCEEDED', 'UNKNOWN') if prediction.action == 'allow' else ('BLOCKED',)
            if (app_id, filename) != (prediction.app_id, prediction.filename) or state not in expected:
                raise DemoError('封存结果与本次演示的样例不一致。')
            file_label = '副本' if redact else '原件'

        if row['index'] != index or type(received) is not int or received not in (0, len(samples[filename])):
            raise DemoError('封存实收记录不一致。')
        if state == 'BLOCKED' and received == 0:
            detail = '重复操作已拦截，零新增实收' if row['duplicate'] else '已阻断，零实收'
        elif state == 'SUCCEEDED' and received > 0:
            successes += 1
            detail = f'已实收 {received} 字节并收到成功回执'
        elif state == 'UNKNOWN':
            unknown = True
            receipt = f'已核实实收 {received} 字节' if received else '独立接收端无实收记录'
            detail = f'待核实，{receipt}，无成功回执'
        else:
            raise DemoError('封存实收状态不一致。')
        arrivals += int(received > 0)
        lines.append(f'实况 {index}｜应用 {app_id[-1].upper()}｜{file_label} {filename}｜{detail}')
    if (observed != report['cases'] or arrivals != report['actual_arrivals']
            or successes != report['database_counts']['tool_result_receipts']
            or unknown != (report['status'] == 'unknown')
            or (report['status'] == 'passed' and next(remaining, None) is not None)):
        raise DemoError('封存结果尚未完整核对。')
    return lines


def run(edge, *, redact=False, fmt='csv'):
    label = fmt.upper()
    directory = f'{fmt}-redaction-demo' if redact else f'{fmt}-demo'
    location = rf'%LOCALAPPDATA%\AI360\{directory}'
    deadline = time.monotonic() + 900
    host = None
    run_id = None
    stop_started = False
    unknown = False
    stage = '发布和激活均未确认。'

    def summarize(status=None, *, verify=False):
        if run_id is None:
            print(f'本次未取得批号。在文件资源管理器打开 {location}，如有 active 请保留并核查。')
        show_exit_record(run_id, stage, status, unknown=unknown, verify=verify,
                         location=location, run_pattern=_TABLE_RUN_PATTERN, labels=_TABLE_FINAL_LABELS)

    def finish(intent):
        nonlocal stop_started, unknown
        verify = intent == 'verify' or (intent == 'quit' and unknown)
        options = {}
        if verify:
            options['verify'] = True
        if intent == 'failed' or (intent == 'quit' and unknown):
            options['outcome'] = 'unknown' if unknown else 'failed'
        elif intent == 'quit':
            options['outcome'] = None

        try:
            stop_started = True
            result = host.stop(**options)
            status = result['status']
            same_run = run_id is not None and result['run_id'] == run_id
            unknown = unknown or (same_run and status == 'unknown')
            allowed = ('unknown',) if unknown else _EXPECTED_STATUSES[intent]
            cleanup = result['cleanup']
            if (not same_run or status not in allowed or cleanup['run_id'] != run_id
                    or (verify and result['activation'] != activation)
                    or any(cleanup[field] is not True for field in
                           ('services_exit_zero', 'profile_removed', 'scratch_removed'))):
                raise DemoError('本批结案记录或清理结果不一致。')
            if verify and status in ('passed', 'unknown'):
                for line in table_actual_lines(result, predictions, fmt=fmt, redact=redact,
                                               run_id=run_id, release_id=release_id, activation=activation):
                    print(line)
                show_audit_command(result)
        except (Exception, KeyboardInterrupt):
            summarize()
            return 1

        if status == 'passed':
            print(f'本地 {label} 演示通过。')
        elif status == 'cancelled':
            if intent == 'quit':
                print('演示已结束并清理；未完成的样例不记为通过。')
            else:
                print('已取消，未发布。')
        elif status == 'incomplete':
            print('本次演示未通过。')
        summarize(status, verify=verify)
        return int(status not in ('passed', 'cancelled'))

    try:
        print(f'AI 360 受限 {label} 本地合成演示。')
        print(f'本次显式开启 {label}；仅本机 A 允许、B 禁止，敏感数据底线仍生效。')
        print('仅支持指定表头、UTF-8 无 BOM、单文件 8192 字节且 2048 标量以内。')
        if redact:
            print(f'本次开启联系人 {label} 脱敏。审阅清空手机和邮箱后的完整附件，再决定取消或确认发送。')
        else:
            print(f'本次 {label} 模式检查并阻断受限原件。文件名不作敏感检查。')
        local = os.environ.get('LOCALAPPDATA')
        if not local:
            raise DemoError('local application data unavailable')
        base = _safe_path(Path(local) / 'AI360' / directory)
        base.mkdir(parents=True, exist_ok=True)
        _safe_path(base)
        active = base / 'active'
        if active.exists() or active.is_symlink():
            show_existing_active(location)
            return 1
        host = CsvDemoHost(active, edge, redact=redact, fmt=fmt)
        candidate_run_id = host.run_id
        if not isinstance(candidate_run_id, str) or not _TABLE_RUN_PATTERN.fullmatch(candidate_run_id):
            raise DemoError('本批演示批号不一致。')
        run_id = candidate_run_id
        preview = host.preview()
        predictions = table_predictions(preview, fmt, redact)
        print('发布预览摘要：' + preview['preview_digest'])
        print(f'所选模式：{label} ' + ('副本审阅' if redact else '原件检查'))
        if redact:
            print(f'预测 1｜应用 A｜预览 review.{fmt} 后取消｜零实收｜取消不提交')
        for prediction in predictions:
            print(prediction.text)
        if bounded_input(f'确认上述本地 {label} 范围并发布请输入 y，其他输入取消：',
                         min(deadline, host.deadline)).strip().lower() != 'y':
            return finish('cancel')
        release_id = host.publish(confirm=True)['release_id']
        stage = '发布已确认，激活未确认。'
        print('已发布：' + release_id + '；正在启动专用 Edge。')
        activation = dict(host.start())
        if (activation['status'] != 'activated' or activation['release_id'] != release_id
                or activation['catalog_version'] != release_id or activation['input_scope'] != f'text_and_txt_{fmt}'):
            raise DemoError('实际激活与本批表格发布不一致。')
        stage = '发布和激活均已确认。'
        print('已激活，请在可见 Edge 页面登录。')
        print('样例目录：' + str(host.root / 'samples'))
        if redact:
            print(f'在 {label} 脱敏区域选择应用 A 和 review.{fmt}，生成预览，核对两格联系方式已清空，点击取消。')
            print(f'重新选择同一文件并生成预览，再确认发送。接收端应只收到一份 redacted.{fmt}。')
        else:
            print('依次选择文件、应用并手动提交；每例结束点击“Start a new attachment operation”：')
            print(f'1. A / control.{fmt} 允许，2. A / phone.{fmt} 阻断，3. A / email.{fmt} 阻断。')
            print(f'4. A / token.{fmt} 阻断，5. B / control.{fmt} 应用策略阻断。')
        print('仅使用上述合成样例。号码仅符合格式，不保证未分配；不拨号、不访问邮箱。')
        while True:
            print('1. 显示 60 秒一次性登录码  2. 只读核验  q. 结束并清理')
            action = bounded_input('请选择：', min(deadline, host.deadline),
                                   lambda: host.browser.poll() is None).strip().lower()
            if action == '1':
                print('将下方一次性登录码粘贴到页面；不放入 URL、不保存或转发：')
                print(host.issue_bootstrap(), flush=True)
            elif action == '2':
                result = host.live_verify(); state = result.get('status')
                if state == 'ready_to_seal':
                    print('已观察到预期提交；最后需封窗、独立核验和清理。')
                    if bounded_input('确认结束并核验请输入 y：', min(deadline, host.deadline),
                                     lambda: host.browser.poll() is None).strip().lower() == 'y':
                        return finish('verify')
                elif state == 'pending':
                    print('预定样例尚未齐全。请按顺序操作，勿重复已发送业务。')
                elif state == 'unknown':
                    unknown = True
                    print('发送结果未知，请先核实；请勿重新提交，系统不会自动重发。')
                else:
                    print('当前证据未通过核验，请结束并保留资料。')
            elif action == 'q':
                return finish('quit')
            else:
                print('无效选择。')
    except (Exception, KeyboardInterrupt):
        print('\n演示未完成；不自动重发。请保留运行资料以供核查。')
        if host is not None and not stop_started:
            return finish('failed')
        summarize()
        return 1


def main():
    args = sys.argv[1:]
    fmt = 'csv'
    if args[:1] == ['--tsv']:
        fmt, args = 'tsv', args[1:]
    redact = args[:1] == ['--redact']
    if redact:
        args = args[1:]
    if len(args) > 1 or any(arg.startswith('--') for arg in args):
        print('用法：python -E -S -B m2_csv_demo.py [--tsv] [--redact] [Edge完整路径]'
              f'（省略时依次查找环境变量 {EDGE_ENV}、默认安装位置与 PATH）'); return 1
    try:
        edge = args[0] if args else find_edge()
    except ExecutableNotFound as exc:
        print(exc); return 1
    if fmt == 'tsv':
        return run(edge, redact=redact, fmt='tsv')
    return run(edge, redact=redact)


if __name__ == '__main__':
    raise SystemExit(main())
