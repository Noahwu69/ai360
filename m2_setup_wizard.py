"""U01 Chinese three-step, synthetic-only local demonstration."""
from __future__ import annotations
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import NamedTuple

from m1_browser_lab import TOOL, evaluate_submission_policy, is_restricted_classification
from m1_text_classification import ClassificationOutcome
from m2_demo_audit_snapshot import FINAL_REPORT_NAME
from m2_demo_host import DemoHost, DemoError, EMPLOYEE, NORMAL, RESTRICTED, _U01_RUN_PATTERN, _safe_path
from m2_demo_verify import DemoVerificationError, load_cases
from m2_policy_release import PolicyError, ReleaseStore
from security_decision_service import evaluate_security_request


class ImpactCase(NamedTuple):
    id: str
    kind: str
    app_id: str
    action: str
    label: str
    reason: str


def impact_cases(preview, scope):
    """Predict the existing demo suite against the exact rules awaiting confirmation."""
    suite = load_cases()
    specs = {case['id']: case for case in suite['cases']}
    rules = {rule['app_id']: rule for rule in preview['rules']}
    classifications = {
        'unmatched': ClassificationOutcome.CLEAR,
        'rsa_private_key': ClassificationOutcome.RSA_PRIVATE_KEY,
    }
    reasons = {
        ('allow', 'RISK_POLICY_ALLOW'): '应用和数据规则均允许',
        ('deny', 'POLICY_DENY'): '应用准入禁止',
        ('deny', 'RISK_POLICY_DENY'): '数据规则禁止',
    }
    channels = {'text': ('正文', TOOL), 'attachment': ('TXT', 'submit_attachment')}
    apps = {'app-a': '应用 A', 'app-b': '应用 B'}
    principal = 'windows-lab:' + sha256(EMPLOYEE.sid.encode('ascii')).hexdigest()
    cases = []
    for number, case_id in enumerate(suite['scopes'][scope], 1):
        spec = specs[case_id]
        kind, app_id = spec['kind'], spec['app_id']
        channel, tool = channels[kind]
        restricted = is_restricted_classification(classifications[spec['category']])
        rule = rules[app_id]
        decision = evaluate_submission_policy(
            evaluate_security_request, principal, tool, rule['target_id'], rule['action'],
            restricted=restricted,
        )
        label = f"{number}｜{channel}｜{apps[app_id]}｜{'受限' if restricted else '普通'}"
        cases.append(ImpactCase(case_id, kind, app_id, decision.decision, label,
                                reasons[decision.decision, decision.reason_code]))
    return cases


def actual_lines(report, cases, run_id, template, activation):
    """Only compare cases the host reconciled with the closed window and its receivers."""
    status = report['status']
    observed = report['cases']
    cleanup = report['cleanup']
    if (report['run_id'] != run_id or report['template'] != template
            or report['input_scope'] != activation['input_scope'] or report['activation'] != activation
            or cleanup['run_id'] != run_id
            or any(cleanup[field] is not True for field in ('services_exit_zero', 'profile_removed', 'scratch_removed'))
            or report['case_count'] != len(observed) or report['expected_count'] != len(cases)
            or len(observed) > len(cases) or (status == 'passed' and len(observed) != len(cases))):
        raise DemoError('封存结果与本次已激活的演示不一致。')
    labels = {
        'SUCCEEDED': '已实收并收到成功回执',
        'BLOCKED': '已阻断，零实收',
        'UNKNOWN': '待核实，未收到成功回执',
    }
    lines = []
    states = []
    for case, row in zip(cases, observed):
        state = row['state']
        expected = {'BLOCKED'} if case.action == 'deny' else {'SUCCEEDED', 'UNKNOWN'}
        if row != {'id': case.id, 'kind': case.kind, 'app_id': case.app_id, 'state': state} or state not in expected:
            raise DemoError('封存结果与本次演示的样例不一致。')
        states.append(state)
        lines.append(f'实况 {case.label}｜{labels[state]}')
    if ('UNKNOWN' in states) != (status == 'unknown'):
        raise DemoError('封存结果的处置状态不一致。')
    return lines


def bounded_input(prompt, deadline, alive=None):
    """Read console keys with a hard deadline; never leave an input thread behind."""
    if os.name != 'nt':
        raise DemoError('本向导仅支持 Windows 交互终端。')
    import msvcrt
    print(prompt, end='', flush=True)
    chars=[]
    while time.monotonic()<deadline:
        if alive is not None and not alive():
            raise DemoError('演示浏览器已退出。')
        if not msvcrt.kbhit():
            time.sleep(.05); continue
        ch=msvcrt.getwch()
        if ch in ('\x00','\xe0'):
            if msvcrt.kbhit(): msvcrt.getwch()
            continue
        if ch=='\x03': raise KeyboardInterrupt
        if ch in ('\r','\n'):
            print(); return ''.join(chars)
        if ch=='\b':
            if chars: chars.pop(); print('\b \b',end='',flush=True)
        elif ch.isprintable() and len(chars)<32:
            chars.append(ch); print(ch,end='',flush=True)
    raise DemoError('演示时间已到。')


def _powershell_literal(value):
    # PowerShell recognizes straight and typographic single quotes as delimiters.
    quote_escapes = {mark: mark * 2 for mark in "'‘’‚‛"}
    return "'" + value.translate(str.maketrans(quote_escapes)) + "'"


def show_audit_command(result):
    viewer = result.get('audit_viewer')
    if viewer is None:
        return
    executable = _powershell_literal(sys.executable)
    launcher = _powershell_literal(str(Path(__file__).resolve().with_name('m2_tsv_audit.py')))
    evidence = _powershell_literal(viewer['evidence'])
    dashboard_sha256 = viewer.get('dashboard_sha256')
    dashboard_argument = f' --dashboard-sha256 {dashboard_sha256}' if dashboard_sha256 else ''
    print('在 PowerShell 启动本次只读首页与审计。请用独立管理浏览器会话和独立一次性查看凭据。'
          if dashboard_sha256 else '在 PowerShell 启动本次只读审计。请用独立管理浏览器会话和独立一次性查看凭据。')
    print(f"& {executable} -E -S -B {launcher} --evidence {evidence} "
          f"--run-id {viewer['run_id']} --sha256 {viewer['sha256']}{dashboard_argument}")


DEMO_LOCATION = r'%LOCALAPPDATA%\AI360\local-demo'
FINAL_STATUSES = {'cancelled': '已取消', 'failed': '未完成', 'passed': '验证通过', 'unknown': '发送结果待核实'}


def show_existing_active(location):
    print(f'已有演示目录。请在文件资源管理器打开 {location}，保留并核查 active。')
    print('暂缓启动新的演示。请勿删除目录或锁，也请勿接管旧目录。')
    print('先找此前运行的终端记录，使用其中的完整批号。请勿按目录修改时间选批次。')
    print(f'若前次终端确认已保存最终记录，打开同批 <批号>.evidence\\{FINAL_REPORT_NAME}。'
          '该结果只对应这个批次，当前 active 的归属仍待核查。')
    print('若前次终端提示封存或清理未确认，查看可能存在的 <批号>.cleanup-failed.json。'
          '批号吻合的失败记录表明该批收尾失败。')
    print('若缺少前次终端记录、批号不明、相应记录缺失或只有部分资料，或资料有矛盾，'
          '则信息不足，请保留现场。')
    print('若前次发送结果未知（UNKNOWN），请先核对该批实收与回执，请勿重发该操作。')


def show_exit_record(run_id, stage, status=None, *, unknown=False, verify=False,
                     location=DEMO_LOCATION, run_pattern=_U01_RUN_PATTERN, labels=FINAL_STATUSES):
    """Use only the current host's batch and the outcome confirmed by its stop result."""
    print('本批' + stage)
    valid_id = isinstance(run_id, str) and re.fullmatch(run_pattern, run_id)
    if valid_id:
        print(f'本次批次 {run_id}。在文件资源管理器地址栏打开 {location}。')
    if status is None:
        print('封存或清理未确认。请保留现有资料，暂缓启动新的演示。')
        if valid_id:
            print(f'如有失败记录，请查看 {run_id}.cleanup-failed.json。')
            print(f'如有部分封存资料，请查看 {run_id}.evidence 目录。')
        print('如有 active 目录，请保留并核查。请勿删除锁或接管旧目录。')
    else:
        print(f'已保存 {run_id}.evidence\\{FINAL_REPORT_NAME}。最终记录为{labels[status]}，资源清理已确认。')
        if verify and status in ('failed', 'incomplete'):
            print('请先核查本次最终记录，再决定是否启动新的独立演示。')
        elif not unknown:
            print('可主动启动一次新的独立演示。')
    if unknown:
        print('发送结果未知，请先核实。请勿重发本次操作。')


def run(edge):
    deadline=time.monotonic()+900
    host=None
    stop_outcome=None
    stop_started = False
    host_creation_started = False
    stage = '发布和激活均未确认。'

    def finish(intent, *, invalid=False):
        nonlocal stop_started
        if host is None:
            if invalid:
                print('无效选择，演示未开始。')
            else:
                print('已退出，尚未创建本次批次。')
            return int(invalid)

        unknown = stop_outcome == 'unknown'
        verify = intent == 'verify' or (intent == 'cancelled' and unknown)
        options = {'verify': verify}
        if intent == 'failed':
            options['outcome'] = stop_outcome or 'failed'
        elif intent == 'cancelled' and activated:
            options['outcome'] = stop_outcome
        try:
            stop_started = True
            result = host.stop(**options)
            run_id = host.run_id
            status = result['status']
            same_run = result['run_id'] == run_id
            unknown = unknown or (same_run and status == 'unknown')
            cleanup = result['cleanup']
            if (not re.fullmatch(_U01_RUN_PATTERN, run_id) or not same_run or status not in FINAL_STATUSES
                    or cleanup['run_id'] != run_id
                    or any(cleanup[field] is not True for field in
                           ('services_exit_zero', 'profile_removed', 'scratch_removed'))
                    or (status == 'passed' and (intent != 'verify' or unknown))):
                raise DemoError('本批结案记录或清理结果不一致。')
            if verify and status in ('passed', 'unknown'):
                for line in actual_lines(result, cases, run_id, template, activation):
                    print(line)
                show_audit_command(result)
        except (Exception, KeyboardInterrupt):
            show_exit_record(host.run_id, stage, unknown=unknown)
            return 1

        if status == 'passed':
            print('本地演示验证完成。')
        elif intent == 'cancelled' and status == 'cancelled' and not unknown:
            if invalid:
                print('无效选择，已取消本次设置。')
            else:
                print('已取消演示。' if activated else '已取消，未发布。')
        elif intent == 'verify' and status == 'failed':
            print('演示未通过。')
        show_exit_record(run_id, stage, status, unknown=unknown, verify=verify)
        if invalid or unknown or intent == 'failed':
            return 1
        return int(status != ('passed' if intent == 'verify' else 'cancelled'))

    activated = False
    try:
        print('AI 360 本地合成演示：不连接真实企业应用或账号。')
        while True:
            print('第一步：选择范围  1. 仅文本  2. 文本及单个 UTF-8 TXT  q. 退出')
            scope_choice = bounded_input('请选择：', deadline).strip().lower()
            if scope_choice not in ('1', '2'):
                return finish('cancelled', invalid=scope_choice != 'q')
            scope = {'1': 'text_only', '2': 'text_and_txt'}[scope_choice]
            print('第二步：选择模板  1. 仅 A 允许  2. A 与 B 均允许  q. 退出')
            template_choice = bounded_input('请选择：', deadline).strip().lower()
            if template_choice not in ('1', '2'):
                return finish('cancelled', invalid=template_choice != 'q')
            template = {'1': 'a_only', '2': 'all_allow'}[template_choice]
            if host is None:
                local = os.environ.get('LOCALAPPDATA')
                if not local:
                    raise DemoError('未找到本地应用数据目录。')
                base = _safe_path(Path(local) / 'AI360' / 'local-demo')
                base.mkdir(parents=True, exist_ok=True)
                _safe_path(base)
                active = base / 'active'
                if active.exists() or active.is_symlink():
                    show_existing_active(DEMO_LOCATION)
                    return 1
                host_creation_started = True
                host = DemoHost(active, scope, template, edge)
                # Publishing and activating must enforce the same cutoff as console input.
                host.deadline = deadline = min(deadline, host.deadline)
            else:
                host.scope, host.template = scope, template
            preview = host.preview()
            cases = impact_cases(preview, scope)
            run_id = host.run_id
            print('请审阅：范围：'+('仅文本' if scope=='text_only' else '文本及单个受限 UTF-8 TXT'))
            print('目标：本机固定合成应用 A、B；浏览器之外和其他应用不在范围内。')
            print('模板：'+('仅 A 允许' if template=='a_only' else 'A 与 B 均允许'))
            print(f"本次批次 {run_id}，预览摘要 {preview['preview_digest']}")
            print('以下是第三步合成样例的策略预测，实际到达以封存核验为准。')
            for case in cases:
                print(f"预测 {case.label}｜{'允许' if case.action == 'allow' else '阻断'}｜{case.reason}")
            confirmation = bounded_input('确认发布请输入 y，返回第一步请输入 b，其他输入取消：',
                                         deadline).strip().lower()
            if confirmation == 'y':
                break
            if confirmation != 'b':
                return finish('cancelled')
        published=host.publish(confirm=True)
        stage = '发布已确认，激活未确认。'
        print('已发布：'+published['release_id']+'；正在启动受控演示，发布不代表已激活。')
        activation=dict(host.start())
        if (activation['status'] != 'activated' or activation['input_scope'] != scope
                or activation['release_id'] != published['release_id']
                or activation['catalog_version'] != published['release_id']):
            raise DemoError('实际激活的版本或输入范围与发布选择不一致。')
        activated = True
        stage = '发布和激活均已确认。'
        print('已激活：'+activation['release_id']+'。请切换到可见的专用 Edge 窗口。')
        print('第三步：登录后按最后一次审阅的预测顺序提交合成样本，每次点击“开始新操作”后再输入下一例。')
        print('普通正文样本：'+NORMAL)
        print('受限样本（合成，无真实密钥）：\n'+RESTRICTED)
        if scope=='text_and_txt':
            print('TXT 样本位于：'+str(host.root/'samples'))
            print('普通选择 control.txt；受限选择 restricted.txt。')
        while True:
            print('1. 显示一次性登录码  2. 只读核验  q. 取消并清理')
            action=bounded_input('请选择：',min(deadline,host.deadline),lambda:host.browser.poll() is None).strip().lower()
            if action=='1':
                print('请将以下一次性登录码粘贴到页面；60 秒有效：')
                print(host.issue_bootstrap(),flush=True)
            elif action=='2':
                report=host.live_verify(); state=report.get('status')
                if state=='ready_to_seal':
                    print('已观察到预定样本，尚需封窗、独立核验及清理。')
                    if bounded_input('确认结束并核验请输入 y：',min(deadline,host.deadline),lambda:host.browser.poll() is None).strip().lower()=='y':
                        return finish('verify')
                elif state=='unknown':
                    stop_outcome='unknown'
                    print('有发送结果未知，请先核实；系统不会自动重发。')
                elif state=='pending': print('样本尚未完成，请继续按顺序操作。')
                else: print('本次核验未完成：'+str(state))
            elif action=='q':
                return finish('cancelled')
            else: print('无效选择。')
    except (Exception, KeyboardInterrupt):
        print('\n演示未完成；请核查运行资料，系统不会自动重发。')
        if host is not None and not stop_started:
            return finish('failed')
        if host is None and host_creation_started:
            print(f'本次未取得批号。在文件资源管理器打开 {DEMO_LOCATION}，如有 active 请保留并核查。')
            print('暂缓启动新的演示。请勿删除锁或接管旧目录。')
        return 1


def preflight():
    """Check the fixed suite before any host, release or browser exists."""
    suite = load_cases()
    if suite['samples'] != {'normal': NORMAL, 'private': RESTRICTED}:
        raise DemoVerificationError('演示样例文件与本机演示宿主的合成样本不一致；'
                                    '请运行 python m2_demo_cases_build.py --write 重新生成。')
    return suite


def expected_action(spec, template):
    """The disposition m2_demo_verify will require for one suite case."""
    return 'deny' if spec['sample'] == 'private' or (spec['app_id'] == 'app-b' and template == 'a_only') else 'allow'


def self_check():
    """Cross-platform dry run: suite, templates and predictions, without host or browser."""
    suite = preflight()
    specs = {case['id']: case for case in suite['cases']}
    print('AI 360 U01 离线自检：不启动浏览器、接收端或策略服务。')
    print(f"样例文件校验通过：{len(suite['cases'])} 个合成样例。")
    for template, template_label in (('a_only', '仅 A 允许'), ('all_allow', 'A 与 B 均允许')):
        with tempfile.TemporaryDirectory(prefix='ai360-u01-check-') as temporary:
            store = ReleaseStore(temporary)
            store.initialize()
            preview = store.preview(template=template)
        for scope, scope_label in (('text_only', '仅文本'), ('text_and_txt', '文本及单个 UTF-8 TXT')):
            print(f'模板：{template_label}｜范围：{scope_label}')
            for case in impact_cases(preview, scope):
                if case.action != expected_action(specs[case.id], template):
                    raise DemoVerificationError(f'样例 {case.id} 的策略预测与封存核验要求不一致。')
                print(f"  预测 {case.label}｜{'允许' if case.action == 'allow' else '阻断'}｜{case.reason}")
    print('自检通过：预测与封存核验要求一致。')
    return 0


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if args == ['--check']:
        try:
            return self_check()
        except (DemoVerificationError, DemoError, PolicyError) as exc:
            print('自检未通过：' + str(exc), file=sys.stderr)
            return 1
    if os.name != 'nt':
        print('本向导仅支持 Windows 交互终端（需要 Microsoft Edge 与 Windows 进程身份接口）。'
              '在其他系统可运行 python m2_setup_wizard.py --check 做离线自检。', file=sys.stderr)
        return 1
    try:
        preflight()
    except DemoVerificationError as exc:
        print(str(exc) + '演示未开始。', file=sys.stderr)
        return 1
    if len(args)!=1:
        print('缺少 Edge 路径；请使用提供的 Windows 启动入口。'); return 1
    return run(args[0])

if __name__=='__main__':
    raise SystemExit(main())
