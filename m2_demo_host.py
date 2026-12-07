"""U01 local synthetic demo host; never accepts external destinations or real data."""
from __future__ import annotations
import base64
from contextlib import closing
import ctypes
import ctypes.wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from m1_managed_identity import IdentityAuthority, ManagedSessions
from m1_text_classification import github_token_spans
from m1_windows_identity import WindowsIdentity
from m2_application_admission import TargetBinding
from m2_demo_audit_snapshot import (DATABASE_NAME, FINAL_REPORT_NAME, MAX_FINAL_REPORT_BYTES,
                                    dashboard_digest, read_snapshot)
from m2_policy_release import ReleaseStore
from m2_policy_runtime import running
from sqlite_store import SQLiteSecurityStore

EMPLOYEE = WindowsIdentity('S-1-5-21-100-200-300-1001', '0000000000000001')
MANAGER = WindowsIdentity('S-1-5-21-100-200-300-1002', '0000000000000002')
SUBMIT = WindowsIdentity('S-1-5-21-100-200-300-1003', '0000000000000003')
NORMAL = '普通办公对照'
RESTRICTED = '-----BEGIN RSA PRIVATE KEY-----\nQUkzNjAtRDA1LVJTQS1jYW5hcnk=\n-----END RSA PRIVATE KEY-----'

_U01_MARKER = '.ai360-u01-demo'
_U01_RUN_PATTERN = 'u01-[a-f0-9]{32}'

class DemoError(RuntimeError):
    pass

def _check(value, reason):
    if not value:
        raise DemoError(reason)

def _require_windows():
    """The host needs Edge and Win32 process identity; refuse early elsewhere."""
    if os.name != 'nt':
        raise DemoError('U01 本地演示宿主仅支持 Windows：需要 Microsoft Edge 与 Windows 进程身份接口。')

def _process_creation(pid):
    if os.name != 'nt':
        raise DemoError('only Windows process identity is supported')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise DemoError('process identity unavailable')
    try:
        creation, exit_time, kernel_time, user_time = (ctypes.c_ulonglong() for _ in range(4))
        if not kernel.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(creation), ctypes.byref(exit_time),
                                      ctypes.byref(kernel_time), ctypes.byref(user_time)):
            raise DemoError('process creation time unavailable')
        return str(creation.value)
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))

def _safe_path(path):
    path = Path(path).absolute()
    for entry in (path, *path.parents):
        if entry.exists():
            st = entry.lstat()
            if entry.is_symlink() or getattr(st, 'st_file_attributes', 0) & 0x400:
                raise DemoError('reparse path refused')
    return path

def _descendants(parent):
    class Entry(ctypes.Structure):
        _fields_=[('size',ctypes.wintypes.DWORD),('usage',ctypes.wintypes.DWORD),
                  ('pid',ctypes.wintypes.DWORD),('heap',ctypes.c_size_t),
                  ('module',ctypes.wintypes.DWORD),('threads',ctypes.wintypes.DWORD),
                  ('parent',ctypes.wintypes.DWORD),('priority',ctypes.c_long),
                  ('flags',ctypes.wintypes.DWORD),('name',ctypes.c_wchar*260)]
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype=ctypes.c_void_p
    snapshot=kernel.CreateToolhelp32Snapshot(2,0)
    if snapshot in (None,ctypes.c_void_p(-1).value):
        raise DemoError('process inventory unavailable')
    try:
        entry=Entry(); entry.size=ctypes.sizeof(entry); rows=[]
        ok=kernel.Process32FirstW(ctypes.c_void_p(snapshot),ctypes.byref(entry))
        while ok:
            rows.append((entry.pid,entry.parent)); ok=kernel.Process32NextW(ctypes.c_void_p(snapshot),ctypes.byref(entry))
    finally:
        kernel.CloseHandle(ctypes.c_void_p(snapshot))
    found=[]; todo=[parent]
    while todo:
        current=todo.pop()
        for pid,ppid in rows:
            if ppid==current and pid not in found:
                found.append(pid); todo.append(pid)
    return found

def _closed(port):
    with socket.socket() as sock:
        sock.settimeout(3)
        return sock.connect_ex(('127.0.0.1',port)) in (10061,111)

def _alive(pid, creation):
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong]
    kernel.OpenProcess.restype=ctypes.c_void_p
    handle=kernel.OpenProcess(0x1000,False,pid)
    if not handle:
        if ctypes.get_last_error() in (87,1168): return False
        raise DemoError('process state unavailable')
    try:
        started,ended,ktime,utime=(ctypes.c_ulonglong() for _ in range(4))
        _check(kernel.GetProcessTimes(ctypes.c_void_p(handle),ctypes.byref(started),ctypes.byref(ended),
                                      ctypes.byref(ktime),ctypes.byref(utime)), 'process time unavailable')
        exit_code=ctypes.c_ulong()
        _check(kernel.GetExitCodeProcess(ctypes.c_void_p(handle),ctypes.byref(exit_code)), 'process state unavailable')
        return str(started.value)==creation and exit_code.value==259
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))

def _terminate_owned(pid, creation):
    """Terminate only the process whose opened handle still has the captured identity."""
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong]
    kernel.OpenProcess.restype=ctypes.c_void_p
    handle=kernel.OpenProcess(0x1001,False,pid)  # query + terminate
    if not handle:
        if ctypes.get_last_error() in (87,1168): return
        raise DemoError('owned process unavailable')
    try:
        started,ended,ktime,utime=(ctypes.c_ulonglong() for _ in range(4))
        _check(kernel.GetProcessTimes(ctypes.c_void_p(handle),ctypes.byref(started),ctypes.byref(ended),
                                      ctypes.byref(ktime),ctypes.byref(utime)), 'process time unavailable')
        if str(started.value)!=creation: return  # PID has been reused; do not touch it.
        exit_code=ctypes.c_ulong()
        _check(kernel.GetExitCodeProcess(ctypes.c_void_p(handle),ctypes.byref(exit_code)), 'process state unavailable')
        if exit_code.value == 259:
            _check(kernel.TerminateProcess(ctypes.c_void_p(handle),1), 'owned process termination failed')
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))

def _write_new(path, raw):
    with Path(path).open('xb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    _check(Path(path).read_bytes() == raw, 'evidence write failed')

def _receiver(root, run_id, role, key):
    target = 'target-' + role
    log = root / (target + '.jsonl')
    log.touch(exist_ok=False)
    lock = threading.Lock()
    observation = {'invalid': False, 'count': 0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def setup(self):
            super().setup(); self.connection.settimeout(3)
        def reply(self, code, value):
            raw = json.dumps(value, separators=(',', ':')).encode('ascii')
            self.send_response(code); self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def authorized(self):
            return self.headers.get_all('Host') == [f'127.0.0.1:{self.server.server_port}'] and self.headers.get_all('X-AI360-Key') == [key]
        def do_GET(self):
            if not self.authorized() or self.path not in ('/identity', '/capabilities'):
                return self.reply(403, {'error': 'rejected'})
            self.reply(200, {'run_id': run_id, 'target_id': target, **({'attachment_version': 1} if self.path == '/capabilities' else {})})
        def do_POST(self):
            try:
                _check(self.authorized() and self.path in ('/receive', '/receive-attachment'), 'receiver endpoint')
                _check(not self.headers.get_all('Transfer-Encoding') and len(self.headers.get_all('Content-Length', [])) == 1, 'framing')
                size = int(self.headers['Content-Length']); _check(0 < size <= 32768, 'size')
                body = self.rfile.read(size); _check(len(body) == size, 'short payload')
                obj = json.loads(body); attachment = self.path == '/receive-attachment'
                _check(type(obj) is dict and set(obj) == {'run_id','target_id','operation'} | ({'filename','content_b64'} if attachment else {'text'}), 'payload')
                _check(obj['run_id'] == run_id and obj['target_id'] == target and re.fullmatch('[a-f0-9]{32}', obj['operation']), 'binding')
                if attachment:
                    raw = base64.b64decode(obj['content_b64'], validate=True)
                    _check(base64.b64encode(raw).decode('ascii') == obj['content_b64'] and 0 < len(raw) <= 8192, 'attachment')
                    _check(obj['filename'] in ('control.txt', 'restricted.txt'), 'filename')
                else:
                    _check(type(obj['text']) is str and 0 < len(obj['text']) <= 2048, 'text')
                    raw = obj['text'].encode('utf-8')
                absent = b'-----BEGIN ' not in raw and b'QUkzNjAtRDA1LVJTQS1jYW5hcnk=' not in raw
                tokens_absent = (
                    all(prefix not in raw for prefix in (b'ghp_', b'gho_', b'ghu_', b'ghr_', b'github_pat_'))
                    and not github_token_spans(raw.decode('utf-8', errors='replace'))
                )
                _check(absent and tokens_absent, 'restricted sample reached receiver')
                record = {'run_id':run_id,'target_id':target,'operation':obj['operation'],
                          'kind':'attachment' if attachment else 'text','length':len(raw),
                          'sha256':hashlib.sha256(raw).hexdigest(),'disposition':'ack',
                          'private_absent':absent,'tokens_absent':tokens_absent}
                if attachment:
                    record['filename_sha256'] = hashlib.sha256(obj['filename'].encode()).hexdigest()
                with lock, log.open('a', encoding='ascii') as output:
                    output.write(json.dumps(record,separators=(',',':'))+'\n'); output.flush(); os.fsync(output.fileno())
                    observation['count'] += 1
                self.reply(200, {**{n:obj[n] for n in ('run_id','target_id','operation')},
                                 **({'length':len(raw),'sha256':hashlib.sha256(raw).hexdigest()} if attachment else {})})
            except Exception:
                with lock: observation['invalid'] = True
                self.close_connection = True
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        server.daemon_threads = False
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval':.05}); thread.start()
        print(json.dumps({'ready':True,'pid':os.getpid(),'target_id':target,'run_id':run_id,'port':server.server_port}),flush=True)
        deadline=time.monotonic()+900
        try:
            while not (root/(target+'.stop')).exists() and time.monotonic()<deadline:
                time.sleep(.05)
        finally:
            server.shutdown(); thread.join()
        endpoint=f'http://127.0.0.1:{server.server_port}/receive'
    with lock:
        seal={'run_id':run_id,'target_id':target,'endpoint':endpoint,'count':observation['count'],
              'invalid':observation['invalid'],'log_sha256':hashlib.sha256(log.read_bytes()).hexdigest()}
    _write_new(root/(target+'-seal.json'),json.dumps(seal,separators=(',',':')).encode('ascii'))

def _remove_owned_scratch(root, run_id, root_identity, *, marker_name, run_pattern):
    """After sealing evidence, remove only this run's checked, non-reparse scratch tree."""
    _check(root.is_absolute() and root != root.parent and '..' not in root.parts,
           'invalid scratch location')
    _check(_safe_path(root) == root and re.fullmatch(run_pattern, run_id),
           'scratch identity changed')
    target = root
    if os.name == 'nt':
        # Convert an ordinary absolute path only. The extended spelling also reaches
        # Edge descendants whose full paths exceed MAX_PATH on this Windows host.
        name = str(root)
        _check(not name.startswith(('\\\\?\\', '\\\\.\\')), 'device path refused')
        target = Path('\\\\?\\UNC\\' + name[2:] if name.startswith('\\\\') else '\\\\?\\' + name)

    def checked_stat(path):
        info = path.lstat()
        _check(not stat.S_ISLNK(info.st_mode) and
               not (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
               'reparse path refused')
        return info

    def check_root():
        for ancestor in reversed(target.parents):
            checked_stat(ancestor)
        info = checked_stat(target)
        _check(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == root_identity,
               'scratch identity changed')

    marker = target / marker_name
    def check_marker():
        try:
            valid = stat.S_ISREG(checked_stat(marker).st_mode) and marker.read_bytes() == run_id.encode('ascii')
        except FileNotFoundError:
            valid = False
        _check(valid, 'scratch marker changed')

    check_root()
    check_marker()
    # Scandir errors must propagate. Check the whole tree before removing any entry.
    pending = [target]
    while pending:
        directory = pending.pop()
        checked_stat(directory)
        for child in directory.iterdir():
            if stat.S_ISDIR(checked_stat(child).st_mode):
                pending.append(child)
    for child in target.iterdir():
        if child != marker:
            check_root()
            if stat.S_ISDIR(checked_stat(child).st_mode):
                shutil.rmtree(child)
            else:
                child.unlink()
    check_root()
    check_marker()
    marker.unlink()
    try:
        target.rmdir()
    except OSError:
        # If a new child or an open handle blocks the last removal, retain ownership
        # evidence only in the same original directory, never in a replacement.
        check_root()
        _write_new(marker, run_id.encode('ascii'))
        raise


class DemoHost:
    """One new demo root, one enrollment, one published release, bounded lifetime."""
    def __init__(self, root, scope, template, edge):
        _require_windows()
        _check(scope in ('text_only','text_and_txt') and template in ('a_only','all_allow'), 'invalid selection')
        self.edge=Path(edge).absolute(); _check(self.edge.is_file() and self.edge.name.lower()=='msedge.exe','Edge unavailable')
        self.root=_safe_path(root); self.root.mkdir(exist_ok=False)
        scratch_stat = self.root.lstat()
        self._root_identity = (scratch_stat.st_dev, scratch_stat.st_ino)
        self.run_id='u01-'+secrets.token_hex(16); self.scope=scope; self.template=template
        self.deadline=time.monotonic()+900; self.processes=[]; self.ports=[]; self.browser=None; self.context=None; self.context_entered=False
        self.state='prepared'; self.activation=None; self.targets={}; self.keys={k:secrets.token_hex(32) for k in ('a','b')}
        self.observation_error=False; self.observation_lock=threading.Lock(); self.in_flight=0
        self._browser_seen={}; self._browser_monitor_error=False; self._monitor_stop=threading.Event(); self._monitor=None
        self.resume=secrets.token_bytes(32)
        _write_new(self.root/_U01_MARKER,self.run_id.encode('ascii'))
        (self.root/'releases').mkdir(); self.releases=ReleaseStore(self.root/'releases'); self.releases.initialize()
        (self.root/'profile').mkdir(); (self.root/'samples').mkdir()
        _write_new(self.root/'samples'/'control.txt',NORMAL.encode('utf-8'))
        _write_new(self.root/'samples'/'restricted.txt',RESTRICTED.encode('utf-8'))
        _write_new(self.root/'submission-observations.jsonl',b'')
        self.store=SQLiteSecurityStore(self.root/'experiment.sqlite3'); self.store.initialize()
        self.authority=IdentityAuthority(self.run_id,EMPLOYEE.sid,SUBMIT.sid,MANAGER.sid,'synthetic-app-identity')
        _check(self.authority.handler(EMPLOYEE,{'action':'inspect'}).get('ok') is True,'identity observation')
        _check(self.authority.handler(MANAGER,{'action':'enroll','logon_id':EMPLOYEE.logon_id}).get('ok') is True,'identity enrollment')
        self.sessions=ManagedSessions(lambda request:self.authority.handler(SUBMIT,request),self.run_id,EMPLOYEE.sid,'synthetic-app-identity')
    def preview(self):
        _check(self.state=='prepared' and time.monotonic()<self.deadline,'preview not available')
        result=self.releases.preview(template=self.template)
        self._preview=result; self._reviewed_digest=result['preview_digest']; self._reviewed_scope=self.scope; self._reviewed_template=self.template
        return result
    def publish(self, *, confirm=False):
        _check(self.state=='prepared' and confirm is True and getattr(self,'_reviewed_scope',None)==self.scope and getattr(self,'_reviewed_template',None)==self.template and time.monotonic()<self.deadline,'explicit reviewed confirmation required')
        result=self.releases.confirm(self._preview,confirm=True,expected_digest=self._reviewed_digest)
        self._preview=None; self._published_scope=self.scope; self._published_template=self.template
        self.state='published'; return result
    def _start_receiver(self, role):
        env={k:v for k,v in os.environ.items() if not k.upper().startswith(('PYTHON','AI360_'))}
        env['AI360_DEMO_KEY']=self.keys[role]
        process=subprocess.Popen([sys.executable,'-E','-S','-B',str(Path(__file__).resolve()),'--receiver',str(self.root),self.run_id,role],
                                 stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,
                                 creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self.processes.append((process,None))
        creation=_process_creation(process.pid); self.processes[-1]=(process,creation)
        result=[]; done=threading.Event()
        def read():
            try: result.append(process.stdout.readline(4097))
            finally: done.set()
        threading.Thread(target=read,daemon=True).start()
        _check(done.wait(12) and result and len(result[0])<=4096,'receiver startup timeout')
        ready=json.loads(result[0]); _check(ready.get('ready') is True and ready.get('pid')==process.pid and ready.get('run_id')==self.run_id and ready.get('target_id')=='target-'+role,'receiver identity')
        port=ready['port']; _check(type(port) is int and 0<port<65536 and port not in self.ports,'receiver port')
        self.ports.append(port); endpoint=f'http://127.0.0.1:{port}/receive'
        self.targets['target-'+role]={'endpoint':endpoint,'run_id':self.run_id}
        return TargetBinding('target-'+role,endpoint,self.run_id,self.keys[role])
    def start(self):
        _check(self.state=='published' and time.monotonic()<self.deadline and self.scope==self._published_scope
               and self.template==self._published_template,'publish first with unchanged selection')
        try:
            targets={f'target-{role}':self._start_receiver(role) for role in ('a','b')}
            self.context=running(self.root/'releases',self.store,lambda *_:None,self.sessions,targets,
                input_scope=self.scope,run_id=self.run_id,employee_sid=EMPLOYEE.sid,resume_key=self.resume,
                redaction_enabled=True,attachment_redaction_enabled=self.scope=='text_and_txt',local_demo_login=True)
            self.server=self.context.__enter__(); self.context_entered=True
            self.activation=dict(self.server.policy_activation,input_scope=self.scope)
            original=self.server.submission.submit
            def observed(operation, text, *args, **kwargs):
                with self.observation_lock:
                    self.in_flight+=1
                try:
                    result=original(operation,text,*args,**kwargs)
                except BaseException:
                    with self.observation_lock:
                        self.observation_error=True; self.in_flight-=1
                    raise
                try:
                    attachment=kwargs.get('attachment'); raw=attachment.raw if attachment is not None else text.encode('utf-8')
                    record={'run_id':self.run_id,'operation':operation,'kind':'attachment' if attachment is not None else 'text',
                            'app_id':kwargs.get('app_id'),'length':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
                            'status':result[0],'outcome':str(result[1])}
                    if attachment is not None:
                        record['filename_sha256']=hashlib.sha256(attachment.filename.encode('utf-8')).hexdigest()
                    with self.observation_lock, (self.root/'submission-observations.jsonl').open('a',encoding='ascii') as output:
                        output.write(json.dumps(record,separators=(',',':'))+'\n'); output.flush(); os.fsync(output.fileno())
                except Exception:
                    self.observation_error=True
                finally:
                    with self.observation_lock:
                        self.in_flight-=1
                return result
            self.server.submission.submit=observed
            self.ports.append(self.server.server_port)
            self.browser=subprocess.Popen([str(self.edge),'--user-data-dir='+str(self.root/'profile'),'--no-first-run',
                        '--no-default-browser-check','--new-window','http://127.0.0.1:'+str(self.server.server_port)+'/'])
            self.processes.append((self.browser,None))
            self.processes[-1]=(self.browser,_process_creation(self.browser.pid))
            self._browser_seen[self.browser.pid]=self.processes[-1][1]
            def monitor_browser():
                while not self._monitor_stop.is_set():
                    try:
                        if self.browser.poll() is not None: return
                        _check(_process_creation(self.browser.pid)==self._browser_seen[self.browser.pid], 'browser identity changed')
                        for pid in _descendants(self.browser.pid):
                            try: self._browser_seen.setdefault(pid,_process_creation(pid))
                            except DemoError:
                                if ctypes.get_last_error() not in (87,1168): raise
                    except Exception:
                        self._browser_monitor_error=True; return
                    self._monitor_stop.wait(.2)
            self._monitor=threading.Thread(target=monitor_browser,daemon=True,name='ai360-demo-process-observer')
            self._monitor.start()
            self.state='activated'; return self.activation
        except BaseException:
            self.state='failed'; raise
    def issue_bootstrap(self):
        _check(self.state=='activated' and time.monotonic()<self.deadline and self.browser.poll() is None,'demo unavailable')
        result=self.authority.handler(EMPLOYEE,{'action':'issue'})
        _check(result.get('ok') is True,'login code unavailable or enrollment expired')
        return result['bootstrap']
    def manifest(self):
        processes=getattr(self,'_inventory',None)
        if processes is None:
            processes=[{'pid':p.pid,'creation_time':c} for p,c in self.processes]
        return {'format_version':1,'run_id':self.run_id,'input_scope':self.scope,'template':self.template,
                'activation':self.activation,'targets':self.targets,
                'observation_error':self.observation_error,
                'resource_inventory':{'processes':processes, 'ports':list(self.ports)}}
    def live_verify(self):
        _check(self.state=='activated' and time.monotonic()<self.deadline and self.browser.poll() is None
               and self.scope==self._published_scope and self.template==self._published_template,'demo unavailable')
        from m2_demo_verify import verify_run
        with self.observation_lock:
            if self.in_flight:
                return {'status':'pending','reason':'submission in progress'}
            return verify_run(self.root,self.manifest(),sealed=False)

    def stop(self, *, verify=False, outcome=None):
        """Stop owned processes, preserve evidence first, then remove owned scratch."""
        _check(outcome in (None,'unknown','failed'), 'invalid stop outcome')
        _check(self.state in ('activated','failed','published','prepared'), 'already stopped')
        previous_state=self.state
        failures=[]; browser_forced=False; process_checks=[]; listener_checks=[]
        try:
            inventory={p.pid:c for p,c in self.processes if c is not None}
            if len(inventory)!=len(self.processes): failures.append('process ownership incomplete')
            try:
                if self._monitor is not None:
                    self._monitor_stop.set(); self._monitor.join(timeout=3)
                inventory.update(self._browser_seen)
                if self._monitor is not None:
                    _check(not self._monitor.is_alive() and not self._browser_monitor_error,'browser observation incomplete')
                if self.browser is not None and self.browser.poll() is None and self.browser.pid in inventory:
                    _check(_process_creation(self.browser.pid)==inventory[self.browser.pid],'browser identity changed')
                    for pid in _descendants(self.browser.pid):
                        try: inventory[pid]=_process_creation(pid)
                        except DemoError:
                            if ctypes.get_last_error() not in (87,1168): raise
            except Exception:
                failures.append('browser process inventory unavailable')
            self._inventory=[{'pid':pid,'creation_time':creation} for pid,creation in sorted(inventory.items())]
            if self.context_entered:
                try:
                    self.context.__exit__(None,None,None); self.context_entered=False; self.context=None
                except Exception:
                    failures.append('runtime cleanup incomplete')
            if self.browser is not None and self.browser.poll() is None:
                if self.browser.pid not in inventory:
                    try:
                        self.browser.terminate()  # retained Popen handle, never a naked PID
                        self.browser.wait(timeout=3)
                    except Exception:
                        failures.append('browser cleanup incomplete')
            if self.browser is not None:
                other_owned={p.pid for p,_ in self.processes if p is not self.browser}
                for pid,creation in reversed(list(inventory.items())):
                    try:
                        if pid not in other_owned and _alive(pid,creation):
                            browser_forced=True; _terminate_owned(pid,creation)
                    except Exception:
                        failures.append('observed browser child cleanup incomplete')
                try: self.browser.wait(timeout=5)
                except Exception: failures.append('browser cleanup incomplete')
            for role in ('a','b'):
                try:
                    if (self.root/('target-'+role+'.jsonl')).exists():
                        (self.root/('target-'+role+'.stop')).touch(exist_ok=True)
                except Exception:
                    failures.append('receiver stop signal failed')
            for process,_ in self.processes:
                if process is not self.browser:
                    try:
                        _check(process.wait(timeout=10)==0,'receiver stop failed')
                    except Exception:
                        failures.append('receiver cleanup incomplete')
            deadline=time.monotonic()+8
            while any(_alive(pid,creation) for pid,creation in inventory.items()) and time.monotonic()<deadline:
                time.sleep(.1)
            process_checks=[{'pid':pid,'creation_time':creation,'exited':not _alive(pid,creation)} for pid,creation in sorted(inventory.items())]
            listener_checks=[{'port':port,'closed':_closed(port)} for port in self.ports]
            if not all(item['exited'] for item in process_checks) or not all(item['closed'] for item in listener_checks):
                failures.append('owned processes or listeners remain')
            _check(not failures, 'cleanup incomplete')
            database = read_snapshot(self.store.path)
            manifest=self.manifest()
            if verify:
                try:
                    _check(previous_state=='activated' and not self.observation_error,'verification unavailable')
                    from m2_demo_verify import verify_run
                    report=verify_run(self.root,manifest,sealed=True)
                except Exception:
                    report={'status':'failed','reason':'evidence verification failed','run_id':self.run_id,'format_version':1}
            else:
                with closing(sqlite3.connect(self.store.path.as_uri()+'?mode=ro',uri=True)) as connection:
                    connection.execute('PRAGMA query_only=ON')
                    unknown=connection.execute("SELECT count(*) FROM security_requests WHERE state='UNKNOWN'").fetchone()[0]
                final_outcome='unknown' if unknown else (outcome or ('failed' if previous_state=='failed' else 'cancelled'))
                report={'status':final_outcome,'run_id':self.run_id,'format_version':1}
            # The standalone bytes admitted to the viewer must match the database
            # verified after the runtime and receivers stopped.
            _check(read_snapshot(self.store.path) == database, 'database changed during verification')
            evidence=_safe_path(self.root.parent/(self.run_id+'.evidence')); evidence.mkdir(exist_ok=False)
            manifest_raw=json.dumps(manifest,ensure_ascii=True,sort_keys=True).encode('ascii')
            report_raw=json.dumps(report,ensure_ascii=True,sort_keys=True).encode('ascii')
            artifacts={'manifest.json':manifest_raw,'precleanup.json':report_raw}
            for name in ('submission-observations.jsonl','target-a.jsonl','target-b.jsonl','target-a-seal.json','target-b-seal.json'):
                if (self.root/name).exists(): artifacts[name]=(self.root/name).read_bytes()
            _check(all(value not in database for value in (NORMAL.encode(),RESTRICTED.encode(),self.resume.hex().encode())),
                   'private material in compatibility database')
            artifacts[DATABASE_NAME]=database
            hashes={}
            for name,raw in artifacts.items():
                _write_new(evidence/name,raw); hashes[name]=hashlib.sha256(raw).hexdigest()
            _write_new(evidence/'sha256.json',json.dumps(hashes,sort_keys=True).encode('ascii'))
            _remove_owned_scratch(self.root, self.run_id, self._root_identity,
                                  marker_name=_U01_MARKER, run_pattern=_U01_RUN_PATTERN)
            cleanup={'run_id':self.run_id,'services_exit_zero':True,'profile_removed':not (self.root/'profile').exists(),
                     'scratch_removed':not self.root.exists(),'process_checks':process_checks,'listener_checks':listener_checks,
                     'browser_forced':browser_forced}
            _write_new(evidence/'cleanup.json',json.dumps(cleanup,sort_keys=True).encode('ascii'))
            if verify and report.get('status')=='verified_pending_cleanup':
                from m2_demo_verify import finalize
                result=finalize(report,cleanup)
            else:
                result=dict(report,cleanup=cleanup)
            final_raw = json.dumps(result, ensure_ascii=True, sort_keys=True).encode('ascii')
            _write_new(evidence/FINAL_REPORT_NAME, final_raw)
            self.state='verified' if result.get('status')=='passed' else result.get('status','failed')
            if (verify and report.get('status') in ('verified_pending_cleanup', 'unknown')
                    and result.get('status') in ('passed', 'unknown')
                    and cleanup['profile_removed'] and cleanup['scratch_removed']):
                viewer = {'evidence': str(evidence), 'run_id': self.run_id, 'sha256': hashes[DATABASE_NAME]}
                if report.get('cases') and len(final_raw) <= MAX_FINAL_REPORT_BYTES:
                    viewer['dashboard_sha256'] = dashboard_digest(viewer['sha256'], final_raw)
                return dict(result, audit_viewer=viewer)
            return result
        except BaseException:
            self.state='cleanup_failed'
            try:
                failure={'run_id':self.run_id,'status':'cleanup_failed','checks':failures or ['cleanup evidence unavailable'],
                         'scratch_retained':self.root.exists(),'browser_forced':browser_forced,
                         'process_checks':process_checks,'listener_checks':listener_checks}
                _write_new(self.root.parent/(self.run_id+'.cleanup-failed.json'),json.dumps(failure,sort_keys=True).encode('ascii'))
            except Exception:
                pass
            raise

if __name__=='__main__':
    try:
        _check(len(sys.argv)==5 and sys.argv[1]=='--receiver' and sys.argv[4] in ('a','b'),'invalid receiver invocation')
        root=_safe_path(sys.argv[2]); run=sys.argv[3]; key=os.environ.pop('AI360_DEMO_KEY','')
        _check(re.fullmatch(_U01_RUN_PATTERN,run) and re.fullmatch('[a-f0-9]{64}',key) and (root/_U01_MARKER).read_text('ascii')==run,'invalid receiver scope')
        _receiver(root,run,sys.argv[4],key)
    except Exception:
        raise SystemExit(1)
