"""Separate, loopback-only browser adapter for the ADR-0005 Windows lab."""
from __future__ import annotations

import hashlib
import base64
import hmac
import html
import json
import re
import secrets
import socket
import threading
import time
from m2_text_attachment import parse_attachment
from m2_csv_attachment import (
    CSV_REDACTED_FILENAME, CsvAttachment, CsvContactResidual, parse_csv_attachment,
    parse_csv_redaction_source, redact_csv_contacts,
)
from m2_tsv_attachment import (
    TSV_REDACTED_FILENAME, TsvAttachment, parse_tsv_attachment, parse_tsv_redaction_source, redact_tsv_contacts,
)
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_request import valid_id
from m1_browser_lab import SubmissionService
from m1_text_classification import ClassificationOutcome
from m2_text_redaction import BoundedRedactor, RedactionPreviews
from m2_submission_feedback import FeedbackOutcome, feedback_for


# Shared presentation for every page variant. Served as same-origin files because the
# page CSP allows no inline style or script.
_UI_STYLE = """/* AI 360 受管发送页：纯展示样式。脚本只依赖元素 id，不依赖这里的任何类名。 */
:root {
  color-scheme: light dark;
  --bg: #f3f5f8; --surface: #ffffff; --subtle: #f6f8fb; --text: #18212d; --muted: #4f5b6b;
  --border: #d9dfe7; --border-strong: #838e9e; --field: #ffffff; --field-readonly: #eef1f5;
  --primary: #1d4ed8; --primary-hover: #1e40af; --on-primary: #ffffff;
  --button: #ffffff; --button-hover: #eef2f7; --focus: #2563eb;
  --info-fg: #1e3a8a; --info-bg: #eff4ff; --info-line: #3b6fe0;
  --sent-fg: #05603a; --sent-bg: #ecfdf3; --sent-line: #12915b;
  --blocked-fg: #9b1c14; --blocked-bg: #fef3f2; --blocked-line: #d92d20;
  --unknown-fg: #7a2e0b; --unknown-bg: #fffaeb; --unknown-line: #dc6803;
  --review-fg: #4a1fb8; --review-bg: #f4f1ff; --review-line: #7a5af8;
  --shadow: 0 1px 2px rgb(16 24 40 / .06), 0 1px 3px rgb(16 24 40 / .08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e131a; --surface: #161d27; --subtle: #1b2430; --text: #e7ecf2; --muted: #a7b1be;
    --border: #2a3441; --border-strong: #6b7787; --field: #10161e; --field-readonly: #1e2733;
    --primary: #7aa7ff; --primary-hover: #a1c0ff; --on-primary: #0b1424;
    --button: #1d2632; --button-hover: #273240; --focus: #8ab4ff;
    --info-fg: #c7d7fe; --info-bg: #172338; --info-line: #6c95f0;
    --sent-fg: #a6f4c5; --sent-bg: #0f2a1d; --sent-line: #32d583;
    --blocked-fg: #fecdca; --blocked-bg: #33171a; --blocked-line: #f97066;
    --unknown-fg: #fedf89; --unknown-bg: #2e2111; --unknown-line: #fdb022;
    --review-fg: #d9d6fe; --review-bg: #221c3d; --review-line: #9b8afb;
    --shadow: 0 1px 2px rgb(0 0 0 / .4);
  }
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.65 system-ui, -apple-system, "Segoe UI", "PingFang SC", "Hiragino Sans GB",
        "Microsoft YaHei", "Noto Sans SC", "Noto Sans CJK SC", sans-serif;
  padding: clamp(1rem, 4vw, 2.5rem) clamp(.75rem, 4vw, 2rem) 3rem;
}
body > * { max-width: 48rem; margin-inline: auto; }
.app-header { margin-bottom: 1.25rem; }
.app-brand { margin: 0; font-size: .8125rem; font-weight: 700; letter-spacing: .08em; color: var(--primary); }
.app-header h1 { margin: .1rem 0 .35rem; font-size: clamp(1.5rem, 4vw, 1.875rem); line-height: 1.25; }
.app-header p:last-child { margin: 0; color: var(--muted); }
body > section {
  position: relative; overflow: hidden;
  margin-block: 0 1rem; padding: clamp(1rem, 3.5vw, 1.5rem);
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow);
}
body > p { color: var(--muted); font-size: .875rem; }
h2 { margin: 0 0 .5rem; font-size: 1.125rem; line-height: 1.35; }
p { margin: .5rem 0; }
section > p:not(.note):not(.meta) { color: var(--muted); }
.note { color: var(--muted); font-size: .875rem; }
label { display: block; margin: 1rem 0 .35rem; font-weight: 600; }
textarea, select, input[type="password"], input[type="file"] {
  display: block; width: 100%; font: inherit; color: inherit; background: var(--field);
  border: 1px solid var(--border-strong); border-radius: 10px; padding: .55rem .75rem;
}
textarea { min-height: 8.5rem; resize: vertical; }
[data-reason-editor] textarea { min-height: 6rem; }
textarea[readonly] { background: var(--field-readonly); }
select:disabled, input:disabled, textarea:disabled { background: var(--field-readonly); color: var(--muted); cursor: not-allowed; }
input[type="file"] { padding: .4rem .5rem; }
input[type="file"]::file-selector-button {
  margin-right: .75rem; padding: .35rem .8rem; font: inherit; font-weight: 600; color: var(--text);
  background: var(--button); border: 1px solid var(--border-strong); border-radius: 8px; cursor: pointer;
}
.actions { display: flex; flex-wrap: wrap; gap: .5rem; margin-top: 1rem; }
button {
  min-height: 2.5rem; padding: .45rem 1rem; font: inherit; font-weight: 600; line-height: 1.4;
  color: var(--text); background: var(--button); border: 1px solid var(--border-strong); border-radius: 10px; cursor: pointer;
}
button:hover:not(:disabled) { background: var(--button-hover); }
#continue, #attachment-submit, #demo-login-form button,
[id$="redaction-preview"], [id$="redaction-confirm"] {
  color: var(--on-primary); background: var(--primary); border-color: var(--primary);
}
#continue:hover:not(:disabled), #attachment-submit:hover:not(:disabled), #demo-login-form button:hover:not(:disabled),
[id$="redaction-preview"]:hover:not(:disabled), [id$="redaction-confirm"]:hover:not(:disabled) {
  background: var(--primary-hover); border-color: var(--primary-hover);
}
button:disabled { opacity: .5; cursor: not-allowed; }
section > button[id$="redaction-guide"] {
  margin: 1rem .5rem 0 0; color: var(--review-fg); background: var(--review-bg); border-color: var(--review-line);
}
section > button[id$="redaction-guide"]:hover:not(:disabled) { background: var(--button-hover); }
:focus:not(:focus-visible) { outline: none; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
textarea:focus-visible, select:focus-visible, input:focus-visible { outline-offset: 0; border-color: var(--focus); }
output, [role="status"] { display: block; }
output:empty, [role="status"]:empty, .meta:empty, pre:empty { display: none; }
output {
  --state-fg: var(--info-fg); --state-bg: var(--info-bg); --state-line: var(--info-line);
  margin-top: 1rem; padding: .7rem .9rem; border-radius: 10px;
  color: var(--state-fg); background: var(--state-bg); border-left: 4px solid var(--state-line);
}
output::before {
  display: inline-block; margin-right: .5rem; padding: 0 .5rem; border-radius: 999px;
  font-size: .75rem; font-weight: 700; line-height: 1.5rem; vertical-align: 1px;
  color: var(--state-bg); background: var(--state-fg);
}
output[data-state="sent"] { --state-fg: var(--sent-fg); --state-bg: var(--sent-bg); --state-line: var(--sent-line); }
output[data-state="blocked"], output[data-state="error"] { --state-fg: var(--blocked-fg); --state-bg: var(--blocked-bg); --state-line: var(--blocked-line); }
output[data-state="unknown"] { --state-fg: var(--unknown-fg); --state-bg: var(--unknown-bg); --state-line: var(--unknown-line); }
output[data-state="redacted"] { --state-fg: var(--review-fg); --state-bg: var(--review-bg); --state-line: var(--review-line); }
output[data-state="sent"]::before { content: "已完成"; content: "已完成" / ""; }
output[data-state="blocked"]::before { content: "已阻止"; content: "已阻止" / ""; }
output[data-state="error"]::before { content: "未完成"; content: "未完成" / ""; }
output[data-state="unknown"]::before { content: "需核实"; content: "需核实" / ""; }
output[data-state="redacted"]::before { content: "待审阅"; content: "待审阅" / ""; }
output[data-state="cancelled"]::before { content: "已取消"; content: "已取消" / ""; }
pre {
  max-height: 22rem; overflow: auto; margin: 1rem 0 0; padding: .75rem .9rem;
  font: .875rem/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, "Noto Sans Mono CJK SC", monospace;
  white-space: pre-wrap; overflow-wrap: anywhere;
  background: var(--subtle); border: 1px solid var(--border); border-radius: 10px;
}
.meta { margin: 1rem 0 0; font-size: .875rem; color: var(--muted); overflow-wrap: anywhere; }
.meta + .meta { margin-top: .25rem; }
details.rules { margin: .75rem 0; border: 1px solid var(--border); border-radius: 10px; background: var(--subtle); }
details.rules > summary { padding: .55rem .9rem; font-weight: 600; cursor: pointer; border-radius: 10px; }
details.rules[open] > summary { border-bottom: 1px solid var(--border); border-radius: 10px 10px 0 0; }
details.rules > p { margin: 0; padding: .55rem .9rem; color: var(--muted); font-size: .875rem; }
details.rules > p + p { padding-top: 0; }
.reason-panel, [id$="-application-alternatives"] {
  margin-top: 1rem; padding: .9rem 1rem; background: var(--subtle);
  border: 1px dashed var(--border-strong); border-radius: 10px;
}
.reason-panel label { margin-top: .5rem; }
.reason-panel p, [id$="-application-alternatives"] p { margin-top: 0; color: var(--muted); font-size: .875rem; }
.reason-panel [role="status"] { margin-top: .5rem; color: var(--muted); font-size: .875rem; }
[id$="-application-alternatives"] button { margin: .25rem .5rem 0 0; }
section[aria-busy="true"]::before {
  content: ""; position: absolute; inset: 0 0 auto; height: 3px;
  background: linear-gradient(90deg, transparent, var(--primary), transparent);
  background-size: 50% 100%; background-repeat: no-repeat;
  animation: ai360-busy 1.1s linear infinite;
}
section[aria-busy="true"] .actions::after {
  content: "正在处理…"; align-self: center; color: var(--muted); font-size: .875rem;
}
@keyframes ai360-busy { from { background-position: -50% 0; } to { background-position: 150% 0; } }
@media (prefers-reduced-motion: reduce) {
  section[aria-busy="true"]::before { animation: none; background: var(--primary); opacity: .6; }
}
@media (max-width: 30rem) {
  .actions { flex-direction: column; }
  .actions button { width: 100%; }
  section[aria-busy="true"] .actions::after { align-self: flex-start; }
}
@media (forced-colors: active) {
  output { border: 1px solid CanvasText; }
  output::before { color: Canvas; background: CanvasText; forced-color-adjust: none; }
}
""".encode('utf-8')

_UI_SCRIPT = """'use strict';
// Presentation only: maps the fixed result texts written by the page scripts to a
// visual state, and marks a card busy while one of its requests is in flight.
// It never reads or changes form values, tickets, storage or responses.
(() => {
  const states = [
    ['unknown', /尚不确定|可能未知|无法确定|可能已开始发送|可能再次发送|^unknown$/],
    ['sent', /发送已完成|^登录成功|^succeeded$/],
    ['redacted', /^已替换|^已清空/],
    ['cancelled', /^已取消/],
    ['blocked', /被阻止|不允许|未获允许/],
    ['error', /未发送|未执行|未成功|无效|无法|不能|失效|请选择|^not_executed$/],
  ];
  function classify(text) {
    const value = text.trim();
    if (!value) return '';
    for (const [state, pattern] of states) if (pattern.test(value)) return state;
    return 'info';
  }
  function reflect(node) {
    const state = classify(node.textContent);
    if (state) node.dataset.state = state; else delete node.dataset.state;
  }
  const watcher = new MutationObserver(records => {
    for (const record of records) {
      const target = record.target.nodeType === Node.ELEMENT_NODE ? record.target : record.target.parentElement;
      const node = target && target.closest('output');
      if (node) reflect(node);
    }
  });
  for (const node of document.querySelectorAll('output')) {
    reflect(node);
    watcher.observe(node, {childList: true, characterData: true, subtree: true});
  }

  // Busy indicator. The original fetch promise is returned unchanged.
  let origin = null;
  const remember = event => { origin = event.target instanceof Element ? event.target.closest('body > section') : null; };
  document.addEventListener('click', remember, true);
  document.addEventListener('submit', remember, true);
  const pending = new Map();
  const nativeFetch = window.fetch;
  window.fetch = function (...args) {
    const promise = nativeFetch.apply(this, args);
    const section = origin;
    if (section) {
      pending.set(section, (pending.get(section) || 0) + 1);
      section.setAttribute('aria-busy', 'true');
      const done = () => {
        const left = pending.get(section) - 1;
        if (left > 0) { pending.set(section, left); return; }
        pending.delete(section);
        section.removeAttribute('aria-busy');
      };
      promise.then(done, done);
    }
    return promise;
  };
})();
""".encode('utf-8')


_PAGE = """<!doctype html><html lang="zh-CN"><meta charset=utf-8>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>AI 360 安全发送</title>
<link rel="stylesheet" href="/ui.css">
<script src="/ui.js" defer></script>
<header class="app-header"><p class="app-brand">AI 360</p><h1>安全发送</h1>
<p>内容发送前会在本机完成安全检查。检查未通过或无法完成时，内容不会发送。</p></header>
<section id="text-section" aria-labelledby="text-section-title"><h2 id="text-section-title">文本提交</h2>
<form id="submit-form">
<label for="text">待发送文本</label>
<textarea id="text" maxlength="2048" required></textarea>
<div class="actions"><button id="continue">提交</button>
<button id="new-operation" type="button">开始新操作</button></div>
</form>
<output id="outcome" role="status" aria-live="polite"></output>
<script src="/lab.js" defer></script></section>""".encode('utf-8')

_DEMO_LOGIN_PAGE = '''<section id="demo-login-section" aria-labelledby="demo-login-title"><h2 id="demo-login-title">本地演示登录</h2>
<p id="demo-login-help">请输入在终端申请的一次性登录码。</p>
<form id="demo-login-form"><label for="demo-bootstrap">一次性登录码</label>
<input id="demo-bootstrap" type="password" autocomplete="off" aria-describedby="demo-login-help" required>
<div class="actions"><button type="submit">登录</button></div></form><output id="demo-login-outcome" role="status" aria-live="polite"></output>
<script src="/demo-login.js" defer></script></section>'''.encode('utf-8')

_DEMO_LOGIN_SCRIPT = ''''use strict';
const demoForm = document.querySelector('#demo-login-form');
const demoCode = document.querySelector('#demo-bootstrap');
const demoResult = document.querySelector('#demo-login-outcome');
demoForm.addEventListener('submit', async event => {
  event.preventDefault();
  const bootstrap = demoCode.value; demoCode.value = '';
  const button = demoForm.querySelector('button'); button.disabled = true;
  ai360SessionChanged();
  try {
    const response = await fetch('/session', {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({bootstrap})});
    const body = await response.json();
    const authenticated = response.status === 200 && body.outcome === 'authenticated';
    if (authenticated) ai360SessionChanged();
    demoResult.textContent = authenticated ?
      '登录成功，可以开始演示。' : '登录未成功，请在终端重新申请一次性登录码。';
  } catch { demoResult.textContent = '登录未成功，请在终端重新申请一次性登录码。'; }
  finally { button.disabled = false; }
});'''.encode('utf-8')

_SCRIPT = """const form = document.querySelector("#submit-form");
const output = document.querySelector("#outcome");
const field = form.querySelector("#text");
const submit = document.querySelector("#continue");
const start = document.querySelector("#new-operation");
const storageKey = "m1-managed-operation";
let pending = JSON.parse(sessionStorage.getItem(storageKey) || "null");
function showOperation() {
    field.readOnly = pending !== null;
    submit.textContent = pending ? "继续此操作" : "提交";
}
if (pending) field.value = pending.text;
showOperation();
start.addEventListener("click", () => {
    sessionStorage.removeItem(storageKey);
    pending = null;
    field.value = "";
    output.textContent = "";
    showOperation();
});
async function post(path, data) {
    const reply = await fetch(path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(data),
    });
    return {status: reply.status, ...await reply.json()};
}
form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    start.disabled = true;
    try {
        if (!pending) {
            const text = field.value;
            const opened = await post("/operations", {text});
            if (opened.status !== 201) {
                output.textContent = opened.outcome;
                return;
            }
            pending = {text, ticket: opened.ticket};
            sessionStorage.setItem(storageKey, JSON.stringify(pending));
            showOperation();
        }
        const result = await post("/submit", pending);
        output.textContent = result.outcome;
    } catch {
        output.textContent = "unknown";
    } finally {
        submit.disabled = false;
        start.disabled = false;
    }
});""".encode('utf-8')

_FEEDBACK_SCRIPT = """'use strict';
function ai360Feedback(result) {
  const unknown = {code:'unknown', message:'发送结果尚不确定，请先核实；请勿重复发送。'};
  const choices = {
    sent:[200,'succeeded','发送已完成。'],
    sensitive_blocked:[403,'not_executed','检测到受限制内容，本次发送被阻止，内容未发送。'],
    application_blocked:[403,'not_executed','当前应用不允许发送，内容未发送。可从目录另选获准应用并创建新操作。'],
    policy_blocked:[403,'not_executed','本次提交未获允许，内容未发送。'],
    check_unavailable:[503,'not_executed','暂时无法完成检查，内容未发送。'],
    invalid_request:[400,'not_executed','提交信息无效，请检查输入并重新创建操作。'],
    invalid_ticket:[403,'not_executed','操作凭据无效或已失效，无法确定此前发送结果，请先核实。'],
    cancelled:[200,'cancelled','已取消，内容未发送']
  };
  if (!result || typeof result !== 'object' || typeof result.feedback !== 'string') return unknown;
  if (result.feedback === 'unknown' && result.outcome === 'unknown' && [409,503].includes(result.status)) return unknown;
  if (result.feedback === 'not_executed' && result.outcome === 'not_executed' && [403,404].includes(result.status) && result.explanation === '本次操作未执行。')
    return {code:'not_executed',message:'本次操作未执行。'};
  if (!Object.prototype.hasOwnProperty.call(choices,result.feedback)) return unknown;
  const [status,outcome,message] = choices[result.feedback];
  if (result.status !== status || result.outcome !== outcome || result.explanation !== message) return unknown;
  return {code:result.feedback,message};
}

const alternativeSessionSignal = new BroadcastChannel('ai360-application-alternatives');
function ai360SessionChanged() {
  window.dispatchEvent(new Event('ai360-session-changed'));
  alternativeSessionSignal.postMessage(null);
}

function ai360BusinessReason(container, reset, input, inputEvent, applications) {
  const open = container.querySelector('[data-action="open"]');
  const editor = container.querySelector('[data-reason-editor]');
  const status = container.querySelector('[role="status"]');
  const reason = container.querySelector('textarea');
  const review = container.querySelector('[data-action="review"]');
  const edit = container.querySelector('[data-action="edit"]');
  const close = container.querySelector('[data-action="close"]');
  let revision = 0;

  function valid() {
    return reason.value.trim().length > 0 && reason.value.length <= reason.maxLength;
  }
  function setReviewMode(readOnly) {
    reason.readOnly = readOnly;
    review.hidden = readOnly;
    edit.hidden = !readOnly;
    review.disabled = !valid();
  }
  function clearDraft() {
    status.textContent = '';
    reason.value = '';
    setReviewMode(false);
    editor.hidden = true;
    open.hidden = false;
  }
  function clear() {
    clearDraft();
    container.hidden = true;
    return ++revision;
  }
  function show(result, requestRevision) {
    if (requestRevision === revision && ai360Feedback(result).code === 'application_blocked') {
      container.hidden = false;
    }
  }

  open.addEventListener('click', () => {
    status.textContent = '';
    editor.hidden = false;
    open.hidden = true;
    reason.focus();
  });
  reason.addEventListener('input', () => { review.disabled = !valid(); });
  review.addEventListener('click', () => {
    if (!valid()) return;
    setReviewMode(true);
    reason.focus();
  });
  edit.addEventListener('click', () => {
    setReviewMode(false);
    reason.focus();
  });
  close.addEventListener('click', () => {
    const reviewed = reason.readOnly;
    clearDraft();
    open.focus();
    status.textContent = reviewed
      ? '已完成本地核对。草稿已清除。业务理由未提交。'
      : '草稿已清除。业务理由未提交。';
  });

  reset.addEventListener('click', clear);
  input.addEventListener(inputEvent, clear);
  applications.addEventListener('change', clear);
  window.addEventListener('ai360-session-changed', clear);
  window.addEventListener('pagehide', clear);
  window.addEventListener('pageshow', event => { if (event.persisted) clear(); });
  alternativeSessionSignal.addEventListener('message', clear);
  clear();
  return {clear, show};
}

function ai360AlternativeGuide(container, applications, reset, input, output) {
  let revision = 0;
  const clear = () => {
    container.hidden = true;
    container.replaceChildren();
    return ++revision;
  };
  window.addEventListener('ai360-session-changed', clear);
  window.addEventListener('pagehide', clear);
  alternativeSessionSignal.addEventListener('message', clear);

  function show(result, blockedApp, requestRevision) {
    if (requestRevision !== revision || ai360Feedback(result).code !== 'application_blocked') return;
    const context = result.alternativeContext;
    const candidates = result.alternatives;
    const directory = new Map(Array.from(applications.options, option => [option.value, option]));
    if (typeof context !== 'string' || !/^[a-f0-9]{64}$/.test(context) ||
        !Array.isArray(candidates) || !candidates.length ||
        candidates.some(candidate => !candidate || typeof candidate.display_name !== 'string' ||
          candidate.app_id === blockedApp ||
          candidate.display_name !== directory.get(candidate.app_id)?.dataset.displayName) ||
        new Set(candidates.map(candidate => candidate.app_id)).size !== candidates.length) {
      output.textContent = '当前应用不允许发送，内容未发送。';
      return;
    }

    const explanation = document.createElement('p');
    explanation.textContent = '选择目录允许的应用后，请重新输入或选取内容。提交时会重新检查。';
    container.append(explanation);
    for (const {app_id} of candidates) {
      const name = directory.get(app_id).textContent;
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.appId = app_id;
      button.textContent = '在 ' + name + ' 开始新操作';
      button.addEventListener('click', async () => {
        if (requestRevision !== revision) return;
        const selectionRevision = clear();
        let current = false;
        try {
          const response = await fetch('/alternative-context', {
            headers: {'X-AI360-Alternative-Context': context},
            mode: 'same-origin', redirect: 'error'
          });
          current = response.status === 204;
        } catch { /* A session that cannot be checked cannot continue the guide. */ }
        if (selectionRevision !== revision) return;
        if (!current) {
          output.textContent = '本次应用选择已失效，请核对当前会话和应用目录。';
          return;
        }
        reset.click();
        applications.value = app_id;
        output.textContent = '已选择 ' + name + '。请重新提供内容，提交时会重新检查。';
        input.focus();
      });
      container.append(button);
    }
    container.hidden = false;
  }
  return {clear, show};
}
""".encode('utf-8')


def _application_choices(catalog):
    entries = [(app, " ".join(app.display_name.split())) for app in catalog.apps]
    # When names collide, label every entry. A literal display name can itself
    # look like another app's generated label. Catalog IDs have no parentheses.
    include_ids = len({name for _, name in entries}) != len(entries)
    choices = []
    for app, name in entries:
        label = f"{name}（{app.app_id}）" if include_ids else name
        # Preserve the exact directory name through HTML newline normalization.
        display_name = html.escape(app.display_name).replace("\r", "&#13;")
        choices.append(f'<option value="{html.escape(app.app_id)}" data-display-name="{display_name}">'
                       f'{html.escape(label)}</option>')
    return "".join(choices)


def _business_reason_controls(channel):
    return f"""<div id="{channel}-business-reason" class="reason-panel" role="group" aria-label="业务理由草稿" hidden>
<button type="button" data-action="open">填写业务理由</button>
<div data-reason-editor hidden>
<p id="{channel}-business-reason-help">仅供本人核对，尚未提交。离席前请主动清理。点击“关闭草稿”只清除本栏。刷新当前页（F5 或 Ctrl+R）会清除本页所有业务理由草稿，并结束本页其他编辑。最多 500 个字符单位，部分表情计为两个。</p>
<label for="{channel}-business-reason-input">业务理由</label>
<textarea id="{channel}-business-reason-input" aria-describedby="{channel}-business-reason-help"
 maxlength="500" autocomplete="off" spellcheck="false"></textarea>
<div class="actions"><button type="button" data-action="review" disabled>核对理由</button>
<button type="button" data-action="edit" hidden>修改理由</button>
<button type="button" data-action="close">关闭草稿</button></div>
</div>
<div role="status" aria-atomic="true"></div>
</div>"""


_ATTACHMENT_INTRO = '文本附件</h2><p>选择单个 UTF-8 无 BOM 的 TXT 文件；最多 8192 字节、2048 字符。更换文件请开始新操作。'
_ATTACHMENT_PAGE = ("""<section id="attachment-section" aria-labelledby="attachment-section-title"><h2 id="attachment-section-title">"""
+ _ATTACHMENT_INTRO + """</p>
<label for="attachment-app_id">应用</label><select id="attachment-app_id">__OPTIONS__</select>
<form id="attachment-form"><label for="attachment-file">附件文件</label><input id="attachment-file" type="file" accept=".txt" required>
<div class="actions"><button id="attachment-submit">提交附件</button>
<button id="attachment-new-operation" type="button">开始新的附件操作</button></div></form>
<output id="attachment-outcome" role="status" aria-live="polite"></output>
<div id="attachment-application-alternatives" role="group" aria-label="可选应用" hidden></div>
__BUSINESS_REASON__
<button id="attachment-redaction-guide" type="button" hidden>进入脱敏预览</button></section>
<script src="/attachment.js" defer></script>""").encode('utf-8')
_ATTACHMENT_SCRIPT = """const af = document.querySelector('#attachment-form');
const file = document.querySelector('#attachment-file');
const appChoice = document.querySelector('#attachment-app_id');
const ao = document.querySelector('#attachment-outcome');
const ab = document.querySelector('#attachment-submit');
const an = document.querySelector('#attachment-new-operation');
const ag = document.querySelector('#attachment-redaction-guide');
const tableKind = file.dataset.tableKind;
const tableGuide = tableKind && document.getElementById(tableKind + '-redaction-guide');
const attachmentAlternatives = ai360AlternativeGuide(
  document.querySelector('#attachment-application-alternatives'), appChoice, an, file, ao);
const attachmentBusinessReason = ai360BusinessReason(
  document.querySelector('#attachment-business-reason'), an, file, 'change', appChoice);
const ak = 'm2-attachment-operation';
let ap = JSON.parse(sessionStorage.getItem(ak) || 'null');
let snapshot = null;
var attachmentBusy = false;
if (ap) { appChoice.value = ap.app_id; ao.textContent = '上次操作结果可能未知，请先核实；请勿重复发送。'; }
function state() { appChoice.disabled = attachmentBusy || ap !== null || snapshot !== null; file.disabled = attachmentBusy || snapshot !== null; }
state();
function hideGuides() { ag.hidden = true; if (tableGuide) tableGuide.hidden = true; }
an.addEventListener('click', () => { ap = null; snapshot = null; sessionStorage.removeItem(ak); file.value = ''; ao.textContent = ''; hideGuides(); state(); });
an.addEventListener('click', attachmentAlternatives.clear);
file.addEventListener('change', attachmentAlternatives.clear);
appChoice.addEventListener('change', attachmentAlternatives.clear);
file.addEventListener('change', hideGuides);
appChoice.addEventListener('change', hideGuides);
ag.addEventListener('click', () => {
  const section = document.querySelector('#attachment-redaction-section');
  if (section && ap) section.dispatchEvent(new CustomEvent('ai360-redaction-guide', {detail:ap.app_id}));
});
if (tableGuide) tableGuide.addEventListener('click', () => {
  const section = document.getElementById(tableKind + '-redaction-section');
  if (section && ap) section.dispatchEvent(new CustomEvent('ai360-redaction-guide', {detail:ap.app_id}));
});
async function sendAttachment(path, payload) {
  const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  return {...await r.json(), status:r.status, alternativeContext:r.headers.get('X-AI360-Alternative-Context')};
}
af.addEventListener('submit', async event => {
  event.preventDefault();
  if (attachmentBusy) return;
  const requestRevision = attachmentAlternatives.clear();
  const reasonRevision = attachmentBusinessReason.clear();
  ab.disabled = true; an.disabled = true;
  hideGuides();
  const selectedApp = ap ? ap.app_id : appChoice.value;
  attachmentBusy = true; state();
  try {
    if (!snapshot) {
      const f = file.files[0]; if (!f || file.files.length !== 1 || f.size > 8192) {
        ao.textContent = '请选择一个不超过 8192 字节的 UTF-8 .txt' + (tableKind ? ' 或受限 .' + tableKind : '') + ' 文件'; return;
      }
      const bytes = new Uint8Array(await f.arrayBuffer());
      let binary = ''; for (const byte of bytes) binary += String.fromCharCode(byte);
      snapshot = {filename:f.name, content_b64:btoa(binary)};
      state();
    }
    const app_id = selectedApp;
    if (!ap) {
      const opened = await sendAttachment('/attachment/operations', {app_id, ...snapshot});
      if (opened.status !== 201) { ao.textContent = ai360Feedback(opened).message; snapshot = null; state(); return; }
      ap = {app_id, ticket:opened.ticket}; sessionStorage.setItem(ak, JSON.stringify(ap)); state();
    }
    const result = await sendAttachment('/attachment/submit', {app_id, ...snapshot, ticket:ap.ticket});
    ao.textContent = ai360Feedback(result).message;
    attachmentAlternatives.show(result, app_id, requestRevision);
    const filename = snapshot.filename.toLowerCase();
    const isTable = tableKind && filename.endsWith('.' + tableKind);
    if (filename.endsWith('.txt') || (isTable && ['csv', 'tsv'].includes(tableKind))) {
      attachmentBusinessReason.show(result, reasonRevision);
    }
    const blocked = result.status === 403 && result.outcome === 'not_executed' &&
                    ai360Feedback(result).code === 'sensitive_blocked';
    ag.hidden = !(blocked && !isTable && document.querySelector('#attachment-redaction-section'));
    if (tableGuide) tableGuide.hidden = !(blocked && isTable);
  } catch { ao.textContent = '发送结果尚不确定，请勿重复发送'; }
  finally { attachmentBusy = false; ab.disabled = false; an.disabled = false; state(); }
});""".encode("utf-8")

_REDACTION_PAGE = """<section id="redaction-section" aria-labelledby="redaction-section-title"><h2 id="redaction-section-title">正文脱敏预览</h2>
<details class="rules"><summary>支持识别的内容与限制</summary>
<p>身份证号、居民身份证号字段须独占一行。中英文冒号及两侧空格或制表符均可。连续 17 位半角数字后接一位数字、X 或 x 即受保护，包括校验位有误的值。请核对预览中的替换标记。</p>
<p>支持完整私钥块。GitHub 令牌支持 ghp_、gho_、ghu_、ghr_ 后接 36 位字母数字，以及 github_pat_ 后接 82 位字母、数字或下划线。安装令牌支持 ghs_ 经典短格式及带应用 ID 和三段 JWT 的变长格式。识别区分大小写，按结构及边界匹配，同形文本也会命中。</p>
<p>联系方式仅支持单独一行的手机、手机号、mobile、phone 或邮箱、email 字段，中英文冒号，字段名和冒号周围可用空格或制表符。手机限连续 11 位 ASCII 数字且以 13–19 开头。邮箱本地部分限 ASCII 字母数字及 ._%+-，点不能首尾或连续；域名须包含点及字母末段，仅限 ASCII 字母数字和内部连字符。裸值、行内表达、多个值、CSV/JSON 及其他格式可能未识别；未命中不代表安全，也不验证号码或邮箱真实性。</p>
</details>
<p class="note">服务重启后预览会失效；预览失效不能证明之前的发送没有发生，请先核实。</p>
<label for="redaction-app_id">应用</label><select id="redaction-app_id">__OPTIONS__</select>
<label for="redaction-text">文本</label><textarea id="redaction-text" maxlength="4096"></textarea>
<div class="actions"><button id="redaction-preview" type="button">生成脱敏预览</button>
<button id="redaction-confirm" type="button" disabled>确认发送预览</button>
<button id="redaction-cancel" type="button" disabled>取消</button>
<button id="redaction-new-operation" type="button" hidden>开始新的独立操作</button></div>
<pre id="redaction-result" tabindex="0" aria-label="脱敏预览内容"></pre><output id="redaction-outcome" role="status" aria-live="polite"></output>
__BUSINESS_REASON__</section>
<script src="/redaction.js" defer></script>""".replace('__BUSINESS_REASON__', _business_reason_controls('redaction')).encode('utf-8')

_REDACTION_SCRIPT = """const rf = document.querySelector('#redaction-text');
const ra = document.querySelector('#redaction-app_id');
const rp = document.querySelector('#redaction-preview');
const rc = document.querySelector('#redaction-confirm');
const rx = document.querySelector('#redaction-cancel');
const rr = document.querySelector('#redaction-result');
const ro = document.querySelector('#redaction-outcome');
const rn = document.querySelector('#redaction-new-operation');
const redactionPendingKey = 'm2-redaction-maybe-sent';
const reasonOnPreview = false;
const reviewReason = ai360BusinessReason(
  document.querySelector('#redaction-business-reason'), rn, rf, 'input', ra);
let review = null, busy = false, confirming = false, cancelling = false, locked = false;
document.querySelector('#redaction-section').addEventListener('ai360-redaction-guide', event => {
  if (busy || review || locked || confirming || cancelling) {
    document.querySelector('#redaction-section').scrollIntoView({block:'start'});
    return;
  }
  if (rf.value) {
    ro.textContent = '请先处理当前脱敏操作或已有输入，再开始新的预览。';
    return;
  }
  if (![...ra.options].some(option => option.value === event.detail)) return;
  reviewReason.clear();
  ra.value = event.detail;
  rf.focus();
  ro.textContent = '请重新提供内容，生成预览并审阅后再决定是否发送。';
  document.querySelector('#redaction-section').scrollIntoView({block:'start'});
});
try {
  if (sessionStorage.getItem(redactionPendingKey) !== null) {
    locked = true; rn.hidden = false;
    ro.textContent = '上次发送结果可能未知，请先核实；新操作可能再次发送';
  }
} catch { locked = true; ro.textContent = '无法保存发送状态，暂不能确认发送'; }
function reviewState() {
  rf.readOnly = busy || review !== null || locked;
  ra.disabled = busy || review !== null || locked;
  rp.disabled = busy || review !== null || locked;
  rc.disabled = busy || !review || confirming || cancelling || locked;
  rx.disabled = !review || cancelling || locked;
}
async function reviewPost(path, data) {
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
  return {...await response.json(), status:response.status};
}
rp.addEventListener('click', async () => {
  const reasonRevision = reviewReason.clear();
  if ([...rf.value].length > 2048) { ro.textContent = '文本不能超过 2048 个 Unicode 字符'; return; }
  busy = true; reviewState();
  try {
    const result = await reviewPost('/redaction/preview', {text:rf.value, app_id:ra.value});
    if (result.status !== 201) {
      if (reasonOnPreview && result.contact_residual !== true) reviewReason.show(result, reasonRevision);
      ro.textContent = ai360Feedback(result).message;
      return;
    }
    review = {ticket:result.ticket}; rr.textContent = result.preview;
    ro.textContent = '已替换 ' + result.count + ' 处支持的敏感内容，请审阅后确认或取消';
  } catch { ro.textContent = '无法生成预览，内容未发送'; }
  finally { busy = false; reviewState(); }
});
rc.addEventListener('click', async () => {
  if (!review || confirming) return;
  const reasonRevision = reviewReason.clear();
  try { sessionStorage.setItem(redactionPendingKey, '1'); }
  catch { locked = true; ro.textContent = '无法保存发送状态，暂不能确认发送'; reviewState(); return; }
  confirming = true; reviewState();
  const ticket = review.ticket;
  try {
    const result = await reviewPost('/redaction/confirm', {ticket});
    if (!review || review.ticket !== ticket) return;
    const shown = ai360Feedback(result);
    if (shown.code === 'sent') {
      sessionStorage.removeItem(redactionPendingKey);
      ro.textContent = shown.message; locked = true; rn.hidden = false;
    } else if (shown.code === 'unknown' || shown.code === 'invalid_ticket' || result.outcome !== 'not_executed') {
      if (shown.code !== 'invalid_ticket') shown.message = '发送结果尚不确定，请先核实；请勿重复发送。';
      ro.textContent = shown.message; locked = true; rn.hidden = false;
    } else {
      sessionStorage.removeItem(redactionPendingKey);
      ro.textContent = shown.message; locked = true; rn.hidden = false;
      if (!reasonOnPreview) reviewReason.show(result, reasonRevision);
    }
  } catch {
    if (review && review.ticket === ticket) {
      ro.textContent = '发送结果尚不确定，请先核实；新操作可能再次发送'; locked = true; rn.hidden = false;
    }
  }
  finally { confirming = false; reviewState(); }
});
rx.addEventListener('click', async () => {
  if (!review || cancelling) return;
  reviewReason.clear();
  const ticket = review.ticket;
  cancelling = true; reviewState();
  try {
    const result = await reviewPost('/redaction/cancel', {ticket});
    if (!review || review.ticket !== ticket) return;
    if (ai360Feedback(result).code === 'cancelled') {
      sessionStorage.removeItem(redactionPendingKey);
      review = null; locked = false; rn.hidden = true; rf.value = ''; rr.textContent = ''; ro.textContent = ai360Feedback(result).message;
    } else { ro.textContent = '无法取消：操作可能已开始发送，请勿重复发送'; locked = true; }
  } catch {
    if (review && review.ticket === ticket) { ro.textContent = '取消结果尚不确定，请勿重复发送'; locked = true; }
  } finally { cancelling = false; reviewState(); }
});
rn.addEventListener('click', () => {
  try { sessionStorage.removeItem(redactionPendingKey); }
  catch { ro.textContent = '无法清除发送状态，暂不能开始新操作'; return; }
  review = null; locked = false; rn.hidden = true; rf.value = ''; rr.textContent = '';
  ro.textContent = '已开始新的独立操作'; reviewState();
});
reviewState();""".encode('utf-8')

_ATTACHMENT_REDACTION_PAGE = """<section id="attachment-redaction-section" aria-labelledby="attachment-redaction-section-title"><h2 id="attachment-redaction-section-title">TXT 附件脱敏预览</h2>
<details class="rules"><summary>支持识别的内容与限制</summary>
<p>身份证号、居民身份证号字段须独占一行。中英文冒号及两侧空格或制表符均可。连续 17 位半角数字后接一位数字、X 或 x 即受保护，包括校验位有误的值。请核对预览中的替换标记。</p>
<p>支持完整私钥块。GitHub 令牌支持 ghp_、gho_、ghu_、ghr_ 后接 36 位字母数字，以及 github_pat_ 后接 82 位字母、数字或下划线。安装令牌支持 ghs_ 经典短格式及带应用 ID 和三段 JWT 的变长格式。识别区分大小写，按结构及边界匹配，同形文本也会命中。</p>
<p>联系方式仅支持单独一行的手机、手机号、mobile、phone 或邮箱、email 字段，中英文冒号，字段名和冒号周围可用空格或制表符。手机限连续 11 位 ASCII 数字且以 13–19 开头。邮箱本地部分限 ASCII 字母数字及 ._%+-，点不能首尾或连续；域名须包含点及字母末段，仅限 ASCII 字母数字和内部连字符。裸值、行内表达、多个值、CSV/JSON 及其他格式可能未识别；未命中不代表安全，也不验证号码或邮箱真实性。</p>
</details>
<p class="note">服务重启后预览会失效；预览失效不能证明之前的发送没有发生，请先核实。</p>
<label for="attachment-redaction-app_id">应用</label><select id="attachment-redaction-app_id">__OPTIONS__</select>
<label for="attachment-redaction-file">单个 UTF-8 .txt 文件</label><input id="attachment-redaction-file" type="file" accept=".txt">
<div class="actions"><button id="attachment-redaction-preview" type="button">生成附件脱敏预览</button>
<button id="attachment-redaction-confirm" type="button" disabled>确认发送预览</button>
<button id="attachment-redaction-cancel" type="button" disabled>取消</button>
<button id="attachment-redaction-new-operation" type="button" hidden>开始新的独立操作</button></div>
<p id="attachment-redaction-metadata" class="meta"></p><pre id="attachment-redaction-result" tabindex="0" aria-label="脱敏预览内容"></pre>
<output id="attachment-redaction-outcome" role="status" aria-live="polite"></output>
__BUSINESS_REASON__</section>
<script src="/attachment-redaction.js" defer></script>""".replace(
    '__BUSINESS_REASON__', _business_reason_controls('attachment-redaction')).encode('utf-8')

def _attachment_redaction_script():
    # The two review widgets deliberately have separate lexical scope and storage keys.
    script = _REDACTION_SCRIPT.decode('utf-8')
    script = script.replace('#redaction-', '#attachment-redaction-')
    script = script.replace('#attachment-redaction-text', '#attachment-redaction-file')
    script = script.replace('m2-redaction-maybe-sent', 'm2-attachment-redaction-maybe-sent')
    script = script.replace('/redaction/', '/attachment/redaction/')
    script = script.replace("rn, rf, 'input', ra", "rn, rf, 'change', ra")
    script = script.replace('rf.readOnly =', 'rf.disabled =')
    script = script.replace("  if ([...rf.value].length > 2048) { ro.textContent = '文本不能超过 2048 个 Unicode 字符'; return; }\n", '')
    script = script.replace("    const result = await reviewPost('/attachment/redaction/preview', {text:rf.value, app_id:ra.value});",
        """    const selectedApp = ra.value, selectedFile = rf.files[0];
    if (!selectedFile || rf.files.length !== 1 || selectedFile.size < 1 || selectedFile.size > 8192) {
      ro.textContent = '请选择一个不超过 8192 字节的 UTF-8 .txt 文件'; return;
    }
    const bytes = new Uint8Array(await selectedFile.arrayBuffer());
    let binary = ''; for (const byte of bytes) binary += String.fromCharCode(byte);
    const result = await reviewPost('/attachment/redaction/preview',
      {app_id:selectedApp, filename:selectedFile.name, content_b64:btoa(binary)});""")
    script = script.replace("review = {ticket:result.ticket}; rr.textContent = result.preview;",
        "review = {ticket:result.ticket}; rr.textContent = result.preview; document.querySelector('#attachment-redaction-metadata').textContent = result.filename + ' · ' + result.length + ' 字节';")
    script = script.replace("rr.textContent = '';", "rr.textContent = ''; document.querySelector('#attachment-redaction-metadata').textContent = ''; ")
    return ('(() => {\n' + script + '\n})();').encode('utf-8')

_ATTACHMENT_REDACTION_SCRIPT = _attachment_redaction_script()

_CSV_REDACTION_PAGE = """<section id="csv-redaction-section" aria-labelledby="csv-redaction-section-title"><h2 id="csv-redaction-section-title">联系人 CSV 脱敏预览</h2>
<p>清空手机和邮箱列的非空单元格。如有“身份证号”或“居民身份证号”列，将移除整列。姓名、公司及其他列内容将保留，请审阅后再确认发送。</p>
<label for="csv-redaction-app_id">应用</label><select id="csv-redaction-app_id">__OPTIONS__</select>
<label for="csv-redaction-file">单个 UTF-8 .csv 文件</label><input id="csv-redaction-file" type="file" accept=".csv">
<div class="actions"><button id="csv-redaction-preview" type="button">预览脱敏后的文件</button>
<button id="csv-redaction-confirm" type="button" disabled>确认发送预览</button>
<button id="csv-redaction-cancel" type="button" disabled>取消</button>
<button id="csv-redaction-new-operation" type="button" hidden>开始新的独立操作</button></div>
<p id="csv-redaction-metadata" class="meta"></p><p id="csv-redaction-columns" class="meta"></p>
<pre id="csv-redaction-result" tabindex="0" aria-label="脱敏预览内容"></pre>
<output id="csv-redaction-outcome" role="status" aria-live="polite"></output>
__BUSINESS_REASON__</section>
<script src="/csv-redaction.js" defer></script>""".replace(
    '__BUSINESS_REASON__', _business_reason_controls('csv-redaction')).encode('utf-8')


def _contact_table_redaction_script(kind):
    script = _ATTACHMENT_REDACTION_SCRIPT.decode('utf-8')
    script = script.replace('#attachment-redaction-', f'#{kind}-redaction-')
    script = script.replace('/attachment/redaction/', f'/{kind}/redaction/')
    script = script.replace('m2-attachment-redaction-maybe-sent', f'm2-{kind}-redaction-maybe-sent')
    script = script.replace('UTF-8 .txt 文件', f'UTF-8 .{kind} 文件')
    script = script.replace('const reasonOnPreview = false;', 'const reasonOnPreview = true;')
    script = script.replace(
        "const ro =",
        f"const columnsSummary = document.querySelector('#{kind}-redaction-columns');\nconst ro =",
    )
    script = script.replace("rr.textContent = '';", "rr.textContent = ''; columnsSummary.textContent = '';")
    script = script.replace(
        '      ro.textContent = ai360Feedback(result).message;\n      return;',
        """      ro.textContent = result.status === 403 && result.contact_residual === true
        ? '需移除的值也出现在保留内容中，请检查其他列。内容未发送。'
        : ai360Feedback(result).message;
      return;""",
    )
    script = script.replace(
        'review = {ticket:result.ticket}; rr.textContent = result.preview;',
        """if (ra.value !== selectedApp || rf.files[0] !== selectedFile ||
        result.app_id !== selectedApp || typeof result.target_id !== 'string') {
      ro.textContent = '无法核对预览目标，内容未发送。';
      return;
    }
    const removed = result.removed_headers, retained = result.retained_headers;
    if (!Array.isArray(removed) || !Array.isArray(retained) || retained.length === 0 ||
        ![...removed, ...retained].every(header => typeof header === 'string' && header.length > 0)) {
      ro.textContent = '无法核对预览中的列，内容未发送。';
      return;
    }
    columnsSummary.textContent = '已移除的列：' + (removed.join('、') || '无') +
      '。保留的列：' + retained.join('、') + '。';
    review = {ticket:result.ticket}; rr.textContent = result.preview;""",
    )
    script = script.replace(
        "result.filename + ' · ' + result.length + ' 字节'",
        "ra.selectedOptions[0].textContent + ' · ' + result.target_id + ' · ' + result.filename + ' · ' + result.length + ' 字节'",
    )
    script = script.replace(
        "'已替换 ' + result.count + ' 处支持的敏感内容，请审阅后确认或取消'",
        "'已清空 ' + result.count + ' 个联系方式单元格，请审阅后确认或取消'",
    )
    return script.encode('utf-8')


_CSV_REDACTION_SCRIPT = _contact_table_redaction_script('csv')
_TSV_REDACTION_SCRIPT = _contact_table_redaction_script('tsv')
_TSV_REDACTION_PAGE = _CSV_REDACTION_PAGE.replace(b'csv', b'tsv').replace(b'CSV', b'TSV').replace(
    '其他列内容将保留，请审阅后再确认发送。'.encode(),
    '其他列内容将保留。移除后须至少保留两列，请审阅后再确认发送。'.encode(),
)


class ManagedBrowserLab(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, store, receiver, sessions, *, run_id, employee_sid, resume_key, attachments_enabled=False,
                 redaction_enabled=False, redaction_clock=time.monotonic, attachment_redaction_enabled=False,
                 local_demo_login=False, csv_enabled=False, csv_redaction_enabled=False,
                 tsv_enabled=False, tsv_redaction_enabled=False, **options):
        if not valid_id(run_id) or type(resume_key) is not bytes or len(resume_key) != 32:
            raise ValueError("invalid run scope or resume key")
        if not store.path.is_file():
            raise ValueError("initialize the isolated experiment store first")
        store.get_request("__schema_healthcheck__")
        if type(attachments_enabled) is not bool:
            raise ValueError("invalid attachment mode")
        if type(csv_enabled) is not bool or (csv_enabled and not attachments_enabled):
            raise ValueError("invalid CSV mode")
        if type(csv_redaction_enabled) is not bool or (csv_redaction_enabled and not csv_enabled):
            raise ValueError("invalid CSV redaction mode")
        if type(tsv_enabled) is not bool or (tsv_enabled and (not attachments_enabled or csv_enabled)):
            raise ValueError("invalid TSV mode")
        if type(tsv_redaction_enabled) is not bool or (tsv_redaction_enabled and not tsv_enabled):
            raise ValueError("invalid TSV redaction mode")
        catalog = options.get("catalog")
        if type(local_demo_login) is not bool or (local_demo_login and catalog is None):
            raise ValueError("invalid local demo login mode")
        self.local_demo_login = local_demo_login
        if type(redaction_enabled) is not bool or (redaction_enabled and catalog is None):
            raise ValueError("invalid redaction mode")
        if (type(attachment_redaction_enabled) is not bool or
                (attachment_redaction_enabled and not (attachments_enabled and redaction_enabled))):
            raise ValueError("invalid attachment redaction mode")
        if attachments_enabled and (catalog is None or not all(
                app.target.verify_attachment_capability() for app in catalog.apps)):
            raise ValueError("attachment target capability unavailable")
        if csv_enabled and (catalog is None or not all(app.target.verify_csv_capability() for app in catalog.apps)):
            raise ValueError("CSV target capability unavailable")
        if tsv_enabled and (catalog is None or not all(app.target.verify_tsv_capability() for app in catalog.apps)):
            raise ValueError("TSV target capability unavailable")
        self.attachments_enabled = attachments_enabled
        self.csv_enabled = csv_enabled
        self.csv_redaction_enabled = csv_redaction_enabled
        self.tsv_enabled = tsv_enabled
        self.tsv_redaction_enabled = tsv_redaction_enabled
        self.redaction_enabled = redaction_enabled
        self.attachment_redaction_enabled = attachment_redaction_enabled
        self.redaction_previews = None
        self.redaction_scanner = None
        self.redaction_slots = threading.BoundedSemaphore(4)
        self.attachment_slots = threading.BoundedSemaphore(4)
        self.sessions = sessions
        self.run_id = run_id
        self.resume_key = resume_key
        self.cookie_name = f"ai360_{secrets.token_hex(12)}"
        self._alternative_key = secrets.token_bytes(32)
        self.principal = "windows-lab:" + hashlib.sha256(employee_sid.encode("ascii")).hexdigest()
        self.submission = SubmissionService(
            store, receiver, principal=self.principal, source=run_id,
            adapter="m1-managed-browser", csv_enabled=csv_enabled, tsv_enabled=tsv_enabled, **options,
        )
        try:
            super().__init__(("127.0.0.1", 0), _Handler)
            if redaction_enabled:
                self.redaction_scanner = BoundedRedactor()
            if redaction_enabled or csv_redaction_enabled or tsv_redaction_enabled:
                self.redaction_previews = RedactionPreviews(clock=redaction_clock)
        except Exception:
            if hasattr(self, 'socket'):
                self.socket.close()
            if self.redaction_previews is not None:
                self.redaction_previews.close()
            if self.redaction_scanner is not None:
                self.redaction_scanner.close()
            self.submission.close()
            raise
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    def server_close(self):
        try:
            super().server_close()
        finally:
            if self.redaction_previews is not None:
                self.redaction_previews.close()
            if self.redaction_scanner is not None:
                self.redaction_scanner.close()
            self.submission.close()

    def handle_error(self, request, client_address):
        # Tracebacks and request buffers are outside the retained experiment evidence.
        return

    def alternative_context(self, session):
        """Bind a guide to the current session and instance without exposing a credential."""
        if type(session) is not str or not self.sessions.check(session):
            return None
        return hmac.digest(self._alternative_key, session.encode("utf-8"), "sha256").hex()

    def _mac(self, operation, text, app_id=None):
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if self.submission.catalog is None:
            data = ["m1-g04-v1", self.run_id, self.principal, operation, digest]
        else:
            app = self.submission.catalog.resolve(app_id)
            if app is None:
                raise ValueError("unknown application")
            data = ["m2-app-v1", self.run_id, self.principal, operation, digest,
                    app.app_id, app.target_id, self.submission.catalog.digest]
        scoped = json.dumps(data, separators=(",", ":")).encode("ascii")
        return hmac.digest(self.resume_key, scoped, "sha256").hex()

    def new_operation(self, text, app_id=None):
        operation = secrets.token_hex(16)
        return operation, f"{operation}.{self._mac(operation, text, app_id)}"

    def submit(self, session, text, ticket, app_id=None):
        if not self.sessions.check(session):
            return 403, (FeedbackOutcome("not_executed", "invalid_ticket") if self.submission.catalog is not None else "not_executed")
        if type(ticket) is not str or not re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{64}", ticket):
            return 403, (FeedbackOutcome("not_executed", "invalid_ticket") if self.submission.catalog is not None else "not_executed")
        operation, signature = ticket.split(".")
        try:
            expected = self._mac(operation, text, app_id)
        except (ValueError, UnicodeError):
            return 403, (FeedbackOutcome("not_executed", "invalid_ticket") if self.submission.catalog is not None else "not_executed")
        if not hmac.compare_digest(signature, expected):
            return 403, (FeedbackOutcome("not_executed", "invalid_ticket") if self.submission.catalog is not None else "not_executed")
        request = f"m1g04:{operation}:{secrets.token_hex(16)}"
        return self.submission.submit(
            operation, text, request=request, claim_gate=lambda: self.sessions.claim_gate(session), app_id=app_id,
        )


    def _attachment_mac(self, operation, attachment, app_id):
        app = self.submission.catalog.resolve(app_id)
        if app is None:
            raise ValueError("unknown application")
        prefix = {CsvAttachment: "m2-csv-attachment-v1", TsvAttachment: "m2-tsv-attachment-v1"}.get(
            type(attachment), "m2-attachment-v1")
        data = [prefix, self.run_id, self.principal, operation, attachment.sha256,
                len(attachment.raw), attachment.filename, app.app_id, app.target_id,
                self.submission.catalog.digest]
        return hmac.digest(self.resume_key, json.dumps(data, separators=(",", ":"),
                            ensure_ascii=True).encode("ascii"), "sha256").hex()

    def new_attachment_operation(self, attachment, app_id):
        if not self._attachment_enabled(attachment):
            raise ValueError("attachment mode disabled")
        operation = secrets.token_hex(16)
        return operation, f"{operation}.{self._attachment_mac(operation, attachment, app_id)}"

    def submit_attachment(self, session, attachment, ticket, app_id):
        if not self._attachment_enabled(attachment):
            return 403, "not_executed"
        if not self.sessions.check(session) or type(ticket) is not str or not re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{64}", ticket):
            return 403, FeedbackOutcome("not_executed", "invalid_ticket")
        operation, signature = ticket.split(".")
        try:
            expected = self._attachment_mac(operation, attachment, app_id)
        except (ValueError, UnicodeError):
            return 403, FeedbackOutcome("not_executed", "invalid_ticket")
        if not hmac.compare_digest(signature, expected):
            return 403, FeedbackOutcome("not_executed", "invalid_ticket")
        return self.submission.submit(operation, attachment.text, app_id=app_id, attachment=attachment,
            request=f"m2att:{operation}:{secrets.token_hex(16)}",
            claim_gate=lambda: self.sessions.claim_gate(session))

    def _attachment_enabled(self, attachment):
        if not self.attachments_enabled:
            return False
        if type(attachment) is CsvAttachment:
            return self.csv_enabled
        if type(attachment) is TsvAttachment:
            return self.tsv_enabled
        return True

    def preview_redaction(self, session, text, app_id):
        if not self.redaction_enabled or not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        app = self.submission.catalog.resolve(app_id)
        if app is None or type(text) is not str or not text.strip() or len(text) > 2048:
            return 400, {'outcome': 'not_executed'}
        try:
            text.encode('utf-8')
        except UnicodeError:
            return 400, {'outcome': 'not_executed'}
        if not self.redaction_previews.available():
            return 503, {'outcome': 'not_executed'}
        result = self.redaction_scanner.classify(text)
        if type(result) is not tuple:
            return 503, {'outcome': 'not_executed'}
        candidate, count = result
        if not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        issued = self.redaction_previews.create(session=session, original=text, candidate=candidate,
            count=count, principal=self.principal, run_id=self.run_id, app_id=app.app_id,
            target_id=app.target_id, catalog_digest=self.submission.catalog.digest)
        if issued is None:
            return 503, {'outcome': 'not_executed'}
        operation, ticket = issued
        return 201, {'operation': operation, 'ticket': ticket, 'preview': candidate, 'count': count}

    def confirm_redaction(self, session, ticket):
        if not self.redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        opened = self.redaction_previews.begin(ticket, session, self.principal, self.run_id,
                                                self.submission.catalog)
        if opened is None:
            return 409, 'unknown'
        operation, candidate, app_id = opened
        try:
            return self.submission.submit(operation, candidate, app_id=app_id,
                request=f'm2redact:{operation}:{secrets.token_hex(16)}',
                claim_gate=lambda: self.redaction_previews.claim_gate(ticket, session, self.sessions))
        finally:
            self.redaction_previews.finish(ticket)

    def cancel_redaction(self, session, ticket):
        if not self.redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        if self.redaction_previews.cancel(ticket, session):
            return 200, 'cancelled'
        return 409, 'unknown'

    def preview_attachment_redaction(self, session, filename, content_b64, app_id):
        if not self.attachment_redaction_enabled or not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        app = self.submission.catalog.resolve(app_id)
        if app is None:
            return 400, {'outcome': 'not_executed'}
        try:
            original = parse_attachment(filename, content_b64)
        except (ValueError, UnicodeError):
            return 400, {'outcome': 'not_executed'}
        if not self.redaction_previews.available():
            return 503, {'outcome': 'not_executed'}
        result = self.redaction_scanner.classify(original.text)
        if type(result) is not tuple:
            return 503, {'outcome': 'not_executed'}
        candidate, count = result
        try:
            output = parse_attachment('redacted.txt', base64.b64encode(candidate.encode('utf-8')).decode('ascii'))
        except (ValueError, UnicodeError):
            return 503, {'outcome': 'not_executed'}
        if not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        issued = self.redaction_previews.create(session=session, original=original.text,
            original_bytes=original.raw, candidate=output.text, output_filename=output.filename,
            kind='attachment', count=count, principal=self.principal, run_id=self.run_id,
            app_id=app.app_id, target_id=app.target_id, catalog_digest=self.submission.catalog.digest)
        if issued is None:
            return 503, {'outcome': 'not_executed'}
        operation, ticket = issued
        return 201, {'operation': operation, 'ticket': ticket, 'preview': output.text,
                     'count': count, 'filename': output.filename, 'length': len(output.raw)}

    def confirm_attachment_redaction(self, session, ticket):
        if not self.attachment_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        return self._confirm_redacted_file(session, ticket, kind='attachment', parser=parse_attachment,
                                           filename='redacted.txt', request_prefix='m2attredact')

    def _confirm_redacted_file(self, session, ticket, *, kind, parser, filename, request_prefix):
        opened = self.redaction_previews.begin(ticket, session, self.principal, self.run_id,
                                                self.submission.catalog, kind=kind)
        if opened is None:
            return 409, 'unknown'
        operation, candidate, app_id = opened
        try:
            try:
                output = parser(filename, base64.b64encode(candidate.encode('utf-8')).decode('ascii'))
            except (ValueError, UnicodeError):
                return 503, 'not_executed'
            return self.submission.submit(operation, output.text, app_id=app_id, attachment=output,
                request=f'{request_prefix}:{operation}:{secrets.token_hex(16)}',
                claim_gate=lambda: self.redaction_previews.claim_gate(ticket, session, self.sessions,
                                                                       kind=kind))
        finally:
            self.redaction_previews.finish(ticket, kind=kind)

    def cancel_attachment_redaction(self, session, ticket):
        if not self.attachment_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        if self.redaction_previews.cancel(ticket, session, kind='attachment'):
            return 200, 'cancelled'
        return 409, 'unknown'

    def preview_csv_redaction(self, session, filename, content_b64, app_id):
        return self._preview_contact_table(session, filename, content_b64, app_id, kind='csv')

    def preview_tsv_redaction(self, session, filename, content_b64, app_id):
        return self._preview_contact_table(session, filename, content_b64, app_id, kind='tsv')

    def _preview_contact_table(self, session, filename, content_b64, app_id, *, kind):
        tsv = kind == 'tsv'
        enabled = self.tsv_redaction_enabled if tsv else self.csv_redaction_enabled
        if not enabled or not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        app = self.submission.catalog.resolve(app_id)
        if app is None:
            return 400, {'outcome': 'not_executed'}
        if app.action != 'allow':
            return 403, {'outcome': FeedbackOutcome('not_executed', 'application_blocked')}
        if not self.redaction_previews.available():
            return 503, {'outcome': 'not_executed'}
        try:
            parser = parse_tsv_redaction_source if tsv else parse_csv_redaction_source
            redact = redact_tsv_contacts if tsv else redact_csv_contacts
            original = parser(filename, content_b64)
            output, count = redact(original)
        except CsvContactResidual:
            return 403, {'outcome': 'not_executed', 'contact_residual': True}
        except ValueError:
            return 400, {'outcome': 'not_executed'}
        try:
            classifier = self.submission.classifier
            classify = classifier.classify_tsv if tsv else classifier.classify_csv
            outcome = classify(output.filename, output.raw)
            if outcome is not ClassificationOutcome.CLEAR:
                if isinstance(outcome, ClassificationOutcome) and outcome not in (
                    ClassificationOutcome.INDETERMINATE, ClassificationOutcome.TIMEOUT,
                    ClassificationOutcome.UNAVAILABLE, ClassificationOutcome.ERROR,
                ):
                    return 403, {'outcome': FeedbackOutcome('not_executed', 'sensitive_blocked')}
                return 503, {'outcome': 'not_executed'}
            verify_format = app.target.verify_tsv_capability if tsv else app.target.verify_csv_capability
            if not (app.target.verify_attachment_capability() and verify_format()):
                return 503, {'outcome': 'not_executed'}
        except Exception:
            return 503, {'outcome': 'not_executed'}
        if not self.sessions.check(session):
            return 403, {'outcome': 'not_executed'}
        issued = self.redaction_previews.create(
            session=session, original=original.text, original_bytes=original.raw, candidate=output.text,
            output_filename=output.filename, kind=kind, count=count, principal=self.principal,
            run_id=self.run_id, app_id=app.app_id, target_id=app.target_id,
            catalog_digest=self.submission.catalog.digest,
        )
        if issued is None:
            return 503, {'outcome': 'not_executed'}
        operation, ticket = issued
        retained_headers = output.rows[0]
        removed_headers = [header for header in original.rows[0] if header not in retained_headers]
        return 201, {'operation': operation, 'ticket': ticket, 'preview': output.text, 'count': count,
                     'filename': output.filename, 'length': len(output.raw), 'app_id': app.app_id,
                     'target_id': app.target_id, 'removed_headers': removed_headers,
                     'retained_headers': list(retained_headers)}

    def confirm_csv_redaction(self, session, ticket):
        if not self.csv_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        return self._confirm_redacted_file(session, ticket, kind='csv', parser=parse_csv_attachment,
                                           filename=CSV_REDACTED_FILENAME, request_prefix='m2csvredact')

    def confirm_tsv_redaction(self, session, ticket):
        if not self.tsv_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        return self._confirm_redacted_file(session, ticket, kind='tsv', parser=parse_tsv_attachment,
                                           filename=TSV_REDACTED_FILENAME, request_prefix='m2tsvredact')

    def cancel_csv_redaction(self, session, ticket):
        if not self.csv_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        if self.redaction_previews.cancel(ticket, session, kind='csv'):
            return 200, 'cancelled'
        return 409, 'unknown'

    def cancel_tsv_redaction(self, session, ticket):
        if not self.tsv_redaction_enabled or not self.sessions.check(session):
            return 409, 'unknown'
        if self.redaction_previews.cancel(ticket, session, kind='tsv'):
            return 200, 'cancelled'
        return 409, 'unknown'


class _Handler(BaseHTTPRequestHandler):
    _MAX_POST_BYTES = 32000

    def setup(self):
        super().setup()
        self.connection.settimeout(4)
        self._discard_after_refusal = False

    def finish(self):
        try:
            if self._discard_after_refusal:
                # Send EOF after the reply, then discard input before the final socket close.
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + 0.250
                remaining = self._MAX_POST_BYTES
                while remaining:
                    timeout = deadline - time.monotonic()
                    if timeout <= 0:
                        break
                    self.connection.settimeout(timeout)
                    chunk = self.rfile.read1(min(4096, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
        except OSError:
            # The response is already written and the peer may have closed.
            pass
        finally:
            super().finish()

    def _refuse_unread_post(self, status):
        self.close_connection = True
        self._json(status, {"outcome": "not_executed"})
        self._discard_after_refusal = True

    def log_message(self, *_):
        return

    def _send(self, status, content, mime, cookie=None, *, alternative_context=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if cookie:
            self.send_header("Set-Cookie", f"{self.server.cookie_name}={cookie}; "
                                           "Path=/; HttpOnly; SameSite=Strict")
        if alternative_context:
            self.send_header("X-AI360-Alternative-Context", alternative_context)
        self.end_headers()
        self.wfile.write(content)

    def _json(self, status, payload, cookie=None, *, alternative_context=None):
        feedback_paths = ("/operations", "/submit", "/attachment/operations", "/attachment/submit",
                          "/redaction/preview", "/redaction/confirm", "/redaction/cancel",
                          "/attachment/redaction/preview", "/attachment/redaction/confirm",
                          "/attachment/redaction/cancel", "/csv/redaction/preview",
                          "/csv/redaction/confirm", "/csv/redaction/cancel",
                          "/tsv/redaction/preview", "/tsv/redaction/confirm", "/tsv/redaction/cancel")
        if (self.server.submission.catalog is not None and self.path in feedback_paths
                and "outcome" in payload):
            outcome = payload["outcome"]
            code, explanation = feedback_for(status, outcome)
            payload = {**payload, "feedback": code, "explanation": explanation}
            if self.path in ("/operations", "/submit", "/attachment/operations", "/attachment/submit"):
                message = None
                if outcome == "unknown":
                    message = "发送结果尚不确定，请勿重复发送"
                elif status == 400:
                    message = "提交信息无效，请重新选择应用并创建操作"
                elif status == 403 and outcome == "not_executed":
                    message = "本次提交未获允许，内容未发送"
                elif status == 503 and outcome == "not_executed":
                    message = "暂时无法完成检查，内容未发送"
                if message is not None:
                    payload["message"] = message
        self._send(status, json.dumps(payload, separators=(",", ":")).encode("ascii"),
                   "application/json; charset=utf-8", cookie, alternative_context=alternative_context)

    def _submission_json(self, status, outcome, session, app_id):
        payload = {"outcome": outcome}
        context = None
        catalog = self.server.submission.catalog
        if (catalog is not None and status == 403 and outcome == "not_executed"
                and feedback_for(status, outcome)[0] == "application_blocked"):
            candidates = [
                {"app_id": app.app_id, "display_name": app.display_name}
                for app in catalog.apps if app.app_id != app_id and app.action == "allow"
            ]
            if candidates:
                context = self.server.alternative_context(session)
                if context:
                    payload["alternatives"] = candidates
        self._json(status, payload, alternative_context=context)

    def _host_ok(self):
        return self.headers.get_all("Host") == [self.server.host]

    def do_GET(self):
        if self._host_ok() and self.path == "/alternative-context" and self.server.submission.catalog is not None:
            values = self.headers.get_all("X-AI360-Alternative-Context", [])
            context = self.server.alternative_context(self._session()) if (
                len(values) == 1 and re.fullmatch(r"[a-f0-9]{64}", values[0])
            ) else None
            status = 204 if context and hmac.compare_digest(context, values[0]) else 403
            return self._send(status, b"", "text/plain; charset=utf-8")
        if self._host_ok() and self.path == "/":
            page = _PAGE
            if self.server.submission.catalog is not None:
                choices = _application_choices(self.server.submission.catalog)
                page = page.replace(b'<label for="text">',
                    ('<label for="app_id">应用</label><select id="app_id">' + choices + '</select><label for="text">').encode('utf-8'))
                page = page.replace(b'<output id="outcome" role="status" aria-live="polite"></output>',
                    ('<output id="outcome" role="status" aria-live="polite"></output>'
                     '<div id="text-application-alternatives" role="group" aria-label="可选应用" hidden></div>'
                     + _business_reason_controls('text') +
                     '<button id="text-redaction-guide" type="button" hidden>进入脱敏预览</button>').encode('utf-8'))
                page = page.replace(b'<script src="/lab.js" defer></script>',
                    b'<script src="/feedback.js" defer></script><script src="/lab.js" defer></script>')
            if self.server.attachments_enabled:
                attachment_page = _ATTACHMENT_PAGE.replace(
                    b'__BUSINESS_REASON__', _business_reason_controls('attachment').encode('utf-8'))
                if self.server.csv_enabled or self.server.tsv_enabled:
                    kind = 'tsv' if self.server.tsv_enabled else 'csv'
                    title = kind.upper()
                    attachment_page = attachment_page.replace(
                        _ATTACHMENT_INTRO.encode('utf-8'),
                        f'文本或联系人表附件</h2><p>选择单个 UTF-8 无 BOM 的 TXT 或限定格式 {title}；最多 8192 字节、2048 字符。更换文件请开始新操作。'.encode('utf-8'))
                    attachment_page = attachment_page.replace(
                        b'accept=".txt"', f'accept=".txt,.{kind}" data-table-kind="{kind}"'.encode('ascii'))
                    format_help = ('制表符分隔，2 至 4 列，1 至 100 行数据，各行等宽，每格最多 512 字符。'
                                   '只接受 LF 或 CRLF 换行，不接受双引号或空行。' if self.server.tsv_enabled else
                                   '逗号分隔，1 至 100 行数据，列数一致；可使用双引号，字段内不换行。')
                    enabled = self.server.tsv_redaction_enabled or self.server.csv_redaction_enabled
                    review_help = '' if enabled else f'{title} 不支持脱敏；'
                    format_note = (f'<p class="note">{title} 表头仅支持手机/手机号/mobile/phone、邮箱/email，'
                                        '可选姓名/name、公司/company；至少一列手机或邮箱，不能重复。'
                                        f'{format_help}非空联系方式必须符合固定格式并将阻断。{review_help}文件名不检查。'
                                        '改名 TXT 或粘贴文本按旧规则处理。</p>').encode('utf-8')
                    # Keep the table-format rules inside the attachment card, next to the file input.
                    attachment_page = attachment_page.replace(
                        b'<label for="attachment-app_id">', format_note + b'<label for="attachment-app_id">', 1)
                    if enabled:
                        attachment_page = attachment_page.replace(
                            b'</button></section>',
                            (f'</button><button id="{kind}-redaction-guide" type="button" hidden>'
                             '预览清空联系方式后的文件</button></section>').encode('utf-8'),
                        )
                page += attachment_page.replace(b'__OPTIONS__', choices.encode())
            if self.server.redaction_enabled:
                page += _REDACTION_PAGE.replace(b'__OPTIONS__', choices.encode())
            if self.server.attachment_redaction_enabled:
                page += _ATTACHMENT_REDACTION_PAGE.replace(b'__OPTIONS__', choices.encode())
            if self.server.csv_redaction_enabled:
                page += _CSV_REDACTION_PAGE.replace(b'__OPTIONS__', choices.encode())
            if self.server.tsv_redaction_enabled:
                page += _TSV_REDACTION_PAGE.replace(b'__OPTIONS__', choices.encode())
            if self.server.local_demo_login:
                # Sign-in comes first in reading and tab order. demo-login.js only calls the
                # feedback.js helper from its submit handler, so running before it is safe.
                page = page.replace(b'</header>', b'</header>' + _DEMO_LOGIN_PAGE, 1)
            return self._send(200, page, "text/html; charset=utf-8")
        if self._host_ok() and self.path == "/ui.css":
            return self._send(200, _UI_STYLE, "text/css; charset=utf-8")
        if self._host_ok() and self.path == "/ui.js":
            return self._send(200, _UI_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/demo-login.js" and self.server.local_demo_login:
            return self._send(200, _DEMO_LOGIN_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/attachment-redaction.js" and self.server.attachment_redaction_enabled:
            return self._send(200, _ATTACHMENT_REDACTION_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/csv-redaction.js" and self.server.csv_redaction_enabled:
            return self._send(200, _CSV_REDACTION_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/tsv-redaction.js" and self.server.tsv_redaction_enabled:
            return self._send(200, _TSV_REDACTION_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/redaction.js" and self.server.redaction_enabled:
            return self._send(200, _REDACTION_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/attachment.js" and self.server.attachments_enabled:
            return self._send(200, _ATTACHMENT_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/feedback.js" and self.server.submission.catalog is not None:
            return self._send(200, _FEEDBACK_SCRIPT, "text/javascript; charset=utf-8")
        if self._host_ok() and self.path == "/lab.js":
            script = _SCRIPT
            if self.server.submission.catalog is not None:
                script = script.replace(b'return {status: reply.status, ...await reply.json()};',
                                        b"return {...await reply.json(), status: reply.status, alternativeContext: reply.headers.get('X-AI360-Alternative-Context')};")
                script = script.replace(b'const storageKey = "m1-managed-operation";', b'const app = form.querySelector("#app_id");\nconst storageKey = "m2-managed-operation";')
                script = script.replace(b'field.readOnly = pending !== null;', b'field.readOnly = pending !== null;\n    app.disabled = pending !== null;')
                script = script.replace(b'if (pending) field.value = pending.text;',
                    'if (pending) { field.value = pending.text; app.value = pending.app_id; output.textContent = "上次操作结果可能未知，请先核实；请勿重复发送。"; }'.encode('utf-8'))
                script = script.replace(b'const opened = await post("/operations", {text});', b'const app_id = app.value;\n            const opened = await post("/operations", {text, app_id});')
                script = script.replace(b'pending = {text, ticket: opened.ticket};', b'pending = {text, app_id, ticket: opened.ticket};')
                script = script.replace(b'output.textContent = opened.outcome;', b'output.textContent = ai360Feedback(opened).message;')
                script = script.replace(b'output.textContent = result.outcome;',
                    b'output.textContent = ai360Feedback(result).message;\n'
                    b'        textAlternatives.show(result, pending?.app_id, requestRevision);\n'
                    b'        textBusinessReason.show(result, reasonRevision);\n'
                    b'        showTextFeedback(result);')
                script = script.replace(b'    submit.disabled = true;\n    start.disabled = true;',
                    b'    if (submit.disabled) return;\n    const requestRevision = textAlternatives.clear();\n'
                    b'    const reasonRevision = textBusinessReason.clear();\n'
                    b'    submit.disabled = true;\n    start.disabled = true;\n    field.readOnly = true;\n'
                    b'    app.disabled = true;\n    document.querySelector("#text-redaction-guide").hidden = true;')
                script = script.replace(b'        start.disabled = false;',
                    b'        start.disabled = false;\n        showOperation();')
                script = script.replace(b'output.textContent = "unknown";',
                    'output.textContent = "发送结果尚不确定，请先核实；请勿重复发送。";'.encode('utf-8'))
                script += """
const textGuide = document.querySelector('#text-redaction-guide');
const textAlternatives = ai360AlternativeGuide(
  document.querySelector('#text-application-alternatives'), app, start, field, output);
const textBusinessReason = ai360BusinessReason(
  document.querySelector('#text-business-reason'), start, field, 'input', app);
field.addEventListener('input', textAlternatives.clear);
app.addEventListener('change', textAlternatives.clear);
start.addEventListener('click', textAlternatives.clear);
function showTextFeedback(result) {
  textGuide.hidden = !(result.status === 403 && result.outcome === 'not_executed' &&
                       ai360Feedback(result).code === 'sensitive_blocked' && document.querySelector('#redaction-section'));
}
textGuide.addEventListener('click', () => {
  const target = document.querySelector('#redaction-section');
  if (target && pending) target.dispatchEvent(new CustomEvent('ai360-redaction-guide', {detail:pending.app_id}));
});
field.addEventListener('input', () => { textGuide.hidden = true; });
app.addEventListener('change', () => { textGuide.hidden = true; });
start.addEventListener('click', () => { textGuide.hidden = true; });
""".encode('utf-8')
            return self._send(200, script, "text/javascript; charset=utf-8")
        self._json(404, {"outcome": "not_executed"})

    def _read_payload(self, attachment=False):
        if (self.headers.get_all("Transfer-Encoding") or
                len(self.headers.get_all("Content-Length", [])) != 1 or
                self.headers.get_content_type() != "application/json"):
            raise ValueError("invalid message")
        length = int(self.headers["Content-Length"])
        if not 0 < length <= self._MAX_POST_BYTES:
            raise ValueError("invalid length")
        if attachment:
            deadline = time.monotonic() + 4.0
            chunks = []
            remaining = length
            while remaining:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    raise ValueError("message deadline")
                self.connection.settimeout(timeout)
                chunk = self.rfile.read1(min(remaining, 4096))
                if time.monotonic() > deadline:
                    raise ValueError("message deadline")
                if not chunk:
                    raise ValueError("incomplete message")
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        else:
            raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("incomplete message")
        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate field")
                result[key] = value
            return result
        payload = json.loads(raw, object_pairs_hook=unique_pairs if attachment else dict)
        if type(payload) is not dict:
            raise ValueError("invalid message")
        return payload

    def _session(self):
        name = self.server.cookie_name + "="
        values = [item.strip()[len(name):] for line in self.headers.get_all("Cookie", [])
                  for item in line.split(";") if item.strip().startswith(name)]
        return values[0] if len(values) == 1 else None

    def do_POST(self):
        attachment = self.path in ("/attachment/operations", "/attachment/submit")
        attachment_redaction = self.path in ("/attachment/redaction/preview", "/attachment/redaction/confirm", "/attachment/redaction/cancel")
        csv_redaction = self.path in ("/csv/redaction/preview", "/csv/redaction/confirm", "/csv/redaction/cancel")
        tsv_redaction = self.path in ("/tsv/redaction/preview", "/tsv/redaction/confirm", "/tsv/redaction/cancel")
        redaction = tsv_redaction or csv_redaction or attachment_redaction or self.path in ("/redaction/preview", "/redaction/confirm", "/redaction/cancel")
        if attachment:
            if not self.server.attachments_enabled:
                return self._refuse_unread_post(404)
            if not self.server.attachment_slots.acquire(blocking=False):
                return self._json(503, {"outcome": "not_executed"})
        if redaction:
            enabled = (self.server.tsv_redaction_enabled if tsv_redaction else
                       self.server.csv_redaction_enabled if csv_redaction else
                       self.server.attachment_redaction_enabled if attachment_redaction else
                       self.server.redaction_enabled)
            if not enabled:
                return self._refuse_unread_post(404)
            if not self.server.redaction_slots.acquire(blocking=False):
                return self._json(503, {"outcome": "not_executed"})
        try:
            return self._do_post(attachment, redaction)
        finally:
            if attachment:
                self.server.attachment_slots.release()
            if redaction:
                self.server.redaction_slots.release()

    def _do_post(self, attachment, redaction=False):
        if not self._host_ok() or self.headers.get_all("Origin") != [self.server.origin]:
            return self._refuse_unread_post(403)
        try:
            payload = self._read_payload(attachment or redaction)
            if attachment:
                return self._attachment_post(payload)
            if redaction:
                return self._redaction_post(payload)
            if self.path == "/session" and set(payload) == {"bootstrap"}:
                cookie = self.server.sessions.exchange(payload["bootstrap"])
                if not cookie:
                    return self._json(403, {"outcome": "not_executed"})
                return self._json(200, {"outcome": "authenticated"}, cookie)
            if self.path not in ("/operations", "/submit"):
                return self._json(404, {"outcome": "not_executed"})
            keys = {"text"} if self.path == "/operations" else {"text", "ticket"}
            if self.server.submission.catalog is not None:
                keys.add("app_id")
                if self.server.submission.catalog.resolve(payload.get("app_id")) is None:
                    raise ValueError("invalid application")
            text = payload.get("text")
            if (set(payload) != keys or type(text) is not str or not text.strip() or
                    len(text) > 2048):
                raise ValueError("invalid text message")
            text.encode("utf-8")
        except (ValueError, OSError, UnicodeError):
            return self._json(400, {"outcome": "not_executed"})
        session = self._session()
        if self.path == "/operations":
            if not self.server.sessions.check(session):
                return self._json(403, {"outcome": "not_executed"})
            operation, ticket = self.server.new_operation(text, payload.get("app_id"))
            return self._json(201, {"operation": operation, "ticket": ticket})
        status, outcome = self.server.submit(session, text, payload["ticket"], payload.get("app_id"))
        self._submission_json(status, outcome, session, payload.get("app_id"))

    def _redaction_post(self, payload):
        session = self._session()
        if self.path.startswith(('/attachment/redaction/', '/csv/redaction/', '/tsv/redaction/')):
            if self.path.startswith('/csv/redaction/'):
                preview = self.server.preview_csv_redaction
                confirm = self.server.confirm_csv_redaction
                cancel = self.server.cancel_csv_redaction
            elif self.path.startswith('/tsv/redaction/'):
                preview = self.server.preview_tsv_redaction
                confirm = self.server.confirm_tsv_redaction
                cancel = self.server.cancel_tsv_redaction
            else:
                preview = self.server.preview_attachment_redaction
                confirm = self.server.confirm_attachment_redaction
                cancel = self.server.cancel_attachment_redaction
            if self.path.endswith('/preview'):
                if set(payload) != {'app_id', 'filename', 'content_b64'}:
                    return self._json(400, {'outcome': 'not_executed'})
                status, result = preview(session, payload['filename'], payload['content_b64'], payload['app_id'])
                return self._json(status, result)
            if set(payload) != {'ticket'}:
                return self._json(400, {'outcome': 'not_executed'})
            if self.path.endswith('/confirm'):
                status, outcome = confirm(session, payload['ticket'])
            else:
                status, outcome = cancel(session, payload['ticket'])
            return self._json(status, {'outcome': outcome})
        if self.path == '/redaction/preview':
            if set(payload) != {'text', 'app_id'}:
                return self._json(400, {'outcome': 'not_executed'})
            status, result = self.server.preview_redaction(session, payload['text'], payload['app_id'])
            return self._json(status, result)
        if set(payload) != {'ticket'}:
            return self._json(400, {'outcome': 'not_executed'})
        if self.path == '/redaction/confirm':
            status, outcome = self.server.confirm_redaction(session, payload['ticket'])
        else:
            status, outcome = self.server.cancel_redaction(session, payload['ticket'])
        return self._json(status, {'outcome': outcome})


    def _attachment_post(self, payload):
        keys = {"app_id", "filename", "content_b64"}
        if self.path == "/attachment/submit":
            keys.add("ticket")
        if set(payload) != keys or self.server.submission.catalog.resolve(payload.get("app_id")) is None:
            return self._json(400, {"outcome": "not_executed"})
        try:
            filename = payload["filename"]
            if type(filename) is str and filename.lower().endswith('.csv') and self.server.csv_enabled:
                attachment = parse_csv_attachment(filename, payload["content_b64"])
            elif type(filename) is str and filename.lower().endswith('.tsv') and self.server.tsv_enabled:
                attachment = parse_tsv_attachment(filename, payload["content_b64"])
            else:
                attachment = parse_attachment(filename, payload["content_b64"])
        except ValueError:
            return self._json(400, {"outcome": "not_executed"})
        session = self._session()
        if self.path == "/attachment/operations":
            if not self.server.sessions.check(session):
                return self._json(403, {"outcome": "not_executed"})
            operation, ticket = self.server.new_attachment_operation(attachment, payload["app_id"])
            return self._json(201, {"operation": operation, "ticket": ticket})
        status, outcome = self.server.submit_attachment(session, attachment, payload["ticket"], payload["app_id"])
        return self._submission_json(status, outcome, session, payload["app_id"])
