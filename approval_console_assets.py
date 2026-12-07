"""审批台（approval_console.py）的同源静态资源：样式与展示脚本。

页面的 CSP 不允许任何内联样式或脚本，因此样式与脚本以独立的同源文件
（``/approval.css``、``/approval.js``）提供。配色变量与 #9 受管发送页的
``/ui.css`` 同名同值、表格与徽标沿用 #10 审计台的写法，三个页面视觉一致；
文件名与 URL 都不同，和 #9/#10 合并时互不冲突。

脚本只做展示：倒计时、提交前确认与防重复提交、自批提示。页面不依赖它也能
完整工作，所有校验都在服务器端完成。
"""
from __future__ import annotations

CSS = """/* AI 360 审批台：纯展示样式。变量与 #9 /ui.css 一致。 */
:root {
  color-scheme: light dark;
  --bg: #f3f5f8; --surface: #ffffff; --subtle: #f6f8fb; --text: #18212d; --muted: #4f5b6b;
  --border: #d9dfe7; --border-strong: #838e9e; --field: #ffffff; --field-readonly: #eef1f5;
  --primary: #1d4ed8; --primary-hover: #1e40af; --on-primary: #ffffff;
  --button: #ffffff; --button-hover: #eef2f7; --focus: #2563eb; --zebra: #f8fafc; --hover: #eef3ff;
  --info-fg: #1e3a8a; --info-bg: #eff4ff; --info-line: #3b6fe0;
  --sent-fg: #05603a; --sent-bg: #ecfdf3; --sent-line: #12915b;
  --blocked-fg: #9b1c14; --blocked-bg: #fef3f2; --blocked-line: #d92d20;
  --unknown-fg: #7a2e0b; --unknown-bg: #fffaeb; --unknown-line: #dc6803;
  --review-fg: #4a1fb8; --review-bg: #f4f1ff; --review-line: #7a5af8;
  --neutral-fg: #4f5b6b; --neutral-bg: #eceff3; --neutral-line: #98a2b3;
  --shadow: 0 1px 2px rgb(16 24 40 / .06), 0 1px 3px rgb(16 24 40 / .08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e131a; --surface: #161d27; --subtle: #1b2430; --text: #e7ecf2; --muted: #a7b1be;
    --border: #2a3441; --border-strong: #6b7787; --field: #10161e; --field-readonly: #1e2733;
    --primary: #7aa7ff; --primary-hover: #a1c0ff; --on-primary: #0b1424;
    --button: #1d2632; --button-hover: #273240; --focus: #8ab4ff; --zebra: #19212c; --hover: #212a38;
    --info-fg: #c7d7fe; --info-bg: #172338; --info-line: #6c95f0;
    --sent-fg: #a6f4c5; --sent-bg: #0f2a1d; --sent-line: #32d583;
    --blocked-fg: #fecdca; --blocked-bg: #33171a; --blocked-line: #f97066;
    --unknown-fg: #fedf89; --unknown-bg: #2e2111; --unknown-line: #fdb022;
    --review-fg: #d9d6fe; --review-bg: #221c3d; --review-line: #9b8afb;
    --neutral-fg: #b6c0cc; --neutral-bg: #252c36; --neutral-line: #6b7787;
    --shadow: 0 1px 2px rgb(0 0 0 / .4);
  }
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.6 system-ui, -apple-system, "Segoe UI", "PingFang SC", "Hiragino Sans GB",
        "Microsoft YaHei", "Noto Sans SC", "Noto Sans CJK SC", sans-serif;
}
.wrap { max-width: 72rem; margin: 0 auto; padding: clamp(1rem, 4vw, 2rem) clamp(.75rem, 4vw, 2rem) 3rem; }
.wrap.narrow { max-width: 34rem; }
.app-header { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: .75rem 1.5rem; margin-bottom: 1.25rem; }
.app-brand { margin: 0; font-size: .8125rem; font-weight: 700; letter-spacing: .08em; color: var(--primary); }
.app-header h1 { margin: .1rem 0 .3rem; font-size: clamp(1.45rem, 4vw, 1.85rem); line-height: 1.25; }
.app-header p.lead { margin: 0; color: var(--muted); max-width: 44rem; }
.tag { display: inline-block; font-size: .75rem; padding: .05rem .5rem; border-radius: 999px; background: var(--neutral-bg); color: var(--muted); border: 1px solid var(--border); vertical-align: 3px; margin-left: .35rem; font-weight: 600; }
.session { display: flex; align-items: center; gap: .6rem; color: var(--muted); font-size: .875rem; }
.session form { margin: 0; }
h2 { margin: 0 0 .6rem; font-size: 1.125rem; line-height: 1.35; }
h3 { margin: 1rem 0 .4rem; font-size: 1rem; }
p { margin: .5rem 0; }
a { color: var(--primary); }
a:hover { color: var(--primary-hover); }
.note { color: var(--muted); font-size: .875rem; }
.card {
  position: relative; margin: 0 0 1rem; padding: clamp(1rem, 3vw, 1.35rem);
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow);
}
label { display: block; margin: .9rem 0 .3rem; font-weight: 600; font-size: .9rem; }
.hint { display: block; margin-top: .25rem; color: var(--muted); font-size: .8125rem; font-weight: 400; }
input[type="text"], input[type="password"], select {
  display: block; width: 100%; min-height: 2.5rem; font: inherit; color: inherit; background: var(--field);
  border: 1px solid var(--border-strong); border-radius: 10px; padding: .45rem .75rem;
}
input:disabled, select:disabled { background: var(--field-readonly); color: var(--muted); cursor: not-allowed; }
.actions { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; margin-top: 1rem; }
button, .button {
  display: inline-flex; align-items: center; justify-content: center; min-height: 2.5rem; padding: .4rem 1rem;
  font: inherit; font-weight: 600; line-height: 1.4; text-decoration: none; white-space: nowrap;
  color: var(--text); background: var(--button); border: 1px solid var(--border-strong); border-radius: 10px; cursor: pointer;
}
button:hover:not(:disabled), .button:hover { background: var(--button-hover); color: var(--text); }
button.primary { color: var(--on-primary); background: var(--primary); border-color: var(--primary); }
button.primary:hover:not(:disabled) { color: var(--on-primary); background: var(--primary-hover); border-color: var(--primary-hover); }
button.danger { color: var(--blocked-fg); background: var(--blocked-bg); border-color: var(--blocked-line); }
button.danger:hover:not(:disabled) { color: var(--blocked-fg); background: var(--blocked-bg); filter: brightness(.97); }
button.small, .button.small { min-height: 2rem; padding: .2rem .75rem; font-size: .875rem; }
button:disabled { opacity: .5; cursor: not-allowed; }
:focus:not(:focus-visible) { outline: none; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
input:focus-visible, select:focus-visible { outline-offset: 0; border-color: var(--focus); }
form[aria-busy="true"] .actions::after { content: "正在提交…"; color: var(--muted); font-size: .875rem; }

/* 结果提示：与 #9 output[data-state] 同一套语义色 */
.notice {
  --state-fg: var(--info-fg); --state-bg: var(--info-bg); --state-line: var(--info-line);
  margin: 0 0 1rem; padding: .75rem 1rem; border-radius: 10px;
  color: var(--state-fg); background: var(--state-bg); border-left: 4px solid var(--state-line);
}
.notice strong { display: inline-block; margin-right: .5rem; padding: 0 .5rem; border-radius: 999px; font-size: .75rem; line-height: 1.5rem; color: var(--state-bg); background: var(--state-fg); vertical-align: 1px; }
.notice code { font-size: .8125rem; opacity: .85; }
.notice.ok { --state-fg: var(--sent-fg); --state-bg: var(--sent-bg); --state-line: var(--sent-line); }
.notice.refused, .notice.error { --state-fg: var(--blocked-fg); --state-bg: var(--blocked-bg); --state-line: var(--blocked-line); }
.notice.warn { --state-fg: var(--unknown-fg); --state-bg: var(--unknown-bg); --state-line: var(--unknown-line); }

/* 状态徽标：沿用 #10 审计台的 .badge */
.badge { display: inline-flex; align-items: center; gap: .35rem; font-size: .8rem; font-weight: 600; padding: .1rem .6rem; border-radius: 999px; white-space: nowrap; color: var(--neutral-fg); background: var(--neutral-bg); }
.badge::before { content: ""; width: .5rem; height: .5rem; border-radius: 50%; background: currentColor; }
.badge.s-pending { color: var(--review-fg); background: var(--review-bg); }
.badge.s-approved { color: var(--info-fg); background: var(--info-bg); }
.badge.s-consumed { color: var(--sent-fg); background: var(--sent-bg); }
.badge.s-rejected { color: var(--blocked-fg); background: var(--blocked-bg); }
.badge.s-invalidated { color: var(--unknown-fg); background: var(--unknown-bg); }
.badge.s-expired { color: var(--neutral-fg); background: var(--neutral-bg); }
.badge.p-match { color: var(--sent-fg); background: var(--sent-bg); }
.badge.p-changed { color: var(--blocked-fg); background: var(--blocked-bg); }
.badge.p-unknown { color: var(--unknown-fg); background: var(--unknown-bg); }
.risk { font-size: .8125rem; font-weight: 600; }
.risk.r-high, .risk.r-critical { color: var(--blocked-fg); }
.risk.r-medium { color: var(--unknown-fg); }

/* 统计与筛选 */
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(7.5rem, 1fr)); gap: .6rem; margin: 0 0 1rem; padding: 0; list-style: none; }
.stats li { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border-strong); border-radius: 10px; padding: .5rem .75rem; box-shadow: var(--shadow); }
.stats b { display: block; font-size: 1.35rem; line-height: 1.2; font-variant-numeric: tabular-nums; }
.stats span { font-size: .8rem; color: var(--muted); }
.stats .s-pending { border-left-color: var(--review-line); }
.stats .s-approved { border-left-color: var(--info-line); }
.stats .s-consumed { border-left-color: var(--sent-line); }
.stats .s-rejected { border-left-color: var(--blocked-line); }
.stats .s-invalidated { border-left-color: var(--unknown-line); }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .6rem; margin: 0 0 .75rem; }
.toolbar form { margin: 0; }
.filters { display: flex; flex-wrap: wrap; gap: .4rem; margin: 0; padding: 0; list-style: none; }
.filters a { display: inline-block; padding: .2rem .8rem; border-radius: 999px; border: 1px solid var(--border-strong); background: var(--button); color: var(--text); text-decoration: none; font-size: .875rem; }
.filters a:hover { background: var(--button-hover); }
.filters a[aria-current="page"] { color: var(--on-primary); background: var(--primary); border-color: var(--primary); font-weight: 700; }

/* 列表 */
.table-wrap { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow); overflow: auto; }
table { border-collapse: separate; border-spacing: 0; width: 100%; }
th, td { padding: .6rem .75rem; text-align: left; border-bottom: 1px solid var(--border); vertical-align: middle; }
thead th { position: sticky; top: 0; z-index: 1; background: var(--subtle); font-size: .8125rem; color: var(--muted); font-weight: 600; white-space: nowrap; }
tbody tr:nth-child(even) td { background: var(--zebra); }
tbody tr:hover td { background: var(--hover); }
tbody tr:last-child td { border-bottom: 0; }
td.empty { text-align: center; color: var(--muted); padding: 2.5rem 1rem; }
.mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Noto Sans Mono CJK SC", monospace; font-size: .84rem; }
.sub { display: block; color: var(--muted); font-size: .8125rem; }
td .sub:not(.mono) { white-space: nowrap; }
.countdown { font-variant-numeric: tabular-nums; white-space: nowrap; }
.countdown[data-urgent] { color: var(--unknown-fg); font-weight: 700; }
.countdown[data-over] { color: var(--muted); }

/* 详情 */
.detail-grid { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 1rem; align-items: start; }
.status-line { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem 1rem; margin-bottom: .75rem; }
dl.binding { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .45rem 1rem; margin: 0; }
dl.binding dt { color: var(--muted); font-size: .875rem; }
dl.binding dd { margin: 0; overflow-wrap: anywhere; }
.policy-warn { margin-top: .75rem; }
.decision h2 + p { margin-top: 0; }
.decision form + form { margin-top: 1.25rem; padding-top: 1rem; border-top: 1px dashed var(--border); }
.self-warning { margin: .35rem 0 0; color: var(--blocked-fg); font-size: .8125rem; font-weight: 600; }
.self-warning:empty { display: none; }
ol.timeline { list-style: none; margin: 0; padding: 0 0 0 1.1rem; border-left: 2px solid var(--border); }
ol.timeline li { position: relative; margin: 0 0 .85rem; padding-left: .5rem; }
ol.timeline li::before { content: ""; position: absolute; left: -1.53rem; top: .45rem; width: .7rem; height: .7rem; border-radius: 50%; background: var(--surface); border: 2px solid var(--neutral-line); }
ol.timeline li.e-ok::before { border-color: var(--sent-line); background: var(--sent-line); }
ol.timeline li.e-bad::before { border-color: var(--blocked-line); background: var(--blocked-line); }
ol.timeline li.e-warn::before { border-color: var(--unknown-line); }
ol.timeline li.e-info::before { border-color: var(--review-line); }
ol.timeline .what { font-weight: 600; }
ol.timeline .meta { color: var(--muted); font-size: .8125rem; overflow-wrap: anywhere; }
.back { display: inline-block; margin-bottom: .75rem; font-size: .9rem; }

@media (max-width: 52rem) {
  .detail-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 40rem) {
  .app-header { align-items: flex-start; }
  table, thead, tbody, tr, td { display: block; }
  thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
  tbody tr { padding: .6rem .75rem; border-bottom: 1px solid var(--border); }
  tbody tr:nth-child(even) td, tbody tr td { background: transparent; }
  td { border: 0; padding: .15rem 0; }
  td[data-label]::before { content: attr(data-label) "："; color: var(--muted); font-size: .8125rem; }
  dl.binding { grid-template-columns: minmax(0, 1fr); gap: .1rem; }
  dl.binding dd { margin-bottom: .45rem; }
  .actions button { width: 100%; }
}
@media (prefers-reduced-motion: no-preference) { button, .filters a { transition: background .12s; } }
@media (forced-colors: active) {
  .badge, .notice { border: 1px solid CanvasText; }
  .notice strong { forced-color-adjust: none; color: Canvas; background: CanvasText; }
}
""".encode("utf-8")

JS = """'use strict';
// 审批台展示脚本：只做倒计时、提交前确认、防重复提交和自批提示。
// 不读写任何凭据或存储；页面不依赖本脚本也能完整工作，所有校验都在服务器端。
(() => {
  const started = performance.now();
  const clocks = [...document.querySelectorAll('[data-remaining]')];
  function format(seconds) {
    const s = Math.max(0, Math.floor(seconds));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
    if (h) return h + ' 小时 ' + m + ' 分';
    if (m) return m + ' 分 ' + String(r).padStart(2, '0') + ' 秒';
    return r + ' 秒';
  }
  function tick() {
    const elapsed = (performance.now() - started) / 1000;
    for (const node of clocks) {
      const left = Number(node.dataset.remaining) - elapsed;
      if (!(left > 0)) {
        node.textContent = '已到期';
        node.dataset.over = '';
        delete node.dataset.urgent;
        continue;
      }
      node.textContent = (node.dataset.prefix || '剩余 ') + format(left);
      if (left < 120) node.dataset.urgent = ''; else delete node.dataset.urgent;
    }
  }
  if (clocks.length) { tick(); setInterval(tick, 1000); }

  // 自批提示（不拦截提交：服务器会拒绝并记入审批审计）。
  for (const input of document.querySelectorAll('input[data-forbidden]')) {
    const forbidden = input.dataset.forbidden.split(' ').filter(Boolean);
    const warning = document.getElementById(input.getAttribute('aria-describedby').split(' ').pop());
    const check = () => {
      if (!warning) return;
      warning.textContent = forbidden.includes(input.value.trim())
        ? '审批人不能是发起该请求的 Agent 或其适配器（职责分离），提交将被拒绝。' : '';
    };
    input.addEventListener('input', check);
    check();
  }

  document.addEventListener('submit', event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.getAttribute('aria-busy') === 'true') { event.preventDefault(); return; }
    const message = form.dataset.confirm;
    if (message && !window.confirm(message)) { event.preventDefault(); return; }
    form.setAttribute('aria-busy', 'true');
    // 推迟到本轮事件之后再禁用，避免影响本次提交。
    setTimeout(() => { for (const b of form.querySelectorAll('button')) b.disabled = true; }, 0);
  });
})();
""".encode("utf-8")
