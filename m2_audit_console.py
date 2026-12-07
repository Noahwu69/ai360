"""Local capability-protected read-only audit console."""
from __future__ import annotations
import hmac
import json
import secrets
import threading
import time
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from m2_audit_timeline import Timeline, TimelineError
from m2_dashboard import Dashboard, DashboardError
from m2_table_dashboard import TableDashboard
from m2_wizard_dashboard import WizardDashboard

_PAGE = '''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>本地安全事件</title>
<style>
:root{--bg:#f4f6f9;--panel:#fff;--panel-2:#f8fafc;--text:#1c2430;--muted:#5b6675;--line:#dde3ea;--accent:#2f5bd3;--accent-fg:#fff;--focus:#2f5bd3;--field-line:#7d8796;--zebra:#f7f9fc;--hover:#eef3ff;
--ok:#17663a;--ok-bg:#e3f5ea;--bad:#a32020;--bad-bg:#fde8e8;--warn:#8a5300;--warn-bg:#fff1d6;--info:#5a3ea8;--info-bg:#eee8fb;--neutral-bg:#eceff3;--shadow:0 1px 2px rgba(20,30,50,.06),0 2px 8px rgba(20,30,50,.05)}
@media (prefers-color-scheme:dark){:root{--bg:#10141a;--panel:#171c24;--panel-2:#1c222c;--text:#e4e8ee;--muted:#9aa4b2;--line:#2c3440;--accent:#7aa2ff;--accent-fg:#0b1020;--focus:#9bb8ff;--field-line:#6b7686;--zebra:#1a2029;--hover:#212a38;
--ok:#7fdca0;--ok-bg:#12321f;--bad:#ff9a9a;--bad-bg:#3a1717;--warn:#f3c26b;--warn-bg:#352711;--info:#c3b2ff;--info-bg:#271f3f;--neutral-bg:#252c36;--shadow:none}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1200px;margin:0 auto;padding:1.25rem 1rem 3rem}
header.top{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;margin-bottom:.75rem}
h1{font-size:1.45rem;margin:0}h2{font-size:1.1rem;margin:1.25rem 0 .5rem}h3{font-size:1rem;margin:.75rem 0 .4rem}
.tag{display:inline-block;font-size:.75rem;padding:.1rem .5rem;border-radius:999px;background:var(--neutral-bg);color:var(--muted);border:1px solid var(--line)}
.note{color:var(--muted);font-size:.88rem;margin:.25rem 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);padding:1rem;margin:.75rem 0}
label{display:flex;flex-direction:column;gap:.2rem;font-size:.82rem;color:var(--muted)}
input,select,button{font:inherit;color:inherit}
input,select{width:100%;height:2.25rem;background:var(--panel-2);border:1px solid var(--field-line);border-radius:6px;padding:.35rem .55rem;min-width:0;color:var(--text)}
::placeholder{color:var(--muted);opacity:1}
button{cursor:pointer;background:var(--panel-2);border:1px solid var(--field-line);border-radius:6px;padding:.35rem .8rem}
button:hover:not(:disabled){background:var(--hover)}
button:disabled{opacity:.55;cursor:not-allowed}
button.primary,#login>button,#search>button{background:var(--accent);color:var(--accent-fg);border-color:var(--accent);font-weight:600}
:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
button[aria-pressed="true"]{font-weight:700;border:2px solid currentColor;background:var(--hover)}
[hidden]{display:none!important}
#login{display:flex;flex-wrap:wrap;align-items:flex-end;gap:.75rem;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:1rem;box-shadow:var(--shadow);max-width:560px}
#login label{flex:1 1 260px}
#login-error{flex-basis:100%;color:var(--bad);margin:0}
#search{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:.65rem .75rem;align-items:end;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:1rem;box-shadow:var(--shadow)}
#search>button{height:2.25rem}
.quick{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem;margin:.6rem 0}
.quick::before{content:"处置快捷筛选：";color:var(--muted);font-size:.85rem}
.quick button{border-radius:999px;font-size:.85rem;padding:.2rem .75rem}
#summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.6rem;margin:.75rem 0}
.stat{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:.55rem .75rem;box-shadow:var(--shadow)}
.stat b{display:block;font-size:1.4rem;line-height:1.2;font-variant-numeric:tabular-nums}
.stat span{font-size:.8rem;color:var(--muted)}
.stat.v-allow{border-left-color:var(--ok)}.stat.v-deny{border-left-color:var(--bad)}.stat.v-review{border-left-color:var(--warn)}.stat.v-restrict{border-left-color:var(--info)}.stat.v-total{border-left-color:var(--accent)}
#outcome-summary{display:flex;flex-wrap:wrap;gap:.35rem;margin:0 0 .5rem;padding:0;list-style:none}
#outcome-summary li{font-size:.8rem;background:var(--neutral-bg);border:1px solid var(--line);border-radius:999px;padding:.1rem .6rem}
#outcome-summary li b{font-variant-numeric:tabular-nums;margin-left:.3rem}
#message{margin:.5rem 0;padding:.5rem .75rem;border-radius:8px;background:var(--warn-bg);color:var(--warn);font-size:.88rem}
#message:empty{display:none}
#message[data-state="error"]{background:var(--bad-bg);color:var(--bad)}
#message[data-state="info"]{background:var(--neutral-bg);color:var(--muted)}
.table-wrap{background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);overflow:auto;max-height:65vh}
.table-wrap[aria-busy="true"]{opacity:.7}
table{border-collapse:separate;border-spacing:0;width:100%;min-width:860px}
th,td{padding:.55rem .7rem;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle}
thead th{position:sticky;top:0;z-index:1;background:var(--panel-2);font-size:.82rem;color:var(--muted);font-weight:600;white-space:nowrap}
tbody tr:nth-child(even) td{background:var(--zebra)}
tbody tr:hover td{background:var(--hover)}
tbody tr:last-child td{border-bottom:0}
td.mono,code.id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.84rem}
td.mono{white-space:nowrap}
code.id{color:var(--muted);margin-left:.5rem;cursor:help}
td>button{padding:.2rem .7rem}
td.state{text-align:center;color:var(--muted);padding:2rem 1rem}
td.state.error{color:var(--bad)}
.badge{display:inline-flex;align-items:center;gap:.3rem;font-size:.8rem;font-weight:600;padding:.1rem .55rem;border-radius:999px;white-space:nowrap;background:var(--neutral-bg)}
.badge::before{content:"";width:.5rem;height:.5rem;border-radius:50%;background:currentColor}
.badge.v-allow{color:var(--ok);background:var(--ok-bg)}.badge.v-deny{color:var(--bad);background:var(--bad-bg)}.badge.v-review{color:var(--warn);background:var(--warn-bg)}.badge.v-restrict{color:var(--info);background:var(--info-bg)}
.pager{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;margin:.75rem 0}
#row-count{color:var(--muted);font-size:.85rem;margin-right:auto}
#detail-heading{margin-top:1.5rem}
pre,#detail{white-space:pre-wrap;word-break:break-word;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:.75rem 1rem;min-height:2.5rem;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:.5rem 0}
#detail:empty::before{content:"选择一行的“查看”以显示请求步骤。";color:var(--muted);font-family:system-ui,sans-serif}
nav{display:flex;flex-wrap:wrap;gap:.5rem;margin:.5rem 0 1rem}
#overview-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.75rem}
#overview-cards>section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:.85rem 1rem;box-shadow:var(--shadow)}
#overview-cards>section h3{margin:0 0 .3rem;font-size:.9rem;color:var(--muted)}
#overview-cards>section p{font-size:1.3rem;font-weight:700;margin:0 0 .5rem}
#overview-status{color:var(--muted)}
@media (max-width:640px){.wrap{padding:.75rem .6rem 2rem}h1{font-size:1.2rem}#search{grid-template-columns:repeat(2,minmax(0,1fr))}#search>button{grid-column:1/-1}#search>label:nth-child(-n+2){grid-column:1/-1}.table-wrap{max-height:none}}
@media (prefers-reduced-motion:no-preference){button{transition:background .12s}}
</style></head><body><main class="wrap">
<header class="top"><h1>本地安全事件</h1><span class="tag">只读视图</span><span class="tag">管理员</span></header><p class="note">请在独立管理浏览器会话中打开，勿与员工提交页面共用会话。</p><p class="note">只读视图；仅包含获准范围且具有可信归属的决策步骤。历史未归属记录、预览取消及无归属故障不在此视图。</p>
<form id="login"><label>一次性查看凭据 <input id="token" type="password" autocomplete="off" required></label><button>进入</button><p id="login-error" role="alert" hidden></p></form>
<section id="viewer" hidden><form id="search"><label>起始 UTC <input name="start" placeholder="YYYY-MM-DD HH:MM:SS"></label><label>结束 UTC（不含）<input name="end" placeholder="YYYY-MM-DD HH:MM:SS"></label><label>主体代称 <input name="principal"></label><label>来源 <input name="source"></label><label>动作 <input name="action"></label><label>裁决 <select name="decision"><option value="">全部</option><option value="allow">允许</option><option value="deny">拒绝</option><option value="review">需审核</option><option value="restrict">受限</option></select></label><label>处置 <input name="outcome"></label><button>查询</button></form>
<p class="quick" role="group" aria-label="处置快捷筛选">
  <button type="submit" form="search" data-outcome="结果未知">结果未知</button>
  <button type="submit" form="search" data-outcome="重复请求未执行">重复请求未执行</button>
  <button type="submit" form="search" data-outcome="">清除处置筛选</button>
</p>
<section id="summary-section" aria-labelledby="summary-heading" hidden><h2 id="summary-heading">已加载事件统计</h2><p class="note">按当前已加载的行在本页计算，加载更多后自动更新。</p>
<div id="summary" aria-live="polite"></div><ul id="outcome-summary" aria-label="按处置统计"></ul></section>
<p id="message" role="status"></p><div class="table-wrap" id="table-wrap"><table aria-label="安全事件列表"><thead><tr><th scope="col">UTC 时间</th><th scope="col">主体</th><th scope="col">来源</th><th scope="col">动作</th><th scope="col">裁决</th><th scope="col">步骤</th><th scope="col">处置</th><th scope="col">详情</th></tr></thead><tbody id="rows"></tbody></table></div><div class="pager"><span id="row-count" aria-live="polite"></span><button id="next" class="primary" type="button" aria-controls="rows" hidden>下一页</button> <button id="logout" type="button">退出</button></div>
<h2 id="detail-heading" tabindex="-1">请求步骤</h2>
<button id="detail-return" type="button" hidden>返回所选审计行</button>
<pre id="detail" role="status"></pre></section>
</main><script>
const $=s=>document.querySelector(s); let cursor=null, filters={}, generation=0, loading=false;
let exiting=false, overviewDetail, blockReview;
let loaded=[];
const LABELS={
  decision:{allow:'允许',deny:'拒绝',review:'需审核',restrict:'受限'},
  action:{submit_text:'发送文本',submit_attachment:'发送附件',DECIDED:'决策',EXECUTION_CLAIMED:'执行申领',SUCCEEDED:'执行成功',FAILED:'执行失败',UNKNOWN:'结果未知',RECOVERED_UNKNOWN:'恢复后结果未知',OPERATION_DUPLICATE:'重复请求',OPERATION_CONFLICT:'操作冲突'},
};
function label(group,value){
  const text=String(value??'');
  const table=LABELS[group]||{};
  if(Object.prototype.hasOwnProperty.call(table,text))return table[text];
  return /^[A-Za-z][A-Za-z0-9_.-]*$/.test(text)&&/[_.]/.test(text)?'未识别代码（'+text+'）':text;
}
function setMessage(text,state='warn'){const m=$('#message');m.textContent=text;m.dataset.state=state;}
function stateRow(text,cls=''){
  const row=document.createElement('tr'),cell=document.createElement('td');
  cell.colSpan=8;cell.className='state '+cls;cell.textContent=text;row.append(cell);return row;
}
function renderSummary(){
  const counts={allow:0,deny:0,review:0,restrict:0},outcomes=new Map();
  for(const item of loaded){
    if(item.decision in counts)counts[item.decision]++;
    outcomes.set(item.outcome,(outcomes.get(item.outcome)||0)+1);
  }
  const stats=[['total','已加载',loaded.length],...Object.keys(counts).map(k=>[k,label('decision',k),counts[k]])];
  $('#summary').replaceChildren(...stats.map(([k,name,n])=>{
    const box=document.createElement('div'),b=document.createElement('b'),s=document.createElement('span');
    box.className='stat v-'+k;b.textContent=n;s.textContent=k==='total'?'已加载事件':name;box.append(b,s);return box;
  }));
  $('#outcome-summary').replaceChildren(...[...outcomes].sort((a,b)=>b[1]-a[1]).map(([name,n])=>{
    const li=document.createElement('li'),b=document.createElement('b');li.textContent=name;b.textContent=n;li.append(b);return li;
  }));
  $('#summary-section').hidden=!loaded.length;
  $('#row-count').textContent=loaded.length?'已显示 '+loaded.length+' 条'+(cursor?'，还有更多':'，已全部加载'):'';
}
async function readResponse(url,opts={}) {
  const response=await fetch(url,{...opts,credentials:'same-origin',cache:'no-store'});
  if(!response.ok)throw Error(response.status===401?'会话已失效，请重新进入':'查询不可用或参数无效');
  return response;
}
async function call(url,opts){return (await readResponse(url,opts)).json()}
function createDetailView(selector,{heading,back,onReturn}={}){
  const panel=$(selector);
  let version=0, selected=null;
  if(back)back.onclick=()=>{
    const button=selected;
    onReturn?.();
    button?.focus();
  };
  function reset(){
    ++version;
    selected?.setAttribute('aria-pressed','false');
    selected=null;
    if(back)back.hidden=true;
    panel.textContent='';
  }
  async function show(button,load,format){
    if(exiting)return;
    reset();
    const requestVersion=version;
    selected=button;
    button.setAttribute('aria-pressed','true');
    panel.textContent='正在读取明细…';
    if(back){
      back.hidden=false;
      heading.focus();
    }
    const isCurrent=()=>requestVersion===version;
    try{
      const result=await load(isCurrent);
      if(isCurrent())panel.replaceChildren(format(result.items));
    }catch(error){
      if(isCurrent())panel.textContent=error.message;
    }
  }
  return {reset,show};
}
const eventDetail=createDetailView('#detail',{heading:$('#detail-heading'),back:$('#detail-return')});
const formatSteps=steps=>steps.map(step=>[step.time,step.step,step.outcome].join(' | ')).join(' / ');

$('#login').onsubmit=async e=>{e.preventDefault();let t=$('#token').value;$('#token').value='';const err=$('#login-error');err.hidden=true;try{await call('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:t})});$('#login').hidden=true;$('#viewer').hidden=false;$('#search').requestSubmit()}catch(x){err.textContent=x.message==='会话已失效，请重新进入'?'凭据无效、已使用或已过期，请向操作者获取新的一次性凭据。':x.message;err.hidden=false;$('#token').focus()}};
async function show(more=false){
  if(exiting||(more&&(loading||!cursor)))return;
  const listVersion=++generation;
  loading=true;
  $('#next').disabled=true;
  $('#table-wrap').setAttribute('aria-busy','true');
  if(!more){loaded=[];renderSummary();$('#rows').replaceChildren(stateRow('正在加载事件…'));}
  else $('#next').textContent='正在加载…';
  try{
    const params=new URLSearchParams(filters);
    if(more)params.set('cursor',cursor);
    const result=await call('/api/events?'+params);
    if(listVersion!==generation)return;
    if(!more)$('#rows').replaceChildren();
    for(const item of result.items){
      const row=document.createElement('tr');
      for(const key of ['time','principal','source','action','decision','step','outcome']){
        const cell=document.createElement('td');
        if(key==='decision'){
          const badge=document.createElement('span');
          badge.className='badge v-'+item[key];
          badge.textContent=label('decision',item[key]);
          badge.title=item[key];
          cell.append(badge);
        }else if(key==='action'){
          cell.textContent=label('action',item[key]);
          if(cell.textContent!==item[key])cell.title=item[key];
        }else{
          cell.textContent=item[key];
          if(key==='time')cell.className='mono';
        }
        row.append(cell);
      }
      const cell=document.createElement('td'), button=document.createElement('button');
      button.type='button';
      button.textContent='查看';
      button.setAttribute('aria-pressed','false');
      button.setAttribute('aria-label','查看请求步骤 · '+item.time);
      button.onclick=()=>eventDetail.show(button,()=>call('/api/detail?ref='+encodeURIComponent(item.ref)),formatSteps);
      cell.append(button);
      if(item.ref){const id=document.createElement('code');id.className='id';id.textContent=String(item.ref).slice(0,8)+'…';id.title=item.ref;cell.append(id);}
      row.append(cell);
      $('#rows').append(row);
      loaded.push(item);
    }
    cursor=result.next_cursor;
    $('#next').hidden=!cursor;
    const empty=!more&&!cursor&&result.items.length===0;
    if(empty)$('#rows').replaceChildren(stateRow('没有匹配的事件。'));
    if(result.limited)setMessage('已达浏览上限，请缩小时间范围。');
    else setMessage(empty?'没有匹配的事件。'+result.coverage:result.coverage,'info');
    renderSummary();
  }catch(error){
    if(listVersion===generation){
      setMessage(error.message,'error');
      if(!more)$('#rows').replaceChildren(stateRow('无法加载事件，请检查查询条件或稍后重新查询。','error'));
    }
  }finally{
    if(listVersion===generation){
      loading=false;
      $('#next').disabled=false;
      $('#next').textContent='下一页';
      $('#table-wrap').setAttribute('aria-busy','false');
    }
  }
}
$('#search').onsubmit=event=>{
  event.preventDefault();
  if(exiting)return;
  const outcome=event.submitter?.dataset.outcome;
  if(outcome!==undefined)event.target.elements.namedItem('outcome').value=outcome;
  eventDetail.reset();
  filters=Object.fromEntries(new FormData(event.target));
  cursor=null;
  $('#rows').replaceChildren();
  $('#message').textContent='';
  $('#next').hidden=true;
  show();
};
$('#next').onclick=()=>show(true);
$('#logout').onclick=async()=>{
  if(exiting)return;
  exiting=true;
  $('#viewer').inert=true;
  ++generation;
  eventDetail.reset();
  overviewDetail?.reset();
  blockReview?.reset();
  try{
    await call('/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  }finally{
    location.reload();
  }
};
</script></body></html>'''

# Add the overview only when the dashboard feature is enabled.
_DASHBOARD_PAGE = _PAGE.replace(
    '<section id="viewer" hidden><form id="search">',
    '''<section id="viewer" hidden><nav><button id="show-overview" type="button">验证概览</button> <button id="show-timeline" type="button">当前事件查询</button> <button id="overview-logout" type="button">退出</button></nav>
<section id="overview"><h2>已配置的最近一次本地验证结果</h2><p>仅为操作者配置的本批本地合成验证，不代表当前在线状态或企业整体覆盖。已验证指本批预声明用例的证据完整；未验证不等于未保护。</p><p>本批覆盖分母为合成应用A与目标A的四种动作；应用B仅用于路由及拒绝对照，不计入覆盖分母。</p>
<p>四项覆盖率仅统计文本和单个 TXT 附件的直接提交与脱敏确认。其他格式若出现在待核实明细中，每条仅说明该笔业务的结果。多附件、下载与输出、其他未接入客户端、其他敏感类别、真实企业身份与上游仍待验证。仅观察到的入口和缺少可信归属的历史数据均不计入覆盖率。</p>
<p id="overview-status" role="status"></p><div id="overview-cards"></div><p><button id="show-failures" type="button" aria-pressed="false">查看失败诊断</button></p><h3>本次验证明细</h3><pre id="overview-detail" role="status"></pre>
<section id="block-review" hidden>
  <h3 id="block-review-heading" tabindex="-1">拦截案例的请求步骤</h3>
  <button id="block-review-return" type="button" hidden>返回所选案例</button>
  <p id="block-review-case"></p><pre id="block-review-steps" role="status"></pre>
</section></section>
<section id="timeline-view" hidden><p>当前事件查询可能晚于验证快照，两者并非同一时刻。</p><form id="search">'''
).replace('<pre id="detail" role="status"></pre></section>', '<pre id="detail" role="status"></pre></section></section>').replace(
    "$('#search').requestSubmit()", 'showDashboard()'
).replace('</script></body></html>', '''
let dashGeneration=0;
let previousQuery=null;
overviewDetail=createDetailView('#overview-detail');
blockReview=createDetailView('#block-review-steps',{
  heading:$('#block-review-heading'),back:$('#block-review-return'),onReturn:closeBlockReview,
});
function closeBlockReview(){
  blockReview.reset();
  $('#block-review-case').textContent='';
  $('#block-review').hidden=true;
}
function caseText(item){
  return item.label+'：'+item.status+(item.evidence?'（案例 '+item.evidence+'）':'');
}
function showBlockReview(button,item){
  $('#block-review-case').textContent=caseText(item).replace('独立接收为零','独立接收端 A / B 实收均为 0');
  $('#block-review').hidden=false;
  return blockReview.show(button,async isCurrent=>{
    const query='/api/events?blocked_case='+encodeURIComponent(item.evidence);
    const result=await call(query);
    if(!isCurrent())return;
    if(result.items.length!==1)throw Error('请求步骤不可用');
    return call('/api/detail?ref='+encodeURIComponent(result.items[0].ref));
  },formatSteps);
}
function renderBlockedCases(items,reviewable,emptyMessage){
  if(!items.length)return emptyMessage;
  const fragment=document.createDocumentFragment();
  for(const item of items){
    const row=document.createElement('span');
    row.textContent=caseText(item)+' ';
    if(reviewable.has(item.evidence)){
      const button=document.createElement('button');
      button.type='button';
      button.dataset.blockedCase=item.evidence;
      button.textContent='查看请求步骤';
      button.setAttribute('aria-label','查看请求步骤 · '+item.label);
      button.setAttribute('aria-pressed','false');
      button.onclick=()=>showBlockReview(button,item);
      row.append(button);
    }else{
      row.append('请求步骤不可用');
    }
    fragment.append(row,'\\n');
  }
  return fragment;
}
function showOverviewDetail(button,kind){
  closeBlockReview();
  const emptyMessage=kind==='failed'?'本批次没有记录的失败诊断':'本批次无符合条件的事项';
  const url='/api/dashboard/detail?kind='+kind;
  if(kind==='blocked'&&$('#overview').hasAttribute('data-sealed-timeline')){
    let reviewable;
    return overviewDetail.show(button,async ()=>{
      const response=await readResponse(url);
      reviewable=new Set((response.headers.get('X-AI360-Blocked-Cases')||'').split(','));
      return response.json();
    },items=>renderBlockedCases(items,reviewable,emptyMessage));
  }
  return overviewDetail.show(button,()=>call(url),items=>items.map(caseText).join('\\n')||emptyMessage);
}
function showTimeline(){
  ++dashGeneration;
  overviewDetail.reset();
  closeBlockReview();
  $('#overview').hidden=true;
  $('#timeline-view').hidden=false;
  $('#search').requestSubmit();
}
function showBatchUnknown(){
  if(exiting)return;
  const form=$('#search');
  previousQuery=new FormData(form);
  form.reset();
  const outcome=form.elements.namedItem('outcome');
  outcome.value='结果未知';
  showTimeline();
  outcome.focus();
}
function restorePreviousQuery(){
  if(!previousQuery)return false;
  const form=$('#search');
  for(const [name,value] of previousQuery)form.elements.namedItem(name).value=value;
  previousQuery=null;
  return true;
}
async function showDashboard(returnToUnknown=false){
  let generation=++dashGeneration;
  const status=$('#overview-status'), cards=$('#overview-cards');overviewDetail.reset();cards.replaceChildren();
  closeBlockReview();
  status.textContent='正在读取验证快照';
  try {const x=await call('/api/dashboard');if(exiting||generation!==dashGeneration)return;status.textContent=`采样 ${x.start} 至 ${x.end} UTC（结束不含）；版本 ${x.source_version}。仅为本次受控本地验证。失败待核实：${x.failed} 项。`;
    for(const [kind,title,value] of [['coverage','已验证保护范围',`${x.coverage.verified} / ${x.coverage.total} 项`],['blocked','本批次已证实拦截',`${x.blocked} 个预声明请求`],['unknown','结果待核实',`${x.unknown} 个业务操作`]]){
      const section=document.createElement('section'),h=document.createElement('h3'),p=document.createElement('p'),b=document.createElement('button');
      h.textContent=title;p.textContent=value;b.type='button';b.textContent='查看明细';
      b.setAttribute('aria-pressed','false');
      b.onclick=()=>showOverviewDetail(b,kind);
      section.append(h,p,b);cards.append(section);
      if(kind==='unknown'&&x.unknown>0&&$('#overview').hasAttribute('data-sealed-timeline')){
        const review=document.createElement('button');
        review.type='button';
        review.textContent='查看本批结果未知事件';
        review.onclick=showBatchUnknown;
        section.append(' ',review);
      }
      if(kind==='unknown'&&returnToUnknown){
        b.focus();
        showOverviewDetail(b,kind);
      }
    }
  }catch(e){if(exiting||generation!==dashGeneration)return;status.textContent='验证概览不可用或证据不完整；请使用当前事件查询。';cards.replaceChildren();}
}
$('#show-failures').onclick=event=>showOverviewDetail(event.currentTarget,'failed');
$('#show-overview').onclick=()=>{
  if(exiting)return;
  ++generation;
  eventDetail.reset();
  $('#overview').hidden=false;
  $('#timeline-view').hidden=true;
  showDashboard(restorePreviousQuery());
};
$('#show-timeline').onclick=()=>{
  if(exiting)return;
  restorePreviousQuery();
  showTimeline();
};
$('#overview-logout').onclick=()=>$('#logout').click();
</script></body></html>''')

_WIZARD_DASHBOARD_PAGE = _DASHBOARD_PAGE.replace(
    '已配置的最近一次本地验证结果', '本批三步向导验证概览'
).replace(
    '本批覆盖分母为合成应用A与目标A的四种动作；应用B仅用于路由及拒绝对照，不计入覆盖分母。',
    '覆盖分母为本批选定的直接提交通道。每个通道以应用 A 的普通样本实收和受限样本零实收为验证依据。'
).replace(
    '四项覆盖率仅统计文本和单个 TXT 附件的直接提交与脱敏确认。其他格式若出现在待核实明细中，每条仅说明该笔业务的结果。多附件、下载与输出、其他未接入客户端、其他敏感类别、真实企业身份与上游仍待验证。仅观察到的入口和缺少可信归属的历史数据均不计入覆盖率。',
    '已证实拦截含本批验证的应用 B 准入拒绝。待核实按业务计，请求总数含重复请求。'
).replace(
    '当前事件查询可能晚于验证快照，两者并非同一时刻。', '查询本批封存事件，可查看单个请求的审计步骤。'
).replace(
    '采样 ${x.start} 至 ${x.end} UTC（结束不含）；版本 ${x.source_version}。仅为本次受控本地验证。失败待核实：${x.failed} 项。',
    '审计事件 ${x.start} 至 ${x.end} UTC（结束不含）。激活策略 ${x.source_version}。本批请求 ${x.requests} 个。'
)

_TABLE_DASHBOARD_PAGE = _WIZARD_DASHBOARD_PAGE.replace(
    '本批三步向导验证概览', '本批专用表格验证概览'
).replace(
    '覆盖分母为本批选定的直接提交通道。每个通道以应用 A 的普通样本实收和受限样本零实收为验证依据。',
    '原件模式验证所选格式的一种直接提交通道，依据是应用 A 的普通原件实收和受限原件零实收。'
    '审阅模式核验确认后的副本，原件覆盖分母不适用。'
).replace(
    '`${x.coverage.verified} / ${x.coverage.total} 项`',
    'x.coverage.total ? `${x.coverage.verified} / ${x.coverage.total} 项` : "本批未安排原件覆盖验证"'
).replace(
    "const x=await call('/api/dashboard')",
    """const [x, coverageDetails] = await Promise.all([
      call('/api/dashboard'), call('/api/dashboard/detail?kind=coverage')
    ])"""
).replace(
    '本批请求 ${x.requests} 个。`',
    '本批请求 ${x.requests} 个。核验方式为 ${coverageDetails.items[0].label}。`'
)


def _with_sealed_batch_review(page):
    return page.replace('<section id="overview">', '<section id="overview" data-sealed-timeline>', 1)


class AuditConsole(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    def __init__(self, address, timeline, *, bootstrap_token, session_seconds=900, dashboard=None, dashboard_enabled=False):
        if not isinstance(timeline, Timeline) or type(bootstrap_token) is not str or not 32 <= len(bootstrap_token) <= 256 or not bootstrap_token.isascii():
            raise ValueError('invalid console configuration')
        if address[0] != '127.0.0.1' or type(session_seconds) is not int or not 1 <= session_seconds <= 900:
            raise ValueError('loopback and bounded session required')
        if type(dashboard_enabled) is not bool or (dashboard is not None and not isinstance(dashboard, Dashboard)):
            raise ValueError('invalid dashboard configuration')
        if dashboard is not None and dashboard.scopes != timeline.scopes:
            raise ValueError('dashboard scope must match timeline')
        super().__init__(address, _Handler)
        self.timeline = timeline
        self.dashboard = dashboard
        self.dashboard_enabled = dashboard_enabled
        self.cookie_name = 'ai360_audit_' + secrets.token_hex(12)
        self._handlers = threading.BoundedSemaphore(16)
        self._bootstrap = bootstrap_token
        self._bootstrap_deadline = time.monotonic() + session_seconds
        self._session_seconds = session_seconds
        self._sessions = {}
        self._lock = threading.Lock()
        self.origin = 'http://127.0.0.1:' + str(self.server_port)
        self.host = '127.0.0.1:' + str(self.server_port)

    def sealed_dashboard(self):
        return (self.dashboard_enabled and isinstance(self.dashboard, (WizardDashboard, TableDashboard))
                and getattr(self.dashboard, '_verified_timeline', None) is self.timeline)

    def process_request(self, request, client_address):
        if not self._handlers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._handlers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._handlers.release()

    def handle_error(self, request, client_address):
        # Do not log request paths, cookies, or application payloads.
        pass

    def login(self, token):
        with self._lock:
            if time.monotonic() >= self._bootstrap_deadline:
                self._bootstrap = None
                return None
            if self._bootstrap is None or type(token) is not str or not hmac.compare_digest(self._bootstrap, token):
                return None
            self._bootstrap = None
            sid = secrets.token_urlsafe(32)
            self._sessions[sid] = time.monotonic() + self._session_seconds
            return sid

    def authorized(self, sid):
        with self._lock:
            exp = self._sessions.get(sid)
            if exp is None: return False
            if exp <= time.monotonic():
                self._sessions.pop(sid, None)
                return False
            return True

    def revoke(self, sid):
        with self._lock: self._sessions.pop(sid, None)

    def server_close(self):
        with self._lock:
            self._sessions.clear()
            self._bootstrap = None
        super().server_close()

class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def setup(self):
        super().setup()
        self.connection.settimeout(4)
        def expire():
            try:
                import socket
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._deadline_timer = threading.Timer(4, expire)
        self._deadline_timer.daemon = True
        self._deadline_timer.start()
    def finish(self):
        self._deadline_timer.cancel()
        super().finish()
    def _send(self, status, value, *, html=False, cookie=None, blocked_cases=None):
        body = value.encode('utf-8') if html else json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8' if html else 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if cookie: self.send_header('Set-Cookie', cookie)
        if blocked_cases is not None:
            self.send_header('X-AI360-Blocked-Cases', ','.join(blocked_cases))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True
    def _boundary(self, post=False):
        hosts = self.headers.get_all('Host', [])
        origins = self.headers.get_all('Origin', [])
        sites = self.headers.get_all('Sec-Fetch-Site', [])
        if len(sites) > 1 or (sites and sites[0] not in ('same-origin', 'none')):
            return False
        return len(hosts) == 1 and hosts[0] == self.server.host and (len(origins) == 1 and origins[0] == self.server.origin if post else len(origins) == 0 or len(origins) == 1 and origins[0] == self.server.origin)
    def _sid(self):
        values = self.headers.get_all('Cookie', [])
        if len(values) != 1: return None
        try:
            parts = [part.strip().split('=', 1)[0] for part in values[0].split(';')]
            if parts.count(self.server.cookie_name) != 1: return None
            cookies = SimpleCookie(); cookies.load(values[0])
            val = cookies[self.server.cookie_name].value
            return val if self.server.authorized(val) else None
        except (KeyError, ValueError, CookieError): return None
    def _body(self):
        if self.headers.get_all('Transfer-Encoding', []): raise ValueError()
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 4096: raise ValueError()
        if self.headers.get('Content-Type') != 'application/json': raise ValueError()
        deadline = time.monotonic() + 4
        chunks, remaining = [], int(lengths[0])
        while remaining:
            wait = deadline - time.monotonic()
            if wait <= 0: raise ValueError()
            self.connection.settimeout(wait)
            part = self.rfile.read1(remaining)
            if not part: raise ValueError()
            chunks.append(part)
            remaining -= len(part)
        if time.monotonic() > deadline: raise ValueError()
        raw = b''.join(chunks)
        def unique(pairs):
            d = {}
            for k,v in pairs:
                if k in d: raise ValueError()
                d[k] = v
            return d
        result = json.loads(raw, object_pairs_hook=unique)
        if type(result) is not dict: raise ValueError()
        return result
    def do_POST(self):
        if not self._boundary(post=True): return self._send(403, {'error':'forbidden'})
        try:
            data = self._body()
            if self.path == '/api/login':
                if set(data) != {'token'}: raise ValueError()
                sid = self.server.login(data['token'])
                if sid is None: return self._send(401, {'error':'unauthorized'})
                return self._send(200, {'ok':True}, cookie=self.server.cookie_name+'='+sid+'; HttpOnly; SameSite=Strict; Path=/; Max-Age='+str(self.server._session_seconds))
            if self.path == '/api/logout':
                sid = self._sid()
                if not sid: return self._send(401, {'error':'unauthorized'})
                if data: raise ValueError()
                self.server.revoke(sid)
                return self._send(200, {'ok':True}, cookie=self.server.cookie_name+'=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
            return self._send(404, {'error':'not found'})
        except (ValueError, TypeError, OSError, RecursionError): return self._send(400, {'error':'invalid request'})
    def do_GET(self):
        if not self._boundary(): return self._send(403, {'error':'forbidden'})
        try: parsed = urlsplit(self.path)
        except ValueError: return self._send(400, {'error':'invalid request'})
        if parsed.path == '/' and not parsed.query:
            page = _PAGE
            if self.server.dashboard_enabled:
                page = _WIZARD_DASHBOARD_PAGE if isinstance(self.server.dashboard, WizardDashboard) else _DASHBOARD_PAGE
                if isinstance(self.server.dashboard, TableDashboard):
                    page = _TABLE_DASHBOARD_PAGE
                if self.server.sealed_dashboard():
                    page = _with_sealed_batch_review(page)
            return self._send(200, page, html=True)
        sid = self._sid()
        if not sid: return self._send(401, {'error':'unauthorized'})
        try:
            if len(parsed.query) > 4096: raise ValueError()
            args = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=12)
            if any(len(v) != 1 for v in args.values()): raise ValueError()
            args = {k:v[0] for k,v in args.items()}
            if parsed.path in ('/api/dashboard', '/api/dashboard/detail'):
                if not self.server.dashboard_enabled or self.server.dashboard is None:
                    return self._send(503, {'error':'data unavailable'})
                blocked_cases = None
                if parsed.path == '/api/dashboard' and not args:
                    result = self.server.dashboard.summary()
                elif parsed.path == '/api/dashboard/detail' and set(args) == {'kind'}:
                    result = self.server.dashboard.detail(args['kind'])
                    if args['kind'] == 'blocked' and self.server.sealed_dashboard():
                        blocked_cases = self.server.dashboard._blocked_requests.keys()
                else: raise ValueError()
                if not self.server.authorized(sid): return self._send(401, {'error':'unauthorized'})
                return self._send(200, result, blocked_cases=blocked_cases)
            if parsed.path == '/api/events':
                if 'blocked_case' in args:
                    case = args['blocked_case']
                    if set(args) != {'blocked_case'} or not case or len(case) > 64:
                        raise ValueError()
                    if not self.server.sealed_dashboard():
                        raise DashboardError('sealed dashboard unavailable')
                    request = self.server.dashboard._blocked_requests.get(case)
                    result = self.server.timeline.blocked_request(request, sid)
                else:
                    cursor = args.pop('cursor', None)
                    size = args.pop('limit', '50')
                    if not size.isascii() or not size.isdigit(): raise ValueError()
                    result = self.server.timeline.page(args, sid, cursor, int(size))
                if not self.server.authorized(sid): return self._send(401, {'error':'unauthorized'})
                return self._send(200, result)
            if parsed.path == '/api/detail' and set(args) == {'ref'}:
                result = self.server.timeline.detail(args['ref'], sid)
                if not self.server.authorized(sid): return self._send(401, {'error':'unauthorized'})
                return self._send(200, result)
            return self._send(404, {'error':'not found'})
        except ValueError: return self._send(400, {'error':'invalid request'})
        except TimelineError: return self._send(503, {'error':'data unavailable'})
        except DashboardError: return self._send(503, {'error':'data unavailable'})


def serve_local(timeline, *, port=0, dashboard=None, dashboard_enabled=False, wait_for_requests=False):
    import getpass

    token = getpass.getpass('One-time local viewer capability (at least 32 ASCII characters): ')
    with AuditConsole(('127.0.0.1', port), timeline, bootstrap_token=token,
                      dashboard=dashboard, dashboard_enabled=dashboard_enabled) as server:
        del token
        if wait_for_requests:
            # Let server_close join bounded requests before their snapshot is removed.
            server.daemon_threads = False
        print('Local audit viewer:', server.origin, flush=True)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass


def main():
    """Start from fixed trusted config, obtaining the capability without argv."""
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(description='AI 360 local read-only audit console')
    parser.add_argument('--config', required=True, help='trusted local JSON configuration path')
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text(encoding='utf-8'))
    base = {'database', 'scopes', 'aliases', 'audit_floor', 'port'}
    if type(config) is not dict or set(config) not in (base, base | {'dashboard'}):
        raise ValueError('invalid trusted configuration')
    if type(config['port']) is not int or not 0 <= config['port'] <= 65535:
        raise ValueError('invalid port')
    timeline = Timeline(config['database'], config['scopes'], config['aliases'], audit_floor=config['audit_floor'])
    dashboard = None
    if 'dashboard' in config:
        dc = config['dashboard']
        if type(dc) is not dict or set(dc) != {'path', 'expected_sha256', 'run_id', 'source_version'}:
            raise ValueError('invalid dashboard configuration')
        try:
            dashboard = Dashboard(dc['path'], expected_sha256=dc['expected_sha256'], run_id=dc['run_id'],
                                  source_version=dc['source_version'], scopes=config['scopes'])
        except DashboardError:
            # The existing timeline remains available when the snapshot is bad.
            pass
    serve_local(timeline, port=config['port'], dashboard=dashboard, dashboard_enabled='dashboard' in config)

if __name__ == '__main__':
    main()
