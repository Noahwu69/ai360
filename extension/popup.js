'use strict';
const $ = (s) => document.querySelector(s);

async function render() {
  const s = await chrome.runtime.sendMessage({ type: 'status' });
  let tabHost = '';
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = tab && tab.url ? new URL(tab.url) : null;
    tabHost = url && (url.protocol === 'https:' || url.protocol === 'http:') ? url.hostname : '';
  } catch (_) { tabHost = ''; }
  const site = tabHost ? self.AI360_CONFIG.siteForHost(tabHost) : null;
  $('#site').textContent = site ? `${site.name}（已受保护）` : (tabHost ? `${tabHost}（不在名单内，未检查）` : '—');
  $('#bridge').textContent = { ok: '已连接', unpaired: '配对失效', reachable: '可连接，未配对', unreachable: '无法连接',
    error: '异常', unknown: '未知' }[s.bridge];
  const mode = s.bridge === 'ok' ? s.bridgeMode : null;
  $('#mode').textContent = mode === 'warn' ? '演示模式（命中后可继续）' : mode === 'enforce' ? '阻止模式'
    : (s.failMode === 'warn' ? '服务不可用时：仅提醒（演示）' : '服务不可用时：阻止');
  const st = s.stats || {};
  $('#stats').textContent = `放行 ${st.allow || 0} · 建议脱敏 ${st.redact || 0} · 阻止 ${st.block || 0}`;
  const head = $('#headline');
  if (s.paired && s.bridge === 'ok') { head.textContent = '保护已开启'; head.className = 'status ok'; }
  else if (!s.paired) { head.textContent = '尚未配对：名单内网站的粘贴与发送将被阻止'; head.className = 'status bad'; }
  else { head.textContent = '本机服务不可用'; head.className = 'status bad'; }
}

$('#open-options').addEventListener('click', () => chrome.runtime.openOptionsPage());
render();
