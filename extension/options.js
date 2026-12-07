'use strict';
const $ = (s) => document.querySelector(s);
const send = (message) => chrome.runtime.sendMessage(message);

function say(node, text, cls) {
  node.textContent = text;
  node.className = `status ${cls || ''}`;
}

async function refresh() {
  const s = await send({ type: 'status' });
  $('#port').value = s.port;
  $('#port').disabled = s.portLocked;
  for (const radio of document.querySelectorAll('input[name=failMode]')) {
    radio.checked = radio.value === s.failMode;
    radio.disabled = s.failModeLocked;
  }
  if (s.failModeLocked) say($('#mode-status'), '该设置已由管理员策略锁定。', 'warn');
  const bridgeText = { ok: '本机服务已连接', unpaired: '配对已失效，请重新配对', reachable: '本机服务可连接，尚未配对',
    unreachable: '无法连接本机服务', error: '本机服务返回异常', unknown: '未知' }[s.bridge];
  if (s.paired && s.bridge === 'ok') {
    const mode = s.bridgeMode === 'warn' ? '演示模式（命中后可继续）' : '阻止模式';
    say($('#pair-status'), `已配对（安装编号 ${s.installId}）。${bridgeText}，${mode}。`, s.bridgeMode === 'warn' ? 'warn' : 'ok');
  } else {
    say($('#pair-status'), `${s.paired ? '已保存配对信息' : '未配对'}。${bridgeText}。`, s.bridge === 'unreachable' || s.bridge === 'unpaired' ? 'bad' : 'warn');
  }
  $('#unpair').disabled = !s.paired;
}

$('#pair-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const code = $('#code').value;
  $('#code').value = '';
  say($('#pair-status'), '正在配对…');
  const result = await send({ type: 'pair', code, port: Number($('#port').value) });
  if (!result.ok) { say($('#pair-status'), result.reason, 'bad'); return; }
  await refresh();
});

$('#unpair').addEventListener('click', async () => {
  await send({ type: 'unpair' });
  await refresh();
});

for (const radio of document.querySelectorAll('input[name=failMode]')) {
  radio.addEventListener('change', async () => {
    const result = await send({ type: 'setFailMode', mode: radio.value });
    say($('#mode-status'), result.ok ? (radio.value === 'warn' ? '已切换为“仅提醒”，仅限演示使用。' : '已切换为“阻止”。') : result.reason,
      result.ok ? (radio.value === 'warn' ? 'warn' : 'ok') : 'bad');
  });
}

for (const site of self.AI360_CONFIG.SITES) {
  const li = document.createElement('li');
  li.textContent = `${site.name}：${site.hosts.join('、')}`;
  $('#sites').append(li);
}
refresh();
