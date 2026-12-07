/*
 * ai360 浏览器扩展原型：后台 service worker。
 * - 只有它持有配对令牌并访问 http://127.0.0.1:<端口>；网页脚本与内容脚本都拿不到令牌。
 * - 浏览器会给扩展发出的请求加上 Origin: chrome-extension://<扩展 ID>，桥接服务据此校验。
 * - 桥接不可用或未配对时按 failMode 处理：enforce（默认）阻止；warn 仅用于演示。
 *   企业可通过 chrome.storage.managed（managed_schema.json）锁定 failMode 与端口。
 */
'use strict';
importScripts('config.js', 'verdict.js');
const { DEFAULT_PORT, REQUEST_TIMEOUT_MS } = self.AI360_CONFIG;
const V = self.AI360_VERDICT;

async function managed() {
  try {
    return (await chrome.storage.managed.get(['bridgePort', 'failMode'])) || {};
  } catch (_) {
    return {}; // 未配置企业策略
  }
}

async function settings() {
  const [local, policy] = await Promise.all([
    chrome.storage.local.get(['port', 'token', 'installId', 'failMode', 'pairedAt']),
    managed(),
  ]);
  return {
    port: Number.isInteger(policy.bridgePort) ? policy.bridgePort : (Number.isInteger(local.port) ? local.port : DEFAULT_PORT),
    portLocked: Number.isInteger(policy.bridgePort),
    failMode: policy.failMode === 'warn' || policy.failMode === 'enforce' ? policy.failMode
      : (local.failMode === 'warn' ? 'warn' : 'enforce'),
    failModeLocked: policy.failMode === 'warn' || policy.failMode === 'enforce',
    token: typeof local.token === 'string' ? local.token : null,
    installId: local.installId || null,
    pairedAt: local.pairedAt || null,
  };
}

async function call(port, path, { method = 'GET', token = null, body = null } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method, headers, body: body === null ? undefined : JSON.stringify(body),
    cache: 'no-store', credentials: 'omit', redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  let json = null;
  try { json = await response.json(); } catch (_) { json = null; }
  return { status: response.status, json };
}

async function bump(verdict) {
  const { stats = {} } = await chrome.storage.local.get('stats');
  stats[verdict] = (stats[verdict] || 0) + 1;
  await chrome.storage.local.set({ stats, lastCheckAt: Date.now() });
}

async function check(message, siteId) {
  const s = await settings();
  const kind = message.kind;
  if (!s.token) {
    const result = V.fallback('unpaired', s.failMode, kind);
    await bump(result.verdict);
    return result;
  }
  const body = { kind, site: siteId };
  if (kind === 'file') {
    body.filename = String(message.filename || '');
    body.size = Number(message.size) || 0;
    body.content_b64 = String(message.content_b64 || '');
  } else {
    body.text = String(message.text || '');
  }
  let result;
  try {
    const { status, json } = await call(s.port, '/v1/check', { method: 'POST', token: s.token, body });
    if (status === 401) result = V.fallback('unpaired', s.failMode, kind);
    else result = V.normalize(json, s.failMode, kind);
  } catch (_) {
    result = V.fallback('bridge_unreachable', s.failMode, kind);
  }
  await bump(result.verdict);
  return result;
}

async function pair(code, port) {
  const s = await settings();
  const usePort = s.portLocked ? s.port : port;
  if (!Number.isInteger(usePort) || usePort < 1024 || usePort > 65535) return { ok: false, reason: '端口无效。' };
  try {
    const { status, json } = await call(usePort, '/v1/pair', { method: 'POST', body: { code: String(code || '') } });
    if (status !== 200 || !json || typeof json.token !== 'string') {
      return { ok: false, reason: (json && json.reason) || `配对失败（HTTP ${status}）。` };
    }
    await chrome.storage.local.set({ port: usePort, token: json.token, installId: json.install_id, pairedAt: Date.now() });
    return { ok: true, installId: json.install_id, mode: json.mode };
  } catch (_) {
    return { ok: false, reason: `无法连接 127.0.0.1:${usePort}，请确认 ai360 桥接服务已启动。` };
  }
}

async function status() {
  const s = await settings();
  const { stats = {}, lastCheckAt = null } = await chrome.storage.local.get(['stats', 'lastCheckAt']);
  const out = { port: s.port, portLocked: s.portLocked, failMode: s.failMode, failModeLocked: s.failModeLocked,
    paired: Boolean(s.token), installId: s.installId, pairedAt: s.pairedAt, stats, lastCheckAt,
    bridge: 'unknown', bridgeMode: null };
  try {
    if (s.token) {
      const { status: code, json } = await call(s.port, '/v1/status', { method: 'POST', token: s.token, body: {} });
      out.bridge = code === 200 ? 'ok' : (code === 401 ? 'unpaired' : 'error');
      if (code === 200 && json) out.bridgeMode = json.mode === 'warn' ? 'warn' : 'enforce';
    } else {
      const { status: code } = await call(s.port, '/v1/ping', { method: 'POST', body: {} });
      out.bridge = code === 200 ? 'reachable' : 'error';
    }
  } catch (_) {
    out.bridge = 'unreachable';
  }
  return out;
}

async function unpair() {
  const s = await settings();
  if (s.token) {
    try { await call(s.port, '/v1/unpair', { method: 'POST', token: s.token, body: {} }); } catch (_) { /* 本地删除即可 */ }
  }
  await chrome.storage.local.remove(['token', 'installId', 'pairedAt']);
  return { ok: true };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !message || typeof message.type !== 'string') return false;
  // 扩展自己的页面（选项页、弹窗）的 sender.url 以 chrome-extension://<本扩展 ID>/ 开头；
  // 内容脚本的 sender.url 是网页地址。只有扩展页面能配对、改设置。
  const fromExtensionPage = typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
  const fromPage = Boolean(sender.tab) && !fromExtensionPage;
  let work;
  if (message.type === 'check' && fromPage && ['paste', 'send', 'file'].includes(message.kind)) {
    // 站点由发送方标签页的真实 URL 决定，而不是由内容脚本自报。
    let host = '';
    try { host = new URL(sender.tab.url || sender.url).hostname; } catch (_) { host = ''; }
    const site = self.AI360_CONFIG.siteForHost(host);
    work = site ? check(message, site.id) : Promise.resolve(V.fallback('bad_response', 'enforce', message.kind));
  } else if (fromExtensionPage && message.type === 'pair') {
    work = pair(message.code, Number(message.port));
  } else if (fromExtensionPage && message.type === 'unpair') {
    work = unpair();
  } else if (fromExtensionPage && message.type === 'status') {
    work = status();
  } else if (fromExtensionPage && message.type === 'setFailMode') {
    work = settings().then((s) => (s.failModeLocked ? { ok: false, reason: '该设置已由管理员策略锁定。' }
      : chrome.storage.local.set({ failMode: message.mode === 'warn' ? 'warn' : 'enforce' }).then(() => ({ ok: true }))));
  } else if (fromExtensionPage && message.type === 'setPort') {
    const port = Number(message.port);
    work = settings().then((s) => (s.portLocked || !Number.isInteger(port) || port < 1024 || port > 65535
      ? { ok: false, reason: s.portLocked ? '端口已由管理员策略锁定。' : '端口无效。' }
      : chrome.storage.local.set({ port }).then(() => ({ ok: true }))));
  } else {
    return false;
  }
  work.then(sendResponse, () => sendResponse(message.type === 'check'
    ? V.fallback('extension_error', 'enforce', message.kind) : { ok: false, reason: '扩展内部错误。' }));
  return true;
});

// 首次安装时打开设置页，引导员工配对。
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'install') chrome.runtime.openOptionsPage();
});
