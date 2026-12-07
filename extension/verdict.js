/*
 * 纯函数：把桥接服务的回答（或调用失败）整理成界面可直接使用的“处置”。
 * background.js 与 content.js 共用；tests/test_extension_js.py 用 node 直接测试。
 * 原则：任何无法确认为“放行”的情形都按阻止处理（失败即阻止）；
 * 只有 mode === 'warn'（演示模式）时才给出“仍然继续”。
 */
(function (root) {
  'use strict';
  const VERDICTS = new Set(['allow', 'redact', 'block']);
  const ACTIONS = { paste: '粘贴', send: '发送', file: '上传文件' };

  function fallback(category, failMode, kind) {
    const warn = failMode === 'warn';
    const action = ACTIONS[kind] || '发送';
    const reasons = {
      unpaired: `扩展尚未与本机 ai360 配对，无法检查，已阻止本次${action}。请在扩展选项页完成配对。`,
      bridge_unreachable: `无法连接本机 ai360 检测服务，已阻止本次${action}（失败即阻止）。`,
      bad_response: `本机 ai360 检测服务返回了无法识别的结果，已阻止本次${action}。`,
      extension_error: `扩展内部通信失败，已阻止本次${action}。请刷新页面后重试。`,
    };
    const reason = (reasons[category] || reasons.bad_response) + (warn ? '当前为演示模式，可选择继续。' : '');
    return { verdict: 'block', mode: warn ? 'warn' : 'enforce', category, reason };
  }

  /** 校验桥接服务 JSON；不合格即视为 bad_response。 */
  function normalize(body, failMode, kind) {
    if (!body || typeof body !== 'object' || !VERDICTS.has(body.verdict) || typeof body.reason !== 'string') {
      return fallback('bad_response', failMode, kind);
    }
    const out = {
      verdict: body.verdict,
      // 只有桥接明确声明 warn 才是演示模式；缺省一律按 enforce。
      mode: body.mode === 'warn' ? 'warn' : 'enforce',
      category: typeof body.category === 'string' ? body.category : null,
      reason: body.reason.slice(0, 300),
    };
    if (out.verdict === 'redact') {
      if (typeof body.redacted !== 'string' || !body.redacted) return fallback('bad_response', failMode, kind);
      out.redacted = body.redacted;
      out.count = Number.isInteger(body.count) ? body.count : 0;
    }
    if (typeof body.request_id === 'string') out.request_id = body.request_id;
    return out;
  }

  /** 界面上提供哪些按钮。第一个是默认焦点（总是最安全的选项）。 */
  function choices(result, kind) {
    if (result.verdict === 'allow') return [];
    const list = [];
    if (result.verdict === 'redact' && kind !== 'file') list.push('use_redacted');
    list.push('cancel');
    if (result.mode === 'warn') list.push('continue');
    return list;
  }

  const API = Object.freeze({ fallback, normalize, choices, ACTIONS });
  root.AI360_VERDICT = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
})(typeof self !== 'undefined' ? self : globalThis);
